//! Sources for a standalone hub, which has no sharechain: each block the hub finds
//! is its hub-share, so the Bitcoin chain is both the commitment record (the
//! coinbase's `OP_RETURN "HBR1" || hub_ledger_root`) and the payment record. Read
//! from the miner's own node over RPC; blocks are parsed from raw bytes so amounts
//! stay integers.
//!
//! The hub is asked one thing per block, which snapshot it committed (`/window`),
//! and the coinbase then has to agree with that snapshot's signed header (rule 3).
//!
//! **Federated through P2Poolv2** (ADR-005, `p2pool_api` set): a block that pays
//! the hub without a `HBR1` output is a P2Poolv2 block. Its window is rebuilt
//! from the node's API and checked against the coinbase, and the hub's output
//! is split across its shares exactly as the hub must split it
//! ([`fed_sidecar::p2pool::attribute`]). For each of those shares the hub's
//! `/hubshare` gives the snapshot it committed plus the header, coinbase and
//! merkle branch: the header must hash to the share, the branch must take the
//! coinbase to the header's merkle root, and the scriptSig's `"HBR1" || root` is
//! the committed root rule 3 checks. A share whose proof fails is reported with
//! an all-zero root, so rule 3 fails on it.
//!
//! **Upstream blocks** (TDR 06 step 1): a block found on an upstream job pays
//! the hub and commits an upstream snapshot's root, and `/window` names its
//! path. It is no federation hub-share, so the federation audit leaves it out;
//! the upstream audit checks its root against the snapshot the hub names. The
//! hub's word alone does not move a block out of the federation audit: the
//! upstream header it signs for that snapshot must hash to the root the coinbase
//! commits, else the block is the federation's.

use crate::sources::{hub_get, hub_post, Payment, SourceError, Sources};
use fed_sidecar::federation::{BlockRecord, HubPaid, ShareBlock};
use fed_sidecar::ipc::PaidShare;
use fed_sidecar::p2pool::{
    attribute, attribute_no_share, AttributionError, NoShareBlock, ShareIndex, WindowParams,
};
use hub_api::api::HUB_SHARE_PROOFS_PAGE;
use hub_api::bitcoind::BitcoindRpc;
use hub_api::p2pool_api::NodeApi;
use hubledger::btc::{self, TxOut};
use hubledger::canon::Envelope;
use hubledger::fpps::BlockFacts;
use hubledger::nostr::Event;
use hubledger::split_auto::ShareFacts;
use hubledger::util::Clock;
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Read access to the chain: the miner's own node, or a simulated chain in tests.
pub trait BlockReader: Send + Sync {
    fn tip(&self) -> anyhow::Result<u32>;
    fn block_hash(&self, height: u32) -> anyhow::Result<Key32>;
    /// The block's transactions, coinbase first.
    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>>;
    /// Header time, median time past and bits of the block at `height`
    /// (`getblockheader`), for the FPPS rate (TDR 06 §5.7).
    fn header_facts(&self, _height: u32) -> anyhow::Result<BlockFacts> {
        anyhow::bail!("this chain reader reads no headers")
    }
    /// `getblockstats`' `(subsidy, totalfee)` of the block at `height`.
    fn reward(&self, _height: u32) -> anyhow::Result<(u64, u64)> {
        anyhow::bail!("this chain reader reads no block stats")
    }
    /// Whether a run must keep to the blocks an earlier one read. A node that has
    /// left a block 12 deep saw a reorganisation; an explorer that has is saying so,
    /// against what it said before, and the audit stops rather than take its word.
    fn holds_to_history(&self) -> bool {
        false
    }
    /// A block an earlier run read, 12 deep, which this run's reads build on.
    fn anchor(&self, _height: u32, _hash: &Key32) -> anyhow::Result<()> {
        Ok(())
    }
    /// Verified anchors `(height, hash)` accumulated during this run (e.g. rolled
    /// retarget boundaries), to keep across runs in `state_file`.
    fn verified_anchors(&self) -> Vec<(u32, Key32)> {
        Vec::new()
    }
    /// What the audit takes on this reader's word alone, if anything: the report
    /// says so.
    fn trusted(&self) -> Option<String> {
        None
    }
}

impl<T: BlockReader + ?Sized> BlockReader for std::sync::Arc<T> {
    fn tip(&self) -> anyhow::Result<u32> {
        (**self).tip()
    }
    fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
        (**self).block_hash(height)
    }
    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
        (**self).block_txs(hash)
    }
    fn header_facts(&self, height: u32) -> anyhow::Result<BlockFacts> {
        (**self).header_facts(height)
    }
    fn reward(&self, height: u32) -> anyhow::Result<(u64, u64)> {
        (**self).reward(height)
    }
    fn holds_to_history(&self) -> bool {
        (**self).holds_to_history()
    }
    fn anchor(&self, height: u32, hash: &Key32) -> anyhow::Result<()> {
        (**self).anchor(height, hash)
    }
    fn verified_anchors(&self) -> Vec<(u32, Key32)> {
        (**self).verified_anchors()
    }
    fn trusted(&self) -> Option<String> {
        (**self).trusted()
    }
}

impl BlockReader for BitcoindRpc {
    fn tip(&self) -> anyhow::Result<u32> {
        let t = self.query("getblockcount", json!([]))?;
        t.as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| anyhow::anyhow!("getblockcount: not a number"))
    }

    fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
        let h = self.query("getblockhash", json!([height]))?;
        let s = h
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("getblockhash: not a string"))?;
        Ok(Key32(btc::from_display_hex(s)?))
    }

    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
        let raw = self.query("getblock", json!([btc::display_hex(&hash.0), 0]))?;
        let bytes = hex::decode(raw.as_str().unwrap_or(""))?;
        let (_, txs) = btc::parse_block(&bytes).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(txs)
    }

    fn header_facts(&self, height: u32) -> anyhow::Result<BlockFacts> {
        use hub_api::chain::ChainBackend;
        self.header_at(height)?
            .map(|h| h.facts)
            .ok_or_else(|| anyhow::anyhow!("no block at height {height}"))
    }

    fn reward(&self, height: u32) -> anyhow::Result<(u64, u64)> {
        use hub_api::chain::ChainBackend;
        self.reward_at(height)
    }
}

/// `snapshot_seq` reported for a block whose coinbase pays the hub but which the hub
/// does not account for. No snapshot has this number, so rule 3 fails on it.
pub const UNLISTED_SEQ: u32 = u32::MAX;

struct Scanned {
    height: u32,
    hash: Key32,
    coinbase: Vec<TxOut>,
    payments: Vec<Payment>,
    /// The snapshot the hub says this block committed, once it has said so.
    seq: Option<u32>,
    /// The hub says the block was found on an upstream job.
    upstream: bool,
    /// P2Poolv2 blocks: `(share, sats)` for the hub's shares, once attributed.
    parts: Option<Vec<(Key32, u64)>>,
    /// For each of those shares, the listed scripts the coinbase paid.
    listed_paid: BTreeMap<Key32, Vec<Vec<u8>>>,
    /// Its window reaches hub-shares older than the hub keeps, so it can't be checked.
    left_out: bool,
    /// It pays the hub, and neither the hub nor this node's chain explains it.
    unexplained: bool,
    /// This hub mined the federated block and its coinbase failed window attribution.
    malformed: Option<String>,
}

/// What a coinbase pays `script`. A valid one pays less than 21 million bitcoin in
/// all; one an explorer made up on a chain that costs nothing to mine may not, and
/// saturates rather than stop the audit.
fn paid_to(coinbase: &[TxOut], script: &[u8]) -> u64 {
    coinbase
        .iter()
        .filter(|o| o.script == script)
        .fold(0u64, |a, o| a.saturating_add(o.value))
}

/// A block whose coinbase pays the hub through a P2Poolv2 window: it pays the
/// hub's script and carries no standalone commitment.
fn pays_by_window(b: &Scanned, script: &[u8]) -> bool {
    b.coinbase.iter().any(|o| o.script == script && o.value > 0)
        && !b
            .coinbase
            .iter()
            .any(|o| btc::parse_commitment(&o.script).is_some())
}

/// A hub-share's proof as the hub serves it: the snapshot it names and the root its
/// coinbase commits, when its header, coinbase and branch agree. A root of zero if not.
fn check_proof(share: &Key32, b: &serde_json::Value) -> (u32, Key32) {
    let seq = b["snapshot_seq"].as_u64().unwrap_or(UNLISTED_SEQ as u64) as u32;
    let hexf = |k: &str| hex::decode(b[k].as_str().unwrap_or("")).map_err(|e| e.to_string());
    let proof = (|| -> Result<Key32, String> {
        let header: [u8; 80] = hexf("header_hex")?
            .try_into()
            .map_err(|_| "header is not 80 bytes".to_string())?;
        let header = btc::Header::from_bytes(&header);
        if header.hash() != share.0 {
            return Err("header does not hash to the share".into());
        }
        let coinbase = hexf("coinbase_hex")?;
        let mut branch = Vec::new();
        for h in b["branch"].as_array().into_iter().flatten() {
            let v = hex::decode(h.as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            branch.push(
                <[u8; 32]>::try_from(v).map_err(|_| "branch hash is not 32 bytes".to_string())?,
            );
        }
        if btc::merkle_root_from_branch(&btc::txid(&coinbase), &branch) != header.merkle_root {
            return Err("coinbase and branch do not reach the header's merkle root".into());
        }
        let sig = btc::coinbase_script_sig(&coinbase).map_err(|e| format!("{e:?}"))?;
        hub_api::engine::root_in(&sig).ok_or_else(|| "scriptSig commits no hub root".into())
    })();
    match proof {
        Ok(root) => (seq, root),
        Err(why) => {
            tracing::warn!(share = %share.short(), "hub-share proof: {why}");
            (seq, Key32::default())
        }
    }
}

/// What a run keeps for the next (`[rules] state_file`), for one hub and one miner.
#[derive(Serialize, Deserialize)]
struct SavedState {
    hub: Key32,
    #[serde(with = "hubledger::util::hex_vec")]
    hub_script: Vec<u8>,
    miner_script: Option<String>,
    from_height: u32,
    /// Proofs are of a header's hash, so they cannot change.
    proofs: Vec<(Key32, u32, Key32)>,
    /// The blocks that matter up to here, and that block's hash to check it is still there.
    scanned_to: Option<(u32, Key32)>,
    /// Verified anchors rolled forward across retargets, persisted between runs.
    #[serde(default)]
    anchors: Vec<(u32, Key32)>,
    blocks: Vec<SavedBlock>,
}

#[derive(Serialize, Deserialize)]
struct SavedBlock {
    height: u32,
    hash: Key32,
    coinbase: Vec<TxOut>,
    payments: Vec<Payment>,
}

/// A run keeps what it scanned up to this far below the tip: the rest may yet reorganise.
pub(crate) const SAVED_DEPTH: u32 = 12;

/// The seconds back to which a hub that keeps hub-shares `days` days still has
/// them, less a day's margin, for the hub's clock and its prune's own pace. As many
/// days as the hub says, in a `u32` of seconds at most.
fn keep_secs(days: u64) -> u32 {
    days.saturating_sub(1)
        .saturating_mul(86_400)
        .min(u64::from(u32::MAX)) as u32
}

/// The lowest height in `lo..=hi` whose block is at least as new as `time`, by bisection:
/// block times are nearly ordered, and being a block or two off here only moves where an
/// audit starts. `None` if every block is older.
fn first_height_from(
    time: u32,
    mut lo: u32,
    mut hi: u32,
    time_at: impl Fn(u32) -> anyhow::Result<u32>,
) -> anyhow::Result<Option<u32>> {
    if lo > hi || time_at(hi)? < time {
        return Ok(None);
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if time_at(mid)? < time {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(Some(lo))
}

/// The sharechain side of a federated audit.
struct Fed {
    api: NodeApi,
    params: WindowParams,
    index: ShareIndex,
    synced: Option<u32>,
    /// The lowest share height indexed.
    indexed_from: u32,
    /// Hub shares checked so far: the snapshot the hub names and the root the
    /// coinbase commits (zero when the proof fails).
    proven: HashMap<Key32, (u32, Key32)>,
}

/// A block the hub found, as the chain shows it plus the snapshot the hub names.
struct HubBlock {
    height: u32,
    hash: Key32,
    root: Key32,
    seq: u32,
    /// Coinbase value paid to the hub's script.
    value: u64,
    /// Found on an upstream job, by the hub's `/window`.
    upstream: bool,
}

#[derive(Default)]
struct Scan {
    hub: Option<Key32>,
    hub_script: Option<Vec<u8>>,
    maturity: u32,
    /// The blocks that pay the hub or the miner, or commit a root: the rest are read and dropped.
    blocks: Vec<Scanned>,
    /// How far the chain has been read, and that block's hash.
    scanned_to: Option<(u32, Key32)>,
    /// `/hub`'s `hub_share_days`: a hub-share older than this may be gone.
    hub_share_days: u64,
    before_retention: u32,
    /// The first height this audit reads.
    kept_from: Option<u32>,
}

pub struct NodeSources {
    pub hub_api: String,
    rpc: Box<dyn BlockReader>,
    /// Outputs to this script are collected as payments (rule 5).
    miner_script: Option<Vec<u8>>,
    from_height: u32,
    scan: Mutex<Scan>,
    fed: Option<Mutex<Fed>>,
    relays: Vec<String>,
    publish: bool,
    /// `[rules] state_file`.
    state_file: Option<String>,
    proof_requests: AtomicU64,
    clock: Clock,
}

/// The most blocks [`NodeSources`] reads for the payments to a script other than the
/// payout script (a redemption's, rule 12(d)): four weeks.
pub const MAX_SCRIPT_SCAN_BLOCKS: u32 = 4_032;

fn other(e: impl std::fmt::Display) -> SourceError {
    SourceError::Other(e.to_string())
}

impl NodeSources {
    pub fn new(
        hub_api: String,
        rpc: impl BlockReader + 'static,
        miner_script: Option<Vec<u8>>,
        from_height: u32,
    ) -> Self {
        Self {
            hub_api,
            rpc: Box::new(rpc),
            miner_script,
            from_height,
            scan: Mutex::new(Scan::default()),
            fed: None,
            relays: Vec::new(),
            publish: false,
            state_file: None,
            proof_requests: AtomicU64::new(0),
            clock: Clock::default(),
        }
    }

    /// What "now" is, for how far back the hub still keeps hub-shares. For tests.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Non-coinbase outputs to `script` in blocks `from..=to` (to the tip at most), read
    /// from the node: at most [`MAX_SCRIPT_SCAN_BLOCKS`] blocks.
    fn read_payments(
        &self,
        script: &[u8],
        from: u32,
        to: u32,
    ) -> Result<Vec<Payment>, SourceError> {
        let to = to.min(self.tip()?);
        if to.saturating_sub(from) > MAX_SCRIPT_SCAN_BLOCKS {
            return Err(other(format!(
                "payments to {} since height {from}: more than {MAX_SCRIPT_SCAN_BLOCKS} \
                 blocks to read",
                hex::encode(script)
            )));
        }
        let mut payments = Vec::new();
        for height in from..=to {
            let hash = self.block_hash_at(height)?;
            let txs = self.rpc.block_txs(&hash).map_err(other)?;
            for tx in txs.iter().skip(1) {
                for (vout, o) in tx.outputs.iter().enumerate() {
                    if o.script == script {
                        payments.push(Payment {
                            txid: Key32(tx.txid),
                            vout: vout as u32,
                            sats: o.value,
                            height,
                        });
                    }
                }
            }
        }
        Ok(payments)
    }

    /// Keep what this audit reads in `file`, and start from what is there.
    pub fn with_state_file(mut self, file: Option<String>) -> Self {
        self.state_file = file;
        self
    }

    /// Start from the state file, if it is for this audit and the chain still has its top.
    fn load_state(&self, scan: &mut Scan) -> Result<(), SourceError> {
        let Some(file) = &self.state_file else {
            return Ok(());
        };
        let Some(part) = crate::state::read_part(file, "scan").map_err(other)? else {
            return Ok(());
        };
        // The scan holds the block this explorer's chain is held to: a part that does
        // not read is said, not dropped.
        let saved: SavedState = serde_json::from_value(part).map_err(|e| {
            other(format!(
                "{file}: the chain scan it keeps does not read ({e}); `auditor forget --scan` \
                 starts the scan over"
            ))
        })?;
        let same = Some(saved.hub) == scan.hub
            && Some(&saved.hub_script) == scan.hub_script.as_ref()
            && saved.miner_script == self.miner_script.as_ref().map(hex::encode)
            && saved.from_height == self.from_height;
        if !same {
            tracing::warn!("{file} is for another audit; starting over");
            return Ok(());
        }
        if let Some(fed) = &self.fed {
            let mut fed = fed.lock().unwrap();
            for (share, seq, root) in saved.proofs {
                fed.proven.insert(share, (seq, root));
            }
        }
        for &(a_h, ref a_hash) in &saved.anchors {
            if let Err(e) = self.rpc.anchor(a_h, a_hash) {
                let msg = e.to_string();
                if msg.contains("does not hold block") && self.rpc.holds_to_history() {
                    return Err(other(format!(
                        "the chain read no longer holds anchor block {a_h} ({}), which an \
                         earlier run saved: check it against another explorer or your own node. \
                         If the chain did change, `auditor forget --scan` starts the scan in \
                         {file} over and keeps what it holds of the hub",
                        btc::display_hex(&a_hash.0)
                    )));
                }
                return Err(other(e));
            }
        }
        let Some((height, hash)) = saved.scanned_to else {
            return Ok(());
        };
        if self.rpc.holds_to_history() {
            let tip = self.tip()?;
            if tip < height {
                return Err(other(format!(
                    "the chain read has its tip at {tip}, below block {height}, which the last \
                     run read: it is behind; try again later"
                )));
            }
            if let Err(e) = self.rpc.anchor(height, &hash) {
                let msg = e.to_string();
                if msg.contains("does not hold block") {
                    return Err(other(format!(
                        "the chain read no longer holds block {height} ({}), which the last run read \
                         {SAVED_DEPTH} blocks deep: check it against another explorer or your own \
                         node. If the chain did change, `auditor forget --scan` starts the scan in \
                         {file} over and keeps what it holds of the hub",
                        btc::display_hex(&hash.0)
                    )));
                }
                return Err(other(e));
            }
        }
        if self.block_hash_at(height).ok() != Some(hash) {
            if self.rpc.holds_to_history() {
                return Err(other(format!(
                    "the chain read no longer holds block {height} ({}), which the last run read \
                     {SAVED_DEPTH} blocks deep: check it against another explorer or your own \
                     node. If the chain did change, `auditor forget --scan` starts the scan in \
                     {file} over and keeps what it holds of the hub",
                    btc::display_hex(&hash.0)
                )));
            }
            tracing::warn!("{file}: the chain no longer has its block {height}; rescanning");
            return Ok(());
        }
        if !self.rpc.holds_to_history() {
            self.rpc.anchor(height, &hash).map_err(other)?;
        }
        scan.scanned_to = saved.scanned_to;
        scan.blocks = saved
            .blocks
            .into_iter()
            .map(|b| Scanned {
                height: b.height,
                hash: b.hash,
                coinbase: b.coinbase,
                payments: b.payments,
                seq: None,
                upstream: false,
                parts: None,
                listed_paid: BTreeMap::new(),
                unexplained: false,
                left_out: false,
                malformed: None,
            })
            .collect();
        Ok(())
    }

    fn relay_query(&self, filter: &serde_json::Value) -> Vec<Event> {
        let mut out = Vec::new();
        for url in &self.relays {
            let found = hub_api::relay::RelayConn::connect(url).and_then(|mut c| c.query(filter));
            match found {
                Ok(events) => out.extend(events),
                Err(e) => tracing::warn!(relay = %url, "reading events: {e:#}"),
            }
        }
        out
    }

    /// Compare the hub's snapshot headers against these relays (rule 3), and
    /// publish evidence to them if `publish`.
    pub fn with_relays(mut self, relays: Vec<String>, publish: bool) -> Self {
        self.relays = relays;
        self.publish = publish;
        self
    }

    /// Also audit P2Poolv2 blocks, reading the sharechain from the node's API.
    pub fn with_p2pool(mut self, api: NodeApi, params: WindowParams) -> Self {
        self.fed = Some(Mutex::new(Fed {
            api,
            params,
            index: ShareIndex::default(),
            synced: None,
            indexed_from: 0,
            proven: HashMap::new(),
        }));
        self
    }

    /// The snapshot a hub share committed and the root its coinbase carries.
    fn prove(&self, hub: &Key32, share: &Key32) -> Result<(u32, Key32), SourceError> {
        let env = match hub_get(&self.hub_api, &format!("/hubshare/{}", share.hex()), None) {
            Ok(env) => env,
            Err(SourceError::NotFound(_)) => return Ok((UNLISTED_SEQ, Key32::default())),
            Err(e) => return Err(e),
        };
        if &env.hub_npub != hub || !env.verify() {
            return Err(SourceError::Hub(
                "/hubshare response not signed by the hub".into(),
            ));
        }
        Ok(check_proof(share, &env.body))
    }

    /// `prove` for many shares, those it already has aside, a page of requests at a time.
    fn prove_many(&self, hub: &Key32, fed: &mut Fed, shares: &[Key32]) -> Result<(), SourceError> {
        let wanted: Vec<Key32> = shares
            .iter()
            .filter(|s| !fed.proven.contains_key(s))
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for page in wanted.chunks(HUB_SHARE_PROOFS_PAGE) {
            let env = hub_post(
                &self.hub_api,
                "/hubshares/proofs",
                &json!({ "shares": page }),
            )?;
            if &env.hub_npub != hub || !env.verify() {
                return Err(SourceError::Hub(
                    "/hubshares/proofs response not signed by the hub".into(),
                ));
            }
            self.proof_requests.fetch_add(1, Ordering::Relaxed);
            for p in env.body["proofs"].as_array().into_iter().flatten() {
                let Ok(share) = Key32::from_hex(p["share_hash"].as_str().unwrap_or("")) else {
                    continue;
                };
                if page.contains(&share) {
                    fed.proven.insert(share, check_proof(&share, p));
                }
            }
            // What the hub left out it does not admit to.
            for share in page {
                fed.proven
                    .entry(*share)
                    .or_insert((UNLISTED_SEQ, Key32::default()));
            }
        }
        Ok(())
    }

    /// How many requests for proofs this audit has made.
    pub fn proof_requests(&self) -> u64 {
        self.proof_requests.load(Ordering::Relaxed)
    }

    fn attribute_fed(&self, hub: &Key32, scan: &mut Scan) -> Result<(), SourceError> {
        let Some(fed) = &self.fed else {
            return Ok(());
        };
        let mut fed = fed.lock().unwrap();
        let fed = &mut *fed;
        let script = scan.hub_script.clone().unwrap_or_default();
        let tip = fed.api.tip().map_err(other)?;
        let span = fed.params.depth();
        let from = match (fed.synced, tip) {
            (Some(_), Some(t)) if t >= fed.indexed_from => fed.indexed_from,
            // The first read, or a chain shorter than what is indexed is deep: another one.
            (_, Some(t)) => {
                fed.index = ShareIndex::default();
                fed.synced = None;
                t.saturating_sub(span)
            }
            (_, None) => 0,
        };
        if let Some(t) = fed
            .api
            .sync(&mut fed.index, fed.synced, from)
            .map_err(other)?
        {
            if fed.synced.is_none() {
                fed.indexed_from = from;
            }
            fed.synced = Some(t);
        }
        // Reach down to the blocks to attribute: each one's paying share and the window
        // below it. The first sync indexes one window below the node's tip, which alone
        // attributed only a block at the tip (found by a flaky rule 7 test, 2026-11-01).
        // A block that is no share goes by its time, further down.
        let todo: Vec<u32> = scan
            .blocks
            .iter()
            .filter(|b| b.parts.is_none() && !b.left_out && pays_by_window(b, &script))
            .map(|b| b.height)
            .collect();
        if fed.synced.is_some() {
            if let Some(oldest) = todo.first() {
                let time = self.rpc.header_facts(*oldest).map_err(other)?.time;
                fed.api
                    .index_to_time(&mut fed.index, &mut fed.indexed_from, time, span)
                    .map_err(other)?;
            }
        }
        let chain = fed.api.chain().to_string();
        for b in scan.blocks.iter_mut() {
            if b.parts.is_some() || b.left_out || !pays_by_window(b, &script) {
                continue;
            }
            let Some(paying) = fed.index.on_chain_by_btc_hash(&b.hash).cloned() else {
                // Not a share: it may still be the federation's block, this hub's or
                // another's. Too near the tip to say yet, it is left for a later run.
                let time = self.rpc.header_facts(b.height).map_err(other)?.time;
                if !fed.index.is_past(time) {
                    continue;
                }
                fed.api
                    .index_to_time(&mut fed.index, &mut fed.indexed_from, time, span)
                    .map_err(other)?;
                self.prove_many(hub, fed, &[b.hash])?;
                let own = fed.proven[&b.hash].0 != UNLISTED_SEQ;
                let block = NoShareBlock {
                    hash: b.hash,
                    time,
                    own,
                    coinbase: &b.coinbase,
                };
                match attribute_no_share(&fed.index, block, &script, &chain, fed.params) {
                    Some(a) => {
                        b.listed_paid = a.listed_paid;
                        let mut parts = a.parts;
                        // A block the hub found itself still commits its root.
                        if own && !parts.iter().any(|p| p.0 == b.hash) {
                            parts.push((b.hash, 0));
                        }
                        b.parts = Some(parts);
                    }
                    // Reported, not failed: nothing says whose work it was, and a hub
                    // that wanted to keep a block would pay another script, which no
                    // scan finds. Every hub in that block's window would be accused of it.
                    None => {
                        b.parts = Some(vec![]);
                        b.unexplained = true;
                    }
                }
                continue;
            };
            fed.api
                .index_range_down(
                    &mut fed.index,
                    &mut fed.indexed_from,
                    paying.height.saturating_sub(span),
                )
                .map_err(other)?;
            match attribute(
                &fed.index,
                &paying,
                &b.coinbase,
                &script,
                &chain,
                fed.params,
            ) {
                Ok(a) => {
                    b.parts = Some(a.parts);
                    b.listed_paid = a.listed_paid;
                }
                Err(e @ AttributionError::Missing(_)) => {
                    // Data-availability gap (e.g. an uncle or parent share the node API did
                    // not serve): leave `b.parts = None` so a later run retries, never
                    // accusing the hub under Rule 6.
                    tracing::warn!(
                        block = %b.hash.short(),
                        height = b.height,
                        "window attribution incomplete (will retry): {e}"
                    );
                }
                Err(
                    e @ (AttributionError::Unreadable(_)
                    | AttributionError::Payout(_)
                    | AttributionError::NotInWindow),
                ) => {
                    // Non-malformed attribution failure: peer-chosen address/list parse error,
                    // auditor-side reconstruction error, or a valid coinbase paying the hub via
                    // another peer's payee list while the hub has no share in the window. Report
                    // as unexplained without failing Rule 6, while keeping `(b.hash, 0)` on a
                    // proven own block so Rule 3 still checks its root commitment.
                    tracing::warn!(
                        block = %b.hash.short(),
                        height = b.height,
                        "window not attributed: {e}"
                    );
                    self.prove_many(hub, fed, &[b.hash])?;
                    let own = fed.proven.get(&b.hash).is_some_and(|p| p.0 != UNLISTED_SEQ);
                    b.parts = Some(if own { vec![(b.hash, 0)] } else { vec![] });
                    b.unexplained = true;
                }
                Err(
                    e @ (AttributionError::UnaccountedSats { .. }
                    | AttributionError::Mismatch { .. }
                    | AttributionError::CoinbaseOverflow),
                ) => {
                    // Coinbase-content violation: attribute to this hub only when its own
                    // signed proof admits mining this block (`paying.payee` is public and
                    // any third party could set it).
                    self.prove_many(hub, fed, &[b.hash])?;
                    let own = fed.proven.get(&b.hash).is_some_and(|p| p.0 != UNLISTED_SEQ);
                    if own {
                        tracing::warn!(
                            block = %b.hash.short(),
                            height = b.height,
                            "hub's own federated block failed window attribution: {e}"
                        );
                        b.malformed = Some(e.to_string());
                        b.parts = Some(vec![(b.hash, paid_to(&b.coinbase, &script))]);
                    } else {
                        tracing::warn!(block = %b.hash.short(), "window not attributed: {e}");
                        b.parts = Some(vec![]);
                        b.unexplained = true;
                    }
                }
            }
        }
        let parts: Vec<Key32> = scan
            .blocks
            .iter()
            .flat_map(|b| b.parts.iter().flatten().map(|p| p.0))
            .collect();
        self.prove_many(hub, fed, &parts)?;
        self.leave_out_what_is_gone(scan, fed);
        // A `watch` runs for months. The rules read the shares of every block still judged,
        // so the index lets go only of what is below the oldest one's window.
        let judged = |b: &&Scanned| {
            !b.left_out
                && pays_by_window(b, &script)
                && b.parts.as_ref().is_none_or(|p| !p.is_empty())
        };
        let wanted = match scan.blocks.iter().find(judged) {
            Some(b) => {
                let time = self.rpc.header_facts(b.height).map_err(other)?.time;
                Some(
                    fed.index
                        .height_at_time(time)
                        .unwrap_or(0)
                        .saturating_sub(span),
                )
            }
            None => None,
        };
        fed.index.trim(&mut fed.indexed_from, fed.params, wanted);
        Ok(())
    }

    /// A block a little newer than the hub's cutoff still pays shares older than it, up
    /// to a window's worth. Their proofs are gone, which proves nothing against the hub,
    /// so neither can the block be checked. A proof missing for a newer share stays missing.
    fn leave_out_what_is_gone(&self, scan: &mut Scan, fed: &Fed) {
        if scan.hub_share_days == 0 {
            return;
        }
        // A day's margin, as for where the scan starts.
        let keep = keep_secs(scan.hub_share_days);
        let cutoff = ((self.clock.now_ms() / 1000) as u32).saturating_sub(keep);
        let mut left_out = 0;
        for b in scan.blocks.iter_mut() {
            let gone = b.parts.iter().flatten().any(|(share, _)| {
                fed.proven.get(share).is_some_and(|p| p.0 == UNLISTED_SEQ)
                    && fed
                        .index
                        .by_btc_hash(share)
                        .is_some_and(|s| s.time != 0 && s.time < cutoff)
            });
            if gone {
                b.parts = None;
                b.listed_paid.clear();
                b.malformed = None;
                b.left_out = true;
                left_out += 1;
            }
        }
        scan.before_retention += left_out;
    }

    fn block_hash_at(&self, height: u32) -> Result<Key32, SourceError> {
        self.rpc.block_hash(height).map_err(other)
    }

    /// Bring the scan up to the node's tip, unwinding any blocks a reorg replaced.
    fn refresh(&self, hub: &Key32) -> Result<std::sync::MutexGuard<'_, Scan>, SourceError> {
        let mut scan = self.scan.lock().unwrap();
        if scan.hub_script.is_none() {
            let env = hub_get(&self.hub_api, "/hub", None)?;
            if &env.hub_npub != hub || !env.verify() {
                return Err(SourceError::Hub(
                    "/hub is not signed by the configured hub".into(),
                ));
            }
            let script = env.body["payout_script"]
                .as_str()
                .ok_or_else(|| SourceError::Hub("/hub has no payout_script".into()))?;
            scan.hub = Some(*hub);
            scan.hub_script =
                Some(hex::decode(script).map_err(|e| SourceError::Hub(format!("/hub: {e}")))?);
            // The hub's say on how long its blocks take to mature and how long it keeps
            // hub-shares decides what this scan reads, so neither goes past what is
            // true of Bitcoin and what the hub's own config allows (0, or 30 days on).
            scan.maturity = env.body["coinbase_maturity"]
                .as_u64()
                .unwrap_or(100)
                .min(u64::from(crate::COINBASE_MATURITY)) as u32;
            scan.hub_share_days = match env.body["hub_share_days"].as_u64().unwrap_or(0) {
                d @ 1..30 => {
                    tracing::warn!("the hub says it keeps hub-shares {d} days; auditing 30");
                    30
                }
                d => d,
            };
            self.load_state(&mut scan)?;
        }
        let tip = self.tip()?;
        // A block that left the chain, and everything read above it.
        if let Some((height, hash)) = scan.scanned_to {
            if height > tip || self.block_hash_at(height)? != hash {
                while let Some(last) = scan.blocks.last() {
                    if last.height <= tip && self.block_hash_at(last.height)? == last.hash {
                        break;
                    }
                    scan.blocks.pop();
                }
                scan.scanned_to = scan.blocks.last().map(|b| (b.height, b.hash));
            }
        }
        // A state file can be older than what the hub still keeps, too.
        let first = match scan.kept_from {
            Some(first) => first,
            None => {
                let first = self.first_kept_height(&mut scan, tip)?;
                scan.kept_from = Some(first);
                scan.blocks.retain(|b| b.height >= first);
                first
            }
        };
        let next = scan
            .scanned_to
            .map_or(first, |(height, _)| height.saturating_add(1).max(first));
        let hub_script = scan.hub_script.clone().unwrap_or_default();
        for height in next..=tip {
            let hash = self.block_hash_at(height)?;
            let txs = self.rpc.block_txs(&hash).map_err(other)?;
            let mut payments = Vec::new();
            if let Some(script) = &self.miner_script {
                // Coinbase outputs are not chain receipts: a payee list paid
                // them, and rule 5 leaves those dues out (TDR 05 §4).
                for tx in txs.iter().skip(1) {
                    for (vout, o) in tx.outputs.iter().enumerate() {
                        if &o.script == script {
                            payments.push(Payment {
                                txid: Key32(tx.txid),
                                vout: vout as u32,
                                sats: o.value,
                                height,
                            });
                        }
                    }
                }
            }
            let coinbase = txs
                .into_iter()
                .next()
                .map(|t| t.outputs)
                .unwrap_or_default();
            scan.scanned_to = Some((height, hash));
            let matters = !payments.is_empty()
                || coinbase
                    .iter()
                    .any(|o| o.script == hub_script || btc::parse_commitment(&o.script).is_some());
            if matters {
                scan.blocks.push(Scanned {
                    height,
                    hash,
                    coinbase,
                    payments,
                    seq: None,
                    upstream: false,
                    parts: None,
                    listed_paid: BTreeMap::new(),
                    unexplained: false,
                    left_out: false,
                    malformed: None,
                });
            }
        }
        Ok(scan)
    }

    fn tip(&self) -> Result<u32, SourceError> {
        self.rpc.tip().map_err(other)
    }

    /// Where the scan starts. On a federated audit, no earlier than the hub keeps
    /// hub-shares: a block before that can't be checked, and proves nothing against it.
    /// A day's margin, for the hub's clock and the prune's own pace.
    fn first_kept_height(&self, scan: &mut Scan, tip: u32) -> Result<u32, SourceError> {
        if self.fed.is_none() || scan.hub_share_days == 0 {
            return Ok(self.from_height);
        }
        let now = (self.clock.now_ms() / 1000) as u32;
        let keep = keep_secs(scan.hub_share_days);
        let first = first_height_from(now.saturating_sub(keep), self.from_height, tip, |h| {
            Ok(self.rpc.header_facts(h)?.time)
        })
        .map_err(other)?
        .unwrap_or(tip.saturating_add(1));
        // Height 0 pays no one, so it is not a block left out.
        scan.before_retention = first.saturating_sub(self.from_height.max(1));
        Ok(first)
    }

    /// The root of upstream snapshot `seq`, by the header the hub signs for it. A block
    /// the hub calls upstream must commit exactly that, since an upstream header's root
    /// can be no federation snapshot's: without it, a hub could take any block out of
    /// the federation audit by calling it upstream. `None` when the hub has no such
    /// header; any other failure is an error, for a later run to ask again: one
    /// request that failed would otherwise make a real upstream block a federation
    /// one, and fail rules 3 and 5 on it.
    fn upstream_root(&self, hub: &Key32, seq: u32) -> Result<Option<[u8; 32]>, SourceError> {
        let env = match hub_get(&self.hub_api, &format!("/ledger/{seq}?path=upstream"), None) {
            Ok(env) => env,
            Err(SourceError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if &env.hub_npub != hub || !env.verify() {
            return Err(SourceError::Hub(
                "/ledger response not signed by the hub".into(),
            ));
        }
        // What the hub signed and is no upstream header of `seq` is its own answer.
        let header = env.body["header_hex"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| hubledger::types::SnapshotHeader::from_bytes(&b).ok());
        Ok(header
            .filter(|h| h.path == hubledger::types::Path::Upstream && h.snapshot_seq == seq)
            .map(|h| h.hub_ledger_root()))
    }

    /// The hub's blocks: coinbases that pay its script and carry a commitment.
    /// Asks the hub which snapshot each one committed; one it says was found on an
    /// upstream job must commit that upstream snapshot's root, else it is a
    /// federation block like the rest (and rule 3 holds it to a federation one).
    fn hub_blocks(&self, hub: &Key32) -> Result<Vec<HubBlock>, SourceError> {
        let mut scan = self.refresh(hub)?;
        let script = scan.hub_script.clone().unwrap_or_default();
        let mut out = Vec::new();
        for b in scan.blocks.iter_mut() {
            let Some(root) = b
                .coinbase
                .iter()
                .find_map(|o| btc::parse_commitment(&o.script))
            else {
                continue;
            };
            let value = paid_to(&b.coinbase, &script);
            if value == 0 {
                continue;
            }
            if b.seq.is_none() {
                b.seq = match hub_get(&self.hub_api, &format!("/window/{}", b.hash.hex()), None) {
                    Ok(env) if &env.hub_npub == hub && env.verify() => {
                        let seq = env.body["shares"][0]["snapshot_seq"]
                            .as_u64()
                            .map(|s| s as u32);
                        b.upstream = match seq {
                            Some(s) if env.body["path"] == "upstream" => {
                                self.upstream_root(hub, s)? == Some(root)
                            }
                            _ => false,
                        };
                        seq
                    }
                    Ok(_) => {
                        return Err(SourceError::Hub(
                            "/window response not signed by the hub".into(),
                        ))
                    }
                    Err(SourceError::NotFound(_)) => Some(UNLISTED_SEQ),
                    Err(e) => return Err(e),
                };
            }
            out.push(HubBlock {
                height: b.height,
                hash: b.hash,
                root: Key32(root),
                seq: b.seq.unwrap_or(UNLISTED_SEQ),
                value,
                upstream: b.upstream,
            });
        }
        Ok(out)
    }
}

impl Sources for NodeSources {
    fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        hub_get(&self.hub_api, path, auth)
    }

    fn mint_get(&self, path: &str) -> Result<serde_json::Value, SourceError> {
        crate::sources::mint_get(&self.hub_api, path)
    }

    fn mint_post(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, SourceError> {
        crate::sources::mint_post(&self.hub_api, path, body)
    }

    fn share_chain_genesis(&self) -> Result<Option<String>, SourceError> {
        let Some(fed) = &self.fed else {
            return Ok(None);
        };
        let fed = fed.lock().unwrap();
        fed.api
            .genesis()
            .map_err(|e| SourceError::Other(format!("{e:#}")))
    }

    fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        let blocks = self.hub_blocks(hub)?;
        let (script, fed_shares) = {
            let mut scan = self.scan.lock().unwrap();
            self.attribute_fed(hub, &mut scan)?;
            let mut fed_shares: Vec<(Key32, u32, Key32, u32, u64)> = Vec::new();
            if let Some(fed) = &self.fed {
                let fed = fed.lock().unwrap();
                let mut seen = HashSet::new();
                for b in &scan.blocks {
                    for (share, _) in b.parts.iter().flatten() {
                        if seen.insert(*share) {
                            let (seq, root) = fed.proven[share];
                            let time_ms = fed
                                .index
                                .by_btc_hash(share)
                                .map_or(0, |s| u64::from(s.time) * 1000);
                            fed_shares.push((*share, seq, root, b.height, time_ms));
                        }
                    }
                }
            }
            (scan.hub_script.clone().unwrap_or_default(), fed_shares)
        };
        let federated: Vec<ShareBlock> = fed_shares
            .into_iter()
            .map(|(share, seq, root, height, received_ms)| ShareBlock {
                index: 0,
                share_hash: share,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: seq,
                hub_ledger_root: root,
                donation_bps: 0,
                weight: 0,
                height,
                is_block: false,
                received_ms,
            })
            .collect();
        Ok(blocks
            .into_iter()
            .filter(|b| !b.upstream)
            .enumerate()
            .map(|(i, b)| ShareBlock {
                index: i as u64,
                share_hash: b.hash,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: b.seq,
                hub_ledger_root: b.root,
                donation_bps: 0,
                weight: 0,
                height: b.height,
                is_block: true,
                received_ms: 0,
            })
            .chain(federated)
            .collect())
    }

    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        // audit() calls fed_hub_shares first, which loads the hub's identity.
        let (hub, script, maturity) = {
            let s = self.scan.lock().unwrap();
            let hub = s
                .hub
                .ok_or_else(|| other("fed_blocks before fed_hub_shares"))?;
            (hub, s.hub_script.clone().unwrap_or_default(), s.maturity)
        };
        let tip = self.tip()?;
        let mut fed_blocks = Vec::new();
        if let Some(fed) = &self.fed {
            let scan = self.scan.lock().unwrap();
            let fed = fed.lock().unwrap();
            for b in &scan.blocks {
                let Some(parts) = &b.parts else { continue };
                let value = paid_to(&b.coinbase, &script);
                fed_blocks.push(BlockRecord {
                    block_hash: b.hash,
                    height: b.height,
                    found_by: Key32::default(),
                    total_sats: value,
                    donation_sats: 0,
                    outputs: vec![],
                    hubs: vec![HubPaid {
                        hub_npub: hub,
                        script: script.clone(),
                        sats: value,
                        shares: parts
                            .iter()
                            .map(|(share, sats)| PaidShare {
                                share_hash: *share,
                                snapshot_seq: fed.proven.get(share).map_or(UNLISTED_SEQ, |p| p.0),
                                sats: *sats,
                                paid_on_chain: b
                                    .listed_paid
                                    .get(share)
                                    .cloned()
                                    .unwrap_or_default(),
                            })
                            .collect(),
                    }],
                    matured: b.height.saturating_add(maturity) <= tip,
                });
            }
        }
        Ok(self
            .hub_blocks(&hub)?
            .into_iter()
            .filter(|b| !b.upstream)
            .map(|b| BlockRecord {
                block_hash: b.hash,
                height: b.height,
                found_by: hub,
                total_sats: b.value,
                donation_sats: 0,
                outputs: vec![],
                hubs: vec![HubPaid {
                    hub_npub: hub,
                    script: script.clone(),
                    sats: b.value,
                    shares: vec![PaidShare {
                        share_hash: b.hash,
                        snapshot_seq: b.seq,
                        sats: b.value,
                        paid_on_chain: vec![],
                    }],
                }],
                matured: b.height.saturating_add(maturity) <= tip,
            })
            .chain(fed_blocks)
            .collect())
    }

    fn chain_tip(&self) -> Result<u32, SourceError> {
        self.tip()
    }

    fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        if self.miner_script.as_deref() != Some(script) {
            return Err(other(
                "chain_payments: only the configured payout script is scanned",
            ));
        }
        let scan = self.scan.lock().unwrap();
        Ok(scan
            .blocks
            .iter()
            .flat_map(|b| b.payments.iter().cloned())
            .collect())
    }

    /// The payout script's from the scan, from [`Sources::payments_from_height`] up, and
    /// below it from the node's blocks; any other (a redemption's, rule 12(d)) read from
    /// the node's blocks since `from_height`. Either reads at most
    /// [`MAX_SCRIPT_SCAN_BLOCKS`] blocks itself.
    fn payments_since(&self, script: &[u8], from_height: u32) -> Result<Vec<Payment>, SourceError> {
        if self.miner_script.as_deref() == Some(script) {
            let kept = self.payments_from_height();
            let mut payments = if from_height < kept {
                // A redemption to the payout script paid before the scan's first block.
                self.read_payments(script, from_height, kept - 1)?
            } else {
                Vec::new()
            };
            payments.extend(
                self.chain_payments(script)?
                    .into_iter()
                    .filter(|p| p.height >= from_height.max(kept)),
            );
            return Ok(payments);
        }
        let tip = self.tip()?;
        self.read_payments(script, from_height, tip)
    }

    fn share_payees(&self, share: &Key32) -> Option<Vec<fed_sidecar::payee::Payee>> {
        let fed = self.fed.as_ref()?.lock().unwrap();
        fed.index.by_btc_hash(share).map(|s| s.payees.clone())
    }

    fn prove_hub_share(&self, hub: &Key32, share: &Key32) -> Option<(u32, Key32)> {
        self.prove(hub, share)
            .ok()
            .filter(|(_, root)| *root != Key32::default())
    }

    fn prove_hub_shares(&self, hub: &Key32, shares: &[Key32]) -> HashMap<Key32, (u32, Key32)> {
        let Some(fed) = &self.fed else {
            return shares
                .iter()
                .filter_map(|s| Some((*s, self.prove_hub_share(hub, s)?)))
                .collect();
        };
        let mut fed = fed.lock().unwrap();
        if let Err(e) = self.prove_many(hub, &mut fed, shares) {
            tracing::warn!("hub-share proofs: {e}");
        }
        shares
            .iter()
            .filter_map(|s| Some((*s, *fed.proven.get(s)?)))
            .filter(|(_, p)| p.1 != Key32::default())
            .collect()
    }

    fn blocks_before_retention(&self) -> u32 {
        self.scan.lock().unwrap().before_retention
    }

    fn reads_share_chain(&self) -> bool {
        self.fed.is_some()
    }

    fn payments_from_height(&self) -> u32 {
        self.scan
            .lock()
            .unwrap()
            .kept_from
            .unwrap_or(self.from_height)
    }

    fn notes(&self) -> Vec<String> {
        // `hb-miner init` takes it from the hub's word for the tip; load tip first so
        // `EsploraReader::trusted()` knows whether a configured anchor must step retargets,
        // even when `from_height == 0`.
        let tip = self.tip().ok();
        let mut notes: Vec<String> = self.rpc.trusted().into_iter().collect();
        if let Some(tip) = tip.filter(|t| self.from_height > *t) {
            notes.push(format!(
                "from_height {} is above the chain's tip, {tip}: no block is audited until the \
                 chain reaches it",
                self.from_height
            ));
        }
        notes
    }

    fn save_state(&self) {
        let Some(file) = &self.state_file else {
            return;
        };
        let scan = self.scan.lock().unwrap();
        let (Some(hub), Some(hub_script)) = (scan.hub, scan.hub_script.clone()) else {
            return;
        };
        let proofs = self.fed.as_ref().map_or(Vec::new(), |fed| {
            let fed = fed.lock().unwrap();
            fed.proven
                .iter()
                .filter(|(_, p)| p.0 != UNLISTED_SEQ && p.1 != Key32::default())
                .map(|(share, p)| (*share, p.0, p.1))
                .collect()
        });
        let keep_to = self
            .tip()
            .ok()
            .and_then(|tip| tip.checked_sub(SAVED_DEPTH))
            .filter(|h| scan.scanned_to.is_some_and(|s| s.0 >= *h) && *h >= self.from_height);
        let scanned_to = keep_to.and_then(|h| self.block_hash_at(h).ok().map(|hash| (h, hash)));
        let saved = SavedState {
            hub,
            hub_script,
            miner_script: self.miner_script.as_ref().map(hex::encode),
            from_height: self.from_height,
            proofs,
            scanned_to,
            anchors: self.rpc.verified_anchors(),
            blocks: scanned_to.map_or(Vec::new(), |(top, _)| {
                scan.blocks
                    .iter()
                    .filter(|b| b.height <= top)
                    .map(|b| SavedBlock {
                        height: b.height,
                        hash: b.hash,
                        coinbase: b.coinbase.clone(),
                        payments: b.payments.clone(),
                    })
                    .collect()
            }),
        };
        let written = serde_json::to_value(&saved)
            .map_err(|e| e.to_string())
            .and_then(|v| crate::state::write_part(file, "scan", v));
        if let Err(e) = written {
            eprintln!("keeping the audit's state in {file}: {e}");
        }
    }

    fn share_bits(&self, share: &Key32) -> Option<u32> {
        let fed = self.fed.as_ref()?.lock().unwrap();
        fed.index.by_btc_hash(share).map(|s| s.bits)
    }

    fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError> {
        if !self.publish || self.relays.is_empty() {
            return Ok(());
        }
        match hub_api::relay::publish_all(&self.relays, ev) {
            0 => Err(SourceError::Other(format!(
                "no relay took evidence event {}",
                ev.id
            ))),
            _ => Ok(()),
        }
    }

    fn relay_headers(&self, authors: &[Key32], d_tags: &[String]) -> Vec<Event> {
        self.relay_query(&json!({
            "kinds": [hubledger::nostr::kinds::SNAPSHOT_HEADER],
            "authors": authors.iter().map(Key32::hex).collect::<Vec<_>>(),
            "#d": d_tags,
            "limit": d_tags.len(),
        }))
    }

    fn unexplained_blocks(&self) -> Vec<(Key32, u64)> {
        let scan = self.scan.lock().unwrap();
        let script = scan.hub_script.clone().unwrap_or_default();
        scan.blocks
            .iter()
            .filter(|b| b.unexplained)
            .map(|b| (b.hash, paid_to(&b.coinbase, &script)))
            .collect()
    }

    fn malformed_blocks(&self) -> Vec<(Key32, u32, String)> {
        let scan = self.scan.lock().unwrap();
        scan.blocks
            .iter()
            .filter(|b| !b.left_out)
            .filter_map(|b| b.malformed.as_ref().map(|e| (b.hash, b.height, e.clone())))
            .collect()
    }

    fn relay_rotations(&self, authors: &[Key32]) -> Vec<Event> {
        if self.relays.is_empty() {
            return Vec::new();
        }
        let rotation = hubledger::nostr::kinds::KEY_ROTATION;
        let mut events = self.relay_query(&json!({
            "kinds": [rotation],
            "authors": authors.iter().map(Key32::hex).collect::<Vec<_>>(),
        }));
        // A confirmation is by the new key, which the auditor may not know yet.
        let ids: Vec<&str> = events
            .iter()
            .filter(|e| e.tag("new_pubkey").is_some())
            .map(|e| e.id.as_str())
            .collect();
        if !ids.is_empty() {
            let confirmations = self.relay_query(&json!({ "kinds": [rotation], "#e": ids }));
            events.extend(confirmations);
        }
        events
    }

    fn relay_terms(&self, authors: &[Key32]) -> Vec<Event> {
        if self.relays.is_empty() || authors.is_empty() {
            return Vec::new();
        }
        self.relay_query(&json!({
            "kinds": [hubledger::nostr::kinds::UPSTREAM_TERMS],
            "authors": authors.iter().map(Key32::hex).collect::<Vec<_>>(),
        }))
    }

    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        if height > self.tip()? {
            return Err(SourceError::NotFound(format!("no block at {height}")));
        }
        self.rpc.header_facts(height).map_err(other)
    }

    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        self.rpc.reward(height).map_err(other)
    }

    fn share_tip(&self) -> Result<Option<u32>, SourceError> {
        let fed = self
            .fed
            .as_ref()
            .ok_or_else(|| other("no p2pool_api: the share chain is not read"))?;
        let tip = fed.lock().unwrap().api.tip().map_err(other)?;
        Ok(tip)
    }

    fn share_facts(&self, from: u32, to: u32) -> Result<Vec<ShareFacts>, SourceError> {
        let fed = self
            .fed
            .as_ref()
            .ok_or_else(|| other("no p2pool_api: the share chain is not read"))?;
        let facts = fed
            .lock()
            .unwrap()
            .api
            .share_facts(from, to)
            .map_err(other)?;
        Ok(facts)
    }

    fn upstream_blocks(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        let script = self.refresh(hub)?.hub_script.clone().unwrap_or_default();
        Ok(self
            .hub_blocks(hub)?
            .into_iter()
            .filter(|b| b.upstream)
            .map(|b| ShareBlock {
                index: 0,
                share_hash: b.hash,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: b.seq,
                hub_ledger_root: b.root,
                donation_bps: 0,
                weight: 0,
                height: b.height,
                is_block: true,
                received_ms: 0,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubledger::types::{Path, SnapshotHeader};

    /// A redemption to the payout script below the scan's first block is read from the
    /// node's blocks below it, and the scan's own payments above it are not read again.
    #[test]
    fn payments_to_the_payout_script_below_the_scan_are_read() {
        use std::sync::{Arc, Mutex};
        struct Recorded(Blocks, Arc<Mutex<Vec<u32>>>);
        impl BlockReader for Recorded {
            fn tip(&self) -> anyhow::Result<u32> {
                self.0.tip()
            }
            fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
                self.0.block_hash(height)
            }
            fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
                self.1.lock().unwrap().push(u32::from(hash.0[0]));
                self.0.block_txs(hash)
            }
        }
        let script = vec![0x51, 0x52];
        let pay = |h: u8| btc::BlockTx {
            txid: [h; 32],
            outputs: vec![TxOut {
                value: 1_000 + u64::from(h),
                script: script.clone(),
            }],
        };
        let coinbase = btc::BlockTx {
            txid: [0xcc; 32],
            outputs: vec![],
        };
        let blocks = Blocks(
            (0..20u8)
                .map(|h| {
                    let mut txs = vec![coinbase.clone()];
                    if h == 5 || h == 12 {
                        txs.push(pay(h));
                    }
                    (Key32([h; 32]), txs)
                })
                .collect(),
        );
        let read = Arc::new(Mutex::new(Vec::new()));
        let src = NodeSources::new(
            "http://127.0.0.1:1".into(),
            Recorded(blocks, read.clone()),
            Some(script.clone()),
            10,
        );
        assert_eq!(src.payments_from_height(), 10);
        // What the scan collected from height 10 up.
        src.scan.lock().unwrap().blocks.push(Scanned {
            height: 12,
            hash: Key32([12; 32]),
            coinbase: vec![],
            payments: vec![Payment {
                txid: Key32([12; 32]),
                vout: 0,
                sats: 1_012,
                height: 12,
            }],
            seq: None,
            upstream: false,
            parts: None,
            listed_paid: BTreeMap::new(),
            left_out: false,
            unexplained: false,
            malformed: None,
        });
        let heights = |p: Vec<Payment>| p.iter().map(|p| p.height).collect::<Vec<_>>();
        assert_eq!(
            heights(src.payments_since(&script, 3).unwrap()),
            vec![5, 12]
        );
        assert_eq!(*read.lock().unwrap(), (3..10).collect::<Vec<u32>>());
        read.lock().unwrap().clear();
        assert_eq!(heights(src.payments_since(&script, 11).unwrap()), vec![12]);
        assert_eq!(
            heights(src.payments_since(&script, 13).unwrap()),
            Vec::<u32>::new()
        );
        assert!(
            read.lock().unwrap().is_empty(),
            "the scan's blocks are not read again"
        );
    }

    /// Blocks by height, each its hash and transactions.
    struct Blocks(Vec<(Key32, Vec<btc::BlockTx>)>);

    impl BlockReader for Blocks {
        fn tip(&self) -> anyhow::Result<u32> {
            Ok(self.0.len() as u32 - 1)
        }
        fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
            Ok(self.0[height as usize].0)
        }
        fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
            Ok(self.0.iter().find(|b| &b.0 == hash).unwrap().1.clone())
        }
    }

    /// An explorer: it keeps to what an earlier run read, and has no block above its tip.
    struct Explorer(Blocks);

    impl BlockReader for Explorer {
        fn tip(&self) -> anyhow::Result<u32> {
            self.0.tip()
        }
        fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
            anyhow::ensure!(height <= self.0.tip()?, "no block at {height}");
            self.0.block_hash(height)
        }
        fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
            self.0.block_txs(hash)
        }
        fn holds_to_history(&self) -> bool {
            true
        }
    }

    /// A hub that found block 1, whose coinbase commits `root`, and says it was on an
    /// upstream job for its upstream snapshot 4.
    fn hub_calling_it_upstream(root: [u8; 32]) -> (NodeSources, Key32, SnapshotHeader) {
        let (api, blocks, hub, _, header) = served_calling_it_upstream(root, 200);
        (NodeSources::new(api, blocks, None, 0), hub, header)
    }

    /// [`hub_calling_it_upstream`]'s API, its upstream header answered with
    /// `ledger_status`, and the chain, the hub's key and script.
    fn served_calling_it_upstream(
        root: [u8; 32],
        ledger_status: u16,
    ) -> (String, Blocks, Key32, Vec<u8>, SnapshotHeader) {
        let key = SigningKey::from_seed("node hub");
        let hub_script = vec![
            0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];
        let header = SnapshotHeader {
            clock: None,
            hub_npub: key.pubkey(),
            path: Path::Upstream,
            snapshot_seq: 4,
            scale_gen: 0,
            d_at_snapshot: 1 << 64,
            total_stored: 10,
            leaf_count: 1,
            tree_root: Key32([5; 32]),
            donation_bps_committed: 100,
            taken_at_ms: 1,
            version: hubledger::SNAPSHOT_V2,
        };
        let block = Key32([0xb1; 32]);
        let coinbase = btc::BlockTx {
            txid: [1; 32],
            outputs: vec![
                TxOut {
                    value: 5_000,
                    script: hub_script.clone(),
                },
                TxOut {
                    value: 0,
                    script: btc::commitment_script(&root),
                },
            ],
        };
        let signed =
            |body: serde_json::Value| serde_json::to_vec(&Envelope::sign(&key, body, 1)).unwrap();
        let api = crate::mock::serve_status(vec![
            (
                "/hub".into(),
                200,
                signed(
                    json!({ "payout_script": hex::encode(&hub_script), "coinbase_maturity": 100 }),
                ),
            ),
            (
                format!("/window/{}", block.hex()),
                200,
                signed(json!({ "path": "upstream", "shares": [{ "snapshot_seq": 4 }] })),
            ),
            (
                "/ledger/4?path=upstream".into(),
                ledger_status,
                signed(json!({ "header_hex": hex::encode(header.to_bytes()) })),
            ),
        ]);
        let blocks = Blocks(vec![
            (
                Key32([0xb0; 32]),
                vec![btc::BlockTx {
                    txid: [0; 32],
                    outputs: vec![],
                }],
            ),
            (block, vec![coinbase]),
        ]);
        (api, blocks, key.pubkey(), hub_script, header)
    }

    /// One failed read of the header the hub signs for an upstream block's snapshot is
    /// no answer: it does not make the block a federation one (which rules 3 and 5 would
    /// then fail on), and a later run asks again.
    #[test]
    fn a_failed_read_of_an_upstream_header_is_an_error_not_a_federation_block() {
        let (_, _, header) = hub_calling_it_upstream([0; 32]);
        let (api, blocks, hub, _, _) = served_calling_it_upstream(header.hub_ledger_root(), 503);
        let src = NodeSources::new(api, blocks, None, 0);
        let e = src.fed_hub_shares(&hub).unwrap_err();
        assert!(e.to_string().contains("could not reach the hub"), "{e}");
        assert!(src.upstream_blocks(&hub).is_err());
    }

    /// An explorer behind the block the last run read 12 deep is waited for; one that
    /// holds another block there stops the audit, and the miner is told how to start the
    /// scan over without losing what the state file holds of the hub.
    #[test]
    fn an_explorer_behind_the_last_run_is_waited_for() {
        let file = std::env::temp_dir().join(format!("hb-audit-lag-{}.json", std::process::id()));
        let file = file.to_str().unwrap().to_string();
        for (height, says, not) in [
            (50, "try again later", "forget"),
            (1, "forget --scan", "remove"),
        ] {
            let (api, blocks, hub, hub_script, _) = served_calling_it_upstream([0; 32], 200);
            let saved = SavedState {
                hub,
                hub_script,
                miner_script: None,
                from_height: 0,
                proofs: vec![],
                scanned_to: Some((height, Key32([0x99; 32]))),
                anchors: vec![],
                blocks: vec![],
            };
            crate::state::write_part(&file, "scan", serde_json::to_value(&saved).unwrap()).unwrap();
            let src = NodeSources::new(api, Explorer(blocks), None, 0)
                .with_state_file(Some(file.clone()));
            let e = src.fed_hub_shares(&hub).unwrap_err().to_string();
            assert!(e.contains(says) && !e.contains(not), "{e}");
        }
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn a_block_is_upstream_only_if_it_commits_the_upstream_snapshot() {
        let (_, _, header) = hub_calling_it_upstream([0; 32]);
        let (src, hub, _) = hub_calling_it_upstream(header.hub_ledger_root());
        assert_eq!(src.upstream_blocks(&hub).unwrap().len(), 1);
        assert!(src.fed_hub_shares(&hub).unwrap().is_empty());
        // A federation root called upstream stays the federation's, for rule 3.
        let (src, hub, _) = hub_calling_it_upstream([7; 32]);
        assert!(src.upstream_blocks(&hub).unwrap().is_empty());
        let fed = src.fed_hub_shares(&hub).unwrap();
        assert_eq!(fed.len(), 1);
        assert!(fed[0].is_block && fed[0].snapshot_seq == 4);
        assert_eq!(fed[0].hub_ledger_root, Key32([7; 32]));
    }

    #[test]
    fn the_first_block_of_a_time_is_found_by_bisection() {
        let times = [10u32, 20, 30, 40, 50];
        let at = |h: u32| Ok(times[h as usize]);
        assert_eq!(first_height_from(25, 0, 4, at).unwrap(), Some(2));
        assert_eq!(first_height_from(30, 0, 4, at).unwrap(), Some(2));
        assert_eq!(first_height_from(5, 0, 4, at).unwrap(), Some(0));
        assert_eq!(first_height_from(50, 0, 4, at).unwrap(), Some(4));
        assert_eq!(first_height_from(55, 0, 4, at).unwrap(), None);
        assert_eq!(first_height_from(25, 3, 2, at).unwrap(), None);
    }

    /// `Blocks` whose headers read too, a second apart.
    struct TimedBlocks(Blocks);
    impl BlockReader for TimedBlocks {
        fn tip(&self) -> anyhow::Result<u32> {
            self.0.tip()
        }
        fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
            self.0.block_hash(height)
        }
        fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
            self.0.block_txs(hash)
        }
        fn header_facts(&self, height: u32) -> anyhow::Result<BlockFacts> {
            Ok(BlockFacts {
                height,
                time: 1_000 + height,
                mediantime: 1_000 + height,
                bits: 0x1d00_ffff,
            })
        }
    }

    /// B1 (ADR-0007): a small hub mines for a federation of 501, and its own output is the
    /// one past the 500 a coinbase has. Its miners' weight went to the outputs that are
    /// left, one of them a script its list names. It was paid nothing, so rule 5 holds it to
    /// nothing, and rule 6 has nothing against its list. The same hub with a little more
    /// work, paid and paying no one, fails rule 5 by the same audit.
    #[test]
    fn a_hub_whose_output_the_cap_dropped_owes_nothing() {
        use fed_sidecar::p2pool::attribute;
        use fed_sidecar::payee::{self, Leaf, Limits};
        use fed_sidecar::payout::WindowShare;
        const PEERS: u32 = 500;
        const PEER_BITS: u32 = 0x1b38_4bd7;
        const SATS: u64 = 312_500_000;

        let run = |hub_bits: u32| {
            let crate::mock::World {
                hub,
                mut cfg,
                header,
                leaves,
                ..
            } = crate::mock::world();
            let sc = |n: u32| [&[0x00, 0x14, 7][..], &n.to_be_bytes(), &[0; 15]].concat();
            let hub_script = sc(0);
            // Miner 2 is paid at the script of a hub that the coinbase keeps.
            let payee = |n: u32| match n {
                0 => hub_script.clone(),
                PEERS => crate::mock::script(2),
                n => sc(n),
            };
            let of = |l: &hubledger::LedgerLeaf| Leaf {
                script: l.payout_script.clone(),
                score: l.stored_score,
                donation_bps: l.donation_bps.unwrap(),
            };
            let list = payee::derive_list(
                &leaves.iter().map(of).collect::<Vec<_>>(),
                header.total_stored,
                crate::mock::FEE_BPS,
                None,
                Limits::TEST.max_payees,
            )
            .unwrap();
            assert_eq!(list.len(), 2);

            // The hub's share is the oldest of the window, and its coinbase commits the
            // snapshot. The next share, a peer's, is the block that pays the window.
            let tag = [hub_api::engine::ROOT_TAG, &header.hub_ledger_root()[..]].concat();
            let coinbase_of = |outs: &[TxOut], tag: &[u8]| {
                let (c1, c2) = btc::coinbase_parts_tagged(1, outs, 8, tag);
                btc::assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2)
            };
            let header_of = |n: u32, merkle_root: [u8; 32]| btc::Header {
                version: 1,
                prev_hash: [0; 32],
                merkle_root,
                time: 1_000 + n,
                bits: 0x1d00_ffff,
                nonce: n,
            };
            let hub_coinbase = coinbase_of(&[], &tag);
            let bits = |n: u32| if n == 0 { hub_bits } else { PEER_BITS };
            let window: Vec<WindowShare> = (0..=PEERS)
                .map(|n| WindowShare {
                    script: payee(n),
                    difficulty: hubledger::target::p2pool_difficulty(bits(n), "regtest"),
                    uncles: vec![],
                    payees: if n == 0 { list.clone() } else { vec![] },
                })
                .collect();
            let limits = Limits::for_chain("regtest");
            let paid = payee::compute(&window, SATS, None, None, "regtest", &limits).unwrap();
            let coinbase = coinbase_of(&paid.outputs, b"a peer's");
            let headers: Vec<btc::Header> = (0..=PEERS + 1)
                .map(|n| match n {
                    0 => header_of(n, btc::txid(&hub_coinbase)),
                    n if n > PEERS => header_of(n, btc::txid(&coinbase)),
                    n => header_of(n, [0; 32]),
                })
                .collect();
            let block_hash = Key32(headers[PEERS as usize + 1].hash());

            // The node's read API, by the pages the auditor asks for.
            let share_hash = |n: u32| btc::display_hex(&hubledger::sha256(&n.to_le_bytes()));
            let tip = PEERS + 1;
            let mut routes = vec![(
                "/chain_info".to_string(),
                json!({ "genesis_blockhash": share_hash(0), "chain_tip_height": tip }),
            )];
            for from in (0..=tip).step_by(100) {
                let to = (from + 99).min(tip);
                let q = format!("?to={to}&num={}", to - from + 1);
                let shares: Vec<_> = (from..=to)
                    .map(|n| {
                        let list = if n == 0 { &list[..] } else { &[] };
                        json!({
                            "height": n,
                            "blockhash": share_hash(n),
                            "payees": list.iter().map(|p| json!({
                                "script": hex::encode(&p.script), "part": p.part,
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                let served: Vec<_> = (from..=to)
                    .map(|n| {
                        let h = &headers[n as usize];
                        json!({
                            "prev_share_blockhash": match n {
                                0 => btc::display_hex(&[0; 32]),
                                n => share_hash(n - 1),
                            },
                            "miner_bitcoin_address":
                                btc::script_to_address(&payee(n.min(PEERS)), "regtest").unwrap(),
                            "bits": bits(n),
                            "uncles": [],
                            "time": h.time,
                            "bitcoin_header": {
                                "version": h.version,
                                "prev_blockhash": btc::display_hex(&h.prev_hash),
                                "merkle_root": btc::display_hex(&h.merkle_root),
                                "time": h.time,
                                "bits": h.bits,
                                "nonce": h.nonce,
                            },
                        })
                    })
                    .collect();
                routes.push((
                    format!("/shares{q}"),
                    json!({ "from_height": from, "shares": shares }),
                ));
                routes.push((
                    format!("/share_headers{q}"),
                    json!({ "from_height": from, "headers": served }),
                ));
            }
            let bytes = |v: &serde_json::Value| serde_json::to_vec(v).unwrap();
            let node =
                crate::mock::serve(routes.iter().map(|(p, v)| (p.clone(), bytes(v))).collect());

            let mut info = hub.body("/hub");
            info["payout_script"] = json!(hex::encode(&hub_script));
            hub.set("/hub", info);
            hub.set("/federation/fallbacks", json!({ "fallbacks": [] }));
            hub.set(
                "/hubshares/proofs",
                json!({ "proofs": [{
                    "share_hash": Key32(headers[0].hash()).hex(),
                    "snapshot_seq": header.snapshot_seq,
                    "header_hex": hex::encode(headers[0].to_bytes()),
                    "coinbase_hex": hex::encode(&hub_coinbase),
                    "branch": [],
                }] }),
            );
            let signed = |b: &serde_json::Value| {
                serde_json::to_vec(&Envelope::sign(&hub.key, b.clone(), hub.signed_at_ms)).unwrap()
            };
            let hub_url = crate::mock::serve(
                hub.routes
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(p, b)| (p.clone(), signed(b)))
                    .collect(),
            );

            // The block, and as many over it as rule 5 waits for.
            let blocks = (0..=110u8)
                .map(|n| {
                    let outputs = if n == 1 { paid.outputs.clone() } else { vec![] };
                    let tx = btc::BlockTx {
                        txid: [n; 32],
                        outputs,
                    };
                    let hash = if n == 1 { block_hash } else { Key32([n; 32]) };
                    (hash, vec![tx])
                })
                .collect();
            let params = WindowParams {
                maturity_skip: 1,
                window_shares: 1_000,
            };
            let src = NodeSources::new(
                hub_url,
                TimedBlocks(Blocks(blocks)),
                cfg.expected_script.clone(),
                0,
            )
            .with_p2pool(NodeApi::new(&node, None, None, "regtest"), params);
            // Too few hub-shares for the receipts, which is rule 7's, and not asked here.
            cfg.credit_tolerance_ppm = 0;
            let report = crate::audit(&cfg, &src).unwrap();

            // What the hub itself would have taken the block to pay it.
            let mut index = ShareIndex::default();
            NodeApi::new(&node, None, None, "regtest")
                .sync(&mut index, None, 0)
                .unwrap();
            let paying = index.by_btc_hash(&block_hash).unwrap();
            let att = attribute(
                &index,
                paying,
                &paid.outputs,
                &hub_script,
                "regtest",
                params,
            );
            let kept = paid
                .outputs
                .iter()
                .any(|o| o.script == crate::mock::script(2));
            assert!(kept && paid.outputs.len() == 500);
            (report, att.unwrap())
        };
        let through =
            |a: &fed_sidecar::p2pool::Attribution| a.parts.iter().map(|p| p.1).sum::<u64>();

        let (report, att) = run(0x1b70_97ae);
        assert_eq!((att.hub_sats, through(&att)), (0, 0));
        assert_eq!((att.fold.folded_scripts, att.fold.dropped_scripts), (1, 1));
        assert!(report.ok(), "{:?}", report.failures);
        // The coinbase does not name the hub, so there is no block to hold it to.
        assert_eq!((report.blocks_checked, report.expected_sats), (0, 0));
        assert!(!report.failed_rules().contains(&5) && !report.failed_rules().contains(&6));

        let (report, att) = run(0x1b1c_25eb);
        assert!(att.hub_sats > 0 && through(&att) > att.hub_sats);
        assert!(report.expected_sats > 0);
        assert_eq!(report.rules[&5], crate::Status::Fail, "{report:?}");
        assert_eq!(
            report.rules[&6],
            crate::Status::Pass,
            "{:?}",
            report.failures
        );
    }

    /// A federated block whose coinbase takes an illegal finder's cut fails the
    /// audit (Rule 6) when mined by this hub (even with a valid Rule 3 share
    /// proof, and Rule 5 accounts for the hub's sats rather than zero), whereas
    /// a malformed block mined by another peer marks `unexplained_blocks == 1`
    /// without framing the honest hub.
    #[test]
    fn malformed_federated_block_fails_own_hub_and_does_not_frame_honest_hub() {
        #[derive(Clone, Copy)]
        enum Case {
            /// Hub proved mining the malformed block -> fails Rule 6.
            OwnMalformed,
            /// Peer mined the malformed block (peer payee, no hub proof) -> unexplained, ok.
            PeerMalformed,
            /// MEDIUM-3: third party set `paying.payee = hub_script` without hub proof -> unexplained, ok.
            SpoofedPayeeMalformed,
            /// HIGH-2: missing uncle in node API (`AttributionError::Missing`) -> retries (`parts = None`), ok.
            MissingUncle,
            /// HIGH-2: peer share has undecodable address (`AttributionError::Unreadable`) -> unexplained, ok.
            UnreadablePeerShare,
            /// MEDIUM-N1: peer share's payee list names `hub_script` above dust while the hub has no
            /// share in the window (`AttributionError::NotInWindow`), on a valid coinbase mined and
            /// proved by the hub -> ok, not malformed, Rule 3 still checks the block's commitment.
            ListedHubNotInWindow,
        }

        let run_case = |case: Case| {
            let key = SigningKey::from_seed("malformed-test-hub");
            let miner_key = SigningKey::from_seed("malformed-test-miner");
            let hub = key.pubkey();
            let hub_script = vec![
                0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
            ];
            let peer_script = vec![
                0x00, 0x14, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
                39, 40,
            ];
            let cut_script = vec![
                0x00, 0x14, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
                99, 99,
            ];
            let hub_addr = btc::script_to_address(&hub_script, "signet").unwrap();
            let peer_addr = btc::script_to_address(&peer_script, "signet").unwrap();

            let header = SnapshotHeader {
                clock: None,
                hub_npub: hub,
                path: Path::Federation,
                snapshot_seq: 1,
                scale_gen: 0,
                d_at_snapshot: 1 << 64,
                total_stored: 100,
                leaf_count: 1,
                tree_root: Key32([5; 32]),
                donation_bps_committed: 0,
                taken_at_ms: 1_000,
                version: hubledger::SNAPSHOT_V2,
            };
            let root = header.hub_ledger_root();

            let mut outputs = match case {
                Case::ListedHubNotInWindow => vec![
                    TxOut {
                        value: 250_000,
                        script: hub_script.clone(),
                    },
                    TxOut {
                        value: 750_000,
                        script: peer_script.clone(),
                    },
                ],
                _ => vec![
                    TxOut {
                        value: 500_000,
                        script: hub_script.clone(),
                    },
                    TxOut {
                        value: 500_000,
                        script: peer_script.clone(),
                    },
                ],
            };
            if matches!(
                case,
                Case::OwnMalformed | Case::PeerMalformed | Case::SpoofedPayeeMalformed
            ) {
                outputs.push(TxOut {
                    value: 50_000,
                    script: cut_script,
                });
            }
            let mut tag = Vec::with_capacity(36);
            tag.extend_from_slice(hub_api::engine::ROOT_TAG);
            tag.extend_from_slice(&root);
            let (c1, c2) = btc::coinbase_parts_tagged(1, &outputs, 8, &tag);
            let cb_bytes = btc::assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2);
            let cb_txid = btc::txid(&cb_bytes);
            let btc_hdr = btc::Header {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: cb_txid,
                time: 1_002,
                bits: 0x1d00_ffff,
                nonce: 42,
            };
            let block_hash = Key32(btc_hdr.hash());

            let share_hashes = [Key32([0xa0; 32]), Key32([0xa1; 32]), Key32([0xa2; 32])];
            let missing_uncle = Key32([0xee; 32]);
            let zero_hex = btc::display_hex(&[0; 32]);
            let disp = |k: &Key32| btc::display_hex(&k.0);
            let share_bits = 0x1b38_4bd7u32;
            let btc_hdr_json = |h: &btc::Header| {
                json!({
                    "version": h.version,
                    "prev_blockhash": btc::display_hex(&h.prev_hash),
                    "merkle_root": btc::display_hex(&h.merkle_root),
                    "time": h.time,
                    "bits": h.bits,
                    "nonce": h.nonce,
                })
            };
            let dummy_hdr = |n: u32| btc::Header {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [n as u8; 32],
                time: 1_000 + n,
                bits: 0x1d00_ffff,
                nonce: n,
            };
            let share0_addr = match case {
                Case::UnreadablePeerShare => "not-a-valid-bitcoin-address",
                _ => peer_addr.as_str(),
            };
            let share1_addr = match case {
                Case::ListedHubNotInWindow => peer_addr.as_str(),
                _ => hub_addr.as_str(),
            };
            let share1_payees = match case {
                Case::ListedHubNotInWindow => json!([
                    { "script": hex::encode(&hub_script), "part": 1u32 << 31 }
                ]),
                _ => json!([]),
            };
            let share1_uncles = match case {
                Case::MissingUncle => json!([disp(&missing_uncle)]),
                _ => json!([]),
            };
            let paying_addr = match case {
                Case::PeerMalformed => peer_addr.as_str(),
                Case::OwnMalformed
                | Case::SpoofedPayeeMalformed
                | Case::MissingUncle
                | Case::UnreadablePeerShare
                | Case::ListedHubNotInWindow => hub_addr.as_str(),
            };
            let p2pool_api = crate::mock::serve_status(vec![
                (
                    "/chain_info".into(),
                    200,
                    serde_json::to_vec(&json!({
                        "genesis_blockhash": disp(&share_hashes[0]),
                        "chain_tip_height": 2,
                    }))
                    .unwrap(),
                ),
                (
                    "/shares?to=2&num=3".into(),
                    200,
                    serde_json::to_vec(&json!({
                        "from_height": 0,
                        "shares": [
                            { "height": 0, "blockhash": disp(&share_hashes[0]), "payees": [] },
                            { "height": 1, "blockhash": disp(&share_hashes[1]), "payees": share1_payees },
                            { "height": 2, "blockhash": disp(&share_hashes[2]), "payees": [] },
                        ]
                    }))
                    .unwrap(),
                ),
                (
                    "/share_headers?to=2&num=3".into(),
                    200,
                    serde_json::to_vec(&json!({
                        "from_height": 0,
                        "headers": [
                            {
                                "prev_share_blockhash": zero_hex,
                                "miner_bitcoin_address": share0_addr,
                                "bits": share_bits,
                                "uncles": [],
                                "time": 1_000,
                                "bitcoin_header": btc_hdr_json(&dummy_hdr(0)),
                            },
                            {
                                "prev_share_blockhash": disp(&share_hashes[0]),
                                "miner_bitcoin_address": share1_addr,
                                "bits": share_bits,
                                "uncles": share1_uncles,
                                "time": 1_001,
                                "bitcoin_header": btc_hdr_json(&dummy_hdr(1)),
                            },
                            {
                                "prev_share_blockhash": disp(&share_hashes[1]),
                                "miner_bitcoin_address": paying_addr,
                                "bits": share_bits,
                                "uncles": [],
                                "time": 1_002,
                                "bitcoin_header": btc_hdr_json(&btc_hdr),
                            },
                        ]
                    }))
                    .unwrap(),
                ),
            ]);

            let signed = |body: serde_json::Value| {
                serde_json::to_vec(&Envelope::sign(&key, body, 1_000)).unwrap()
            };
            let has_proof = matches!(
                case,
                Case::OwnMalformed
                    | Case::MissingUncle
                    | Case::UnreadablePeerShare
                    | Case::ListedHubNotInWindow
            );
            let proofs = if has_proof {
                json!({
                    "proofs": [{
                        "share_hash": block_hash.hex(),
                        "snapshot_seq": 1,
                        "header_hex": hex::encode(btc_hdr.to_bytes()),
                        "coinbase_hex": hex::encode(&cb_bytes),
                        "branch": [],
                    }]
                })
            } else {
                json!({ "proofs": [] })
            };
            let miner_hex = miner_key.pubkey().hex();
            let hub_api = crate::mock::serve_status(vec![
                (
                    "/key/rotations".into(),
                    200,
                    signed(json!({ "rotations": [] })),
                ),
                (
                    "/hub".into(),
                    200,
                    signed(json!({
                        "payout_script": hex::encode(&hub_script),
                        "coinbase_maturity": 100,
                        "fee_bps": 0,
                        "donation_bps": 0,
                        "distribution": { "min_sats": 1000, "dust_sats": 1000, "interval_days": 7 },
                    })),
                ),
                (
                    format!("/receipts/{miner_hex}?path=federation&since=0&limit=1000"),
                    200,
                    signed(json!({ "receipts": [], "next": null })),
                ),
                (
                    "/rescales?path=federation".into(),
                    200,
                    signed(json!({ "rescales": [] })),
                ),
                ("/hubshares/proofs".into(), 200, signed(proofs)),
                (
                    "/ledger/1?path=federation".into(),
                    200,
                    signed(json!({ "header_hex": hex::encode(header.to_bytes()) })),
                ),
                (
                    "/federation/fallbacks".into(),
                    200,
                    signed(json!({ "fallbacks": [] })),
                ),
            ]);

            let blocks = TimedBlocks(Blocks(vec![
                (
                    Key32([0xb0; 32]),
                    vec![btc::BlockTx {
                        txid: [0; 32],
                        outputs: vec![],
                    }],
                ),
                (
                    block_hash,
                    vec![btc::BlockTx {
                        txid: cb_txid,
                        outputs,
                    }],
                ),
            ]));
            let params = WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            };
            let src = NodeSources::new(hub_api, blocks, None, 0)
                .with_p2pool(NodeApi::new(&p2pool_api, None, None, "signet"), params);
            let cfg = crate::AuditConfig {
                miner_npub: miner_key.pubkey(),
                miner_key: None,
                hub_npub: hub,
                expected_script: None,
                donation_bps: None,
                accepted_mode: Default::default(),
                accepted_shares: None,
                grace_blocks: 0,
                credit_tolerance_ppm: 1,
                chain: "signet".into(),
                path: Path::Federation,
                known_terms: vec![],
                federation_id: None,
                limits: None,
                split: None,
                account: None,
                pool_days_file: None,
                account_since_ms: None,
                max_unpaid_sats: None,
                max_interval_days: None,
                max_settle_days: None,
                max_outage_secs_per_day: None,
                genesis_share_hash: None,
                clock: Clock::default(),
                ehash_wallet_file: None,
                max_ehash_hold_days: None,
            };
            let report = crate::audit(&cfg, &src).unwrap();
            (report, src, block_hash)
        };

        // Case 1: hub mined the malformed block itself (proven) -> fails audit (Rule 6),
        // and Rule 5's `fed_blocks` accounts for the 500_000 sats paid to hub_script.
        let (report, src, block_hash) = run_case(Case::OwnMalformed);
        assert!(!report.ok(), "own malformed block must fail audit");
        assert_eq!(report.rules[&6], crate::Status::Fail);
        assert_eq!(report.unexplained_blocks, 0);
        let f = report.failures.iter().find(|f| f.rule == 6).unwrap();
        assert!(
            f.detail.contains(&block_hash.hex())
                && f.detail.contains("height 1")
                && f.detail.contains("window payees account for"),
            "unexpected failure detail: {}",
            f.detail
        );
        let fb = src.fed_blocks().unwrap();
        let paid = fb
            .iter()
            .find(|b| b.block_hash == block_hash)
            .expect("malformed block present in fed_blocks");
        assert_eq!(paid.hubs[0].shares[0].sats, 500_000);

        // Case 2: another peer mined the malformed block -> unexplained_blocks == 1,
        // honest hub is NOT framed.
        let (report, src, _) = run_case(Case::PeerMalformed);
        assert!(
            report.ok(),
            "non-own malformed block must not frame honest hub: {:?}",
            report.failures
        );
        assert_eq!(report.unexplained_blocks, 1);
        assert_eq!(report.unexplained_sats, 500_000);
        assert!(src.malformed_blocks().is_empty());

        // Case 3 (MEDIUM-3): a third party set `paying.payee = hub_script` without a hub
        // proof -> still unexplained, honest hub is NOT framed under Rule 3 or Rule 6.
        let (report, src, _) = run_case(Case::SpoofedPayeeMalformed);
        assert!(
            report.ok(),
            "spoofed payee without hub proof must not frame honest hub: {:?}",
            report.failures
        );
        assert_eq!(report.unexplained_blocks, 1);
        assert_eq!(report.unexplained_sats, 500_000);
        assert!(src.malformed_blocks().is_empty());

        // Case 4 (HIGH-2): node API omits an uncle (`AttributionError::Missing`) on the
        // hub's own block -> Rule 6 does NOT fail, and `parts` stays `None` for retry.
        let (report, src, _) = run_case(Case::MissingUncle);
        assert!(
            report.ok(),
            "missing uncle must not fail Rule 6: {:?}",
            report.failures
        );
        assert!(src.malformed_blocks().is_empty());
        assert_eq!(report.unexplained_blocks, 0);
        assert!(
            src.scan
                .lock()
                .unwrap()
                .blocks
                .iter()
                .all(|b| b.parts.is_none()),
            "missing-uncle block must keep parts = None for retry"
        );

        // Case 5 (HIGH-2): a peer's share in the window has an undecodable address
        // (`AttributionError::Unreadable`) -> Rule 6 does NOT fail; marked unexplained,
        // and Rule 3 still checks the proven own block's commitment.
        let (report, src, _) = run_case(Case::UnreadablePeerShare);
        assert!(
            report.ok(),
            "unreadable peer share must not fail Rule 6: {:?}",
            report.failures
        );
        assert!(src.malformed_blocks().is_empty());
        assert_eq!(report.unexplained_blocks, 1);
        assert_eq!(report.rules[&3], crate::Status::Pass);

        // Case 6 (MEDIUM-N1): a peer share's payee list names `hub_script` above dust
        // while the hub has no share in the window (`AttributionError::NotInWindow`) on
        // a valid coinbase mined and proved by the hub -> Rule 6 does NOT fail,
        // `malformed_blocks` is empty, Rule 3 verifies the block's commitment, and the
        // block is noted in `unexplained_blocks`.
        let (report, src, _) = run_case(Case::ListedHubNotInWindow);
        assert!(
            report.ok(),
            "listed hub script not in window must not fail Rule 6: {:?}",
            report.failures
        );
        assert!(src.malformed_blocks().is_empty());
        assert_eq!(report.rules[&3], crate::Status::Pass);
        assert_eq!(report.snapshots_checked, 1);
        assert_eq!(report.unexplained_blocks, 1);
        assert_eq!(report.unexplained_sats, 250_000);
    }
}
