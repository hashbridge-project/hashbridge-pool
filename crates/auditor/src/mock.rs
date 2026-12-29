//! A hub that answers whatever a test tells it to, signed by its key, over a chain
//! the test writes: the rules against a hub that lies, without a hub to make lie.

use crate::sources::{Payment, SourceError, Sources};
use crate::state::{Memory, TermsRead};
use crate::*;
use fed_sidecar::federation::{BlockRecord, HubPaid, ShareBlock};
use fed_sidecar::ipc::PaidShare;
use hubledger::fpps::{BlockFacts, MemChain, PoolTerms, Terms, DAY_MS, DAY_S};
use hubledger::scoring::{alpha_for_window, ScoreLedger};
use std::sync::Mutex;

/// A local target of difficulty 1: each share weighs 2^16.
const T1: u32 = 0x1d00_ffff;

/// Serves canned bodies by path over HTTP, as Esplora or a hub's API would, until
/// the test ends; anything else is a 404.
pub fn serve(routes: Vec<(String, Vec<u8>)>) -> String {
    serve_status(routes.into_iter().map(|(p, b)| (p, 200, b)).collect())
}

/// [`serve`], each route with its HTTP status.
pub fn serve_status(routes: Vec<(String, u16, Vec<u8>)>) -> String {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut line = String::new();
            let mut r = BufReader::new(s.try_clone().unwrap());
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut content_len = 0usize;
            loop {
                let mut h = String::new();
                match r.read_line(&mut h) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let t = h.trim();
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if content_len > 0 {
                use std::io::Read;
                let mut discard = vec![0u8; content_len.min(1 << 20)];
                let _ = r.read_exact(&mut discard);
            }
            let (status, body) = routes
                .iter()
                .find(|(p, _, _)| *p == path)
                .map_or((404, &[][..]), |(_, s, b)| (*s, &b[..]));
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body);
        }
    });
    format!("http://{addr}")
}

pub struct MockHub {
    pub key: SigningKey,
    /// Path and query, exactly as the auditor asks, to the body the hub signs.
    pub routes: Mutex<BTreeMap<String, Value>>,
    pub signed_at_ms: u64,
    pub shares: Vec<ShareBlock>,
    pub blocks: Vec<BlockRecord>,
    pub payments: Vec<Payment>,
    pub chain: MemChain,
    /// The first height whose payments count (`Sources::payments_from_height`).
    pub payments_from: u32,
    /// How far back from the tip `payments_since` reads, as a node or explorer source
    /// reads a redemption's script; unbounded when `None`.
    pub scan_limit: Option<u32>,
    /// Kind-1383 events returned by `Sources::relay_terms` in tests.
    pub relay_terms: Mutex<Vec<Event>>,
}

impl MockHub {
    pub fn set(&self, path: &str, body: Value) {
        self.routes.lock().unwrap().insert(path.to_string(), body);
    }

    pub fn body(&self, path: &str) -> Value {
        self.routes.lock().unwrap()[path].clone()
    }
}

impl Sources for MockHub {
    fn hub_get(&self, path: &str, _auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        match self.routes.lock().unwrap().get(path) {
            Some(b) => Ok(Envelope::sign(&self.key, b.clone(), self.signed_at_ms)),
            None => Err(SourceError::NotFound(path.into())),
        }
    }
    fn fed_hub_shares(&self, _hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        Ok(self.shares.clone())
    }
    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        Ok(self.blocks.clone())
    }
    /// The chain's tip, or with none written, far past every block's maturity.
    fn chain_tip(&self) -> Result<u32, SourceError> {
        Ok(match self.chain.blocks.len() {
            0 => 1_000,
            n => n as u32 - 1,
        })
    }
    fn chain_payments(&self, _script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        Ok(self.payments.clone())
    }
    fn publish_evidence(&self, _ev: &Event) -> Result<(), SourceError> {
        Ok(())
    }
    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        self.chain
            .blocks
            .get(height as usize)
            .map(|b| b.facts)
            .ok_or_else(|| SourceError::NotFound(format!("no block at {height}")))
    }
    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        let b = &self.chain.blocks[height as usize];
        Ok((b.subsidy, b.totalfee))
    }
    fn payments_from_height(&self) -> u32 {
        self.payments_from
    }
    fn payments_since(&self, script: &[u8], from_height: u32) -> Result<Vec<Payment>, SourceError> {
        if let Some(n) = self.scan_limit {
            if self.chain_tip()?.saturating_sub(from_height) > n {
                return Err(SourceError::Other(format!(
                    "since height {from_height}: more than {n} blocks to read"
                )));
            }
        }
        Ok(self
            .chain_payments(script)?
            .into_iter()
            .filter(|p| p.height >= from_height)
            .collect())
    }
    /// A mint route's body, unsigned.
    fn mint_get(&self, path: &str) -> Result<Value, SourceError> {
        self.routes
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| SourceError::NotFound(path.into()))
    }
    /// The body set for `POST <path>`, whatever is posted.
    fn mint_post(&self, path: &str, _body: &Value) -> Result<Value, SourceError> {
        self.mint_get(&format!("POST {path}"))
    }
    fn relay_terms(&self, _authors: &[Key32]) -> Vec<Event> {
        self.relay_terms.lock().unwrap().clone()
    }
}

/// One miner's history at a hub: receipts, a snapshot that a hub-share commits and
/// a block pays, and the payment.
pub struct World {
    pub hub: MockHub,
    pub cfg: AuditConfig,
    pub receipts: Vec<Receipt>,
    pub header: SnapshotHeader,
    pub leaves: Vec<LedgerLeaf>,
}

pub const FEE_BPS: u16 = 100;
pub const DONATION_BPS: u16 = 100;
pub const BLOCK_SATS: u64 = 1_000_000_000;

pub fn npub(i: u8) -> Key32 {
    SigningKey::from_seed(&format!("miner {i}")).pubkey()
}

pub fn script(i: u8) -> Vec<u8> {
    [&[0x00, 0x14][..], &[i; 20]].concat()
}

/// A snapshot of `leaves` on `path`, version 2, as the hub keyed `key` signs it.
pub fn snapshot(
    key: &SigningKey,
    path: Path,
    seq: u32,
    ledger: &ScoreLedger,
    leaves: &mut [LedgerLeaf],
) -> SnapshotHeader {
    let (_, root) = merkle::build(leaves);
    SnapshotHeader {
        clock: None,
        hub_npub: key.pubkey(),
        path,
        snapshot_seq: seq,
        scale_gen: ledger.scale_gen,
        d_at_snapshot: ledger.d_fp,
        total_stored: ledger.total_stored,
        leaf_count: leaves.len() as u32,
        tree_root: Key32(root),
        donation_bps_committed: DONATION_BPS,
        taken_at_ms: 1_000 + u64::from(seq),
        version: hubledger::SNAPSHOT_V2,
    }
}

/// Serve snapshot `header` of `leaves` at `/ledger` and `/proof` for each leaf.
pub fn serve_snapshot(hub: &MockHub, header: &SnapshotHeader, leaves: &[LedgerLeaf]) {
    let (seq, pq) = (
        header.snapshot_seq,
        format!("path={}", header.path.as_str()),
    );
    let header_hex = hex::encode(header.to_bytes());
    hub.set(
        &format!("/ledger/{seq}?{pq}"),
        json!({ "header_hex": header_hex }),
    );
    let hashes: Vec<_> = leaves.iter().map(|l| l.hash()).collect();
    for (i, l) in leaves.iter().enumerate() {
        hub.set(
            &format!("/proof/{seq}/{}?{pq}", l.miner_npub.hex()),
            json!({
                "leaf_hex": hex::encode(l.to_bytes()),
                "path": merkle::proof(&hashes, i),
                "header_hex": header_hex,
            }),
        );
    }
}

pub fn receipts_body(rs: &[Receipt]) -> Value {
    json!({
        "receipts": rs.iter().enumerate().map(|(i, r)| json!({
            "seq": i + 1,
            "hex": hex::encode(r.to_bytes()),
        })).collect::<Vec<_>>(),
        "next": null,
    })
}

pub fn hub_info(key: &SigningKey) -> Value {
    json!({
        "pubkey": key.pubkey().hex(),
        "fee_bps": FEE_BPS,
        "donation_bps": DONATION_BPS,
        "coinbase_maturity": 100,
        "distribution": { "interval_days": 1, "min_sats": 50_000, "dust_sats": 1_000 },
        "receipts_retention_days": 30,
        "paths": ["federation"],
    })
}

/// A synthetic 32-byte share hash with little-endian value meeting `T1`,
/// tagged in byte 8 so federation/upstream fixtures do not collide with
/// AccountReceipt test hashes (`1..1000`).
fn share_hash_of(tag: u32) -> Key32 {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&tag.to_le_bytes());
    b[8] = 0xfe;
    Key32(b)
}

/// Miner 1 mines 20 shares beside miner 2's 20; snapshot 1 is taken after them, a
/// hub-share commits it and a block pays the hub `BLOCK_SATS` by it; the hub pays
/// miner 1 its due in full.
pub fn world() -> World {
    let key = SigningKey::from_seed("lying hub");
    let hub_npub = key.pubkey();
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    let (m1, m2) = (npub(1), npub(2));
    let mut receipts = Vec::new();
    for i in 0..40u32 {
        let miner = if i % 2 == 0 { m1 } else { m2 };
        let o = ledger.credit(miner, share_weight(T1));
        if miner == m1 {
            let mut r = Receipt {
                hub_npub,
                path: Path::Federation,
                miner_npub: m1,
                share_hash: share_hash_of(i + 1),
                local_target: T1,
                snapshot_seq: 0,
                scale_gen: o.scale_gen,
                d_fp_after: o.d_fp_after,
                stored_score_after: o.stored_after,
                total_stored_after: o.total_after,
                unix_ms: 1_000 + u64::from(i),
                sig: [0; 64],
            };
            r.sign(&key);
            receipts.push(r);
        }
    }
    let mut leaves: Vec<LedgerLeaf> = [(m1, 1u8), (m2, 2)]
        .iter()
        .map(|&(m, i)| LedgerLeaf {
            miner_npub: m,
            payout_script: script(i),
            stored_score: ledger.stored(&m),
            donation_bps: Some(DONATION_BPS),
        })
        .collect();
    let header = snapshot(&key, Path::Federation, 1, &ledger, &mut leaves);
    let share = Key32([0xab; 32]);
    let hub_shares = vec![ShareBlock {
        index: 0,
        share_hash: share,
        prev_share: Key32::default(),
        hub_npub,
        payout_script: vec![],
        snapshot_seq: 1,
        hub_ledger_root: Key32(header.hub_ledger_root()),
        donation_bps: 0,
        weight: 0,
        height: 10,
        is_block: true,
        received_ms: 0,
    }];
    let due = miner_due(
        BLOCK_SATS,
        ledger.stored(&m1),
        ledger.total_stored,
        DONATION_BPS,
        0,
        FEE_BPS,
    )
    .net;
    let hub = MockHub {
        key: key.clone(),
        routes: Mutex::new(BTreeMap::new()),
        signed_at_ms: hubledger::util::now_ms(),
        shares: hub_shares,
        blocks: vec![BlockRecord {
            block_hash: share,
            height: 10,
            found_by: hub_npub,
            total_sats: BLOCK_SATS,
            donation_sats: 0,
            outputs: vec![],
            hubs: vec![HubPaid {
                hub_npub,
                script: vec![],
                sats: BLOCK_SATS,
                shares: vec![PaidShare {
                    share_hash: share,
                    snapshot_seq: 1,
                    sats: BLOCK_SATS,
                    paid_on_chain: vec![],
                }],
            }],
            matured: true,
        }],
        payments: vec![Payment {
            txid: Key32([9; 32]),
            vout: 0,
            sats: due,
            height: 120,
        }],
        chain: MemChain::default(),
        payments_from: 0,
        scan_limit: None,
        relay_terms: Mutex::new(Vec::new()),
    };
    hub.set("/key/rotations", json!({ "rotations": [] }));
    hub.set("/hub", hub_info(&key));
    hub.set(
        &format!("/receipts/{}?path=federation&since=0&limit=1000", m1.hex()),
        receipts_body(&receipts),
    );
    hub.set("/rescales?path=federation", json!({ "rescales": [] }));
    serve_snapshot(&hub, &header, &leaves);
    let cfg = AuditConfig {
        miner_npub: m1,
        miner_key: None,
        hub_npub,
        expected_script: Some(script(1)),
        donation_bps: None,
        accepted_mode: Default::default(),
        accepted_shares: None,
        grace_blocks: 0,
        credit_tolerance_ppm: 0,
        chain: "regtest".into(),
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
        ehash_wallet_file: None,
        max_ehash_hold_days: None,
        clock: Default::default(),
    };
    World {
        hub,
        cfg,
        receipts,
        header,
        leaves,
    }
}

fn failed(r: &Report, rule: u8, text: &str) -> bool {
    r.failures
        .iter()
        .any(|f| f.rule == rule && f.detail.contains(text))
}

#[test]
fn an_honest_world_passes() {
    let w = world();
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    for rule in 1..=5u8 {
        assert_eq!(r.rules[&rule], Status::Pass, "rule {rule}");
    }
    assert_eq!(r.blocks_checked, 1);
    assert!(r.notes.iter().any(|n| n.contains("first run")));
    assert!(r.memory.first_seen.is_some());
}

/// Without the miner's parameter file an audit holds the share chain to the rules this build
/// starts one with, so a hub whose federation has others is not audited by them: the miner
/// is told to name the file. With it, the file's rules hold and the hub's say sets nothing.
#[test]
fn a_hub_of_another_ruleset_needs_the_miners_own_parameter_file() {
    use fed_sidecar::network::NetworkParams;
    let v1 = include_str!("../../../networks/legacy/testnet4-v1.toml");
    let v2 = include_str!("../../../networks/testnet4.toml");
    let on = |text: &str| {
        let w = world();
        let mut p = NetworkParams::parse(text).unwrap();
        p.chain = w.cfg.chain.clone();
        let mut info = hub_info(&w.hub.key);
        info["federation_id"] = json!(p.federation_id());
        w.hub.set("/hub", info);
        let id = p.federation_id();
        w.hub
            .set("/network", json!({ "params": p, "federation_id": id }));
        (w, p)
    };
    let (w, _) = on(v2);
    assert!(audit(&w.cfg, &w.hub).unwrap().ok());

    let (mut w, p) = on(v1);
    let e = audit(&w.cfg, &w.hub).unwrap_err().to_string();
    assert!(e.contains("keeps ruleset 1 (256 payees"), "{e}");
    assert!(e.contains("network_file"), "{e}");
    w.cfg.limits = Some(p.limits());
    w.cfg.federation_id = Some(p.federation_id());
    assert!(audit(&w.cfg, &w.hub).unwrap().ok());

    // An answer that is no parameter file is the hub's fault, not a pass.
    let (w, _) = on(v2);
    w.hub.set("/network", json!({ "params": {} }));
    assert!(audit(&w.cfg, &w.hub).is_err());
}

/// `alpha_fp` is a fraction in Q64.64, so below 2^64, and a hub's own config refuses
/// any other. One that `/hub` serves outside that fails and is not kept: kept, a
/// number past u64 stopped this auditor's state from being written at all.
#[test]
fn an_alpha_no_ledger_can_have_fails_and_is_not_kept() {
    for bad in [
        json!("18446744073709551616"),
        json!("340282366920938463463374607431768211456"),
        json!("0"),
        json!("-1"),
        json!(7),
    ] {
        let w = world();
        let mut info = hub_info(&w.hub.key);
        info["alpha_fp"] = bad.clone();
        w.hub.set("/hub", info);
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert!(failed(&r, 7, "alpha_fp"), "{bad}: {:?}", r.failures);
        assert_eq!(
            r.memory.first_seen.as_ref().unwrap().alpha_fp,
            None,
            "{bad}"
        );
    }
    // What an honest hub serves is kept, and passes.
    let w = world();
    let mut info = hub_info(&w.hub.key);
    info["alpha_fp"] = json!("18446462598732840960");
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(
        r.memory.first_seen.as_ref().unwrap().alpha_fp,
        Some(18_446_462_598_732_840_960)
    );
}

/// What `/hub` says may not take rule 5 out of reach: a payout minimum past any
/// due, a maturity no block reaches.
#[test]
fn the_hubs_own_numbers_do_not_excuse_it_from_rule_5() {
    let mut w = world();
    w.hub.payments[0].sats /= 2;
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["min_sats"] = json!(1_000_000_000_000_000u64);
    info["coinbase_maturity"] = json!(1_000_000_000u64);
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.blocks_checked, 1, "the block was judged");
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
    // The miner may allow less still.
    w.cfg.max_unpaid_sats = Some(0);
    w.hub.payments[0].sats = w.hub.payments[0].sats * 2 - 1;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
}

/// Amendment 62: two transactions the chain has settle one obligation, as the hub's own list
/// says. One the chain has not, a fee bump's other candidate, proves nothing.
#[test]
fn an_obligation_settled_twice_on_chain_fails_rule_5() {
    let mut w = world();
    let mut again = w.hub.payments[0].clone();
    again.txid = Key32([0x77; 32]);
    let paid = |txid: &Key32, id: u8| {
        json!({
            "txid": hubledger::btc::display_hex(&txid.0),
            "obligations": [{ "path": "federation", "id": Key32([id; 32]).hex(), "sats": 1 }],
        })
    };
    let list = |second: u8| json!({ "payouts": [paid(&w.hub.payments[0].txid, 1), paid(&again.txid, second)] });
    let at = format!(
        "/miner/{}?path=federation&hub={}",
        w.cfg.miner_npub.hex(),
        w.cfg.hub_npub.hex()
    );
    let (same, other) = (list(1), list(2));
    w.hub.set(&at, same.clone());
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "not on chain: {:?}", r.failures);
    w.hub.payments.push(again);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 5, "was settled 2 times"), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("paid more than is due")),
        "{:?}",
        r.notes
    );
    // Two obligations are two payments: too much, perhaps, and said, but no failure.
    w.hub.set(&at, other);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert!(r.notes.iter().any(|n| n.contains("paid more than is due")));
    // One the hub does not list is said too.
    w.hub.set(
        &at,
        json!({ "payouts": [paid(&w.hub.payments[0].txid, 1)] }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r
        .notes
        .iter()
        .any(|n| n.contains("not payments the hub lists")));
}

/// A fee raised after the auditor first saw the hub re-prices history: rule 5 fails
/// on it, and still computes with the fee first seen.
#[test]
fn a_fee_changed_since_the_first_run_fails_rule_5() {
    let w = world();
    let first = audit(&w.cfg, &w.hub).unwrap();
    let mut info = hub_info(&w.hub.key);
    info["fee_bps"] = json!(10_000);
    w.hub.set("/hub", info);
    let unaware = audit(&w.cfg, &w.hub).unwrap();
    assert!(unaware.ok(), "a first run takes the fee as served");
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 5, "it was 100 bps"), "{:?}", r.failures);
    assert_eq!(r.expected_sats, first.expected_sats);
    // Another hub's memory says nothing of this one.
    let other = Memory {
        hub: Some(Key32([1; 32])),
        ..first.memory.clone()
    };
    assert!(audit_with(&w.cfg, &w.hub, &other).unwrap().ok());
}

/// B1: a block whose window holds the hub's shares and pays it nothing, its output dropped
/// by the coinbase's cap, is judged, and leaves nothing due. Had it been said to bring the
/// hub anything, a hub that paid no one would fail.
#[test]
fn a_block_that_paid_the_hub_nothing_leaves_nothing_due() {
    let of = |sats: u64| {
        let mut w = world();
        w.hub.payments.clear();
        let paid = &mut w.hub.blocks[0].hubs[0];
        paid.sats = 0;
        paid.shares[0].sats = sats;
        audit(&w.cfg, &w.hub).unwrap()
    };
    let r = of(0);
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!((r.blocks_checked, r.expected_sats), (1, 0));
    assert_eq!(r.rules[&5], Status::Pass);
    assert!(failed(&of(1_000_000), 5, "underpaid"));
}

/// A snapshot one scale generation ahead, with no rescale published to get there,
/// can carry a leaf of 1 that no receipt lifts to: rule 1 fails.
#[test]
fn a_snapshot_at_an_unpublished_generation_fails_rule_1() {
    let w = world();
    let mut leaves = w.leaves.clone();
    for l in leaves.iter_mut() {
        l.stored_score = 1;
    }
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    ledger.scale_gen = 1;
    ledger.total_stored = 2;
    let header = snapshot(&w.hub.key, Path::Federation, 1, &ledger, &mut leaves);
    let mut hub = w.hub;
    hub.shares[0].hub_ledger_root = Key32(header.hub_ledger_root());
    serve_snapshot(&hub, &header, &leaves);
    let r = audit(&w.cfg, &hub).unwrap();
    assert!(failed(&r, 1, "published put it at 0"), "{:?}", r.failures);
    assert!(
        failed(&r, 1, "no published rescale lifts"),
        "{:?}",
        r.failures
    );
}

/// The receipts the hub's retention deleted leave the first one served more than
/// one credit above nothing: no failure. Less than one is still one.
#[test]
fn the_first_receipt_served_may_follow_deleted_ones() {
    let w = world();
    let path = format!(
        "/receipts/{}?path=federation&since=0&limit=1000",
        w.cfg.miner_npub.hex()
    );
    w.hub.set(&path, receipts_body(&w.receipts[5..]));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.rules[&2], Status::Pass, "{:?}", r.failures);
    // The first one served under-credited.
    let mut first = w.receipts[0].clone();
    first.stored_score_after = 1;
    first.sign(&w.hub.key);
    w.hub.set(&path, receipts_body(&[first]));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 2, "under-credited"), "{:?}", r.failures);
}

/// Two npubs, one leaf: the hub proves miner 2's leaf as miner 1's.
#[test]
fn another_miners_leaf_fails_rule_4() {
    let w = world();
    let seq = w.header.snapshot_seq;
    let theirs = w
        .hub
        .body(&format!("/proof/{seq}/{}?path=federation", npub(2).hex()));
    w.hub.set(
        &format!("/proof/{seq}/{}?path=federation", w.cfg.miner_npub.hex()),
        theirs,
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 4, "serves the leaf of"), "{:?}", r.failures);
    assert!(failed(&r, 5, "another miner's leaf"), "{:?}", r.failures);
}

/// A list whose pages do not move on, and an answer signed by another key, stop the
/// audit as the hub's doing.
#[test]
fn a_hub_that_will_not_answer_is_named() {
    let w = world();
    let path = format!(
        "/receipts/{}?path=federation&since=0&limit=1000",
        w.cfg.miner_npub.hex()
    );
    let mut body = receipts_body(&w.receipts);
    body["next"] = json!(0);
    w.hub.set(&path, body);
    let e = audit(&w.cfg, &w.hub).unwrap_err();
    assert!(hub_fault(&e), "{e:#}");
    assert!(format!("{e:#}").contains("names 0 as the next"), "{e:#}");

    let w = world();
    let imposter = MockHub {
        key: SigningKey::from_seed("someone else"),
        routes: Mutex::new(w.hub.routes.lock().unwrap().clone()),
        signed_at_ms: 1,
        shares: vec![],
        blocks: vec![],
        payments: vec![],
        chain: MemChain::default(),
        payments_from: 0,
        scan_limit: None,
        relay_terms: Mutex::new(Vec::new()),
    };
    let e = audit(&w.cfg, &imposter).unwrap_err();
    assert!(hub_fault(&e), "{e:#}");
    // The auditor's own trouble is not the hub's.
    assert!(!hub_fault(&anyhow!(SourceError::Other("no route".into()))));
}

/// After a key rotation the upstream receipts under the old key still count, as on
/// the path they were issued on.
#[test]
fn receipts_under_a_rotated_key_are_read() {
    let w = world();
    let (old, new) = (
        w.hub.key.clone(),
        SigningKey::from_seed("lying hub, rotated"),
    );
    let rotation = keyrot::rotation_event(&old, &new.pubkey(), [5, 5], "regtest", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    let keys =
        HubKeys::from_pairs_on(&old.pubkey(), &[(rotation, confirmation)], "regtest").unwrap();
    let mut rs = w.receipts.clone();
    for (i, r) in rs.iter_mut().enumerate() {
        r.path = Path::Upstream;
        r.snapshot_seq = i as u32;
        r.hub_npub = keys.key_at(Path::Upstream, r.snapshot_seq);
        r.sign(if r.hub_npub == old.pubkey() {
            &old
        } else {
            &new
        });
    }
    let hub = MockHub {
        key: new.clone(),
        ..w.hub
    };
    hub.set(
        &format!(
            "/receipts/{}?path=upstream&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let cfg = AuditConfig {
        hub_npub: new.pubkey(),
        ..w.cfg.clone()
    };
    let read = fetch_receipts(&cfg, &keys, &hub, Path::Upstream)
        .unwrap()
        .unwrap();
    assert_eq!(read.receipts.len(), rs.len());
    assert!(read.refused.is_empty(), "{:?}", read.refused);
    assert!(rs.iter().any(|r| r.hub_npub == old.pubkey()));
    // A hub with no such path answers 404: nothing, not an error.
    hub.routes
        .lock()
        .unwrap()
        .retain(|p, _| !p.contains("path=upstream"));
    let none = fetch_receipts(&cfg, &keys, &hub, Path::Upstream).unwrap();
    assert!(none.is_none());
}

/// A rotation made for another chain moves no key here.
#[test]
fn a_rotation_for_another_chain_is_refused() {
    let w = world();
    let new = SigningKey::from_seed("lying hub, rotated");
    let rotation = keyrot::rotation_event(&w.hub.key, &new.pubkey(), [5, 5], "signet", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    w.hub.set(
        "/key/rotations",
        json!({ "rotations": [{ "rotation": rotation, "confirmation": confirmation }] }),
    );
    let e = audit(&w.cfg, &w.hub).unwrap_err();
    assert!(format!("{e:#}").contains("for chain \"signet\""), "{e:#}");
}

// ---- upstream: rules 8 and 9 ----

/// Day `D`'s upstream world: terms version 1 in force from its start, miner 1's
/// receipts that day, a chain that makes the day final, the hub's closing snapshot
/// with miner 1's leaf at `leaf_bps` and its figure for the day at that rate.
fn upstream_world(leaf_bps: u16) -> (World, hubledger::fpps::TermsVersion) {
    let mut w = world();
    let key = w.hub.key.clone();
    let m1 = w.cfg.miner_npub;
    const D: u64 = 20_000;
    let start = D * DAY_S;
    let terms = Terms {
        seq: 1,
        prev: None,
        effective_from: start,
        pools: vec![PoolTerms {
            name: "pool".into(),
            mining_url: "pool:3333".into(),
            jds_url: "pool:3334".into(),
            authority_pubkey: "9auq".into(),
            user_identity: "hub".into(),
            scheme: "fpps".into(),
            pool_fee_bps: 200,
            protocol: None,
        }],
        arrangements: vec![1],
        hub_fee_bps: FEE_BPS,
        donation_bps: DONATION_BPS,
        settle_days: 0,
        fpps_method: hubledger::fpps::METHOD.into(),
        payout_address: "bcrt1q".into(),
        split: None,
    };
    let ev = terms.to_event(&key, start, "regtest");
    let version = hubledger::fpps::TermsVersion {
        event: ev.clone(),
        terms: terms.clone(),
    };
    // Six blocks a day, from the day before to two days after.
    let times: Vec<(u32, u32, u64, u64)> = (0..24u64)
        .map(|i| ((start - DAY_S + i * 14_400) as u32, T1, 312_500_000, 10_000))
        .collect();
    w.hub.chain = MemChain::from_times(&times);
    let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
    let mut receipts = Vec::new();
    for i in 0..10u64 {
        let o = ledger.credit(m1, share_weight(T1));
        let mut r = Receipt {
            hub_npub: key.pubkey(),
            path: Path::Upstream,
            miner_npub: m1,
            share_hash: share_hash_of(i as u32 + 100),
            local_target: T1,
            snapshot_seq: 0,
            scale_gen: o.scale_gen,
            d_fp_after: o.d_fp_after,
            stored_score_after: o.stored_after,
            total_stored_after: o.total_after,
            unix_ms: D * DAY_MS + 1_000 + i,
            sig: [0; 64],
        };
        r.sign(&key);
        receipts.push(r);
    }
    let mut leaves = vec![LedgerLeaf {
        miner_npub: m1,
        payout_script: script(1),
        stored_score: ledger.stored(&m1),
        donation_bps: Some(leaf_bps),
    }];
    let mut header = snapshot(&key, Path::Upstream, 1, &ledger, &mut leaves);
    header.taken_at_ms = D * DAY_MS + 60_000;
    serve_snapshot(&w.hub, &header, &leaves);
    let mut chain = w.hub.chain.clone();
    let rate = hubledger::fpps::rate_for(&mut chain, D, D, &mut BTreeMap::new())
        .unwrap()
        .unwrap();
    let work = 10 * u128::from(share_weight(T1));
    let net = hubledger::fpps::day_obligation(work, &rate, &terms, leaf_bps).net;
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    w.hub.set(
        &format!("/upstream/days/{}?from=0&hub={}", m1.hex(), key.pubkey().hex()),
        json!({
            "settled_through": D,
            "days": [{ "day": D, "credited_sats": net, "obligations": [{ "terms_seq": 1, "net_sats": net }] }],
        }),
    );
    w.hub.set(
        &format!("/receipts/{}?path=upstream&since=0&limit=1000", m1.hex()),
        receipts_body(&receipts),
    );
    w.hub
        .set("/rescales?path=upstream", json!({ "rescales": [] }));
    w.hub.set(
        "/snapshots?path=upstream&after=0&limit=1000",
        json!({
            "snapshots": [{
                "snapshot_seq": 1,
                "taken_at_ms": header.taken_at_ms,
                "referenced_by": null,
                "event": hubledger::nostr::Event::new_signed(
                    &key,
                    kinds::SNAPSHOT_HEADER,
                    vec![tag("d", "upstream:1"), tag("root", hex::encode(header.hub_ledger_root()))],
                    hex::encode(header.to_bytes()),
                    1,
                ),
            }],
            "next": null,
        }),
    );
    w.receipts = receipts;
    w.header = header;
    w.leaves = leaves;
    w.cfg.path = Path::Upstream;
    w.cfg.expected_script = None;
    (w, version)
}

#[test]
fn an_honest_upstream_day_passes_rules_8_and_9() {
    let (w, _) = upstream_world(DONATION_BPS);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Pass);
    assert_eq!(r.rules[&8], Status::Pass);
    assert_eq!(r.upstream_days_checked, 1);
}

/// A closing leaf at 10,000 bps zeroes the day's due, and the hub's figure with it:
/// the due is the miner's rate's whatever the leaf says.
#[test]
fn a_closing_leaf_at_another_rate_does_not_zero_the_due() {
    let (mut w, _) = upstream_world(10_000);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 9, "the hub owes 0 sats net"), "{:?}", r.failures);
    assert!(failed(&r, 5, "donation rate of 10000"), "{:?}", r.failures);
    // The federation audit, which counts the upstream dues in rule 5, says so too.
    w.cfg.path = Path::Federation;
    w.cfg.expected_script = Some(script(1));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 5, "which closes"), "{:?}", r.failures);
}

/// A version published after the auditor's last read, dated before it, fails rule 8;
/// one dated after it does not.
#[test]
fn a_backdated_terms_version_fails_rule_8() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let first = audit(&w.cfg, &w.hub).unwrap();
    let read = first.memory.terms_read.clone().unwrap();
    assert_eq!(read, TermsRead::of(w.hub.signed_at_ms, &[v1.event.clone()]));
    // Version 2, a 100% pool fee, made after that read and dated a day before it.
    let at = |created_s: u64| {
        let mut t = v1.terms.clone();
        t.seq = 2;
        t.prev = Some(v1.event.id.clone());
        t.effective_from = created_s + hubledger::fpps::TERMS_DELAY_S;
        t.pools[0].pool_fee_bps = 10_000;
        t.to_event(&w.hub.key, created_s, "regtest")
    };
    let memory = Memory {
        terms_read: Some(TermsRead {
            signed_at_ms: (v1.terms.effective_from + 2 * DAY_S) * 1000,
            ids: read.ids.clone(),
        }),
        ..first.memory.clone()
    };
    let signed_s = memory.terms_read.as_ref().unwrap().signed_at_ms / 1000;
    for (created, backdated) in [(signed_s - DAY_S, true), (signed_s + 60, false)] {
        let v2 = at(created);
        w.hub.set(
            "/upstream/terms",
            json!({ "terms": [{ "seq": 1, "event": v1.event }, { "seq": 2, "event": v2 }] }),
        );
        let r = audit_with(&w.cfg, &w.hub, &memory).unwrap();
        assert_eq!(failed(&r, 8, "backdated"), backdated, "{:?}", r.failures);
    }
    // A history rewritten since the last read.
    let mut rewritten = memory.clone();
    rewritten.terms_read.as_mut().unwrap().ids = vec!["another".into()];
    let r = audit_with(&w.cfg, &w.hub, &rewritten).unwrap();
    assert!(
        failed(&r, 8, "differs from the 1 versions"),
        "{:?}",
        r.failures
    );
}

/// Days whose receipts the hub's retention deleted are credited and not judged: no
/// rule 8 failure for a credit no receipt is left to show.
#[test]
fn a_day_before_the_first_receipt_served_is_not_judged() {
    let (w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let path = format!(
        "/upstream/days/{}?from=0&hub={}",
        m1.hex(),
        w.cfg.hub_npub.hex()
    );
    let mut days = w.hub.body(&path);
    let earlier = json!({ "day": 19_990, "credited_sats": 5, "obligations": [{ "terms_seq": 1, "net_sats": 5 }] });
    days["days"].as_array_mut().unwrap().insert(0, earlier);
    w.hub.set(&path, days);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("retention")),
        "{:?}",
        r.notes
    );
}

const D: u64 = 20_000;

fn upstream_receipts(m: &Key32) -> String {
    format!("/receipts/{}?path=upstream&since=0&limit=1000", m.hex())
}

fn upstream_days(m: &Key32, hub: &Key32) -> String {
    // The auditor names the hub in its signed query (`hub=`), so the route does too.
    format!("/upstream/days/{}?from=0&hub={}", m.hex(), hub.hex())
}

/// The upstream world audited on the federation path, whose rule 5 counts the
/// upstream dues: day `D`'s is past due on its chain.
fn federation_audit_of(w: &mut World) {
    w.cfg.path = Path::Federation;
    w.cfg.expected_script = Some(script(1));
}

/// Numbers no hub could mean, each of which stopped the audit on an overflow (exit
/// 101, no webhook, `watch` gone): two obligations of 2^63 on one day, a credit on a
/// day past 9999, a receipt dated where its day's end is past `u64`.
#[test]
fn numbers_no_hub_could_mean_do_not_stop_the_audit() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let half = 1u64 << 63;
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({
            "settled_through": D,
            "days": [
                { "day": D, "credited_sats": i64::MAX, "obligations": [
                    { "terms_seq": 1, "net_sats": half },
                    { "terms_seq": 2, "net_sats": half },
                ] },
                { "day": i64::MAX as u64, "credited_sats": 0, "obligations": [
                    { "terms_seq": 1, "net_sats": 1 },
                ] },
                { "day": u64::MAX, "credited_sats": 0, "obligations": [
                    { "terms_seq": 1, "net_sats": 1 },
                ] },
            ],
        }),
    );
    let mut far = w.receipts[0].clone();
    far.unix_ms = u64::MAX - 1;
    far.sign(&w.hub.key);
    let mut rs = w.receipts.clone();
    rs.push(far);
    w.hub.set(&upstream_receipts(&m1), receipts_body(&rs));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 2, "more than a day past"), "{:?}", r.failures);
    assert!(failed(&r, 8, "day 9223372036854775807"), "{:?}", r.failures);
    // The federation audit owes the hub's own figures, saturated, and says what rule 8
    // found: its upstream dues rest on the terms.
    federation_audit_of(&mut w);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.expected_sats, u64::MAX);
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
    assert!(
        failed(&r, 2, "upstream receipt seq 11 is dated"),
        "{:?}",
        r.failures
    );
    assert!(failed(&r, 8, "day 9223372036854775807"), "{:?}", r.failures);
}

/// A terms version published and taking effect past any date is no version: the
/// chain's arithmetic took its times as `i64` and stopped on them.
#[test]
fn a_terms_version_past_any_date_is_refused() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let mut terms = v1.terms.clone();
    terms.effective_from = i64::MAX as u64;
    let ev = terms.to_event(&w.hub.key, 1 << 63, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 8, "past any date"), "{:?}", r.failures);
}

/// What still stops an audit is said as the hub's doing: a panic, caught.
#[test]
fn a_panic_is_the_hub_stopping_the_audit() {
    struct Exploding;
    impl Sources for Exploding {
        fn hub_get(&self, _: &str, _: Option<&SigningKey>) -> Result<Envelope, SourceError> {
            panic!("a number past any")
        }
        fn fed_hub_shares(&self, _: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
            unreachable!()
        }
        fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
            unreachable!()
        }
        fn chain_tip(&self) -> Result<u32, SourceError> {
            unreachable!()
        }
        fn chain_payments(&self, _: &[u8]) -> Result<Vec<Payment>, SourceError> {
            unreachable!()
        }
        fn publish_evidence(&self, _: &Event) -> Result<(), SourceError> {
            unreachable!()
        }
    }
    let w = world();
    let e = audit_guarded(&w.cfg, &Exploding, &Memory::default()).unwrap_err();
    assert!(e.is::<Panicked>() && hub_fault(&e), "{e:#}");
    assert!(format!("{e:#}").contains("a number past any"), "{e:#}");
}

/// A hub cannot put its upstream dues and the split out of reach by answering that it
/// has no upstream path, once it has had one, lists one, or publishes upstream terms;
/// and a split that sends work upstream has nowhere to go on a hub without one.
#[test]
fn a_hub_cannot_answer_its_upstream_path_away() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    federation_audit_of(&mut w);
    w.cfg.split = Some(hub_api::split::Split::Fixed(5_000));
    let first = audit(&w.cfg, &w.hub).unwrap();
    assert!(first.memory.upstream_seen_ms.is_some());
    w.hub.routes.lock().unwrap().remove(&upstream_receipts(&m1));
    // Remembered.
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    for rule in [5, 10] {
        assert!(
            failed(&r, rule, "served this auditor an upstream path"),
            "{rule}: {:?}",
            r.failures
        );
    }
    // A first run: its terms say it has one.
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 5, "publishes upstream terms"),
        "{:?}",
        r.failures
    );
    // No terms either, and `/hub` lists the path.
    let terms = w.hub.body("/upstream/terms");
    w.hub.routes.lock().unwrap().remove("/upstream/terms");
    let mut info = hub_info(&w.hub.key);
    info["paths"] = json!(["federation", "upstream"]);
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 10, "lists an upstream path"), "{:?}", r.failures);
    // Nothing says it has one: half the work has nowhere to go, and none is fine.
    w.hub.set("/hub", hub_info(&w.hub.key));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 10, "has no upstream path"), "{:?}", r.failures);
    assert_eq!(r.failed_rules(), vec![10]);
    w.cfg.split = Some(hub_api::split::Split::Fixed(0));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    // The upstream audit of a hub that served the path before.
    w.cfg.path = Path::Upstream;
    w.cfg.expected_script = None;
    w.cfg.split = None;
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(
        failed(&r, 8, "served this auditor an upstream path"),
        "{:?}",
        r.failures
    );
    assert!(audit(&w.cfg, &w.hub).is_err(), "a path the hub never had");
    // Terms once read cannot go either: the next read says so.
    w.hub
        .set(&upstream_receipts(&m1), receipts_body(&w.receipts));
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 8, "publishes none"), "{:?}", r.failures);
    w.hub.set("/upstream/terms", terms);
    assert!(audit_with(&w.cfg, &w.hub, &first.memory).unwrap().ok());
}

/// A distribution interval of ten years and terms that settle a day four billion
/// days on would keep every upstream due out of rule 5: they count for no more than
/// the miner allows, and the report says so.
#[test]
fn the_hubs_interval_and_settlement_count_for_no_more_than_the_miner_allows() {
    let (mut w, v1) = upstream_world(DONATION_BPS);
    federation_audit_of(&mut w);
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["interval_days"] = json!(3_650);
    w.hub.set("/hub", info);
    let mut terms = v1.terms.clone();
    terms.settle_days = u32::MAX;
    let ev = terms.to_event(&w.hub.key, v1.event.created_at, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    // Seven days and seven more are not past on this chain, which ends three days on.
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
    for key in ["max_interval_days", "max_settle_days"] {
        assert!(
            r.notes.iter().any(|n| n.contains(key)),
            "{key}: {:?}",
            r.notes
        );
    }
    w.cfg.max_interval_days = Some(1);
    w.cfg.max_settle_days = Some(0);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.upstream_due_sats > 0);
    assert!(failed(&r, 5, "underpaid"), "{:?}", r.failures);
}

/// A day's upstream due, once recomputed, still counts after the hub deletes the
/// day's receipts and its own figure for it; but not where its payment could come
/// before the payments counted.
#[test]
fn a_days_due_counts_after_the_hub_deletes_its_receipts() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    federation_audit_of(&mut w);
    let first = audit(&w.cfg, &w.hub).unwrap();
    let due = first.upstream_due_sats;
    assert!(due > 0);
    let kept = first.memory.upstream_dues.clone().unwrap();
    assert_eq!((kept.miner, kept.days.len()), (m1, 1));
    assert_eq!((kept.days[0].day, kept.days[0].receipts), (D, 10));
    w.hub.set(&upstream_receipts(&m1), receipts_body(&[]));
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({ "settled_through": D, "days": [] }),
    );
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert_eq!(r.upstream_due_sats, due);
    assert_eq!(r.memory.upstream_dues, first.memory.upstream_dues);
    assert_eq!(audit(&w.cfg, &w.hub).unwrap().upstream_due_sats, 0);
    // Another miner's dues are not this one's.
    let mut theirs = first.memory.clone();
    theirs.upstream_dues.as_mut().unwrap().miner = npub(2);
    let r = audit_with(&w.cfg, &w.hub, &theirs).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
    // The payments counted from the chain's tip: the day settled before them.
    w.hub.payments_from = w.hub.chain_tip().unwrap();
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert_eq!(r.upstream_due_sats, 0);
}

/// A payout minimum many pools set leaves a balance below it unpaid, and is no
/// failure; a miner who allows less is told why rule 5 fails.
#[test]
fn a_common_payout_minimum_is_no_failure() {
    let mut w = world();
    let mut info = hub_info(&w.hub.key);
    info["distribution"]["min_sats"] = json!(5_000_000);
    w.hub.set("/hub", info);
    w.hub.payments[0].sats -= 3_000_000;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    w.cfg.max_unpaid_sats = Some(1_000_000);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 5, "max_unpaid_sats, 1000000"),
        "{:?}",
        r.failures
    );
    assert!(
        r.notes.iter().any(|n| n.contains("max_unpaid_sats")),
        "{:?}",
        r.notes
    );
}

/// `w` with every leaf of its snapshot committing `bps`, and miner 1 paid its due at it.
fn at_leaf_rate(mut w: World, bps: u16) -> World {
    let mut leaves = w.leaves.clone();
    for l in leaves.iter_mut() {
        l.donation_bps = Some(bps);
    }
    let (_, root) = merkle::build(&mut leaves);
    let mut header = w.header.clone();
    header.tree_root = Key32(root);
    w.hub.shares[0].hub_ledger_root = Key32(header.hub_ledger_root());
    serve_snapshot(&w.hub, &header, &leaves);
    let mine = leaves
        .iter()
        .find(|l| l.miner_npub == w.cfg.miner_npub)
        .unwrap();
    w.hub.payments[0].sats = miner_due(
        BLOCK_SATS,
        mine.stored_score,
        header.total_stored,
        bps,
        0,
        FEE_BPS,
    )
    .net;
    w.header = header;
    w.leaves = leaves;
    w
}

/// A fee lowered since the first run, or a default donation rate lowered and committed
/// in the leaves, costs the miner nothing: no failure. A leaf above the default first
/// seen, for a miner without its own rate, does.
#[test]
fn only_a_change_against_the_miner_fails_rule_5() {
    let w = world();
    let first = audit(&w.cfg, &w.hub).unwrap();
    let mut info = hub_info(&w.hub.key);
    info["fee_bps"] = json!(50);
    w.hub.set("/hub", info.clone());
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("lower than the 100 bps")),
        "{:?}",
        r.notes
    );
    info["donation_bps"] = json!(50);
    let w = at_leaf_rate(w, 50);
    w.hub.set("/hub", info);
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    let w = at_leaf_rate(w, 150);
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert!(
        failed(&r, 5, "more than the hub's default of 100 bps"),
        "{:?}",
        r.failures
    );
    // A miner with its own rate is held to it exactly.
    let mut cfg = w.cfg.clone();
    cfg.donation_bps = Some(150);
    let r = audit_with(&cfg, &w.hub, &first.memory).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    cfg.donation_bps = Some(100);
    let r = audit_with(&cfg, &w.hub, &first.memory).unwrap();
    assert!(failed(&r, 5, "the miner's is 100"), "{:?}", r.failures);
}

/// A rescale signed just before a key rotation takes effect, at the snapshot it takes
/// effect from, is the old key's, as the receipts of that time are.
#[test]
fn a_rescale_signed_before_a_rotation_takes_effect_is_the_old_keys() {
    let w = world();
    let (old, new) = (
        w.hub.key.clone(),
        SigningKey::from_seed("lying hub, rotated"),
    );
    let rotation = keyrot::rotation_event(&old, &new.pubkey(), [5, 5], "regtest", 1);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 2);
    let mut rescale = Rescale {
        hub_npub: old.pubkey(),
        path: Path::Federation,
        scale_gen_old: 0,
        scale_gen_new: 1,
        factor_fp: 1 << 63,
        at_snapshot_seq: 5,
        sig: [0; 64],
    };
    rescale.sign(&old);
    let hub = MockHub {
        key: new.clone(),
        ..w.hub
    };
    hub.set(
        "/key/rotations",
        json!({ "rotations": [{ "rotation": rotation, "confirmation": confirmation }] }),
    );
    hub.set("/hub", hub_info(&new));
    hub.set(
        "/rescales?path=federation",
        json!({ "rescales": [{ "hex": hex::encode(rescale.to_bytes()) }] }),
    );
    let r = audit(&w.cfg, &hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
}

/// A day that closes on no leaf for the miner is priced at the terms' rate, as the hub
/// prices it, but no higher than the hub's default first seen: terms at 10,000 bps
/// would owe nothing. The report says which days.
#[test]
fn a_day_closing_on_no_leaf_is_priced_at_no_more_than_the_default() {
    let (w, v1) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;
    let mut terms = v1.terms.clone();
    terms.donation_bps = 10_000;
    let ev = terms.to_event(&w.hub.key, v1.event.created_at, "regtest");
    w.hub.set(
        "/upstream/terms",
        json!({ "terms": [{ "seq": 1, "event": ev }] }),
    );
    w.hub
        .routes
        .lock()
        .unwrap()
        .remove(&format!("/proof/1/{}?path=upstream", m1.hex()));
    w.hub.set(
        &upstream_days(&m1, &w.cfg.hub_npub),
        json!({
            "settled_through": D,
            "days": [{ "day": D, "credited_sats": 0, "obligations": [{ "terms_seq": 1, "net_sats": 0 }] }],
        }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 9, "the hub owes 0 sats net"), "{:?}", r.failures);
    assert!(
        r.notes.iter().any(|n| n.contains("close on no snapshot")),
        "{:?}",
        r.notes
    );
}

/// Rule 10 judges a UTC day once the auditor's clock has passed its end: the day in
/// progress shows, its receipts counted, but neither fails nor counts toward the 30
/// days, since the rest of the day could still bring its split back.
#[test]
fn rule_10_judges_a_day_once_it_is_over() {
    let w = world();
    let day = 20_400u64;
    // 600 receipts from midnight to 10:00, all on the federation path, from a miner
    // whose split sends everything upstream.
    let fed: Vec<Receipt> = (0..600u64)
        .map(|i| Receipt {
            unix_ms: day * DAY_MS + 1_000 + i * 60_000,
            ..w.receipts[0].clone()
        })
        .collect();
    let keys = HubKeys::single(w.cfg.hub_npub);
    let judge = |at_ms: u64| {
        let cfg = AuditConfig {
            clock: Clock::starting_at(at_ms),
            ..w.cfg.clone()
        };
        let split = hub_api::split::Split::Fixed(10_000);
        split::check(&cfg, &keys, &w.hub, 30, 30, split, &fed, &[], None).unwrap()
    };
    // Midday: not over.
    let c = judge(day * DAY_MS + DAY_MS / 2);
    assert!(c.failures.is_empty(), "{:?}", c.failures);
    assert_eq!(c.judged, 0);
    let d = &c.report.days[0];
    assert_eq!((d.day, d.receipts, d.fails), (day, 600, None));
    assert!(c.report.period.is_none(), "{:?}", c.report.period);
    assert!(
        c.report.notes.iter().any(|n| n.contains("not over")),
        "{:?}",
        c.report.notes
    );
    // The last moments of the day, and a receipt dated past the clock: still not. (The
    // clock runs on from where it starts: two seconds before midnight, so a loaded test
    // machine does not carry it past.)
    let mut ahead = fed.clone();
    ahead.push(Receipt {
        unix_ms: (day + 1) * DAY_MS + 1_000,
        ..w.receipts[0].clone()
    });
    let cfg = AuditConfig {
        clock: Clock::starting_at((day + 1) * DAY_MS - 2_000),
        ..w.cfg.clone()
    };
    let c = split::check(
        &cfg,
        &keys,
        &w.hub,
        30,
        30,
        hub_api::split::Split::Fixed(10_000),
        &ahead,
        &[],
        None,
    )
    .unwrap();
    assert_eq!((c.judged, c.failures.len()), (0, 0), "{:?}", c.failures);
    // Past midnight: judged, and it fails.
    let c = judge((day + 1) * DAY_MS + 1);
    assert_eq!(c.judged, 1, "{:?}", c.report.notes);
    assert_eq!(c.report.days[0].fails, Some(true));
    assert_eq!(c.failures.len(), 1, "{:?}", c.failures);
}

#[test]
fn rule_5_groups_same_snapshot_shares_per_block_like_the_hub() {
    let mut w = world();
    let leaf = w
        .leaves
        .iter()
        .find(|l| l.miner_npub == w.cfg.miner_npub)
        .unwrap()
        .clone();
    let total = w.header.total_stored;
    let bps = leaf.donation_bps.unwrap();
    // Pick two share payouts on snapshot 1 where summing `sats` first yields a
    // 1-sat higher floored hub fee (so 1-sat lower net due) than flooring per share.
    let (s1, s2, grouped_net) = (10_000u64..30_000)
        .find_map(|s| {
            let per_share = miner_due(s, leaf.stored_score, total, bps, 0, FEE_BPS)
                .net
                .saturating_mul(2);
            let grouped = miner_due(s * 2, leaf.stored_score, total, bps, 0, FEE_BPS).net;
            (grouped + 1 == per_share).then_some((s, s, grouped))
        })
        .expect("a pair where per-snapshot fee floor differs by 1 sat from per-share");
    let share_b = Key32([0xac; 32]);
    let mut s_row = w.hub.shares[0].clone();
    s_row.index = 1;
    s_row.share_hash = share_b;
    s_row.is_block = false;
    w.hub.shares.push(s_row);
    w.hub.blocks[0].total_sats = s1 + s2;
    w.hub.blocks[0].hubs[0].sats = s1 + s2;
    w.hub.blocks[0].hubs[0].shares = vec![
        PaidShare {
            share_hash: w.hub.shares[0].share_hash,
            snapshot_seq: 1,
            sats: s1,
            paid_on_chain: vec![],
        },
        PaidShare {
            share_hash: share_b,
            snapshot_seq: 1,
            sats: s2,
            paid_on_chain: vec![],
        },
    ];
    w.hub.payments[0].sats = grouped_net;
    w.cfg.max_unpaid_sats = Some(0);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.expected_sats, grouped_net);
    assert_eq!(r.received_sats, grouped_net);
}

#[test]
fn rule_11a_exact_account_delivery_and_rule_2_checks() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    // Local target easy (diff 1 = 0x1d00ffff), pool target 16x harder (0x1c0fffff).
    let local_bits = T1;
    let pool_bits = 0x1c0f_ffffu32;

    // A hash meeting both local_target and pool_target (LE value = 1).
    let mut hi_hash = [0u8; 32];
    hi_hash[0] = 1;
    // A hash meeting local_target (0x1d00ffff -> byte 27 <= 0xff) but NOT
    // pool_target (0x1c0fffff -> byte 27 <= 0x0f).
    let mut mid_hash = [0u8; 32];
    mid_hash[27] = 0x80;
    // A hash failing local_target PoW altogether.
    let bad_pow_hash = [0xffu8; 32];

    let setup = |ars: Vec<AccountReceipt>, shares: Vec<Value>| -> (World, String, String) {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        let rec_path =
            format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}");
        let sum_path = format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}");
        let ps_path = format!(
            "/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"
        );
        w.hub.set(
            &rec_path,
            json!({
                "miner": m_hex,
                "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                    "seq": i + 1,
                    "hex": hex::encode(ar.to_bytes()),
                })).collect::<Vec<_>>(),
                "next": null,
            }),
        );
        let acc_count = shares.iter().filter(|s| s["verdict"] == "accepted").count() as u64;
        let acc_work: u128 = shares
            .iter()
            .filter(|s| s["verdict"] == "accepted")
            .map(|s| u128::from(share_weight(s["target"].as_u64().unwrap() as u32)))
            .sum();
        w.hub.set(
            &sum_path,
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [{
                    "account_id": aid,
                    "pool": pool_name,
                    "status": "active",
                    "first_seen_ms": day * DAY_MS,
                    "last_seen_ms": day * DAY_MS + 1000,
                }],
                "days": [{
                    "day": day,
                    "label": day_label(day),
                    "account_id": aid,
                    "pool": pool_name,
                    "work": "0",
                    "receipts": ars.len(),
                    "pool_shares": { "accepted": acc_count },
                    "accepted_pool_work": acc_work.to_string(),
                    "accepted_pool_shares": acc_count,
                }],
                "outages": [],
            }),
        );
        w.hub.set(
            &ps_path,
            json!({
                "miner": m_hex,
                "shares": shares,
                "next": null,
            }),
        );
        (w, rec_path, sum_path)
    };

    let sign_ar = |key: &SigningKey, hash: [u8; 32], pt: u32, sent: bool| {
        let mut ar = AccountReceipt::new(
            key.pubkey(),
            npub(1),
            Key32(hash),
            local_bits,
            aid,
            pt,
            sent,
            day * DAY_MS + 1_000,
        );
        ar.sign(key);
        ar
    };

    // 1. Honest case: 1 pool-target share (sent=true, listed) + 1 sub-pool share (sent=false).
    let base_key = SigningKey::from_seed("lying hub");
    let ar_hi = sign_ar(&base_key, hi_hash, pool_bits, true);
    let ar_mid = sign_ar(&base_key, mid_hash, pool_bits, false);
    assert_eq!(ar_hi.meets_pool_target(), Some(true));
    assert_eq!(ar_mid.meets_pool_target(), Some(false));
    let listed_hi = json!({
        "seq": 1,
        "share_hash": Key32(hi_hash),
        "account_id": aid,
        "pool": pool_name,
        "target": pool_bits,
        "verdict": "accepted",
        "code": null,
        "created_ms": day * DAY_MS + 1_000,
        "updated_ms": day * DAY_MS + 1_100,
    });
    let (mut w, _, _) = setup(vec![ar_hi.clone(), ar_mid.clone()], vec![listed_hi.clone()]);
    w.cfg.accepted_shares = Some((w.receipts.len() + 2) as u64);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&2], Status::Pass);
    assert_eq!(r.rules[&11], Status::Pass);
    assert_eq!(r.account.as_ref().unwrap().receipts_checked, 2);
    assert_eq!(r.account.as_ref().unwrap().pool_shares_checked, 1);

    // 2. Meets pool_target but sent=false -> Rule 11 fails alone.
    let ar_unsent = sign_ar(&base_key, hi_hash, pool_bits, false);
    let (w, _, _) = setup(vec![ar_unsent], vec![listed_hi.clone()]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

    // 3. Meets pool_target, sent=true, but omitted from /upstream/accounts/pool_shares -> Rule 11 fails alone.
    let (w, _, _) = setup(vec![ar_hi.clone()], vec![]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

    // 4. Below pool_target but sent=true -> Rule 11 fails alone.
    let ar_false_sent = sign_ar(&base_key, mid_hash, pool_bits, true);
    let (w, _, _) = setup(vec![ar_false_sent], vec![]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

    // 5. Invalid pool_target == 0 -> Rule 11 fails alone.
    let ar_bad_pt = sign_ar(&base_key, hi_hash, 0, false);
    let (w, _, _) = setup(vec![ar_bad_pt], vec![]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

    // 6. Bad PoW on AccountReceipt -> Rule 2 fails.
    let ar_bad_pow = sign_ar(&base_key, bad_pow_hash, pool_bits, false);
    let (w, _, _) = setup(vec![ar_bad_pow], vec![]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![2], "{:?}", r.failures);
}

#[test]
fn rule_11b_pool_days_file_catches_skim_alone() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    let mut w = world();
    w.hub.signed_at_ms = now_ms;
    w.cfg.clock = Clock::starting_at(now_ms);
    w.cfg.account = Some(pool_user.into());
    let mut info = hub_info(&w.hub.key);
    info["upstream_pool"] = json!(pool_name);
    info["paths"] = json!(["federation", "upstream"]);
    w.hub.set("/hub", info);

    let n = 800usize;
    let mut ars = Vec::with_capacity(n);
    let mut shares = Vec::with_capacity(n);
    for i in 0..n {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
        let mut ar = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h),
            T1,
            aid,
            T1,
            true,
            day * DAY_MS + 1_000 + i as u64,
        );
        ar.sign(&w.hub.key);
        ars.push(ar);
        shares.push(json!({
            "seq": i + 1,
            "share_hash": Key32(h),
            "account_id": aid,
            "pool": pool_name,
            "target": T1,
            "verdict": "accepted",
            "code": null,
            "created_ms": day * DAY_MS + 1_000 + i as u64,
            "updated_ms": day * DAY_MS + 1_100 + i as u64,
        }));
    }
    let m_hex = w.cfg.miner_npub.hex();
    let h_hex = w.cfg.hub_npub.hex();
    w.hub.set(
        &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
        receipts_body(&[]),
    );
    let total_work = (n as u128) * u128::from(share_weight(T1));
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
        json!({
            "miner": m_hex,
            "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                "seq": i + 1,
                "hex": hex::encode(ar.to_bytes()),
            })).collect::<Vec<_>>(),
            "next": null,
        }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
        json!({
            "miner": m_hex,
            "from_ms": from_ms,
            "to_ms": now_ms,
            "accounts": [{
                "account_id": aid,
                "pool": pool_name,
                "status": "active",
                "first_seen_ms": day * DAY_MS,
                "last_seen_ms": day * DAY_MS + 5_000,
            }],
            "days": [{
                "day": day,
                "label": day_label(day),
                "account_id": aid,
                "pool": pool_name,
                "work": total_work.to_string(),
                "receipts": n,
                "pool_shares": { "accepted": n },
                "accepted_pool_work": total_work.to_string(),
                "accepted_pool_shares": n,
            }],
            "outages": [],
        }),
    );
    w.hub.set(
        &format!(
            "/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"
        ),
        json!({
            "miner": m_hex,
            "shares": shares,
            "next": null,
        }),
    );

    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-r11b-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let honest_file = dir.join("honest.json");
    let skimmed_file = dir.join("skimmed.json");
    let dlabel = day_label(day);
    std::fs::write(&honest_file, format!("{{\"{dlabel}\": \"{total_work}\"}}")).unwrap();
    let skimmed_work = (600u128) * u128::from(share_weight(T1));
    std::fs::write(
        &skimmed_file,
        format!("{{\"{dlabel}\": \"{skimmed_work}\"}}"),
    )
    .unwrap();

    // Honest pool statement passes Rules 1..=5 & 11 (bare work AND {work, shares} forms).
    w.cfg.pool_days_file = Some(honest_file);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&11], Status::Pass);

    let honest_shares_file = dir.join("honest-shares.json");
    std::fs::write(
        &honest_shares_file,
        format!("{{\"{dlabel}\": {{\"work\": \"{total_work}\", \"shares\": {n}}}}}"),
    )
    .unwrap();
    w.cfg.pool_days_file = Some(honest_shares_file);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&11], Status::Pass);
    assert_eq!(
        r.account.as_ref().unwrap().days_checked[0].pool_accepted_shares,
        Some(n as u64)
    );

    // 25% skim (600 vs 800 shares) fails Rule 11 alone (bare work AND {work, shares}).
    w.cfg.pool_days_file = Some(skimmed_file);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

    let skimmed_shares_file = dir.join("skimmed-shares.json");
    std::fs::write(
        &skimmed_shares_file,
        format!("{{\"{dlabel}\": {{\"work\": \"{skimmed_work}\", \"shares\": 600}}}}"),
    )
    .unwrap();
    w.cfg.pool_days_file = Some(skimmed_shares_file);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rule_10_fails_on_arrangement_mismatches() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    let wrong_aid = pool_account_id(pool_name, "mallory.s19");

    let base_world = || -> World {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.split = Some(hub_api::split::Split::Fixed(5_000));
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);
        w.hub
            .set("/upstream/outages?from=0", json!({ "outages": [] }));
        w
    };

    // Case 1: `[miner] account` set, but hub emitted an Arrangement 1 upstream Receipt -> fails Rule 10.
    let mut w = base_world();
    w.cfg.account = Some(pool_user.into());
    let mut up_rc = w.receipts[0].clone();
    up_rc.path = Path::Upstream;
    up_rc.unix_ms = day * DAY_MS + 100;
    up_rc.sign(&w.hub.key);
    let m_hex = w.cfg.miner_npub.hex();
    let h_hex = w.cfg.hub_npub.hex();
    w.hub.set(
        &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
        receipts_body(&[up_rc]),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
        json!({ "miner": m_hex, "receipts": [], "next": null }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
        json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
    );
    w.hub.set(
        &format!(
            "/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"
        ),
        json!({ "miner": m_hex, "shares": [], "next": null }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.failed_rules().contains(&10), "{:?}", r.failures);

    // Case 2: `[miner] account` NOT set, but hub emitted an AccountReceipt -> fails Rule 10.
    let mut w = base_world();
    w.cfg.account = None;
    let mut h = [0u8; 32];
    h[0] = 7;
    let mut ar = AccountReceipt::new(
        w.hub.key.pubkey(),
        w.cfg.miner_npub,
        Key32(h),
        T1,
        aid,
        T1,
        true,
        day * DAY_MS + 100,
    );
    ar.sign(&w.hub.key);
    w.hub.set(
        &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
        receipts_body(&[]),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
        json!({ "miner": m_hex, "receipts": [{ "seq": 1, "hex": hex::encode(ar.to_bytes()) }], "next": null }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
        json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.failed_rules().contains(&10), "{:?}", r.failures);

    // Case 3: `[miner] account` set, but AccountReceipt names wrong account_id -> fails Rule 10 (and 11).
    let mut w = base_world();
    w.cfg.account = Some(pool_user.into());
    let mut ar_wrong = AccountReceipt::new(
        w.hub.key.pubkey(),
        w.cfg.miner_npub,
        Key32(h),
        T1,
        wrong_aid,
        T1,
        false,
        day * DAY_MS + 100,
    );
    ar_wrong.sign(&w.hub.key);
    w.hub.set(
        &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
        receipts_body(&[]),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
        json!({ "miner": m_hex, "receipts": [{ "seq": 1, "hex": hex::encode(ar_wrong.to_bytes()) }], "next": null }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
        json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
    );
    w.hub.set(
        &format!(
            "/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"
        ),
        json!({ "miner": m_hex, "shares": [], "next": null }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.failed_rules().contains(&10), "{:?}", r.failures);
    assert!(r.failed_rules().contains(&11), "{:?}", r.failures);
}

/// H1 regressions:
/// 1. Withholding 25% of pool shares and labelling them `rejected` (or `dropped`)
///    fails Rule 11 alone (caught by both verdict-rate bound and lower bound vs W_acct).
/// 2. Signing `AccountReceipt`s with an unreachable `pool_target` (`0x1900ffff`)
///    OR a moderately hard `pool_target` with `pool_work == 0` fails Rule 11 alone.
#[test]
fn rule_11_catches_withheld_as_rejected_and_unreachable_pool_target_alone() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-h1-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let dlabel = day_label(day);

    // Attack 1: 800 shares, 200 withheld and labelled `rejected` (so hub claimed accepted == pool_work == 600w).
    {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let n = 800usize;
        let mut ars = Vec::with_capacity(n);
        let mut shares = Vec::with_capacity(n);
        for i in 0..n {
            let mut h = [0u8; 32];
            h[0..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let mut ar = AccountReceipt::new(
                w.hub.key.pubkey(),
                w.cfg.miner_npub,
                Key32(h),
                T1,
                aid,
                T1,
                true,
                day * DAY_MS + 1_000 + i as u64,
            );
            ar.sign(&w.hub.key);
            ars.push(ar);
            let verdict = if i % 4 == 0 { "rejected" } else { "accepted" };
            shares.push(json!({
                "seq": i + 1,
                "share_hash": Key32(h),
                "account_id": aid,
                "pool": pool_name,
                "target": T1,
                "verdict": verdict,
                "code": if verdict == "rejected" { json!("stale") } else { Value::Null },
                "created_ms": day * DAY_MS + 1_000 + i as u64,
                "updated_ms": day * DAY_MS + 1_100 + i as u64,
            }));
        }
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        let acc_work = 600u128 * u128::from(share_weight(T1));
        let tot_work = 800u128 * u128::from(share_weight(T1));
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                    "seq": i + 1,
                    "hex": hex::encode(ar.to_bytes()),
                })).collect::<Vec<_>>(),
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": [{
                    "day": day,
                    "label": dlabel,
                    "account_id": aid,
                    "pool": pool_name,
                    "work": tot_work.to_string(),
                    "receipts": n,
                    "pool_shares": { "accepted": 600, "rejected": 200 },
                    "accepted_pool_work": acc_work.to_string(),
                    "accepted_pool_shares": 600,
                }],
                "outages": [],
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": shares, "next": null }),
        );
        // Even WITHOUT pool_days_file, 11(a) verdict bound catches 25% rejected alone!
        let r_no_file = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(
            r_no_file.failed_rules(),
            vec![11],
            "{:?}",
            r_no_file.failures
        );

        // WITH pool_days_file matching hub's 600w, Rule 11(b) lower bound ALSO catches it!
        let f = dir.join("rejected.json");
        std::fs::write(&f, format!("{{\"{dlabel}\": \"{acc_work}\"}}")).unwrap();
        w.cfg.pool_days_file = Some(f);
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);
        assert!(
            r.failures
                .iter()
                .any(|f| f.detail.contains("below receipted account work")),
            "11(b) lower bound must fire: {:?}",
            r.failures
        );
    }

    // Attack 2a: Hub signs unreachable pool_target (`0x1900ffff`) so sent=0 for all shares.
    {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let mut h = [0u8; 32];
        h[27] = 0x80; // meets T1 (0x1d00ffff) but NOT 0x1900ffff
        let mut ar = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h),
            T1,
            aid,
            0x1900_ffff,
            false,
            day * DAY_MS + 1_000,
        );
        ar.sign(&w.hub.key);
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "receipts": [{ "seq": 1, "hex": hex::encode(ar.to_bytes()) }], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": [], "next": null }),
        );
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);
        assert!(
            r.failures
                .iter()
                .any(|f| f.detail.contains("unreachable pool_target")),
            "{:?}",
            r.failures
        );
    }

    // Attack 2b: Hub signs a 64x harder pool_target (right AT MAX_DAY_POOL_LOCAL_RATIO = 64,
    // inflating 5*sigma > W_acct) on 100 receipts while pool_work == 0 -> Rule 11(b) catches it alone!
    // Also verify 256x (0x1c00ffff) fails the daily 64x work-weighted ratio cap without pool_days_file.
    {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let hard_pt = 0x1c03_fffcu32; // exact 64x harder than T1 (0x1d00ffff)
        let mut ars = Vec::new();
        for i in 0..100u32 {
            let mut h = [0u8; 32];
            h[27] = 0x80; // meets T1, does not meet 0x1c03fffc
            h[0..4].copy_from_slice(&(i + 1).to_le_bytes());
            let mut ar = AccountReceipt::new(
                w.hub.key.pubkey(),
                w.cfg.miner_npub,
                Key32(h),
                T1,
                aid,
                hard_pt,
                false,
                day * DAY_MS + 1_000 + u64::from(i),
            );
            ar.sign(&w.hub.key);
            ars.push(ar);
        }
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                    "seq": i + 1,
                    "hex": hex::encode(ar.to_bytes()),
                })).collect::<Vec<_>>(),
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": [], "next": null }),
        );
        let f = dir.join("zero.json");
        std::fs::write(&f, format!("{{\"{dlabel}\": \"0\"}}")).unwrap();
        w.cfg.pool_days_file = Some(f);
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);

        // 256x harder target (`0x1c00ffff`) fails the lowered 64x ratio cap even with no pool_days_file.
        let mut h256 = [0u8; 32];
        h256[27] = 0x80;
        let mut ar256 = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h256),
            T1,
            aid,
            0x1c00_ffff,
            false,
            day * DAY_MS + 1_000,
        );
        ar256.sign(&w.hub.key);
        w.cfg.pool_days_file = None;
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": [{ "seq": 1, "hex": hex::encode(ar256.to_bytes()) }],
                "next": null,
            }),
        );
        let r256 = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r256.failed_rules(), vec![11], "{:?}", r256.failures);
        assert!(
            r256.failures
                .iter()
                .any(|f| f.detail.contains("unreachable pool_target")),
            "{:?}",
            r256.failures
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// R1 + N2 regressions:
/// 1. Hub signs `pool_target` at 64x `local_target` (exact cap `MAX_DAY_POOL_LOCAL_RATIO = 64`)
///    AND delivers only ~6.4% of work (`pool_work > 0`): Rule 11 alone MUST fail under BOTH
///    `{ "work", "shares" }` (target-weight check + pool-anchored variance) AND bare `work`
///    (unjudgeable guard on medium N, lower bound directly on large N).
/// 2. N2: a hub concentrating 30% mislabelled `"rejected"` shares into one finished day
///    inside 10 honest days of multi-day aggregate slack MUST fail Rule 11 alone.
#[test]
fn rule_11_catches_64x_pool_target_partial_delivery_and_single_day_verdict_burst_alone() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    let dlabel = day_label(day);
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-r1-n2-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let pt64 = 0x1c03_fffcu32; // exact 64x harder than T1 (0x1d00ffff)
    let w_local = u128::from(share_weight(T1));
    let w_pool64 = u128::from(share_weight(pt64));
    assert_eq!(w_pool64, 64 * w_local);

    // Helper: set up a hub with `n_receipts` AccountReceipts at 64x pool_target where
    // `n_sent` of them meet `pt64` and are listed accepted (giving `n_sent * 64 / n_receipts`
    // fraction delivered, with `pool_work > 0`).
    let build_64x_world = |n_receipts: usize, n_sent: usize| -> (World, u128) {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let mut ars = Vec::with_capacity(n_receipts);
        let mut shares = Vec::with_capacity(n_sent);
        for i in 0..n_receipts {
            let is_sent = i < n_sent;
            let mut h = [0u8; 32];
            if !is_sent {
                h[27] = 0x80; // meets T1 (0x1d00ffff), does NOT meet pt64 (0x1c03fffc)
            }
            h[0..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let ts = day * DAY_MS + 1_000 + i as u64;
            let mut ar = AccountReceipt::new(
                w.hub.key.pubkey(),
                w.cfg.miner_npub,
                Key32(h),
                T1,
                aid,
                pt64,
                is_sent,
                ts,
            );
            ar.sign(&w.hub.key);
            ars.push(ar);
            if is_sent {
                shares.push(json!({
                    "seq": i + 1,
                    "share_hash": Key32(h),
                    "account_id": aid,
                    "pool": pool_name,
                    "target": pt64,
                    "verdict": "accepted",
                    "code": null,
                    "created_ms": ts,
                    "updated_ms": ts + 100,
                }));
            }
        }
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        let acc_work = (n_sent as u128) * w_pool64;
        let tot_work = (n_receipts as u128) * w_local;
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        // Paginate receipts in chunks of 1000 (auditor pages with ?after=&limit=1000).
        let mut after = 0usize;
        while after < ars.len() {
            let end = (after + 1000).min(ars.len());
            let next = if end < ars.len() { Some(end) } else { None };
            w.hub.set(
                &format!(
                    "/upstream/accounts/{m_hex}/receipts?after={after}&limit=1000&hub={h_hex}"
                ),
                json!({
                    "miner": m_hex,
                    "receipts": ars[after..end].iter().enumerate().map(|(j, ar)| json!({
                        "seq": after + j + 1,
                        "hex": hex::encode(ar.to_bytes()),
                    })).collect::<Vec<_>>(),
                    "next": next,
                }),
            );
            after = end;
        }
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": [{
                    "day": day,
                    "label": dlabel,
                    "account_id": aid,
                    "pool": pool_name,
                    "work": tot_work.to_string(),
                    "receipts": n_receipts,
                    "pool_shares": { "accepted": n_sent },
                    "accepted_pool_work": acc_work.to_string(),
                    "accepted_pool_shares": n_sent,
                }],
                "outages": [],
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": shares, "next": null }),
        );
        (w, acc_work)
    };

    // R1 Case A (N = 1000, 1 sent at 64x -> 6.4% delivered, pool_work > 0):
    // Passes Rule 11(a) alone because 64x <= cap and 5σ swamps W_acct, but FAILS Rule 11(b)
    // under BOTH `{ "work", "shares" }` AND bare `work`!
    {
        let (mut w, delivered_work) = build_64x_world(1_000, 1);
        assert!(delivered_work > 0);

        // 1. With `{ "work", "shares" }` (real pool target was T1, so 64 shares delivered = 6.4%):
        let f_obj = dir.join("r1-64x-shares.json");
        std::fs::write(
            &f_obj,
            format!("{{\"{dlabel}\": {{\"work\": \"{delivered_work}\", \"shares\": 64}}}}"),
        )
        .unwrap();
        w.cfg.pool_days_file = Some(f_obj);
        let r_obj = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_obj.failed_rules(), vec![11], "{:?}", r_obj.failures);
        assert!(
            r_obj
                .failures
                .iter()
                .any(|f| f.detail.contains("outside [1/4, 4x]")),
            "expected target weight mismatch: {:?}",
            r_obj.failures
        );
        assert!(
            r_obj
                .failures
                .iter()
                .any(|f| f.detail.contains("below receipted account work")),
            "expected pool-anchored lower bound failure: {:?}",
            r_obj.failures
        );

        // 2. With bare `work` (no `shares`): unjudgeable guard catches 64x target inflation!
        let f_bare = dir.join("r1-64x-bare.json");
        std::fs::write(&f_bare, format!("{{\"{dlabel}\": \"{delivered_work}\"}}")).unwrap();
        w.cfg.pool_days_file = Some(f_bare);
        let r_bare = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_bare.failed_rules(), vec![11], "{:?}", r_bare.failures);
        assert!(
            r_bare.failures.iter().any(|f| f
                .detail
                .contains("bare-work pool statement without \"shares\"")),
            "expected bare-work unjudgeable failure: {:?}",
            r_bare.failures
        );
    }

    // R1 Case B (large N = 7000, 5 sent at 64x -> 320w / 7000w = 4.6% delivered, pool_work > 0):
    // Even where 5σ < W_acct/2 (so unjudgeable guard does not fire), the lower bound itself
    // catches 4.6% delivery under BOTH bare `work` AND `{ "work", "shares" }`!
    {
        let (mut w, delivered_work) = build_64x_world(7_000, 5);
        let f_large_bare = dir.join("r1-large-bare.json");
        std::fs::write(
            &f_large_bare,
            format!("{{\"{dlabel}\": \"{delivered_work}\"}}"),
        )
        .unwrap();
        w.cfg.pool_days_file = Some(f_large_bare);
        let r_lb = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_lb.failed_rules(), vec![11], "{:?}", r_lb.failures);
        assert!(
            r_lb.failures
                .iter()
                .any(|f| f.detail.contains("below receipted account work")),
            "{:?}",
            r_lb.failures
        );

        let f_large_obj = dir.join("r1-large-obj.json");
        std::fs::write(
            &f_large_obj,
            format!("{{\"{dlabel}\": {{\"work\": \"{delivered_work}\", \"shares\": 5}}}}"),
        )
        .unwrap();
        w.cfg.pool_days_file = Some(f_large_obj);
        let r_lo = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_lo.failed_rules(), vec![11], "{:?}", r_lo.failures);
        assert!(
            r_lo.failures
                .iter()
                .any(|f| f.detail.contains("below receipted account work")),
            "{:?}",
            r_lo.failures
        );
    }

    // N2: 10 finished days of 500 accepted shares each (5,000 accepted total) + 1 bad finished day
    // of 200 shares with 60 rejected (30% on that day, only 1.15% across the 11-day window!).
    // Aggregate verdict check passes, but per-day N2 check MUST fail Rule 11 alone!
    {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let mut ars = Vec::new();
        let mut shares = Vec::new();
        let mut days_json = Vec::new();
        let mut seq = 0usize;

        for offset in (0..=10u64).rev() {
            let d = day - offset;
            let is_bad_day = offset == 0;
            let count = if is_bad_day { 200usize } else { 500usize };
            let mut acc_count = 0usize;
            let mut rej_count = 0usize;
            for j in 0..count {
                seq += 1;
                let mut h = [0u8; 32];
                h[0..4].copy_from_slice(&(seq as u32).to_le_bytes());
                let ts = d * DAY_MS + 1_000 + j as u64;
                let mut ar = AccountReceipt::new(
                    w.hub.key.pubkey(),
                    w.cfg.miner_npub,
                    Key32(h),
                    T1,
                    aid,
                    T1,
                    true,
                    ts,
                );
                ar.sign(&w.hub.key);
                ars.push(ar);
                let rejected = is_bad_day && j < 60;
                if rejected {
                    rej_count += 1;
                } else {
                    acc_count += 1;
                }
                shares.push(json!({
                    "seq": seq,
                    "share_hash": Key32(h),
                    "account_id": aid,
                    "pool": pool_name,
                    "target": T1,
                    "verdict": if rejected { "rejected" } else { "accepted" },
                    "code": if rejected { json!("stale") } else { Value::Null },
                    "created_ms": ts,
                    "updated_ms": ts + 100,
                }));
            }
            let tot_w = (count as u128) * w_local;
            let acc_w = (acc_count as u128) * w_local;
            days_json.push(json!({
                "day": d,
                "label": day_label(d),
                "account_id": aid,
                "pool": pool_name,
                "work": tot_w.to_string(),
                "receipts": count,
                "pool_shares": { "accepted": acc_count, "rejected": rej_count },
                "accepted_pool_work": acc_w.to_string(),
                "accepted_pool_shares": acc_count,
            }));
        }
        // Confirm aggregate would have passed (60 bad / 5200 sent = 1.15%).
        assert!(!account::exceeds_verdict_bound(60, 5_200));

        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        let mut after = 0usize;
        while after < ars.len() {
            let end = (after + 1000).min(ars.len());
            let next = if end < ars.len() { Some(end) } else { None };
            w.hub.set(
                &format!(
                    "/upstream/accounts/{m_hex}/receipts?after={after}&limit=1000&hub={h_hex}"
                ),
                json!({
                    "miner": m_hex,
                    "receipts": ars[after..end].iter().enumerate().map(|(j, ar)| json!({
                        "seq": after + j + 1,
                        "hex": hex::encode(ar.to_bytes()),
                    })).collect::<Vec<_>>(),
                    "next": next,
                }),
            );
            w.hub.set(
                &format!("/upstream/accounts/{m_hex}/pool_shares?after={after}&from={from_ms}&limit=1000&hub={h_hex}"),
                json!({
                    "miner": m_hex,
                    "shares": shares[after..end],
                    "next": next,
                }),
            );
            after = end;
        }
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": days_json,
                "outages": [],
            }),
        );

        let r = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r.failed_rules(), vec![11], "{:?}", r.failures);
        assert!(
            r.failures
                .iter()
                .any(|f| f.detail.contains(&dlabel) && f.detail.contains("60 of 200")),
            "expected per-day N2 verdict failure for {dlabel}: {:?}",
            r.failures
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// S1 + S4 regression: an honest hub experiencing intra-day pool vardiff ramps
/// (early receipts at 8x and 1/8x steady-state `w_pool`, a brief 128x startup
/// transient > 64x but <= 4096x, plus extreme receipts inside a capped account
/// outage) whose non-outage work-weighted daily ratio is <= 64x and work-weighted
/// mean signed pool weight is ~1x `work / shares` MUST pass Rule 11 cleanly!
#[test]
fn rule_11_honest_vardiff_ramp_and_transient_pass_alone() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);
    let dlabel = day_label(day);
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-s1-ramp-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let pt_8x = 0x1c1f_ffe0u32; // exact 8x harder than T1
    let pt_eighth = 0x1d07_fff8u32; // exact 1/8x easier than T1
    let pt_128x = 0x1c01_fffeu32; // exact 128x harder than T1 (> 64x, <= 4096x)
    let pt_16x = 0x1c0f_fff0u32; // exact 16x harder than T1 (for outage span)

    let w_steady = u128::from(share_weight(T1));
    assert_eq!(u128::from(share_weight(pt_8x)), 8 * w_steady);
    assert_eq!(u128::from(share_weight(pt_eighth)) * 8, w_steady);
    assert_eq!(u128::from(share_weight(pt_128x)), 128 * w_steady);

    let mut w = world();
    w.hub.signed_at_ms = now_ms;
    w.cfg.clock = Clock::starting_at(now_ms);
    w.cfg.account = Some(pool_user.into());
    let mut info = hub_info(&w.hub.key);
    info["upstream_pool"] = json!(pool_name);
    info["paths"] = json!(["federation", "upstream"]);
    w.hub.set("/hub", info);

    // Outage covers [day_start + 500_000, day_start + 600_000) (100 s, well under 6 h cap).
    let outage_start = day * DAY_MS + 500_000;
    let outage_end = day * DAY_MS + 600_000;

    let mut ars = Vec::new();
    let mut shares = Vec::new();
    let mut seq = 0u32;
    let mut acc_work = 0u128;
    let mut acc_count = 0u64;
    let mut tot_work = 0u128;

    let mut push_receipt = |local_t: u32, pool_t: u32, meets_pool: bool, ts: u64| {
        seq += 1;
        let mut h = [0u8; 32];
        if !meets_pool {
            h[27] = 0x80; // meets T1, does not meet 8x / 16x / 128x
        }
        h[0..4].copy_from_slice(&seq.to_le_bytes());
        let mut ar = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h),
            local_t,
            aid,
            pool_t,
            meets_pool,
            ts,
        );
        ar.sign(&w.hub.key);
        ars.push(ar);
        tot_work += u128::from(share_weight(local_t));
        if meets_pool {
            acc_work += u128::from(share_weight(pool_t));
            acc_count += 1;
            shares.push(json!({
                "seq": seq,
                "share_hash": Key32(h),
                "account_id": aid,
                "pool": pool_name,
                "target": pool_t,
                "verdict": "accepted",
                "code": null,
                "created_ms": ts,
                "updated_ms": ts + 100,
            }));
        }
    };

    // 1. 5 early receipts at 8x pool weight (1 meets pool, 4 local-only).
    for i in 0..5u64 {
        push_receipt(T1, pt_8x, i == 0, day * DAY_MS + 1_000 + i);
    }
    // 2. 5 early receipts at 1/8x pool weight (local_target == pool_target == pt_eighth).
    for i in 0..5u64 {
        push_receipt(pt_eighth, pt_eighth, true, day * DAY_MS + 2_000 + i);
    }
    // 3. 2 brief startup transient receipts at 128x (> 64x, <= 4096x).
    for i in 0..2u64 {
        push_receipt(T1, pt_128x, false, day * DAY_MS + 3_000 + i);
    }
    // 4. 800 steady-state receipts at 1x (T1 / T1).
    for i in 0..800u64 {
        push_receipt(T1, T1, true, day * DAY_MS + 10_000 + i);
    }
    // 5. 2 receipts inside the capped account outage at 16x (excluded from day_stats, S4).
    for i in 0..2u64 {
        push_receipt(T1, pt_16x, false, outage_start + 1_000 + i);
    }

    let m_hex = w.cfg.miner_npub.hex();
    let h_hex = w.cfg.hub_npub.hex();
    w.hub.set(
        &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
        receipts_body(&[]),
    );
    w.hub.set(
        &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
        json!({ "settled_through": day, "days": [] }),
    );
    w.hub.set(
        "/snapshots?path=upstream&after=0&limit=1000",
        json!({ "snapshots": [], "next": null }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
        json!({
            "miner": m_hex,
            "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                "seq": i + 1,
                "hex": hex::encode(ar.to_bytes()),
            })).collect::<Vec<_>>(),
            "next": null,
        }),
    );
    w.hub.set(
        &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
        json!({
            "miner": m_hex,
            "from_ms": from_ms,
            "to_ms": now_ms,
            "accounts": [],
            "days": [{
                "day": day,
                "label": dlabel,
                "account_id": aid,
                "pool": pool_name,
                "work": tot_work.to_string(),
                "receipts": ars.len(),
                "pool_shares": { "accepted": acc_count },
                "accepted_pool_work": acc_work.to_string(),
                "accepted_pool_shares": acc_count,
            }],
            "outages": [{
                "account_id": aid,
                "start_ms": outage_start,
                "end_ms": outage_end,
                "reason": "transient-reconnect",
            }],
        }),
    );
    w.hub.set(
        &format!(
            "/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"
        ),
        json!({ "miner": m_hex, "shares": shares, "next": null }),
    );

    let f_ramp = dir.join("s1-ramp.json");
    std::fs::write(
        &f_ramp,
        format!("{{\"{dlabel}\": {{\"work\": \"{acc_work}\", \"shares\": {acc_count}}}}}"),
    )
    .unwrap();
    w.cfg.pool_days_file = Some(f_ramp);

    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        r.ok(),
        "honest vardiff ramp (8x, 1/8x, 128x transient, outage) must pass Rule 11: {:?}",
        r.failures
    );
    assert_eq!(r.rules[&11], Status::Pass);

    let _ = std::fs::remove_dir_all(&dir);
}

/// H2 regressions:
/// 1. Duplicate `share_hash` within `account_receipts` fails Rule 2.
/// 2. Recycled `share_hash` from federation receipts fails Rule 2.
/// 3. Excess receipts above `accepted_shares + inflight_slack` fail Rule 2.
#[test]
fn rule_2_catches_duplicate_recycled_account_receipts_and_excess_parity() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);

    let make = |ars: Vec<AccountReceipt>| -> World {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                    "seq": i + 1,
                    "hex": hex::encode(ar.to_bytes()),
                })).collect::<Vec<_>>(),
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({ "miner": m_hex, "from_ms": from_ms, "to_ms": now_ms, "accounts": [], "days": [], "outages": [] }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": [], "next": null }),
        );
        w
    };

    let base_key = SigningKey::from_seed("lying hub");
    let mut mid_hash = [0u8; 32];
    mid_hash[27] = 0x80;
    let pool_bits = 0x1c0f_ffffu32;

    // 1. Duplicate share_hash inside account_receipts -> Rule 2 fails.
    let mut ar1 = AccountReceipt::new(
        base_key.pubkey(),
        npub(1),
        Key32(mid_hash),
        T1,
        aid,
        pool_bits,
        false,
        day * DAY_MS + 1_000,
    );
    ar1.sign(&base_key);
    let w = make(vec![ar1.clone(), ar1.clone()]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![2], "{:?}", r.failures);
    assert!(
        r.failures
            .iter()
            .any(|f| f.detail.contains("duplicates share_hash")),
        "{:?}",
        r.failures
    );

    // 2. Recycled share_hash from federation receipts -> Rule 2 fails.
    let fed_hash = world().receipts[0].share_hash;
    let mut ar_recycled = AccountReceipt::new(
        base_key.pubkey(),
        npub(1),
        fed_hash,
        T1,
        aid,
        pool_bits,
        false,
        day * DAY_MS + 1_000,
    );
    ar_recycled.sign(&base_key);
    let w = make(vec![ar_recycled]);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![2], "{:?}", r.failures);
    assert!(
        r.failures
            .iter()
            .any(|f| f.detail.contains("recycles share_hash")),
        "{:?}",
        r.failures
    );

    // 3. Two-sided accepted_shares parity catches excess receipts (> n + slack).
    let mut ars = Vec::new();
    for i in 0..10u32 {
        let mut h = [0u8; 32];
        h[27] = 0x80;
        h[0..4].copy_from_slice(&(i + 1).to_le_bytes());
        let mut ar = AccountReceipt::new(
            base_key.pubkey(),
            npub(1),
            Key32(h),
            T1,
            aid,
            pool_bits,
            false,
            day * DAY_MS + 1_000 + u64::from(i),
        );
        ar.sign(&base_key);
        ars.push(ar);
    }
    let mut w = make(ars);
    // Miner only saw `w.receipts.len()` shares accepted, not +10 extra!
    w.cfg.accepted_shares = Some(w.receipts.len() as u64);
    assert!(!audit(&w.cfg, &w.hub).unwrap().failed_rules().contains(&2));
    w.cfg.accepted_mode = crate::AcceptedMode::Exact;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.failed_rules(), vec![2], "{:?}", r.failures);
    assert!(
        r.failures
            .iter()
            .any(|f| f.detail.contains("exceeds in-flight slack")),
        "{:?}",
        r.failures
    );
}

/// M2 regression: for an Arrangement 2 miner, ONLY `account_outages` apply under
/// the daily cap. Hub Arrangement 1 `/upstream/outages` are ignored so:
/// 1. On a day with BOTH a 4 h account outage and a 4 h hub outage, an honest hub
///    (balancing against account outages only) passes Rule 10.
/// 2. A fake 6 h hub outage gives ZERO skew slack against an Arrangement 2 miner.
#[test]
fn rule_10_account_outages_ignore_hub_outages() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let h = 3_600_000u64;
    let d0 = day * DAY_MS;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_name = "sim-primary";
    let pool_user = "alice.s19";
    let aid = pool_account_id(pool_name, pool_user);

    // Build a day with:
    // - Account outage [0h, 4h): 200 fed receipts (excluded by account outage).
    // - Hub outage [4h, 8h): NOT excluded for Arrangement 2!
    //   - Honest hub mines 50/50 during [4h, 8h) and [8h, 24h): 300 fed + 300 acct.
    //   - Dishonest hub tries to skew to federation during the fake hub outage [4h, 8h):
    //     400 fed + 200 acct (33% upstream instead of 50%) -> MUST FAIL Rule 10!
    let run_case = |fed_outside_acct_outage: usize, acct_count: usize| -> Report {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.split = Some(hub_api::split::Split::Fixed(5_000));
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!(pool_name);
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        // Hub Arrangement 1 outage [4h, 8h)
        w.hub.set(
            "/upstream/outages?from=0",
            json!({
                "outages": [{
                    "start_ms": d0 + 4 * h,
                    "end_ms": d0 + 8 * h,
                    "reason": "hub-arr1-outage",
                }]
            }),
        );

        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );

        // Replace federation receipts with our day's receipts (keep valid score chain).
        let mut ledger = ScoreLedger::new(alpha_for_window(1_000), 32);
        let mut fed_rcpts = Vec::new();
        let total_fed = 200 + fed_outside_acct_outage;
        for i in 0..total_fed {
            let o = ledger.credit(w.cfg.miner_npub, share_weight(T1));
            let ts = if i < 200 {
                d0 + 1_000 + (i as u64) * 60_000 // inside [0h, 4h) account outage
            } else {
                d0 + 4 * h + 1_000 + ((i - 200) as u64) * 30_000 // inside [4h, 8h)+
            };
            let mut sh = [0u8; 32];
            sh[0..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            sh[27] = 0x70;
            let mut r = Receipt {
                hub_npub: w.cfg.hub_npub,
                path: Path::Federation,
                miner_npub: w.cfg.miner_npub,
                share_hash: Key32(sh),
                local_target: T1,
                snapshot_seq: 0,
                scale_gen: o.scale_gen,
                d_fp_after: o.d_fp_after,
                stored_score_after: o.stored_after,
                total_stored_after: o.total_after,
                unix_ms: ts,
                sig: [0; 64],
            };
            r.sign(&w.hub.key);
            fed_rcpts.push(r);
        }
        w.hub.set(
            &format!("/receipts/{m_hex}?path=federation&since=0&limit=1000"),
            receipts_body(&fed_rcpts),
        );
        // Disable snapshot/payout rules so this test isolates Rule 10 cleanly.
        w.hub.shares.clear();
        w.hub.blocks.clear();
        w.cfg.expected_script = None;

        let mut ars = Vec::new();
        let mut shares = Vec::new();
        for i in 0..acct_count {
            let mut sh = [0u8; 32];
            sh[0..4].copy_from_slice(&(10_000 + i as u32).to_le_bytes());
            let ts = d0 + 4 * h + 2_000 + (i as u64) * 30_000;
            let mut ar = AccountReceipt::new(
                w.hub.key.pubkey(),
                w.cfg.miner_npub,
                Key32(sh),
                T1,
                aid,
                T1,
                true,
                ts,
            );
            ar.sign(&w.hub.key);
            ars.push(ar);
            shares.push(json!({
                "seq": i + 1,
                "share_hash": Key32(sh),
                "account_id": aid,
                "pool": pool_name,
                "target": T1,
                "verdict": "accepted",
                "code": null,
                "created_ms": ts,
                "updated_ms": ts + 100,
            }));
        }
        let acc_work = (acct_count as u128) * u128::from(share_weight(T1));
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": ars.iter().enumerate().map(|(i, ar)| json!({
                    "seq": i + 1,
                    "hex": hex::encode(ar.to_bytes()),
                })).collect::<Vec<_>>(),
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": [{
                    "day": day,
                    "label": day_label(day),
                    "account_id": aid,
                    "pool": pool_name,
                    "work": acc_work.to_string(),
                    "receipts": acct_count,
                    "pool_shares": { "accepted": acct_count },
                    "accepted_pool_work": acc_work.to_string(),
                    "accepted_pool_shares": acct_count,
                }],
                "outages": [{
                    "account_id": aid,
                    "start_ms": d0,
                    "end_ms": d0 + 4 * h,
                    "reason": "acct-outage",
                }],
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({ "miner": m_hex, "shares": shares, "next": null }),
        );
        audit(&w.cfg, &w.hub).unwrap()
    };

    // Honest hub: 300 fed + 300 acct outside account outage -> 50.0% -> Rule 10 passes!
    // Also verify H2 note appears because pool_days_file was omitted.
    let honest = run_case(300, 300);
    assert!(honest.ok(), "{:?}", honest.failures);
    assert_eq!(honest.rules[&10], Status::Pass);
    assert!(
        honest
            .notes
            .iter()
            .any(|n| n.contains("pool-days-file") && n.contains("AccountReceipts")),
        "missing H2 Rule 10 disclosure note: {:?}",
        honest.notes
    );

    // Dishonest hub: tries to use fake hub outage [4h, 8h) to skew 400 fed vs 200 acct -> FAILS Rule 10!
    let skewed = run_case(400, 200);
    assert_eq!(skewed.failed_rules(), vec![10], "{:?}", skewed.failures);
}

/// M6 + L1 + L2 + L6 regressions:
/// 1. Standalone 100%-upstream audit (`Path::Upstream`, `split: None`, `account: Some`)
///    catches Arrangement 1 receipts (scoped by optional `account_since_ms`).
/// 2. When `cfg.account` is set, 404 on account endpoints fails Rule 11 (never N/A).
/// 3. Historical receipts under an earlier primary pool name in `/upstream/terms` pass (`L2`).
/// 4. Listed pool share without a matching `sent=true` receipt & duplicate summary day fail Rule 11 (`L6`).
#[test]
fn m6_l1_l2_l6_standalone_arrangement_missing_endpoints_rename_and_reverse_check() {
    use hubledger::account::{pool_account_id, AccountReceipt};

    let day = 20_500u64;
    let now_ms = (day + 1) * DAY_MS + 60_000;
    let from_ms = (day + 1 - 30) * DAY_MS;
    let pool_user = "alice.s19";

    // 1 & 2. Standalone Path::Upstream audit with cfg.account set:
    //    - 404 on account endpoints MUST fail Rule 11 (never N/A).
    //    - Arrangement 1 upstream receipts MUST fail Rule 10 even with split: None,
    //      unless they predate `account_since_ms` (L1).
    {
        let (mut w, _v1) = upstream_world(DONATION_BPS);
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.split = None;
        w.cfg.account = Some(pool_user.into());
        let mut up_rc = w.receipts[0].clone();
        up_rc.unix_ms = day * DAY_MS + 100;
        up_rc.sign(&w.hub.key);
        let m_hex = w.cfg.miner_npub.hex();
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[up_rc]),
        );
        // No account endpoints registered -> all return 404!
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert!(
            r.failed_rules().contains(&10),
            "standalone upstream audit must run arrangement check: {:?}",
            r.failures
        );
        assert!(
            r.failed_rules().contains(&11),
            "404 on account endpoints with --account must fail Rule 11, not N/A: {:?}",
            r.failures
        );

        // Set account_since_ms AFTER the old Arrangement 1 receipt -> Rule 10 arrangement
        // mismatch no longer fires on historical pre-switch receipts (L1).
        w.cfg.account_since_ms = Some(day * DAY_MS + 500);
        let r_scoped = audit(&w.cfg, &w.hub).unwrap();
        assert!(
            !r_scoped.failed_rules().contains(&10),
            "L1 account_since_ms should ignore pre-switch receipts: {:?}",
            r_scoped.failures
        );
        assert!(r_scoped.failed_rules().contains(&11));
    }

    // 3. L2: Primary pool renamed from "pool-old" (terms v1) to "pool-new" (terms v2).
    //    Historical receipt under "pool-old" passes Rules 10 and 11!
    {
        let mut w = world();
        w.hub.signed_at_ms = now_ms;
        w.cfg.clock = Clock::starting_at(now_ms);
        w.cfg.account = Some(pool_user.into());
        let mut info = hub_info(&w.hub.key);
        info["upstream_pool"] = json!("pool-new");
        info["paths"] = json!(["federation", "upstream"]);
        w.hub.set("/hub", info);

        let t1_s = (day - 5) * 86_400;
        let t2_s = day * 86_400;
        let make_pool = |name: &str| hubledger::fpps::PoolTerms {
            name: name.into(),
            protocol: Some("sv1".into()),
            mining_url: "127.0.0.1:3333".into(),
            jds_url: String::new(),
            authority_pubkey: String::new(),
            user_identity: "hub".into(),
            scheme: "fpps".into(),
            pool_fee_bps: 200,
        };
        let terms1 = hubledger::fpps::Terms {
            seq: 1,
            prev: None,
            effective_from: t1_s,
            pools: vec![make_pool("pool-old")],
            arrangements: vec![1, 2],
            hub_fee_bps: FEE_BPS,
            donation_bps: DONATION_BPS,
            settle_days: 1,
            fpps_method: "hb-fpps-1".into(),
            payout_address: "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202".into(),
            split: None,
        };
        let ev1 = terms1.to_event(&w.hub.key, t1_s, "regtest");
        let terms2 = hubledger::fpps::Terms {
            seq: 2,
            prev: Some(ev1.id.clone()),
            effective_from: t2_s,
            pools: vec![make_pool("pool-new")],
            ..terms1
        };
        let ev2 = terms2.to_event(&w.hub.key, t2_s - 86_400, "regtest");
        w.hub.set(
            "/upstream/terms",
            json!({ "terms": [{ "seq": 1, "event": ev1 }, { "seq": 2, "event": ev2 }] }),
        );

        let old_aid = pool_account_id("pool-old", pool_user);
        let new_aid = pool_account_id("pool-new", pool_user);
        let mut h1 = [0u8; 32];
        h1[0] = 11;
        let mut h2 = [0u8; 32];
        h2[0] = 12;
        let mut ar_old = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h1),
            T1,
            old_aid,
            T1,
            true,
            (day - 1) * DAY_MS + 1_000,
        );
        ar_old.sign(&w.hub.key);
        let mut ar_new = AccountReceipt::new(
            w.hub.key.pubkey(),
            w.cfg.miner_npub,
            Key32(h2),
            T1,
            new_aid,
            T1,
            true,
            day * DAY_MS + 1_000,
        );
        ar_new.sign(&w.hub.key);
        let m_hex = w.cfg.miner_npub.hex();
        let h_hex = w.cfg.hub_npub.hex();
        let w1 = u128::from(share_weight(T1));
        w.hub.set(
            &format!("/receipts/{m_hex}?path=upstream&since=0&limit=1000"),
            receipts_body(&[]),
        );
        w.hub.set(
            &format!("/upstream/days/{m_hex}?from=0&hub={h_hex}"),
            json!({ "settled_through": day, "days": [] }),
        );
        w.hub.set(
            "/snapshots?path=upstream&after=0&limit=1000",
            json!({ "snapshots": [], "next": null }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/receipts?after=0&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "receipts": [
                    { "seq": 1, "hex": hex::encode(ar_old.to_bytes()) },
                    { "seq": 2, "hex": hex::encode(ar_new.to_bytes()) },
                ],
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": [
                    {
                        "day": day - 1, "label": day_label(day - 1), "account_id": old_aid,
                        "pool": "pool-old", "work": w1.to_string(), "receipts": 1,
                        "pool_shares": { "accepted": 1 }, "accepted_pool_work": w1.to_string(),
                        "accepted_pool_shares": 1,
                    },
                    {
                        "day": day, "label": day_label(day), "account_id": new_aid,
                        "pool": "pool-new", "work": w1.to_string(), "receipts": 1,
                        "pool_shares": { "accepted": 1 }, "accepted_pool_work": w1.to_string(),
                        "accepted_pool_shares": 1,
                    },
                ],
                "outages": [],
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "shares": [
                    {
                        "seq": 1, "share_hash": Key32(h1), "account_id": old_aid, "pool": "pool-old",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": (day - 1) * DAY_MS + 1_000, "updated_ms": (day - 1) * DAY_MS + 1_100,
                    },
                    {
                        "seq": 2, "share_hash": Key32(h2), "account_id": new_aid, "pool": "pool-new",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": day * DAY_MS + 1_000, "updated_ms": day * DAY_MS + 1_100,
                    },
                ],
                "next": null,
            }),
        );
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert!(
            r.ok(),
            "L2 primary pool rename should pass: {:?}",
            r.failures
        );
        assert_eq!(r.rules[&11], Status::Pass);

        // 4. L6: Add an extra listed pool share with NO matching verified AccountReceipt -> fails Rule 11!
        let mut h_ghost = [0u8; 32];
        h_ghost[0] = 99;
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "shares": [
                    {
                        "seq": 1, "share_hash": Key32(h1), "account_id": old_aid, "pool": "pool-old",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": (day - 1) * DAY_MS + 1_000, "updated_ms": (day - 1) * DAY_MS + 1_100,
                    },
                    {
                        "seq": 2, "share_hash": Key32(h2), "account_id": new_aid, "pool": "pool-new",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": day * DAY_MS + 1_000, "updated_ms": day * DAY_MS + 1_100,
                    },
                    {
                        "seq": 3, "share_hash": Key32(h_ghost), "account_id": new_aid, "pool": "pool-new",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": day * DAY_MS + 2_000, "updated_ms": day * DAY_MS + 2_100,
                    },
                ],
                "next": null,
            }),
        );
        let r_ghost = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_ghost.failed_rules(), vec![11], "{:?}", r_ghost.failures);
        assert!(
            r_ghost
                .failures
                .iter()
                .any(|f| f.detail.contains("has no matching verified")),
            "{:?}",
            r_ghost.failures
        );

        // 5. L6: Duplicate (day, account_id) entry in summary -> fails Rule 11!
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}/pool_shares?after=0&from={from_ms}&limit=1000&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "shares": [
                    {
                        "seq": 1, "share_hash": Key32(h1), "account_id": old_aid, "pool": "pool-old",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": (day - 1) * DAY_MS + 1_000, "updated_ms": (day - 1) * DAY_MS + 1_100,
                    },
                    {
                        "seq": 2, "share_hash": Key32(h2), "account_id": new_aid, "pool": "pool-new",
                        "target": T1, "verdict": "accepted", "code": null,
                        "created_ms": day * DAY_MS + 1_000, "updated_ms": day * DAY_MS + 1_100,
                    },
                ],
                "next": null,
            }),
        );
        w.hub.set(
            &format!("/upstream/accounts/{m_hex}?from={from_ms}&hub={h_hex}"),
            json!({
                "miner": m_hex,
                "from_ms": from_ms,
                "to_ms": now_ms,
                "accounts": [],
                "days": [
                    {
                        "day": day - 1, "label": day_label(day - 1), "account_id": old_aid,
                        "pool": "pool-old", "work": w1.to_string(), "receipts": 1,
                        "pool_shares": { "accepted": 1 }, "accepted_pool_work": w1.to_string(),
                        "accepted_pool_shares": 1,
                    },
                    {
                        "day": day, "label": day_label(day), "account_id": new_aid,
                        "pool": "pool-new", "work": w1.to_string(), "receipts": 1,
                        "pool_shares": { "accepted": 1 }, "accepted_pool_work": w1.to_string(),
                        "accepted_pool_shares": 1,
                    },
                    {
                        "day": day, "label": day_label(day), "account_id": new_aid,
                        "pool": "pool-new", "work": "0", "receipts": 0,
                        "pool_shares": { "accepted": 0 }, "accepted_pool_work": "0",
                        "accepted_pool_shares": 0,
                    },
                ],
                "outages": [],
            }),
        );
        let r_dup = audit(&w.cfg, &w.hub).unwrap();
        assert_eq!(r_dup.failed_rules(), vec![11], "{:?}", r_dup.failures);
        assert!(
            r_dup
                .failures
                .iter()
                .any(|f| f.detail.contains("duplicate day entry")),
            "{:?}",
            r_dup.failures
        );

        // 6. M6: When miner_key is held and hub returns 401/403 on account endpoints,
        //    Rule 11 fails (hub fault), never N/A!
        struct AuthDenyAccounts<'a>(&'a MockHub);
        impl Sources for AuthDenyAccounts<'_> {
            fn hub_get(
                &self,
                path: &str,
                auth: Option<&SigningKey>,
            ) -> Result<Envelope, SourceError> {
                if path.starts_with("/upstream/accounts/") {
                    return Err(SourceError::Auth(format!("403 forbidden: {path}")));
                }
                self.0.hub_get(path, auth)
            }
            fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
                self.0.fed_hub_shares(hub)
            }
            fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
                self.0.fed_blocks()
            }
            fn chain_tip(&self) -> Result<u32, SourceError> {
                self.0.chain_tip()
            }
            fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
                self.0.chain_payments(script)
            }
            fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError> {
                self.0.publish_evidence(ev)
            }
            fn payments_from_height(&self) -> u32 {
                self.0.payments_from_height()
            }
        }
        w.cfg.miner_key = Some(SigningKey::from_seed("miner-key"));
        let r_auth = audit(&w.cfg, &AuthDenyAccounts(&w.hub)).unwrap();
        assert_eq!(r_auth.failed_rules(), vec![11], "{:?}", r_auth.failures);
    }
}

// ---- rule 12: mode B eHash (amendment 54) ----

/// [`world`], miner 1 bound mode B at a hub that mints: it minted two outputs on
/// today's keyset, both listed and restorable; a block's worth is paid on chain
/// beside them, so rule 5 holds whatever rule 12 decides.
struct EhashWorld {
    w: World,
    miner: SigningKey,
    keyset: hubledger::ehash::Keyset,
    other: hubledger::ehash::Keyset,
    outputs: Vec<Value>,
    issuance: Value,
    /// Listed after it in `GET /ehash/:npub`.
    extra: Vec<Value>,
    issued: Value,
    spent: Value,
    /// The miner's signed mode B binding, as `GET /ehash/:npub` serves it.
    binding: Value,
    /// `/ehash/liabilities`' burned figure, and the eHash account less it.
    burned: u64,
}

/// The miner's NIP-98 event for `POST` to `u` with `body`.
fn blind_auth(miner: &SigningKey, u: &str, body: &str) -> Event {
    Event::new_signed(
        miner,
        hubledger::nostr::kinds::HTTP_AUTH,
        vec![
            vec!["u".into(), u.into()],
            vec!["method".into(), "POST".into()],
            vec![
                "payload".into(),
                hex::encode(hubledger::sha256(body.as_bytes())),
            ],
        ],
        String::new(),
        hubledger::util::now_ms() / 1000,
    )
}

fn ehash_world() -> EhashWorld {
    ehash_world_in(world(), (192, 0))
}

/// [`ehash_world`] in `w`, the issuance's 192 sats taken from the miner's
/// `(federation, upstream)` balances by `parts`.
fn ehash_world_in(mut w: World, parts: (u64, u64)) -> EhashWorld {
    use hubledger::ehash as cashu;
    let miner = SigningKey::from_seed("miner 1");
    assert_eq!(miner.pubkey(), w.cfg.miner_npub);
    w.cfg.miner_key = Some(miner.clone());
    let hub = w.hub.key.pubkey();
    let seed = [7u8; 32];
    let day = cashu::utc_day(hubledger::util::now_ms());
    let keyset = cashu::derive_keyset(&seed, "regtest", day);
    let other = cashu::derive_keyset(&seed, "regtest", day + 1);
    let outs = hb_miner::ehash::new_outputs(&[64, 128]).unwrap();
    let mut outputs = Vec::new();
    let mut pairs = Vec::new();
    for o in &outs {
        let b = cashu::parse_point_hex(&o.b).unwrap();
        let (c, d) = cashu::sign_blinded(&keyset.key(o.amount).unwrap().secret, &b).unwrap();
        outputs.push(json!({
            "amount": o.amount,
            "id": keyset.id,
            "B_": o.b,
            "C_": hex::encode(c.serialize()),
            "dleq": { "e": hex::encode(d.e), "s": hex::encode(d.s) },
        }));
        pairs.push((o.amount, b.serialize()));
    }
    let body = json!({
        "keyset": keyset.id,
        "outputs": outs.iter().map(|o| json!({ "amount": o.amount, "id": keyset.id, "B_": o.b }))
            .collect::<Vec<_>>(),
    })
    .to_string();
    let ev = blind_auth(
        &miner,
        &format!("http://hub.example/ehash/blind?hub={}", hub.hex()),
        &body,
    );
    let active_paths = usize::from(parts.0 > 0) + usize::from(parts.1 > 0);
    let ledger_entry_ids: Vec<i64> = (1..=(2 * active_paths as i64)).collect();
    let issuance = json!({
        "issuance_id": cashu::issuance_id(&miner.pubkey(), &keyset.id, &pairs).hex(),
        "keyset": keyset.id,
        "sats": 192,
        "parts": { "federation": parts.0, "upstream": parts.1 },
        "ledger_entry_ids": ledger_entry_ids,
        "outputs": outputs,
        "auth_event": ev,
        "auth_body": body,
    });
    let mut info = w
        .hub
        .routes
        .lock()
        .unwrap()
        .get("/hub")
        .cloned()
        .unwrap_or_else(|| hub_info(&w.hub.key));
    info["ehash"] = json!({
        "experimental": true, "unit": "sat", "active_keyset": keyset.id,
        "hold_days": 0.0, "redeem_min_sats": 1000, "max_outstanding_sats": 1_000_000,
    });
    w.hub.set("/hub", info);
    let issued = json!({ "items": outputs.iter().enumerate()
        .map(|(i, o)| json!({ "seq": i + 1, "amount": o["amount"], "B_": o["B_"], "C_": o["C_"] }))
        .collect::<Vec<_>>() });
    let binding = serde_json::to_value(Event::new_signed(
        &miner,
        kinds::PAYOUT_BINDING,
        vec![
            tag("d", "any"),
            tag("script", hex::encode(script(1))),
            tag("mode", "B"),
        ],
        String::new(),
        1,
    ))
    .unwrap();
    let mut e = EhashWorld {
        w,
        miner,
        keyset,
        other,
        outputs,
        issuance,
        extra: Vec::new(),
        issued,
        spent: json!({ "items": [] }),
        binding,
        burned: 0,
    };
    e.serve();
    e
}

impl EhashWorld {
    /// Serve the issuance, the keyset, the lists and the liabilities as they stand.
    fn serve(&mut self) {
        let hub = &self.w.hub;
        let id = self.keyset.id.clone();
        let mut all = vec![self.issuance.clone()];
        all.extend(self.extra.iter().cloned());
        hub.set(
            &format!(
                "/ehash/{}?hub={}&after=0&limit=500",
                self.miner.pubkey().hex(),
                hub.key.pubkey().hex()
            ),
            json!({ "mode": "B", "binding": self.binding, "issuances": all, "truncated": false }),
        );
        let keys: serde_json::Map<String, Value> = self
            .keyset
            .public_keys()
            .iter()
            .map(|(a, p)| (a.to_string(), json!(hex::encode(p.serialize()))))
            .collect();
        hub.set(
            &format!("/ehash/v1/keys/{id}"),
            json!({ "keysets": [{ "id": id, "unit": "sat", "keys": keys }] }),
        );
        hub.set(
            "POST /ehash/v1/restore",
            json!({
                "outputs": self.outputs.iter().map(|o| json!({ "amount": o["amount"], "id": id, "B_": o["B_"] })).collect::<Vec<_>>(),
                "signatures": self.outputs.iter().map(|o| json!({ "amount": o["amount"], "id": id, "C_": o["C_"], "dleq": o["dleq"] })).collect::<Vec<_>>(),
            }),
        );
        let issued: u64 = self.issued["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["amount"].as_u64().unwrap())
            .sum();
        hub.set(
            &format!("/ehash/keysets/{id}/issued?after=0&limit=500"),
            self.issued.clone(),
        );
        hub.set(
            &format!("/ehash/keysets/{id}/spent?after=0&limit=500"),
            self.spent.clone(),
        );
        let burned = self.burned;
        hub.set(
            "/ehash/liabilities",
            json!({
                "keysets": [{
                    "id": id, "issued_sats": 192, "burned_sats": burned,
                    "keys_hash": hex::encode(hubledger::ehash::keys_hash(&self.keyset.public_keys())),
                    "max_issued_seq": 1_000, "max_spent_seq": 1_000,
                }],
                "total_issued_sats": 192, "total_burned_sats": burned,
                "outstanding_sats": 192u64.saturating_sub(burned),
                "ehash_account_balance_sats": issued as i64 - burned as i64,
            }),
        );
    }

    fn audit(&self) -> Report {
        audit(&self.w.cfg, &self.w.hub).unwrap()
    }
}

fn rule_12(r: &Report, part: &str) -> bool {
    r.failures
        .iter()
        .any(|f| f.rule == 12 && f.detail.starts_with(part))
}

#[test]
fn an_honest_mint_passes_rule_12() {
    let e = ehash_world();
    let r = e.audit();
    assert!(r.ok(), "{:?}", r.failures);
    assert_eq!(r.rules[&12], Status::Pass);
    assert_eq!(r.rules[&5], Status::Pass);
    let kept = r.memory.ehash.as_ref().expect("the mint is kept");
    assert_eq!(kept.keysets[&e.keyset.id].issued_sats, 192);
}

#[test]
fn an_issuance_the_miner_did_not_ask_for_fails_rule_12a() {
    let mut e = ehash_world();
    // The hub lists 192 sats of outputs and debited 1,192.
    e.issuance["parts"]["federation"] = json!(1_192);
    e.issuance["sats"] = json!(1_192);
    e.serve();
    let r = e.audit();
    assert!(rule_12(&r, "12(a)"), "{:?}", r.failures);
    // An auth body other than the one the event signs.
    let mut e = ehash_world();
    e.issuance["auth_body"] = json!("{}");
    e.serve();
    assert!(rule_12(&e.audit(), "12(a)"));
}

#[test]
fn a_signature_under_unpublished_keys_fails_rule_12b() {
    use hubledger::ehash as cashu;
    let mut e = ehash_world();
    let b = cashu::parse_point_hex(e.outputs[0]["B_"].as_str().unwrap()).unwrap();
    let (c, d) = cashu::sign_blinded(&e.other.key(64).unwrap().secret, &b).unwrap();
    for v in [&mut e.outputs[0], &mut e.issuance["outputs"][0]] {
        v["C_"] = json!(hex::encode(c.serialize()));
        v["dleq"] = json!({ "e": hex::encode(d.e), "s": hex::encode(d.s) });
    }
    e.serve();
    let r = e.audit();
    assert!(rule_12(&r, "12(b)"), "{:?}", r.failures);
}

#[test]
fn an_unlisted_output_fails_rule_12c() {
    let mut e = ehash_world();
    e.issued["items"].as_array_mut().unwrap().pop();
    e.serve();
    let r = e.audit();
    assert!(rule_12(&r, "12(c)"), "{:?}", r.failures);
    // Counters that ran backwards since the last run fail too.
    let e = ehash_world();
    let first = e.audit();
    let mut kept = first.memory.ehash.clone().unwrap();
    kept.keysets.get_mut(&e.keyset.id).unwrap().issued_sats = 10_000;
    let mut mem = first.memory.clone();
    mem.ehash = Some(kept);
    let r = audit_with(&e.w.cfg, &e.w.hub, &mem).unwrap();
    assert!(rule_12(&r, "12(c)"), "{:?}", r.failures);
}

#[test]
fn an_unpaid_redemption_fails_rule_12d() {
    use hubledger::ehash as cashu;
    let e = ehash_world();
    let hub = &e.w.hub;
    let script = script(9);
    let ys = vec![[2u8; 33], [3u8; 33]];
    let rid = cashu::redeem_id(&ys, &script).hex();
    let sats = 5 * BLOCK_SATS;
    let receipt = Envelope::sign(
        &hub.key,
        json!({ "redeem_id": rid, "script": hex::encode(&script), "sats": sats, "queued_ms": 1_000u64 }),
        hub.signed_at_ms,
    );
    let mut wallet = hb_miner::ehash::Wallet {
        hub_npub: Some(hub.key.pubkey()),
        ..Default::default()
    };
    wallet.redemptions.push(hb_miner::ehash::Redemption {
        redeem_id: rid,
        sats,
        address: "bcrt1q".into(),
        script: hex::encode(&script),
        queued_ms: 1_000,
        ys: ys.iter().map(hex::encode).collect(),
        envelope: receipt,
        txid: None,
        created_ms: None,
    });
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-ehash-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("wallet.json");
    wallet.save(&file).unwrap();
    let mut cfg = e.w.cfg.clone();
    cfg.ehash_wallet_file = Some(file);
    // No output pays it.
    let r = audit(&cfg, hub).unwrap();
    assert!(rule_12(&r, "12(d)"), "{:?}", r.failures);
    // Paid in full, it passes, and rule 5 does not count that output for the miner.
    let mut e2 = ehash_world();
    e2.w.hub.payments.push(Payment {
        txid: Key32([8; 32]),
        vout: 1,
        sats,
        height: 130,
    });
    let r = audit(&cfg, &e2.w.hub).unwrap();
    assert!(!rule_12(&r, "12(d)"), "{:?}", r.failures);
    assert_eq!(r.rules[&5], Status::Pass, "{:?}", r.failures);
}

/// Rule 12's findings past (a) to (d), and rule 5's figure, for the honest world.
fn honest_received() -> u64 {
    let r = ehash_world().audit();
    assert!(r.ok(), "{:?}", r.failures);
    r.received_sats
}

#[test]
fn an_issuance_listed_twice_fails_rule_12a_and_counts_once() {
    let honest = honest_received();
    // The same issuance again: the same id, event and outputs.
    let mut e = ehash_world();
    e.extra.push(e.issuance.clone());
    e.serve();
    let r = e.audit();
    assert!(rule_12(&r, "12(a)"), "{:?}", r.failures);
    assert_eq!(r.received_sats, honest, "counted once");
    // Another issuance repeating one of the first's outputs under its own id.
    let mut e = ehash_world();
    let mut again = e.issuance.clone();
    again["issuance_id"] = json!("ab".repeat(32));
    again["auth_event"]["id"] = json!("cd".repeat(32));
    e.extra.push(again);
    e.serve();
    let r = e.audit();
    assert!(rule_12(&r, "12(a)"), "{:?}", r.failures);
    assert!(r.received_sats <= honest, "{} > {honest}", r.received_sats);
}

#[test]
fn a_body_asking_for_nothing_or_off_its_keyset_fails_rule_12a() {
    for body in [
        json!({ "keyset": "00", "outputs": [] }).to_string(),
        "{\"keyset\":\"00\"}".to_string(),
    ] {
        let mut e = ehash_world();
        let hub = e.w.hub.key.pubkey();
        e.issuance["auth_body"] = json!(body);
        e.issuance["auth_event"] = serde_json::to_value(blind_auth(
            &e.miner,
            &format!("http://hub.example/ehash/blind?hub={}", hub.hex()),
            &body,
        ))
        .unwrap();
        e.serve();
        let r = e.audit();
        assert!(rule_12(&r, "12(a)"), "{:?}", r.failures);
    }
}

/// The hub signs the 64-sat output the miner asked for with its 1-sat key, and lists,
/// restores and counts it as 1 sat: the miner's wallet holds 1 sat, and rule 5 must
/// not credit the 64.
#[test]
fn a_denomination_signed_short_fails_rule_12_and_is_not_credited() {
    use hubledger::ehash as cashu;
    let honest = honest_received();
    let mut e = ehash_world();
    let id = e.keyset.id.clone();
    let b = cashu::parse_point_hex(e.outputs[0]["B_"].as_str().unwrap()).unwrap();
    let (c, d) = cashu::sign_blinded(&e.keyset.key(1).unwrap().secret, &b).unwrap();
    let c = hex::encode(c.serialize());
    let dleq = json!({ "e": hex::encode(d.e), "s": hex::encode(d.s) });
    for v in [&mut e.outputs[0], &mut e.issuance["outputs"][0]] {
        v["C_"] = json!(c);
        v["dleq"] = dleq.clone();
    }
    e.issued["items"][0]["amount"] = json!(1);
    e.issued["items"][0]["C_"] = json!(c);
    e.serve();
    // Restored as 1 sat, the DLEQ proof holding against the 1-sat key.
    let mut outs: Vec<Value> = Vec::new();
    let mut sigs: Vec<Value> = Vec::new();
    for (i, o) in e.outputs.iter().enumerate() {
        let amount = if i == 0 {
            json!(1)
        } else {
            o["amount"].clone()
        };
        outs.push(json!({ "amount": amount, "id": id, "B_": o["B_"] }));
        sigs.push(json!({ "amount": amount, "id": id, "C_": o["C_"], "dleq": o["dleq"] }));
    }
    e.w.hub.set(
        "POST /ehash/v1/restore",
        json!({ "outputs": outs, "signatures": sigs }),
    );
    let r = e.audit();
    assert!(rule_12(&r, "12(b)"), "{:?}", r.failures);
    assert!(rule_12(&r, "12(c)"), "{:?}", r.failures);
    assert_eq!(
        r.received_sats,
        honest - 192,
        "the issuance is not credited"
    );
}

/// The miner's NIP-98 event for another hub, or for another path, copied onto this
/// hub's lists: neither is this hub's issuance.
#[test]
fn an_issuance_authorized_for_another_hub_fails_rule_12a() {
    let honest = honest_received();
    let other = SigningKey::from_seed("another hub").pubkey();
    let e0 = ehash_world();
    let this = e0.w.hub.key.pubkey();
    for u in [
        format!("http://hub.example/ehash/blind?hub={}", other.hex()),
        format!(
            "http://hub.example/ehash/blind?hub={}&hub={}",
            this.hex(),
            other.hex()
        ),
        format!("http://hub.example/other/ehash/blind?hub={}", this.hex()),
        "http://hub.example/ehash/blind".to_string(),
    ] {
        let mut e = ehash_world();
        let body = e.issuance["auth_body"].as_str().unwrap().to_string();
        e.issuance["auth_event"] = serde_json::to_value(blind_auth(&e.miner, &u, &body)).unwrap();
        e.serve();
        let r = e.audit();
        assert!(rule_12(&r, "12(a)"), "{u}: {:?}", r.failures);
        assert_eq!(r.received_sats, honest - 192, "{u}: not credited");
    }
}

#[test]
fn a_spent_list_repeating_a_y_or_burning_past_issued_fails_rule_12c() {
    use hubledger::ehash as cashu;
    let y = hex::encode(cashu::secret_y("a").unwrap());
    let mut e = ehash_world();
    e.burned = 128;
    e.spent = json!({ "items": [
        { "seq": 1, "amount": 64, "Y": y },
        { "seq": 2, "amount": 64, "Y": y },
    ] });
    e.serve();
    let r = e.audit();
    assert!(
        r.failures
            .iter()
            .any(|f| f.rule == 12 && f.detail.contains("listed twice")),
        "{:?}",
        r.failures
    );
    // Seqs that do not advance, and a key that is not a point.
    for items in [
        json!([{ "seq": 2, "amount": 64, "Y": y }, { "seq": 2, "amount": 64, "Y": hex::encode(cashu::secret_y("b").unwrap()) }]),
        json!([{ "seq": 1, "amount": 128, "Y": format!("02{}", "00".repeat(32)) }]),
    ] {
        let mut e = ehash_world();
        e.burned = 128;
        e.spent = json!({ "items": items });
        e.serve();
        assert!(rule_12(&e.audit(), "12(c)"));
    }
    // More burned than issued.
    let mut e = ehash_world();
    e.burned = 500;
    e.serve();
    let r = e.audit();
    assert!(
        r.failures
            .iter()
            .any(|f| f.rule == 12 && f.detail.contains("burned 500 sats of the 192")),
        "{:?}",
        r.failures
    );
}

/// What \`GET /ehash/:npub\` says of the miner's mode is the miner's own binding's.
#[test]
fn mode_b_needs_the_miners_signed_binding() {
    let mut e = ehash_world();
    e.binding = Value::Null;
    e.issuance["auth_body"] = json!("{}");
    e.serve();
    let r = e.audit();
    assert!(
        r.notes.iter().any(|n| n.contains("serves no binding")),
        "{:?}",
        r.notes
    );
    // Rule 12(c) runs without the miner's key.
    let mut e = ehash_world();
    e.issued["items"].as_array_mut().unwrap().pop();
    e.serve();
    e.w.cfg.miner_key = None;
    let r = e.audit();
    assert!(rule_12(&r, "12(c)"), "{:?}", r.failures);
}

/// A redemption receipt, as the hub signs it, in a wallet of this hub's.
fn redemption_of(
    hub: &MockHub,
    script: &[u8],
    ys: &[[u8; 33]],
    sats: u64,
    queued_ms: u64,
) -> hb_miner::ehash::Redemption {
    use hubledger::ehash as cashu;
    let rid = cashu::redeem_id(ys, script).hex();
    let receipt = Envelope::sign(
        &hub.key,
        json!({ "redeem_id": rid, "script": hex::encode(script), "sats": sats, "queued_ms": queued_ms }),
        hub.signed_at_ms,
    );
    hb_miner::ehash::Redemption {
        redeem_id: rid,
        sats,
        address: "bcrt1q".into(),
        script: hex::encode(script),
        queued_ms,
        ys: ys.iter().map(hex::encode).collect(),
        envelope: receipt,
        txid: None,
        created_ms: None,
    }
}

fn wallet_file(
    hub: &MockHub,
    rs: Vec<hb_miner::ehash::Redemption>,
    name: &str,
) -> std::path::PathBuf {
    let mut wallet = hb_miner::ehash::Wallet {
        hub_npub: Some(hub.key.pubkey()),
        ..Default::default()
    };
    wallet.redemptions = rs;
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-ehash-{name}-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("wallet.json");
    wallet.save(&file).unwrap();
    file
}

/// Bitcoin Core merges a round's outputs to one address: two redemptions to one
/// script are paid by one output of their sum, which pays each once; one output of
/// one redemption's sats pays only one of them.
#[test]
fn redemptions_merged_into_one_output_are_paid_once_each() {
    let e = ehash_world();
    let s = script(9);
    let sats = 2 * BLOCK_SATS;
    let rs = vec![
        redemption_of(&e.w.hub, &s, &[[2u8; 33]], sats, 1_000),
        redemption_of(&e.w.hub, &s, &[[3u8; 33]], sats, 1_000),
    ];
    let mut cfg = e.w.cfg.clone();
    cfg.ehash_wallet_file = Some(wallet_file(&e.w.hub, rs, "merged"));
    let honest = honest_received();
    let mut e2 = ehash_world();
    e2.w.hub.payments.push(Payment {
        txid: Key32([8; 32]),
        vout: 1,
        sats: 2 * sats,
        height: 130,
    });
    let r = audit(&cfg, &e2.w.hub).unwrap();
    assert!(!rule_12(&r, "12(d)"), "{:?}", r.failures);
    assert_eq!(r.received_sats, honest, "neither counts for the miner");
    // One output of one redemption's sats: the other is unpaid.
    let mut e3 = ehash_world();
    e3.w.hub.payments.push(Payment {
        txid: Key32([8; 32]),
        vout: 1,
        sats,
        height: 130,
    });
    let r = audit(&cfg, &e3.w.hub).unwrap();
    assert_eq!(
        r.failures
            .iter()
            .filter(|f| f.rule == 12 && f.detail.starts_with("12(d)"))
            .count(),
        1,
        "{:?}",
        r.failures
    );
    // A redemption and more beside it in one output: the rest counts for rule 5.
    let rs = vec![redemption_of(&e.w.hub, &s, &[[2u8; 33]], sats, 1_000)];
    cfg.ehash_wallet_file = Some(wallet_file(&e.w.hub, rs, "rest"));
    let mut e4 = ehash_world();
    e4.w.hub.payments.push(Payment {
        txid: Key32([8; 32]),
        vout: 1,
        sats: sats + 5_000,
        height: 130,
    });
    let r = audit(&cfg, &e4.w.hub).unwrap();
    assert!(!rule_12(&r, "12(d)"), "{:?}", r.failures);
    assert_eq!(r.received_sats, honest + 5_000);
}

#[test]
fn a_receipt_dated_ahead_or_before_the_request_fails_rule_12d() {
    let e = ehash_world();
    let s = script(9);
    let now = hubledger::util::now_ms();
    let ahead = redemption_of(&e.w.hub, &s, &[[2u8; 33]], BLOCK_SATS, now + 30 * DAY_MS);
    let mut before = redemption_of(&e.w.hub, &s, &[[3u8; 33]], BLOCK_SATS, 1_000);
    before.created_ms = Some(now);
    let mut cfg = e.w.cfg.clone();
    cfg.ehash_wallet_file = Some(wallet_file(&e.w.hub, vec![ahead, before], "dated"));
    let r = audit(&cfg, &e.w.hub).unwrap();
    for why in ["in the future", "before the miner"] {
        assert!(
            r.failures
                .iter()
                .any(|f| f.rule == 12 && f.detail.contains(why)),
            "{why}: {:?}",
            r.failures
        );
    }
}

/// A split miner's upstream balance minted as eHash is paid: the federation audit,
/// which counts both paths' dues, counts both paths' eHash.
#[test]
fn a_federation_audit_counts_upstream_ehash() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    federation_audit_of(&mut w);
    let before = audit(&w.cfg, &w.hub).unwrap().received_sats;
    let e = ehash_world_in(w, (0, 192));
    let r = e.audit();
    assert!(!rule_12(&r, "12("), "{:?}", r.failures);
    assert_eq!(r.received_sats, before + 192, "{:?}", r.notes);
}

/// A redemption too old for the source to read back to leaves a note; a newer one to the
/// same script, unpaid, still fails 12(d).
#[test]
fn an_old_redemption_does_not_hide_a_newer_unpaid_one_to_its_script() {
    let mut e = ehash_world();
    let now_s = hubledger::util::now_ms() / 1000;
    let times: Vec<(u32, u32, u64, u64)> = (0..5_000u64)
        .map(|h| ((now_s - (4_999 - h) * 600) as u32, T1, 312_500_000, 0))
        .collect();
    e.w.hub.chain = MemChain::from_times(&times);
    e.w.hub.scan_limit = Some(crate::node::MAX_SCRIPT_SCAN_BLOCKS);
    let at = |h: usize| u64::from(times[h].0) * 1000;
    let s = script(9);
    let old = redemption_of(&e.w.hub, &s, &[[2u8; 33]], BLOCK_SATS, at(100));
    let new = redemption_of(&e.w.hub, &s, &[[3u8; 33]], BLOCK_SATS, at(4_500));
    let (old_id, new_id) = (
        old.redeem_id[..16].to_string(),
        new.redeem_id[..16].to_string(),
    );
    let mut cfg = e.w.cfg.clone();
    cfg.ehash_wallet_file = Some(wallet_file(&e.w.hub, vec![old, new], "old-and-new"));
    let r = audit(&cfg, &e.w.hub).unwrap();
    let d: Vec<_> = r
        .failures
        .iter()
        .filter(|f| f.rule == 12 && f.detail.starts_with("12(d)"))
        .collect();
    assert_eq!(d.len(), 1, "{:?}", r.failures);
    assert!(d[0].detail.contains(&new_id), "{:?}", d[0]);
    assert!(r.notes.iter().any(|n| n.contains(&old_id)), "{:?}", r.notes);
    // Paid, the newer one passes; the older one is still only a note.
    e.w.hub.payments.push(Payment {
        txid: Key32([8; 32]),
        vout: 1,
        sats: BLOCK_SATS,
        height: 4_700,
    });
    let r = audit(&cfg, &e.w.hub).unwrap();
    assert!(!rule_12(&r, "12(d)"), "{:?}", r.failures);
}

/// A receipt the miner's wallet refused stays evidence after the hub stops minting.
#[test]
fn a_refused_receipt_fails_rule_12d_after_the_mint_is_gone() {
    let e = ehash_world();
    let hub = &e.w.hub;
    let s = script(9);
    let ys = [[2u8; 33]];
    let rid = hubledger::ehash::redeem_id(&ys, &s).hex();
    let now = hubledger::util::now_ms();
    // The hub promised 1,000 sats of 5,000.
    let answer = Envelope::sign(
        &hub.key,
        json!({ "redeem_id": rid, "script": hex::encode(&s), "sats": 1_000, "queued_ms": now }),
        hub.signed_at_ms,
    );
    let mut wallet = hb_miner::ehash::Wallet {
        hub_npub: Some(hub.key.pubkey()),
        ..Default::default()
    };
    wallet.pending_redeems.push(hb_miner::ehash::PendingRedeem {
        id: rid,
        address: "bcrt1q".into(),
        script: hex::encode(&s),
        sats: 5_000,
        inputs: Vec::new(),
        body: String::new(),
        created_ms: now,
        error: Some("the hub's receipt is for 1000 sats".into()),
        answer: Some(serde_json::to_value(&answer).unwrap()),
    });
    let dir = std::env::temp_dir().join(format!(
        "hb-auditor-ehash-refused-{}-{now}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("wallet.json");
    wallet.save(&file).unwrap();
    let mut cfg = e.w.cfg.clone();
    cfg.ehash_wallet_file = Some(file);
    assert!(rule_12(&audit(&cfg, hub).unwrap(), "12(d)"));
    // The hub turns its mint off.
    let mut info = hub.body("/hub");
    info["ehash"] = Value::Null;
    hub.set("/hub", info);
    let r = audit(&cfg, hub).unwrap();
    assert!(rule_12(&r, "12(d)"), "{:?}", r.failures);
}

#[test]
fn counter_checks_wait_for_the_last_feed_and_use_inclusive_bounds() {
    let mut w = world();
    w.hub.signed_at_ms = 121_038;
    w.cfg.clock = Clock::starting_at(w.hub.signed_at_ms);
    let (n, mode) = crate::parse_counter("20@1000..61038").unwrap();
    w.cfg.accepted_mode = mode;
    w.cfg.accepted_shares = Some(n);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(r.notes.iter().any(|s| s.contains("receipt watermark")));
    w.hub.signed_at_ms += 1;
    w.cfg.clock = Clock::starting_at(w.hub.signed_at_ms);
    assert!(!audit(&w.cfg, &w.hub).unwrap().failed_rules().contains(&2));
    w.cfg.accepted_shares = Some(15);
    assert!(audit(&w.cfg, &w.hub).unwrap().failed_rules().contains(&2));
    w.cfg.accepted_mode = crate::parse_counter("21@61038").unwrap().1;
    w.cfg.accepted_shares = Some(21);
    assert!(audit(&w.cfg, &w.hub).unwrap().failed_rules().contains(&2));
    assert!(crate::parse_counter("0@5..4").is_err());
    assert!(crate::parse_counter("1@18446744073709551615").is_err());
}

#[test]
fn bare_counter_uses_the_miners_own_retention_history() {
    let mut w = world();
    let mut info = w.hub.body("/hub");
    info["receipts_pruned"] = json!(true);
    info["receipts_retention_days"] = json!(1);
    w.hub.set("/hub", info);
    w.cfg.accepted_mode = crate::AcceptedMode::Live;
    w.cfg.accepted_shares = Some(w.receipts.len() as u64 + 1);
    w.hub.signed_at_ms = 121_039;
    w.cfg.clock = Clock::starting_at(w.hub.signed_at_ms);
    assert!(audit(&w.cfg, &w.hub).unwrap().failed_rules().contains(&2));
    w.hub.signed_at_ms += 86_400_000;
    w.cfg.clock = Clock::starting_at(w.hub.signed_at_ms);
    assert_eq!(audit(&w.cfg, &w.hub).unwrap().rules[&2], Status::NotJudged);
}

/// A-H1: A hub publishing hub_fee_bps or donation_bps > 10_000 in /upstream/terms
/// cannot clamp obligations to zero and pass Rule 8.
#[test]
fn a_hub_with_unbounded_fee_or_donation_bps_in_terms_fails_rule_8() {
    for (fee, don, needle) in [
        (65_535u16, DONATION_BPS, "hub_fee_bps 65535 above 10000"),
        (10_001u16, DONATION_BPS, "hub_fee_bps 10001 above 10000"),
        (FEE_BPS, 10_001u16, "donation_bps 10001 above 10000"),
    ] {
        let (w, ver) = upstream_world(DONATION_BPS);
        let mut bad_terms = ver.terms.clone();
        bad_terms.hub_fee_bps = fee;
        bad_terms.donation_bps = don;
        let ev = bad_terms.to_event(&w.hub.key, ver.event.created_at, "regtest");
        w.hub
            .set("/upstream/terms", json!({ "terms": [{ "event": ev }] }));
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert!(
            failed(&r, 8, needle),
            "expected {needle}, got {:?}",
            r.failures
        );
    }
}

/// A-H2 / A-B1: Solo-upstream hubs without `[upstream]` return 404 on `/upstream/terms`
/// and pass, while FPPS hubs (signalled by `/hub` upstream fields, `/upstream/pools`,
/// `known_terms`, or relay kind-1383 events) fail Rules 8 and 9 if `/upstream/terms` is
/// 404 or empty while verified upstream receipts exist.
#[test]
fn missing_upstream_terms_404_with_receipts_fails_rules_8_and_9() {
    // 1. Solo-upstream hub (no [upstream], no FPPS indicators; `/hub` carries solo
    // `upstream: { pool: null, jobs: "solo" }`) with 404 /upstream/terms passes.
    let (w, ver) = upstream_world(DONATION_BPS);
    w.hub.routes.lock().unwrap().remove("/upstream/terms");
    let mut solo_info = w.hub.body("/hub");
    solo_info["upstream"] = json!({ "pool": Value::Null, "jobs": "solo" });
    solo_info["upstream_pool"] = Value::Null;
    w.hub.set("/hub", solo_info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        r.ok(),
        "solo-upstream 404 /upstream/terms must pass: {:?}",
        r.failures
    );
    assert_eq!(r.rules[&8], Status::NotApplicable);
    assert_eq!(r.rules[&9], Status::NotApplicable);

    // 2. Hub advertising an FPPS pool in /hub (`upstream_pool` non-null) fails Rules 8 and 9.
    let mut info = w.hub.body("/hub");
    info["upstream_pool"] = json!("pool:3333");
    w.hub.set("/hub", info);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        !r.ok(),
        "404 /upstream/terms with FPPS pool and receipts must fail"
    );
    assert!(
        failed(&r, 8, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
    assert!(
        failed(&r, 9, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );

    // 3. Empty 200 /upstream/terms (`terms: []`) with FPPS pool fails Rules 8 and 9 too.
    w.hub.set("/upstream/terms", json!({ "terms": [] }));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 8, "but no terms"), "{:?}", r.failures);
    assert!(failed(&r, 9, "without published terms"), "{:?}", r.failures);

    // 4. Hub hiding `/hub` upstream fields fails when `known_terms`, relay kind-1383, or
    // `/upstream/pools` indicates FPPS.
    w.hub.routes.lock().unwrap().remove("/upstream/terms");
    w.hub.set("/hub", hub_info(&w.hub.key));
    let mut cfg_known = w.cfg.clone();
    cfg_known.known_terms = vec![ver.event.clone()];
    let r = audit(&cfg_known, &w.hub).unwrap();
    assert!(
        failed(&r, 8, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
    assert!(
        failed(&r, 9, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );

    w.hub.relay_terms.lock().unwrap().push(ver.event.clone());
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 8, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
    assert!(
        failed(&r, 9, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
    w.hub.relay_terms.lock().unwrap().clear();

    w.hub
        .set("/upstream/pools", json!({ "pools": [{ "name": "pool" }] }));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 8, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
    assert!(
        failed(&r, 9, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );

    // 5. Federation audit with upstream receipts, FPPS indicator, and 404 /upstream/terms fails Rule 8.
    let mut fed_w = world();
    let m1 = fed_w.cfg.miner_npub;
    fed_w
        .hub
        .set(&upstream_receipts(&m1), receipts_body(&w.receipts));
    let mut info = fed_w.hub.body("/hub");
    info["paths"] = json!(["federation", "upstream"]);
    info["upstream_pool"] = json!("pool:3333");
    fed_w.hub.set("/hub", info);
    fed_w.hub.signed_at_ms = w.hub.signed_at_ms;
    fed_w.cfg.clock = w.cfg.clock.clone();
    let r = audit(&fed_w.cfg, &fed_w.hub).unwrap();
    assert!(
        failed(&r, 8, "without published /upstream/terms"),
        "{:?}",
        r.failures
    );
}

/// A-H3: served_receipt must reject invalid/zero/negative/overflowing local_target
/// and shares whose share_hash does not meet local_target.
#[test]
fn receipt_with_invalid_target_or_unmet_pow_fails_rule_2() {
    // Unmet PoW: share_hash has high MSB that does not satisfy T1 = 0x1d00ffff.
    let w = world();
    let mut rs = w.receipts.clone();
    rs[0].share_hash = Key32([0xff; 32]);
    rs[0].sign(&w.hub.key);
    w.hub.set(
        &format!(
            "/receipts/{}?path=federation&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 2, "does not meet local_target"),
        "{:?}",
        r.failures
    );

    // Invalid compact targets: zero, negative sign bit, overflow past 256 bits.
    for bad_bits in [0x0000_0000u32, 0x0480_0001, 0x2301_0000] {
        let w = world();
        let mut rs = w.receipts.clone();
        rs[0].local_target = bad_bits;
        rs[0].sign(&w.hub.key);
        w.hub.set(
            &format!(
                "/receipts/{}?path=federation&since=0&limit=1000",
                w.cfg.miner_npub.hex()
            ),
            receipts_body(&rs),
        );
        let r = audit(&w.cfg, &w.hub).unwrap();
        assert!(
            failed(&r, 2, "invalid local_target"),
            "bits={bad_bits:08x}: {:?}",
            r.failures
        );
    }
}

/// A-H5: A retired hub key may still verify pre-rotation historical AccountReceipts,
/// but must be refused for AccountReceipts dated after the rotation or appended after
/// a receipt signed by the newer key.
#[test]
fn retired_key_cannot_sign_account_receipt_after_rotation() {
    let old = SigningKey::from_seed("acct-rot-old");
    let new = SigningKey::from_seed("acct-rot-new");
    let rot_s = 1_762_600_000u64;
    let rot = keyrot::rotation_event(&old, &new.pubkey(), [5, 5], "regtest", rot_s);
    let conf = keyrot::confirmation_event(&new, &rot, rot_s);
    let mut w = world();
    w.hub.key = new.clone();
    w.hub.signed_at_ms = (rot_s + 3_600) * 1000;
    w.cfg.clock = Clock::starting_at(w.hub.signed_at_ms);
    w.cfg.hub_npub = old.pubkey();
    w.hub.set(
        "/key/rotations",
        json!({ "rotations": [{ "rotation": rot, "confirmation": conf }] }),
    );
    let mut info = hub_info(&new);
    info["paths"] = json!(["federation", "upstream"]);
    w.hub.set("/hub", info);

    let m = w.cfg.miner_npub;
    let aid = hubledger::account::pool_account_id("pool.example", "alice");
    let mk_ar = |signer: &SigningKey, tag: u32, unix_ms: u64| {
        let mut ar = hubledger::account::AccountReceipt::new(
            signer.pubkey(),
            m,
            share_hash_of(tag),
            T1,
            aid,
            T1,
            true,
            unix_ms,
        );
        ar.sign(signer);
        ar
    };

    let acct_route = format!(
        "/upstream/accounts/{}/receipts?after=0&limit=1000&hub={}",
        m.hex(),
        new.pubkey().hex()
    );

    // 1. Pre-rotation old-key receipt + post-rotation new-key receipt: both accepted by Rule 2.
    let pre = mk_ar(&old, 500, (rot_s - 60) * 1000);
    let post = mk_ar(&new, 501, (rot_s + 60) * 1000);
    w.hub.set(
        &acct_route,
        json!({
            "receipts": [
                { "seq": 1, "hex": hex::encode(pre.to_bytes()) },
                { "seq": 2, "hex": hex::encode(post.to_bytes()) },
            ],
            "next": null,
        }),
    );
    // Keep only AccountReceipt check isolated from fed receipts (whose key was old).
    w.hub.set(
        &format!("/receipts/{}?path=federation&since=0&limit=1000", m.hex()),
        receipts_body(&[]),
    );
    w.hub.shares.clear();
    w.hub.blocks.clear();
    w.cfg.expected_script = None;
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(!r.failed_rules().contains(&2), "{:?}", r.failures);

    // 2. Old key signs a receipt dated AFTER rotation: refused by Rule 2.
    let forged_after = mk_ar(&old, 502, (rot_s + 60) * 1000);
    w.hub.set(
        &acct_route,
        json!({
            "receipts": [
                { "seq": 1, "hex": hex::encode(forged_after.to_bytes()) },
            ],
            "next": null,
        }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 2, "retired hub key"),
        "expected retired-key refusal after rotation, got {:?}",
        r.failures
    );

    // 3. Old key signs a backdated receipt appended AFTER a new-key receipt: refused by Rule 2.
    let backdated = mk_ar(&old, 503, (rot_s - 10) * 1000);
    w.hub.set(
        &acct_route,
        json!({
            "receipts": [
                { "seq": 1, "hex": hex::encode(post.to_bytes()) },
                { "seq": 2, "hex": hex::encode(backdated.to_bytes()) },
            ],
            "next": null,
        }),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 2, "newer hub key was already active"),
        "expected out-of-order retired-key refusal, got {:?}",
        r.failures
    );
}

/// A-H6: Mode B eHash Rule 12(a) verifies ledger_entry_ids, rejects attribution to
/// unserved paths, and pins issuance parts across runs so a hub cannot shift sats
/// between federation and upstream audits.
#[test]
fn ehash_rejects_bad_ledger_entry_ids_invalid_path_parts_and_part_flipping() {
    // 1. Missing ledger_entry_ids fails Rule 12(a).
    let mut e = ehash_world();
    e.issuance
        .as_object_mut()
        .unwrap()
        .remove("ledger_entry_ids");
    e.serve();
    assert!(rule_12(&e.audit(), "12(a)"));

    // 2. Wrong count of ledger_entry_ids fails Rule 12(a).
    let mut e = ehash_world();
    e.issuance["ledger_entry_ids"] = json!([1]);
    e.serve();
    assert!(rule_12(&e.audit(), "12(a)"));

    // 3. Duplicate ledger_entry_id fails Rule 12(a).
    let mut e = ehash_world();
    e.issuance["ledger_entry_ids"] = json!([7, 7]);
    e.serve();
    assert!(rule_12(&e.audit(), "12(a)"));

    // 4. Attributing sats to upstream on a federation-only hub fails Rule 12(a).
    let mut e = ehash_world();
    e.issuance["parts"] = json!({ "federation": 0, "upstream": 192 });
    e.serve();
    assert!(rule_12(&e.audit(), "12(a)"));

    // 5. Flipping parts between runs fails Rule 12(a) even with valid ledger_entry_ids.
    let mut e = ehash_world();
    e.serve();
    let first = e.audit();
    assert!(first.ok(), "{:?}", first.failures);
    // Second run: hub flips the same issuance from federation=192 to (100, 92).
    e.issuance["parts"] = json!({ "federation": 100, "upstream": 92 });
    e.issuance["ledger_entry_ids"] = json!([1, 2, 3, 4]);
    e.serve();
    let second = audit_with(&e.w.cfg, &e.w.hub, &first.memory).unwrap();
    assert!(
        failed(&second, 12, "changed its path parts"),
        "expected part-flip failure, got {:?}",
        second.failures
    );
}

/// A-H7 / A-B2: Receipts with snapshot_seq = u32::MAX or ahead of the path's newest
/// snapshot fail, while pruned intermediate federation snapshots (410 on `/ledger/{seq}`)
/// pass as long as `r.snapshot_seq <= newest.snapshot_seq`, and transport failures stop
/// the audit (`Err`) instead of accusing Rule 1.
#[test]
fn receipt_with_max_or_unbacked_snapshot_seq_fails_rules() {
    // 1. Upstream receipt with snapshot_seq = u32::MAX fails Rule 2.
    let (w, _) = upstream_world(DONATION_BPS);
    let mut rs = w.receipts.clone();
    rs[0].snapshot_seq = u32::MAX;
    rs[0].sign(&w.hub.key);
    w.hub
        .set(&upstream_receipts(&w.cfg.miner_npub), receipts_body(&rs));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(failed(&r, 2, "u32::MAX"), "{:?}", r.failures);

    // 2. Upstream receipt with snapshot_seq ahead of all listed snapshots fails Rule 1.
    let (w, _) = upstream_world(DONATION_BPS);
    let mut rs = w.receipts.clone();
    for r in &mut rs {
        r.snapshot_seq = 50;
        r.sign(&w.hub.key);
    }
    w.hub
        .set(&upstream_receipts(&w.cfg.miner_npub), receipts_body(&rs));
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 1, "ahead of latest upstream snapshot"),
        "{:?}",
        r.failures
    );

    // 3. Federation receipt with snapshot_seq ahead of newest snapshot fails Rule 1.
    let w = world();
    let mut rs = w.receipts.clone();
    for r in &mut rs {
        r.snapshot_seq = 999;
        r.sign(&w.hub.key);
    }
    w.hub.set(
        &format!(
            "/receipts/{}?path=federation&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&r, 1, "ahead of latest federation snapshot"),
        "{:?}",
        r.failures
    );

    // 4. A-B2: Pruned intermediate federation snapshots (410 on `/ledger/{seq}`) pass
    // when `/snapshots?path=federation` has newest `seq >= r.snapshot_seq`, and fail when
    // `r.snapshot_seq > newest.snapshot_seq`.
    struct PrunedFedSources {
        inner: MockHub,
        fail_snapshots: bool,
    }
    impl Sources for PrunedFedSources {
        fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
            if path.starts_with("/snapshots?path=federation") && self.fail_snapshots {
                return Err(SourceError::Other("transient 503".into()));
            }
            if path.starts_with("/ledger/")
                && path.contains("path=federation")
                && !path.starts_with("/ledger/1?")
                && !path.starts_with("/ledger/10?")
            {
                return Err(SourceError::NotFound("410 Gone (pruned)".into()));
            }
            self.inner.hub_get(path, auth)
        }
        fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
            self.inner.fed_hub_shares(hub)
        }
        fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
            self.inner.fed_blocks()
        }
        fn chain_tip(&self) -> Result<u32, SourceError> {
            self.inner.chain_tip()
        }
        fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
            self.inner.chain_payments(script)
        }
        fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError> {
            self.inner.publish_evidence(ev)
        }
    }

    let w = world();
    let mut rs = w.receipts.clone();
    for r in &mut rs {
        r.snapshot_seq = 5;
        r.sign(&w.hub.key);
    }
    w.hub.set(
        &format!(
            "/receipts/{}?path=federation&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let mut newest_hdr = w.header.clone();
    newest_hdr.snapshot_seq = 10;
    newest_hdr.taken_at_ms = 1_010;
    let newest_ev =
        hub_api::engine::Engine::snapshot_event_by(&w.hub.key, &w.cfg.chain, &newest_hdr, None);
    w.hub.set(
        "/snapshots?path=federation&after=1&limit=1000",
        json!({
            "path": "federation",
            "snapshots": [{
                "snapshot_seq": 10,
                "taken_at_ms": newest_hdr.taken_at_ms,
                "hub_ledger_root": hex::encode(newest_hdr.hub_ledger_root()),
                "referenced_by": Value::Null,
                "event": newest_ev,
            }],
            "next": Value::Null,
        }),
    );

    let ok_src = PrunedFedSources {
        inner: w.hub,
        fail_snapshots: false,
    };
    let r = audit(&w.cfg, &ok_src).unwrap();
    assert!(
        r.ok(),
        "pruned intermediate seq=5 with newest=10 must pass: {:?}",
        r.failures
    );

    // Receipt past newest=10 fails Rule 1.
    rs[0].snapshot_seq = 11;
    rs[0].sign(&ok_src.inner.key);
    ok_src.inner.set(
        &format!(
            "/receipts/{}?path=federation&since=0&limit=1000",
            w.cfg.miner_npub.hex()
        ),
        receipts_body(&rs),
    );
    let r = audit(&w.cfg, &ok_src).unwrap();
    assert!(
        failed(&r, 1, "ahead of latest federation snapshot (10)"),
        "{:?}",
        r.failures
    );

    // Transport failure reading newest snapshot stops audit with Err, never Rule 1 fraud.
    let err_src = PrunedFedSources {
        inner: ok_src.inner,
        fail_snapshots: true,
    };
    let err = audit(&w.cfg, &err_src).unwrap_err();
    assert!(err.to_string().contains("transient 503"), "{err:#}");
}

/// R8: 404 /upstream/terms when kept dues, known terms, prior terms, or earlier
/// terms reads exist (even if receipts were pruned) must fail BOTH Rule 8 and Rule 9
/// so Rule 9 never reports NotApplicable.
#[test]
fn missing_upstream_terms_404_with_pruned_receipts_and_history_fails_rules_8_and_9() {
    let (w, ver) = upstream_world(DONATION_BPS);
    let m1 = w.cfg.miner_npub;

    // Seed memory from an honest run (records both terms_read and upstream_dues).
    let first = audit(&w.cfg, &w.hub).unwrap();
    assert!(first.ok(), "{:?}", first.failures);
    assert!(first.memory.terms_read.is_some());

    // Now the hub drops /upstream/terms (404) and prunes all upstream receipts (empty).
    w.hub.routes.lock().unwrap().remove("/upstream/terms");
    w.hub.set(&upstream_receipts(&m1), receipts_body(&[]));

    // 1. Prior terms_read in memory -> Rule 8 and Rule 9 both Fail (neither is N/A).
    let r = audit_with(&w.cfg, &w.hub, &first.memory).unwrap();
    assert_eq!(r.rules[&8], Status::Fail, "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Fail, "{:?}", r.failures);
    assert!(failed(&r, 8, "publishes none"), "{:?}", r.failures);
    assert!(failed(&r, 9, "settled_through"), "{:?}", r.failures);

    // 2. Kept dues in memory (without terms_read) -> Rule 8 and Rule 9 both Fail.
    let kept_only = crate::state::Memory {
        hub: Some(w.cfg.hub_npub),
        upstream_dues: Some(crate::state::KeptDues {
            miner: m1,
            days: vec![crate::state::KeptDue {
                day: 20_000,
                terms_seq: 1,
                net_sats: 1_000,
                receipts: 1,
            }],
        }),
        ..crate::state::Memory::default()
    };
    let r = audit_with(&w.cfg, &w.hub, &kept_only).unwrap();
    assert_eq!(r.rules[&8], Status::Fail, "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Fail, "{:?}", r.failures);
    assert!(failed(&r, 8, "kept upstream dues"), "{:?}", r.failures);
    assert!(failed(&r, 9, "settled_through"), "{:?}", r.failures);

    // 3. known_terms in config (fresh memory) -> Rule 8 and Rule 9 both Fail.
    let mut cfg_known = w.cfg.clone();
    cfg_known.known_terms = vec![ver.event.clone()];
    let r = audit(&cfg_known, &w.hub).unwrap();
    assert_eq!(r.rules[&8], Status::Fail, "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Fail, "{:?}", r.failures);
    assert!(failed(&r, 8, "known upstream terms"), "{:?}", r.failures);
    assert!(failed(&r, 9, "settled_through"), "{:?}", r.failures);

    // 4. Relay kind-1383 terms (fresh memory, no known_terms) -> Rule 8 and Rule 9 both Fail.
    w.hub.relay_terms.lock().unwrap().push(ver.event);
    let r = audit(&w.cfg, &w.hub).unwrap();
    assert_eq!(r.rules[&8], Status::Fail, "{:?}", r.failures);
    assert_eq!(r.rules[&9], Status::Fail, "{:?}", r.failures);
    assert!(
        failed(&r, 8, "relays hold upstream terms"),
        "{:?}",
        r.failures
    );
    assert!(failed(&r, 9, "settled_through"), "{:?}", r.failures);
}

/// R8: A federation audit must also check snapshot bounds on `up_receipts`,
/// catching an unbacked upstream `snapshot_seq` under Rule 1.
#[test]
fn federation_audit_catches_unbacked_upstream_receipt_snapshot_seq() {
    let (mut w, _) = upstream_world(DONATION_BPS);
    federation_audit_of(&mut w);

    // Honest upstream receipts backed by /snapshots?path=upstream seq=1 pass Rule 1.
    let mut rs = w.receipts.clone();
    for r in &mut rs {
        r.snapshot_seq = 1;
        r.sign(&w.hub.key);
    }
    w.hub
        .set(&upstream_receipts(&w.cfg.miner_npub), receipts_body(&rs));
    let ok = audit(&w.cfg, &w.hub).unwrap();
    assert_ne!(ok.rules[&1], Status::Fail, "{:?}", ok.failures);

    // An upstream receipt claiming snapshot_seq = 50 (ahead of newest upstream seq 1) fails Rule 1.
    rs[0].snapshot_seq = 50;
    rs[0].sign(&w.hub.key);
    w.hub
        .set(&upstream_receipts(&w.cfg.miner_npub), receipts_body(&rs));
    let bad = audit(&w.cfg, &w.hub).unwrap();
    assert!(
        failed(&bad, 1, "ahead of latest upstream snapshot (1)"),
        "{:?}",
        bad.failures
    );
}
