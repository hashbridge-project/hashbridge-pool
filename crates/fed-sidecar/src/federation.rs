//! In-memory federation sharechain. Applies spec §5's validation rules 1, 3, 4, 6
//! and 7 to every hub-share and the ADR-004 payout rule to every coinbase. One
//! instance is shared by all hubs of a devnet; each hub talks to it through a
//! [`crate::ipc`] round trip so the wire format is exercised.
//!
//! Simplifications against P2Poolv2, recorded in docs/adr/0002: the chain is linear
//! (no uncles or orphans), the federation target is fixed (no retarget), and there
//! is no P2P transport — peers are other hubs in the same process. As upstream, the
//! chain starts from a genesis share, which pays `project_script` until it leaves
//! the window. Shares commit no donation: hubs pay it at distribution (ADR-004).

use crate::ipc::{Msg, PaidShare};
use crate::payout::{self, WindowShare};
use hubledger::btc::{self, Header, TxOut};
use hubledger::hash::{tagged_hash, tags};
use hubledger::ser::Writer;
use hubledger::target::{from_compact, meets, p2pool_difficulty};
use hubledger::util::{now_ms, Key32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

pub const SHARE_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FedParams {
    pub share_version: u8,
    pub window_shares: usize,
    /// Network whose proof-of-work limit and address encoding the payout rule uses.
    pub chain: String,
    /// The project donation address; also the genesis share's payee.
    #[serde(with = "hubledger::util::hex_vec")]
    pub project_script: Vec<u8>,
    pub federation_bits: u32,
    pub coinbase_maturity: u32,
}

/// What the federation needs to know about the Bitcoin chain.
pub trait ChainView: Send + Sync {
    fn tip_height(&self) -> u32;
    /// Height of a block if it is in the best chain.
    fn block_height(&self, hash: &Key32) -> Option<u32>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBlock {
    pub index: u64,
    pub share_hash: Key32,
    pub prev_share: Key32,
    pub hub_npub: Key32,
    #[serde(with = "hubledger::util::hex_vec")]
    pub payout_script: Vec<u8>,
    pub snapshot_seq: u32,
    pub hub_ledger_root: Key32,
    pub donation_bps: u16,
    #[serde(with = "hubledger::util::u128_str")]
    pub weight: u128,
    pub height: u32,
    pub is_block: bool,
    pub received_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubPaid {
    pub hub_npub: Key32,
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    pub sats: u64,
    pub shares: Vec<PaidShare>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockRecord {
    pub block_hash: Key32,
    pub height: u32,
    pub found_by: Key32,
    pub total_sats: u64,
    pub donation_sats: u64,
    pub outputs: Vec<TxOut>,
    pub hubs: Vec<HubPaid>,
    pub matured: bool,
}

#[derive(Debug, Clone)]
struct TemplateRecord {
    height: u32,
    prev_hash: Key32,
    outputs: Vec<TxOut>,
    commitment: Key32,
    snapshot_seq: u32,
    hub_ledger_root: Key32,
    coinbase_value: u64,
    /// The window this coinbase was computed from: `(share index)`.
    window: Vec<u64>,
    created_ms: u64,
}

pub struct Federation {
    pub params: FedParams,
    chain: Arc<dyn ChainView>,
    hubs: BTreeMap<Key32, Vec<u8>>,
    shares: Vec<ShareBlock>,
    share_index: HashMap<Key32, u64>,
    templates: HashMap<(Key32, u64), TemplateRecord>,
    blocks: Vec<BlockRecord>,
    outbox: BTreeMap<Key32, VecDeque<Msg>>,
}

/// Commitment over the values P2Poolv2 commits plus the ninth, `hub_ledger_root`.
#[allow(clippy::too_many_arguments)]
pub fn share_commitment(
    prev_share: &Key32,
    hub: &Key32,
    payout_script: &[u8],
    hub_ledger_root: &Key32,
    donation_bps: u16,
    template_id: u64,
    federation_bits: u32,
    coinbase_value: u64,
) -> Key32 {
    let mut w = Writer::new();
    w.u8(SHARE_VERSION)
        .raw(&prev_share.0)
        .raw(&hub.0)
        .var_bytes(payout_script)
        .raw(&hub_ledger_root.0)
        .u16(donation_bps)
        .u64(template_id)
        .u32(federation_bits)
        .u64(coinbase_value);
    Key32(tagged_hash(tags::SHARE_COMMIT, &w.into_inner()))
}

impl Federation {
    pub fn new(params: FedParams, chain: Arc<dyn ChainView>) -> Self {
        let genesis = ShareBlock {
            index: 0,
            share_hash: Key32(tagged_hash(
                tags::SHARE_COMMIT,
                &[b"genesis".as_slice(), &params.project_script].concat(),
            )),
            prev_share: Key32::default(),
            hub_npub: Key32::default(),
            payout_script: params.project_script.clone(),
            snapshot_seq: 0,
            hub_ledger_root: Key32::default(),
            donation_bps: 0,
            weight: p2pool_difficulty(params.federation_bits, &params.chain),
            height: 0,
            is_block: false,
            received_ms: now_ms(),
        };
        Self {
            share_index: HashMap::from([(genesis.share_hash, 0)]),
            shares: vec![genesis],
            params,
            chain,
            hubs: BTreeMap::new(),
            templates: HashMap::new(),
            blocks: Vec::new(),
            outbox: BTreeMap::new(),
        }
    }

    pub fn register_hub(&mut self, hub: Key32, payout_script: Vec<u8>) -> Msg {
        self.hubs.insert(hub, payout_script);
        self.outbox.entry(hub).or_default();
        Msg::FederationParams {
            share_version: self.params.share_version,
            federation_target: self.params.federation_bits,
            window_shares: self.params.window_shares as u32,
            uncle_depth: 0,
            fee_policy: "none".into(),
            project_script: self.params.project_script.clone(),
        }
    }

    pub fn shares(&self) -> &[ShareBlock] {
        &self.shares
    }

    pub fn blocks(&self) -> &[BlockRecord] {
        &self.blocks
    }

    pub fn tip(&self) -> Key32 {
        self.shares.last().map(|s| s.share_hash).unwrap_or_default()
    }

    pub fn drain(&mut self, hub: &Key32) -> Vec<Msg> {
        self.outbox
            .get_mut(hub)
            .map(|q| q.drain(..).collect())
            .unwrap_or_default()
    }

    fn window(&self) -> &[ShareBlock] {
        let n = self.shares.len();
        &self.shares[n.saturating_sub(self.params.window_shares)..]
    }

    fn window_shares(window: &[ShareBlock]) -> Vec<WindowShare> {
        window
            .iter()
            .map(|s| WindowShare {
                payees: vec![],
                script: s.payout_script.clone(),
                difficulty: s.weight,
                uncles: vec![],
            })
            .collect()
    }

    /// Request/response entry point for a hub's engine.
    pub fn handle(&mut self, hub: Key32, msg: Msg) -> Msg {
        if !self.hubs.contains_key(&hub) {
            return Msg::Error {
                message: "hub not registered".into(),
            };
        }
        match msg {
            Msg::TemplateUpdate {
                template_id,
                height,
                prev_hash,
                coinbase_value,
                snapshot_seq,
                hub_ledger_root,
                donation_bps,
                ..
            } => self.template_update(
                hub,
                template_id,
                height,
                prev_hash,
                coinbase_value,
                snapshot_seq,
                hub_ledger_root,
                donation_bps,
            ),
            Msg::HubShareFound {
                template_id,
                header,
                coinbase_tx,
                merkle_branch,
                ..
            } => self.hub_share_found(hub, template_id, header, &coinbase_tx, &merkle_branch),
            Msg::BlockSubmitted { .. } => Msg::Error {
                message: "ack".into(),
            },
            other => Msg::Error {
                message: format!("unexpected message {other:?}"),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn template_update(
        &mut self,
        hub: Key32,
        template_id: u64,
        height: u32,
        prev_hash: Key32,
        coinbase_value: u64,
        snapshot_seq: u32,
        hub_ledger_root: Key32,
        _donation_bps: u16,
    ) -> Msg {
        let script = self.hubs[&hub].clone();
        let window = self.window().to_vec();
        let result = match payout::compute(
            &Self::window_shares(&window),
            coinbase_value,
            None,
            None,
            &self.params.chain,
        ) {
            Ok(r) => r,
            Err(e) => {
                return Msg::Error {
                    message: format!("payout rule: {e}"),
                }
            }
        };
        // Shares commit no donation: hubs pay it at distribution (ADR-004).
        let commitment = share_commitment(
            &self.tip(),
            &hub,
            &script,
            &hub_ledger_root,
            0,
            template_id,
            self.params.federation_bits,
            coinbase_value,
        );
        self.templates.insert(
            (hub, template_id),
            TemplateRecord {
                height,
                prev_hash,
                outputs: result.outputs.clone(),
                commitment,
                snapshot_seq,
                hub_ledger_root,
                coinbase_value,
                window: window.iter().map(|s| s.index).collect(),
                created_ms: now_ms(),
            },
        );
        self.prune_templates();
        Msg::CoinbaseSpec {
            template_id,
            outputs: result.outputs,
            commitment,
            federation_target: self.params.federation_bits,
        }
    }

    fn prune_templates(&mut self) {
        if self.templates.len() > 4096 {
            let cutoff = now_ms().saturating_sub(10 * 60 * 1000);
            self.templates.retain(|_, t| t.created_ms >= cutoff);
        }
    }

    fn reject(share_hash: Key32, snapshot_seq: u32, reason: &str) -> Msg {
        Msg::HubShareAck {
            share_hash,
            accepted: false,
            reason: Some(reason.into()),
            snapshot_seq,
        }
    }

    fn hub_share_found(
        &mut self,
        hub: Key32,
        template_id: u64,
        header: [u8; 80],
        coinbase: &[u8],
        branch: &[Key32],
    ) -> Msg {
        let h = Header::from_bytes(&header);
        let share_hash = Key32(h.hash());
        let Some(t) = self.templates.get(&(hub, template_id)).cloned() else {
            return Self::reject(share_hash, 0, "unknown template");
        };
        // Rule 1: proof of work at the federation target.
        if !meets(&share_hash.0, from_compact(self.params.federation_bits)) {
            return Self::reject(share_hash, t.snapshot_seq, "below federation target");
        }
        if self.share_index.contains_key(&share_hash) {
            return Self::reject(share_hash, t.snapshot_seq, "duplicate share");
        }
        if Key32(h.prev_hash) != t.prev_hash {
            return Self::reject(
                share_hash,
                t.snapshot_seq,
                "header does not build on the template",
            );
        }
        // Rules 3-4: the coinbase carries exactly the computed outputs and
        // commitment, then the template's BIP-141 witness commitment (zero
        // value) when the template has one, as every template from a segwit
        // node does.
        let mut expected = t.outputs.clone();
        expected.push(TxOut {
            value: 0,
            script: btc::commitment_script(&t.commitment.0),
        });
        let without_witness_commitment = |mut outs: Vec<TxOut>| {
            if outs.len() == expected.len() + 1
                && outs
                    .last()
                    .is_some_and(|o| o.value == 0 && btc::is_witness_commitment(&o.script))
            {
                outs.pop();
            }
            outs
        };
        match btc::parse_outputs(coinbase).map(without_witness_commitment) {
            Ok(outs) if outs == expected => {}
            Ok(_) => {
                return Self::reject(
                    share_hash,
                    t.snapshot_seq,
                    "coinbase outputs differ from the payout rule",
                )
            }
            Err(e) => {
                return Self::reject(share_hash, t.snapshot_seq, &format!("bad coinbase: {e}"))
            }
        }
        let branch: Vec<[u8; 32]> = branch.iter().map(|k| k.0).collect();
        if btc::merkle_root_from_branch(&btc::txid(coinbase), &branch) != h.merkle_root {
            return Self::reject(share_hash, t.snapshot_seq, "merkle root mismatch");
        }
        // Rule 6: the commitment carries a 32-byte hub_ledger_root (guaranteed by type).

        let is_block = meets(&share_hash.0, from_compact(h.bits))
            && self.chain.block_height(&share_hash).is_some();
        let index = self.shares.len() as u64;
        let block = ShareBlock {
            index,
            share_hash,
            prev_share: self.tip(),
            hub_npub: hub,
            payout_script: self.hubs[&hub].clone(),
            snapshot_seq: t.snapshot_seq,
            hub_ledger_root: t.hub_ledger_root,
            donation_bps: 0,
            weight: p2pool_difficulty(self.params.federation_bits, &self.params.chain),
            height: t.height,
            is_block,
            received_ms: now_ms(),
        };
        self.shares.push(block);
        self.share_index.insert(share_hash, index);
        self.outbox
            .entry(hub)
            .or_default()
            .push_back(Msg::SnapshotReferenced {
                snapshot_seq: t.snapshot_seq,
                share_hash,
            });

        if is_block {
            self.record_block(hub, share_hash, &t);
        }
        Msg::HubShareAck {
            share_hash,
            accepted: true,
            reason: None,
            snapshot_seq: t.snapshot_seq,
        }
    }

    fn record_block(&mut self, finder: Key32, block_hash: Key32, t: &TemplateRecord) {
        let script_to_hub: BTreeMap<&[u8], Key32> =
            self.hubs.iter().map(|(k, s)| (s.as_slice(), *k)).collect();
        let window: Vec<&ShareBlock> = t.window.iter().map(|i| &self.shares[*i as usize]).collect();
        let mut hubs_paid = Vec::new();
        for o in &t.outputs {
            if o.script == self.params.project_script {
                continue;
            }
            let Some(hub) = script_to_hub.get(o.script.as_slice()).copied() else {
                continue;
            };
            let own: Vec<&ShareBlock> = window
                .iter()
                .copied()
                .filter(|s| s.hub_npub == hub)
                .collect();
            let w_sum: u128 = own.iter().map(|s| s.weight).sum();
            let mut shares: Vec<PaidShare> = own
                .iter()
                .map(|s| PaidShare {
                    share_hash: s.share_hash,
                    snapshot_seq: s.snapshot_seq,
                    sats: if w_sum == 0 {
                        0
                    } else {
                        (o.value as u128 * s.weight / w_sum) as u64
                    },
                    paid_on_chain: vec![],
                })
                .collect();
            let assigned: u64 = shares.iter().map(|p| p.sats).sum();
            if let Some(first) = shares.first_mut() {
                first.sats += o.value - assigned;
            }
            hubs_paid.push(HubPaid {
                hub_npub: hub,
                script: o.script.clone(),
                sats: o.value,
                shares,
            });
        }
        let donation_sats = t
            .outputs
            .iter()
            .filter(|o| o.script == self.params.project_script)
            .map(|o| o.value)
            .sum();
        self.blocks.push(BlockRecord {
            block_hash,
            height: t.height,
            found_by: finder,
            total_sats: t.coinbase_value,
            donation_sats,
            outputs: t.outputs.clone(),
            hubs: hubs_paid,
            matured: false,
        });
        let header_stub = [0u8; 80];
        for (hub, q) in self.outbox.iter_mut() {
            if *hub != finder {
                q.push_back(Msg::PeerBlockFound {
                    block_hash,
                    header: header_stub,
                });
            }
        }
        tracing::info!(block = %block_hash.short(), height = t.height, finder = %finder.short(), "federation block found");
    }

    /// Deliver `WindowPayout` for blocks that have reached coinbase maturity.
    pub fn tick(&mut self) {
        let tip = self.chain.tip_height();
        for b in self.blocks.iter_mut().filter(|b| !b.matured) {
            if tip < b.height + self.params.coinbase_maturity {
                continue;
            }
            if self.chain.block_height(&b.block_hash).is_none() {
                continue; // reorged out; never pays
            }
            b.matured = true;
            for hp in &b.hubs {
                self.outbox
                    .entry(hp.hub_npub)
                    .or_default()
                    .push_back(Msg::WindowPayout {
                        block_hash: b.block_hash,
                        height: b.height,
                        paid: hp.shares.clone(),
                        donation_sats: b.donation_sats,
                        total_sats: b.total_sats,
                    });
            }
        }
    }
}
