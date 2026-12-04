//! The mock SV2 pool and Job Declarator Server for the hub's harness (TDR 06
//! §7 step 3): [`sv2_link::sim`], whose pool side is SRI's own channel code,
//! with its node's tip following a [`SimChain`] and the hub's `[upstream]`
//! config pointing at it.
//!
//! The mock's tip moves inside the chain's lock ([`SimChain::on_tip`]), so a
//! hub never reads a tip its pool has not seen yet: a declaration races a new
//! block exactly as it would against a pool whose node is as fast as the
//! hub's. Tests that want the pool's node ahead or behind set the tip by hand
//! ([`Sim::set_tip`]) between blocks.

use crate::chain::SimChain;
use anyhow::Result;
use hub_api::chain::ChainBackend;
use hub_api::config::{PoolCfg, UpstreamCfg};
use hubledger::Hash32;
use std::sync::Arc;
pub use sv2_link::sim::{
    bitcoin, DisconnectAt, Faults, PrefixChange, Refuse, Sim, SimConfig, SimLog, SimTip,
};

/// The chain's tip as the mock's node.
pub fn tip_of(chain: &SimChain) -> SimTip {
    let (height, prev_hash) = chain.tip().expect("the sim chain has a tip");
    SimTip {
        prev_hash,
        nbits: chain.bits(),
        height,
    }
}

/// Start the mock on two ephemeral ports of 127.0.0.1, its tip following
/// `chain`'s. `cfg.tip` is ignored.
pub async fn start(chain: &Arc<SimChain>, mut cfg: SimConfig) -> Result<Arc<Sim>> {
    cfg.tip = tip_of(chain);
    let sim = Arc::new(Sim::start(cfg).await?);
    let weak = Arc::downgrade(&sim);
    chain.on_tip(Box::new(move |height, prev_hash, nbits| {
        if let Some(s) = weak.upgrade() {
            s.set_tip(SimTip {
                prev_hash,
                nbits,
                height,
            });
        }
    }));
    Ok(sim)
}

/// `[upstream]` for a hub mining for `sim` as `user_identity`, with short
/// timeouts and a short outage solo window for tests.
pub fn upstream_cfg(sim: &Sim, user_identity: &str) -> UpstreamCfg {
    UpstreamCfg {
        pool: sim.pool_addr.to_string(),
        jds: sim.jds_addr.to_string(),
        authority_pubkey: sv2_link::encode_authority_pubkey(&sim.authority_pubkey),
        user_identity: user_identity.into(),
        outage_solo_secs: 3,
        connect_timeout_secs: 3,
        reply_timeout_secs: 3,
        declare_timeout_secs: 3,
        custom_job_timeout_secs: 3,
        share_ack_timeout_secs: 60,
        retry_secs: 1,
        ..UpstreamCfg::default()
    }
}

/// `[[upstream.backup]]` for a hub mining for `sim` as `user_identity`.
pub fn backup_cfg(sim: &Sim, name: &str, user_identity: &str) -> PoolCfg {
    PoolCfg {
        name: name.into(),
        pool: sim.pool_addr.to_string(),
        jds: sim.jds_addr.to_string(),
        authority_pubkey: sv2_link::encode_authority_pubkey(&sim.authority_pubkey),
        user_identity: user_identity.into(),
        protocol: "sv2".into(),
        agent: "auto".into(),
        password: "x".into(),
        scheme: "fpps".into(),
        pool_fee_bps: 0,
    }
}

/// A target for `difficulty`, as SV2 sends it (32 little-endian bytes).
pub fn target_for(difficulty: f64) -> Hash32 {
    hub_api::sv2_upstream::target_le(hubledger::target::target_from_difficulty(difficulty))
}

/// A one-input SegWit transaction, unique per `i`: for [`SimChain::add_tx`],
/// so templates carry transactions the mock's JDS does not know
/// (`ProvideMissingTransactions`).
pub fn segwit_tx(i: u32) -> Vec<u8> {
    use bitcoin::hashes::Hash;
    let mut prev = [0u8; 32];
    prev[..4].copy_from_slice(&i.to_le_bytes());
    prev[4] = 0xa5;
    let t = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(prev),
                vout: 0,
            },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::from_slice(&[i.to_le_bytes().to_vec()]),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(10_000 + i as u64),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    bitcoin::consensus::serialize(&t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chain computes a SegWit transaction's txid and wtxid as `bitcoin`
    /// does, and the mock's tip follows the chain's blocks.
    #[tokio::test]
    async fn the_mock_follows_the_chain() {
        let chain = Arc::new(SimChain::new(0x207f_ffff, 2));
        let raw = segwit_tx(7);
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
        {
            use bitcoin::hashes::Hash;
            assert_eq!(
                chain.add_tx(raw.clone()).unwrap(),
                tx.compute_txid().to_byte_array()
            );
            let t = chain.template().unwrap();
            assert_eq!(t.wtxids, vec![tx.compute_wtxid().to_byte_array()]);
            assert_ne!(t.wtxids, t.txids);
        }
        let sim = start(&chain, SimConfig::default()).await.unwrap();
        assert_eq!(sim.tip(), tip_of(&chain));
        chain.advance(2);
        assert_eq!(sim.tip().height, 2);
        assert_eq!(sim.tip(), tip_of(&chain));
        let cfg = upstream_cfg(&sim, "hub1");
        assert_eq!(
            sv2_link::parse_authority_pubkey(&cfg.authority_pubkey).unwrap(),
            sim.authority_pubkey
        );
        cfg.validate().unwrap();
    }
}
