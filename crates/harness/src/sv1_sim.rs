//! The mock Stratum V1 / `btcagent` pool for the hub's harness (amendment
//! 50): [`sv1_link::sim::MockSv1Pool`] with its jobs following a
//! [`SimChain`]'s tip, and the hub's `[upstream]` config pointing at it.
//!
//! The pool sends a clean job (BIP-34 height one past the tip, the chain's
//! bits, the clock's time) on each new block, from inside the chain's lock,
//! and each new connection's first job is the current one. A test stops it
//! following the chain ([`Sv1Sim::set_follow`]) to wedge it on an old tip.

use crate::chain::SimChain;
use anyhow::Result;
use hub_api::chain::ChainBackend;
use hub_api::config::{PoolCfg, UpstreamCfg};
use hubledger::util::Clock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
pub use sv1_link::sim::{
    AcceptedShare, IdentityStats, MockSv1Pool, SimBehavior, SimConfig, SimStats,
};

/// The block version the mock's jobs carry.
pub const JOB_VERSION: u32 = 0x2000_0000;

pub struct Sv1Sim {
    pub pool: MockSv1Pool,
    follow: AtomicBool,
    clock: Clock,
}

/// Start the mock on an ephemeral port of 127.0.0.1, its jobs following
/// `chain`'s tip at `clock`'s time.
pub async fn start(chain: &Arc<SimChain>, clock: Clock, mut cfg: SimConfig) -> Result<Arc<Sv1Sim>> {
    let (height, prev_hash) = chain.tip()?;
    cfg.initial_prev_hash = prev_hash;
    cfg.initial_nbits = chain.bits();
    cfg.initial_version = JOB_VERSION;
    cfg.initial_ntime = (clock.now_ms() / 1000) as u32;
    cfg.initial_height = Some(height + 1);
    cfg.send_initial_job = true;
    let sim = Arc::new(Sv1Sim {
        pool: MockSv1Pool::start(cfg).await?,
        follow: AtomicBool::new(true),
        clock,
    });
    let weak = Arc::downgrade(&sim);
    chain.on_tip(Box::new(move |height, prev_hash, nbits| {
        if let Some(s) = weak.upgrade() {
            if s.follow.load(Ordering::SeqCst) {
                let ntime = (s.clock.now_ms() / 1000) as u32;
                s.pool
                    .set_template(prev_hash, JOB_VERSION, nbits, ntime, Some(height + 1));
                s.pool.push_template_job(true);
            }
        }
    }));
    Ok(sim)
}

impl Sv1Sim {
    pub fn endpoint(&self) -> String {
        self.pool.endpoint()
    }

    /// Follow the chain's tip (or stop: the pool's jobs stay on the last
    /// tip it saw, behind the hub's).
    pub fn set_follow(&self, follow: bool) {
        self.follow.store(follow, Ordering::SeqCst);
    }

    /// Catch up with `chain`'s tip at once and send a clean job on it.
    pub fn catch_up(&self, chain: &SimChain) {
        let (height, prev_hash) = chain.tip().expect("the sim chain has a tip");
        let ntime = (self.clock.now_ms() / 1000) as u32;
        self.pool.set_template(
            prev_hash,
            JOB_VERSION,
            chain.bits(),
            ntime,
            Some(height + 1),
        );
        self.pool.push_template_job(true);
    }

    /// A job on the current tip whose bits any share meets: its shares are
    /// block-level (the pool's to submit). The next tip restores the bits.
    pub fn push_easy_job(&self, chain: &SimChain) {
        let (height, prev_hash) = chain.tip().expect("the sim chain has a tip");
        let ntime = (self.clock.now_ms() / 1000) as u32;
        self.pool
            .set_template(prev_hash, JOB_VERSION, 0x207f_ffff, ntime, Some(height + 1));
        self.pool.push_template_job(false);
    }
}

/// `[upstream]` for a hub mining for `sim` as `user_identity` over SV1,
/// with short timeouts and a short outage solo window for tests.
pub fn upstream_cfg(sim: &Sv1Sim, user_identity: &str, password: &str) -> UpstreamCfg {
    UpstreamCfg {
        pool: sim.endpoint(),
        user_identity: user_identity.into(),
        protocol: "sv1".into(),
        password: password.into(),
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

/// `[[upstream.backup]]` for a hub mining for `sim` over SV1.
pub fn backup_cfg(sim: &Sv1Sim, name: &str, user_identity: &str, agent: &str) -> PoolCfg {
    PoolCfg {
        name: name.into(),
        pool: sim.endpoint(),
        jds: String::new(),
        authority_pubkey: String::new(),
        user_identity: user_identity.into(),
        protocol: "sv1".into(),
        agent: agent.into(),
        password: "x".into(),
        scheme: "fpps".into(),
        pool_fee_bps: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mock's jobs follow the chain: a new block, a clean job one past it.
    #[tokio::test]
    async fn the_mock_follows_the_chain() {
        let chain = Arc::new(SimChain::new(0x207f_ffff, 2));
        let sim = start(&chain, Clock::default(), SimConfig::btc_agent())
            .await
            .unwrap();
        let cfg = upstream_cfg(&sim, "acct", "pw");
        cfg.validate().unwrap();
        let (h, mut events, info) =
            sv1_link::connect(sv1_link::ClientConfig::new(sim.endpoint(), "acct"))
                .await
                .unwrap();
        assert!(matches!(
            info.mode,
            sv1_link::NegotiatedMode::BtcAgent { .. }
        ));
        let first = loop {
            if let Some(sv1_link::Event::JobActive(j)) = events.recv().await {
                break j;
            }
        };
        assert_eq!(first.prev_hash, chain.tip().unwrap().1);
        chain.advance(1);
        let next = loop {
            if let Some(sv1_link::Event::JobActive(j)) = events.recv().await {
                break j;
            }
        };
        assert_eq!(next.prev_hash, chain.tip().unwrap().1);
        assert!(next.clean_jobs);
        assert_eq!(
            hubledger::btc::coinbase_height(&next.pool_coinb1),
            Some(chain.tip().unwrap().0 + 1)
        );
        h.close();
    }
}
