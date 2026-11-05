//! The HashBridge hub (spec §4): share engine with signed receipts and ledger
//! snapshots, Stratum V1 ingress, the signed HTTP API (spec §9 / Reference
//! schemas), a link to the federation sidecar, the SV2 link to an upstream
//! pool (`sv2_upstream`), and the mode A distribution.

pub mod api;
pub mod bitcoind;
pub mod chain;
pub mod config;
pub mod engine;
pub mod fedwatch;
pub mod nip98;
pub mod node_link;
pub mod p2pool_api;
pub mod relay;
pub mod sidecar;
pub mod split;
pub mod state;
pub mod store;
pub mod stratum;
pub mod sv2_upstream;
pub mod wallet;

pub use config::HubConfig;
pub use engine::Engine;

use std::sync::{Arc, Mutex};

/// Shared handle to a running hub.
pub type SharedEngine = Arc<Mutex<Engine>>;

/// The process's HTTP agent, for bitcoind's RPC and the node's and hub's
/// APIs. It keeps connections alive: `ureq::get` and `ureq::post` build an
/// agent per request, and a socket each time (an audit reading a lab day of
/// 12,000 blocks ran out of local ports, 2026-11-02).
pub fn http() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| ureq::AgentBuilder::new().build())
}
