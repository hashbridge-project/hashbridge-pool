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
pub mod sidecar;
pub mod split;
pub mod state;
pub mod store;
pub mod stratum;
pub mod sv2_upstream;

pub use config::HubConfig;
pub use engine::Engine;

use std::sync::{Arc, Mutex};

/// Shared handle to a running hub.
pub type SharedEngine = Arc<Mutex<Engine>>;
