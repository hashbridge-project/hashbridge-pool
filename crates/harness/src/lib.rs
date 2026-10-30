//! Devnet and test harness: a simulated Bitcoin chain, an in-process federation,
//! N hubs with real Stratum/API listeners, and CPU miners doing real proof of
//! work at low difficulty. The cheating-hub tests (Phase plan 1.8) and the
//! `hb-devnet` binary are built on it, and `load` drives one hub's engine at
//! production share rates (`hb-loadtest`).

pub mod chain;
pub mod devnet;
pub mod load;
pub mod netapi;
pub mod pool_sim;

pub use devnet::{Devnet, DevnetConfig};
