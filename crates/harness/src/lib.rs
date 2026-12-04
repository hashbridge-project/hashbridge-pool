//! Devnet and test harness: a simulated Bitcoin chain, an in-process federation,
//! N hubs with real Stratum/API listeners, and CPU miners doing real proof of
//! work at low difficulty. The cheating-hub tests (Phase plan 1.8) and the
//! `hb-devnet` binary are built on it, `load` drives one hub's engine at
//! production share rates (`hb-loadtest`), and `sv2_sim` is the mock SV2
//! pool its upstream path mines for.

pub mod chain;
pub mod devnet;
pub mod load;
pub mod netapi;
pub mod pool_sim;
pub mod relay_sim;
pub mod sv1_sim;
pub mod sv2_sim;

pub use devnet::{Devnet, DevnetConfig};
