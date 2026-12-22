#![recursion_limit = "256"]
//! The HashBridge hub (spec §4): share engine with signed receipts and ledger
//! snapshots, Stratum V1 ingress, the signed HTTP API (spec §9 / Reference
//! schemas), a link to the federation sidecar, the link to an upstream pool
//! (SV2 in `sv2_upstream`, which supervises every pool, and Stratum V1 in
//! `sv1_upstream`), and the mode A distribution.

pub mod accounts;
pub mod api;
pub mod bitcoind;
pub mod chain;
pub mod config;
pub mod core_wallet;
pub mod ehash;
pub mod engine;
pub mod fedwatch;
pub mod nip98;
pub mod node_health;
pub mod node_link;
pub mod p2pool_api;
pub mod pools;
pub mod reconcile;
pub mod relay;
pub mod sidecar;
pub mod split;
pub mod state;
pub mod store;
pub mod stratum;
pub mod sv1_upstream;
pub mod sv2_ingress;
pub mod sv2_upstream;
pub mod wallet;
pub mod walletcrypt;

pub use config::HubConfig;
pub use engine::Engine;

use std::sync::{Arc, Mutex};

/// Shared handle to a running hub.
pub type SharedEngine = Arc<Mutex<Engine>>;

/// The process's HTTP agent, for bitcoind's RPC and the node's and hub's
/// APIs. It keeps connections alive: `ureq::get` and `ureq::post` build an
/// agent per request, and a socket each time (an audit reading a lab day of
/// 12,000 blocks ran out of local ports, 2026-11-02).
///
/// A call that hangs ends in an error its caller already handles, rather than
/// never: bitcoind's RPCs run under the engine's lock, and the block watcher and
/// `split=auto` wait on the node's API. A request may set a shorter timeout.
pub fn http() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| agent(HTTP_CONNECT_TIMEOUT, HTTP_READ_TIMEOUT))
}

/// A local bitcoind or node answers a connection at once; one that does not is down.
pub const HTTP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Longer than bitcoind's slowest calls the hub makes: `fundrawtransaction` selecting from
/// thousands of coinbases, `signrawtransactionwithwallet` signing them, `getblock` on a full block
/// on a slow disk, `submitblock` behind `cs_main`, all seconds. The time allowed for each
/// read of the socket: a large answer that keeps coming is not cut off.
pub const HTTP_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn agent(connect: std::time::Duration, read: std::time::Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(connect)
        .timeout_read(read)
        .timeout_write(read)
        .build()
}

/// Returns once a panic has poisoned the engine's lock, looked at each
/// `every` without taking it. Every task that takes the lock then panics in
/// turn, so a hub left running would hold its ports open and do nothing:
/// `hb-hub` exits instead, for its restart policy to bring it back from its
/// database.
pub async fn poisoned(engine: SharedEngine, every: std::time::Duration) {
    let mut iv = tokio::time::interval(every);
    while !engine.is_poisoned() {
        iv.tick().await;
    }
}

#[cfg(test)]
mod tests {
    /// A panic with the engine's lock held is seen, without the lock.
    #[tokio::test]
    async fn a_poisoned_engine_is_seen() {
        use std::time::Duration;
        let engine: super::SharedEngine = std::sync::Arc::new(std::sync::Mutex::new(
            crate::engine::split_auto::test_engine(Default::default(), Default::default()),
        ));
        let watch = tokio::spawn(super::poisoned(engine.clone(), Duration::from_millis(10)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!watch.is_finished());
        let e = engine.clone();
        let _ = std::thread::spawn(move || {
            let _g = e.lock().unwrap();
            panic!("a bug under the lock");
        })
        .join();
        tokio::time::timeout(Duration::from_secs(5), watch)
            .await
            .expect("seen in time")
            .unwrap();
    }

    /// A server that takes the request and never answers: the call ends, in an error.
    #[test]
    fn a_call_that_hangs_ends_in_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let held = std::thread::spawn(move || listener.accept().map(|(s, _)| s));
        let start = std::time::Instant::now();
        let agent = super::agent(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(300),
        );
        let r = agent
            .post(&url)
            .send_json(serde_json::json!({ "method": "getblockcount" }));
        assert!(r.is_err(), "a hung server answered");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        drop(held);
    }
}
