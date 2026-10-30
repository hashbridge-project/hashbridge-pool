//! Storage load test (Phase plan 1.10, First issues #22 adapted to the devnet):
//! 2,000 simulated workers at one share per 15 s into one hub for 60 s, with the
//! shares pre-ground so the rate does not depend on this machine's hash rate.
//! Ignored by default because it needs several cores for a few minutes; run it with
//!
//!   scripts/cargo.sh test --release -p harness --test load -- --ignored --nocapture
//!
//! `hb-loadtest --duration 24h` is the long version.

use harness::load::{self, LoadConfig};
use std::time::Duration;

#[test]
#[ignore]
fn load_2000_workers_60s() {
    let cfg = LoadConfig {
        duration: Duration::from_secs(60),
        refresh_secs: 10,
        pregrind: true,
        synchronous: "normal".into(),
        ..Default::default()
    };
    let r = load::run(&cfg).unwrap();
    println!("{}", r.markdown());
    assert!(r.storage_error.is_none(), "{:?}", r.storage_error);
    assert_eq!(r.rejected, 0);
    assert!(r.receipts_match_accepted, "receipts != accepted");
    assert!(
        r.shares_per_s >= 0.9 * r.target_shares_per_s,
        "generator reached {:.1} of {:.1} shares/s (too few cores?)",
        r.shares_per_s,
        r.target_shares_per_s
    );
    assert!(
        r.commit_lag_p99_ms <= (cfg.refresh_secs * 1000) as f64,
        "p99 snapshot commit lag {} ms over one refresh",
        r.commit_lag_p99_ms
    );
    assert!(r.gate_ok());
}
