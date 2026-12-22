//! W6 (ADR-0007 §5): how long [`attribute`] takes over a full window of full lists, every
//! payee another script. p99 at most 1.5 s, no run over 2 s, on 4 vCPU and 8 GiB.
//!
//! The work is the same in every run, so runs much slower than the median measure what else
//! the machine is doing. Slow to set up and meaningless in a debug build, so ignored. In the dev container:
//!
//! ```sh
//! DOCKER_ARGS="--cpus 4 --memory 8g" scripts/cargo.sh test --release -p fed-sidecar \
//!     --test attribute_timing -- --ignored --nocapture --test-threads 1
//! ```

use fed_sidecar::p2pool::{attribute, window, NodeShare, ShareIndex, WindowParams};
use fed_sidecar::payee::{self, Limits, Payee};
use fed_sidecar::payout::WindowShare;
use hubledger::btc::TxOut;
use hubledger::Key32;
use std::time::{Duration, Instant};

const CHAIN: &str = "mainnet";
const BITS: u32 = 0x1b38_4bd7;
const LIST: u64 = 16;
/// The subsidy and some fees.
const REWARD: u64 = 330_000_000;
const P99: Duration = Duration::from_millis(1_500);
const CEILING: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    uncles: u64,
    /// How many scripts the shares name as fallbacks, or one each.
    fallbacks: Option<u64>,
    /// Fifteen payees every share names, and one of its own that folds, which wakes its
    /// fallback. The fifteen then fold in a second pass, each through every fallback.
    second_pass: bool,
}

fn number(kind: &str, n: u64) -> [u8; 32] {
    hubledger::sha256(format!("{kind} {n}").as_bytes())
}

/// Every kind of script a list can name, by turns.
fn script(kind: &str, n: u64) -> Vec<u8> {
    let h = number(kind, n);
    match n % 5 {
        0 => [&[0x76, 0xa9, 0x14][..], &h[..20], &[0x88, 0xac]].concat(),
        1 => [&[0xa9, 0x14][..], &h[..20], &[0x87]].concat(),
        2 => [&[0x00, 0x14][..], &h[..20]].concat(),
        3 => [&[0x00, 0x20][..], &h[..]].concat(),
        _ => [&[0x51, 0x20][..], &h[..]].concat(),
    }
}

fn share(case: &Case, n: u64, height: u32, prev: Key32, listed: bool) -> NodeShare {
    let mut payees: Vec<Payee> = (0..if listed { LIST } else { 0 })
        .map(|i| match case.second_pass {
            true if i > 0 => Payee {
                script: script("shared payee", i),
                part: (1 << 28) + u32::from(i == 1) * ((1 << 28) - 1),
            },
            true => Payee {
                script: script("payee", n),
                part: 1,
            },
            false => Payee {
                script: script("payee", n * LIST + i),
                part: 1 << 28,
            },
        })
        .collect();
    payees.sort();
    NodeShare {
        hash: Key32(number("share", n)),
        prev,
        height,
        bits: BITS,
        payee: script("hub", case.fallbacks.map_or(n, |f| n % f)),
        payees,
        uncles: vec![],
        btc_hash: Key32(number("header", n)),
        time: 1_700_000_000 + 10 * height,
    }
}

/// A chain long enough for a mature window, and the share that pays it.
fn chain_of(case: &Case, p: WindowParams) -> (ShareIndex, NodeShare) {
    let mut index = ShareIndex::default();
    let mut prev = Key32::default();
    let mut n = 0;
    // The genesis share, the window, and the shares not yet mature above it.
    for height in 0..=p.window_shares + p.maturity_skip {
        let listed = (1..=p.window_shares).contains(&height);
        let mut s = share(case, n, height, prev, listed);
        n += 1;
        for _ in 0..if listed { case.uncles } else { 0 } {
            let uncle = share(case, n, height, prev, true);
            n += 1;
            s.uncles.push(uncle.hash);
            index.insert(uncle);
        }
        prev = s.hash;
        index.insert_confirmed(s);
    }
    let paying = index.get(&prev).unwrap().clone();
    (index, paying)
}

fn coinbase(index: &ShareIndex, paying: &NodeShare, p: WindowParams) -> Vec<TxOut> {
    let win: Vec<WindowShare> = window(index, paying, CHAIN, p)
        .unwrap()
        .into_iter()
        .map(|w| w.0)
        .collect();
    assert_eq!(win.len(), p.window_shares as usize);
    let limits = Limits::for_chain(CHAIN);
    payee::compute(&win, REWARD, None, None, CHAIN, &limits)
        .unwrap()
        .outputs
}

/// The most memory this process has held, where the system says.
fn peak_mib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

#[test]
#[ignore = "a benchmark: run it in a release build"]
fn a_full_hostile_window_is_attributed_in_time() {
    let runs: usize = std::env::var("RUNS").map_or(100, |r| r.parse().unwrap());
    let p = WindowParams::default();
    let cases = [
        Case {
            name: "no uncles, 40 fallbacks",
            uncles: 0,
            fallbacks: Some(40),
            second_pass: false,
        },
        Case {
            name: "3 uncles, 40 fallbacks",
            uncles: 3,
            fallbacks: Some(40),
            second_pass: false,
        },
        Case {
            name: "3 uncles, every fallback another",
            uncles: 3,
            fallbacks: None,
            second_pass: false,
        },
        Case {
            name: "3 uncles, 15 payees folding in a second pass",
            uncles: 3,
            fallbacks: None,
            second_pass: true,
        },
    ];
    let mut late = Vec::new();
    for case in &cases {
        let (index, paying) = chain_of(case, p);
        let coinbase = coinbase(&index, &paying, p);
        let hub = script("hub", 1);
        let mut times = Vec::with_capacity(runs);
        let mut fold = None;
        for _ in 0..runs {
            let start = Instant::now();
            let a = attribute(&index, &paying, &coinbase, &hub, CHAIN, p).unwrap();
            times.push(start.elapsed());
            fold = Some(a.fold);
        }
        times.sort();
        let at = |q: usize| times[(runs * q).div_ceil(100).max(1) - 1];
        let (p99, max) = (at(99), times[runs - 1]);
        let entries = u64::from(p.window_shares) * (1 + case.uncles) * LIST;
        println!(
            "{}: {entries} entries, {runs} runs: p50 {:?}, p99 {p99:?}, max {max:?}; \
             peak memory {:?} MiB; {:?}",
            case.name,
            at(50),
            peak_mib(),
            fold.unwrap(),
        );
        if p99 > P99 || max > CEILING {
            late.push(case.name);
        }
    }
    assert!(late.is_empty(), "over the limits: {late:?}");
}
