//! Load-test one hub's engine with simulated workers (Phase plan 1.10). Prints a
//! Markdown report (or JSON with `--json`) and exits non-zero if the gate fails.
//!
//!   scripts/cargo.sh run --release -p harness --bin hb-loadtest -- --duration 24h --db /target/load.sqlite

use anyhow::Result;
use clap::Parser;
use harness::load::{self, LoadConfig};

#[derive(Parser)]
#[command(name = "hb-loadtest", about = "HashBridge hub storage load test")]
struct Cli {
    /// Run length: 90s, 10m, 24h.
    #[arg(long, default_value = "60s")]
    duration: String,
    #[arg(long, default_value_t = 2000)]
    workers: usize,
    #[arg(long, default_value_t = 4)]
    workers_per_miner: usize,
    /// Mean seconds between shares per worker.
    #[arg(long, default_value_t = 15.0)]
    share_interval: f64,
    /// Grinding threads (default: cores - 1).
    #[arg(long)]
    threads: Option<usize>,
    #[arg(long, default_value_t = 30)]
    refresh_secs: u64,
    /// SQLite file to write (kept afterwards). Default: a temp file, deleted.
    #[arg(long)]
    db: Option<String>,
    /// full | normal
    #[arg(long, default_value = "normal")]
    synchronous: String,
    /// `[storage] retention_shares`, to run the hourly prune under load
    #[arg(long)]
    retention_shares: Option<String>,
    /// Grind each worker's shares before the clock starts (runs up to ~7 refreshes).
    #[arg(long)]
    pregrind: bool,
    #[arg(long)]
    json: bool,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();
    let cli = Cli::parse();
    let mut cfg = LoadConfig {
        workers: cli.workers,
        workers_per_miner: cli.workers_per_miner,
        share_interval_secs: cli.share_interval,
        duration: load::parse_duration(&cli.duration)?,
        refresh_secs: cli.refresh_secs,
        db_path: cli.db,
        synchronous: cli.synchronous,
        retention_shares: cli.retention_shares,
        pregrind: cli.pregrind,
        ..Default::default()
    };
    if let Some(t) = cli.threads {
        cfg.threads = t;
    }
    eprintln!(
        "hb-loadtest: {} workers, {:?}, {} threads, synchronous={}",
        cfg.workers, cfg.duration, cfg.threads, cfg.synchronous
    );
    let report = load::run(&cfg)?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.markdown());
    }
    if !report.gate_ok() {
        std::process::exit(1);
    }
    Ok(())
}
