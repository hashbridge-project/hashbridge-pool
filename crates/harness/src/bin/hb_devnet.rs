//! `hb-devnet`: a whole federation on one machine. Hubs, federation, simulated
//! chain and CPU miners; every N seconds it audits every miner and prints a status line.

use anyhow::Result;
use clap::Parser;
use harness::{Devnet, DevnetConfig};
use hub_api::config::CheatFlags;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "hb-devnet",
    about = "Run a local HashBridge federation with CPU miners"
)]
struct Cli {
    #[arg(long, default_value_t = 3)]
    hubs: usize,
    #[arg(long, default_value_t = 2)]
    miners_per_hub: usize,
    #[arg(long, default_value_t = 3330)]
    base_port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Difficulty of a block on the simulated chain (lower = more blocks).
    #[arg(long, default_value_t = 1.0 / 64.0)]
    bitcoin_difficulty: f64,
    #[arg(long, default_value_t = 1.0 / 512.0)]
    federation_difficulty: f64,
    #[arg(long, default_value_t = 1.0 / 4096.0)]
    local_difficulty: f64,
    /// Make hub N cheat: e.g. `--cheat 1:underpay`. Flags: drop_share, undercount,
    /// underpay, substitute_script, withhold_receipt, stale_proof, wrong_rate,
    /// short_list, phantom_miner (`tests/node.rs` catches the last two,
    /// with rules 6 and 7; payee lists exist only behind a HashBridge node).
    #[arg(long)]
    cheat: Vec<String>,
    /// Seconds between audits of every miner (0 = never).
    #[arg(long, default_value_t = 20)]
    audit_every: u64,
    /// Stop after this many seconds (0 = run until Ctrl-C).
    #[arg(long, default_value_t = 0)]
    duration: u64,
}

fn parse_cheat(s: &str) -> Result<(usize, CheatFlags)> {
    let (h, f) = s
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("--cheat takes HUB:FLAG"))?;
    let mut c = CheatFlags::default();
    match f {
        "drop_share" => c.drop_share = true,
        "undercount" => c.undercount = true,
        "underpay" => c.underpay = true,
        "substitute_script" => c.substitute_script = true,
        "withhold_receipt" => c.withhold_receipt = true,
        "stale_proof" => c.stale_proof = true,
        "short_list" => c.short_list = true,
        "phantom_miner" => c.phantom_miner = true,
        "wrong_rate" => c.wrong_rate = true,
        "fake_fallback" => c.fake_fallback = true,
        other => anyhow::bail!("unknown cheat {other}"),
    }
    Ok((h.parse()?, c))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = DevnetConfig {
        hubs: cli.hubs,
        miners_per_hub: cli.miners_per_hub,
        base_port: cli.base_port,
        bind_host: cli.bind.clone(),
        bitcoin_difficulty: cli.bitcoin_difficulty,
        federation_difficulty: cli.federation_difficulty,
        local_difficulty: cli.local_difficulty,
        cheats: cli
            .cheat
            .iter()
            .map(|c| parse_cheat(c))
            .collect::<Result<_>>()?,
        ..Default::default()
    };
    let net = Devnet::start(cfg).await?;
    println!("network read API  {}", net.network_url);
    for h in &net.hubs {
        println!(
            "hub {}  {}  api {}  stratum {}",
            h.index,
            h.key.npub(),
            h.api_url,
            h.stratum_addr
        );
    }
    for m in &net.miners {
        println!("miner hub {}  user {}", m.hub, m.user);
    }
    net.start_mining();

    let t0 = std::time::Instant::now();
    let mut last_audit = std::time::Instant::now();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        let (shares, blocks) = {
            let f = net.fed.lock().unwrap();
            (f.shares().len(), f.blocks().len())
        };
        let accepted: u64 = net
            .miners
            .iter()
            .map(|m| m.stats.accepted.load(Ordering::Relaxed))
            .sum();
        println!(
            "height {}  local shares {accepted}  hub-shares {shares}  federation blocks {blocks}",
            net.chain.height()
        );
        if cli.audit_every > 0 && last_audit.elapsed() >= Duration::from_secs(cli.audit_every) {
            last_audit = std::time::Instant::now();
            for i in 0..net.miners.len() {
                match net.audit(i, 2).await {
                    Ok(r) => println!(
                        "  audit {:<40} hub {}  rules {:?}  due {} recv {}{}",
                        net.miners[i].user,
                        net.miners[i].hub,
                        r.rules
                            .values()
                            .map(|s| serde_json::to_string(s)
                                .unwrap()
                                .trim_matches('"')
                                .to_string())
                            .collect::<Vec<_>>(),
                        r.expected_sats,
                        r.received_sats,
                        if r.ok() {
                            String::new()
                        } else {
                            format!("  VIOLATIONS {:?}", r.failed_rules())
                        }
                    ),
                    Err(e) => println!("  audit {} failed to run: {e:#}", net.miners[i].user),
                }
            }
        }
        if cli.duration > 0 && t0.elapsed() >= Duration::from_secs(cli.duration) {
            break;
        }
    }
    net.shutdown();
    Ok(())
}
