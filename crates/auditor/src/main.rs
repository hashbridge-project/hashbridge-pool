//! `auditor run | watch | evidence` (Phase plan 1.6). Exit code 2 when a rule fails.

use anyhow::{bail, Context, Result};
use auditor::{audit, AuditConfig, HttpSources, NodeSources, Report, Sources};
use clap::{Parser, Subcommand};
use hubledger::keys::{address_miner_id, parse_pubkey};
use hubledger::SigningKey;
use serde::Deserialize;

#[derive(Parser)]
#[command(
    name = "auditor",
    version,
    about = "Audit a HashBridge hub's accounting"
)]
struct Cli {
    #[arg(long, short, default_value = "auditor.toml")]
    config: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the five rules once and print a report.
    Run {
        /// Shares your miner saw accepted, for the receipt-parity check.
        #[arg(long)]
        accepted: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Re-run every N seconds; alert on new violations.
    Watch {
        #[arg(long, default_value_t = 60)]
        interval: u64,
    },
    /// Run once and print the evidence events (kind 1381) for any failure.
    Evidence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCfg {
    miner: MinerCfg,
    hub: HubCfg,
    sources: SourcesCfg,
    #[serde(default)]
    rules: RulesCfg,
    #[serde(default)]
    alerts: AlertsCfg,
    #[serde(default)]
    evidence: EvidenceCfg,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MinerCfg {
    /// The miner's npub. Without it, the miner is the one that mines as
    /// `payout_address` (or `payout_script`), identified by its address id
    /// (ADR-006 §6), and `nsec_file`, if set, only signs evidence.
    npub: Option<String>,
    nsec_file: Option<String>,
    payout_script: Option<String>,
    payout_address: Option<String>,
    donation_bps: Option<u16>,
    #[serde(default = "d_chain")]
    chain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubCfg {
    api_base: String,
    hub_npub: String,
}

/// Set one of `network` (a federated hub) or `bitcoind` (a standalone hub).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesCfg {
    /// Sharechain + chain + relay read API.
    network: Option<String>,
    /// The miner's own node; the hub's blocks and payouts are read from the chain.
    bitcoind: Option<NodeCfg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeCfg {
    rpc_url: String,
    rpc_cookie: Option<String>,
    rpc_user: Option<String>,
    rpc_password: Option<String>,
    /// First height to scan; blocks below it are not audited.
    #[serde(default)]
    from_height: u32,
    /// The JSON API of a P2Poolv2 node on the hub's sharechain (ADR-005): with
    /// it, P2Poolv2 blocks paying the hub are audited too.
    p2pool_api: Option<String>,
    p2pool_user: Option<String>,
    p2pool_password: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RulesCfg {
    credit_tolerance_ppm: u64,
    grace_blocks: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct AlertsCfg {
    webhook: String,
    exit_nonzero_on_violation: bool,
}

impl Default for AlertsCfg {
    fn default() -> Self {
        Self {
            webhook: String::new(),
            exit_nonzero_on_violation: true,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct EvidenceCfg {
    publish: bool,
}

fn d_chain() -> String {
    "regtest".into()
}

fn expand(p: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(h) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return format!("{h}/{rest}");
        }
    }
    p.to_string()
}

fn load(path: &str) -> Result<(AuditConfig, Box<dyn Sources>, AlertsCfg)> {
    let f: FileCfg =
        toml::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?)?;
    let key = match &f.miner.nsec_file {
        Some(p) => Some(SigningKey::parse(&std::fs::read_to_string(expand(p))?)?),
        None => None,
    };
    let expected_script = match (&f.miner.payout_script, &f.miner.payout_address) {
        (Some(s), _) => Some(hex::decode(s)?),
        (None, Some(a)) => Some(hubledger::btc::address_to_script(a, Some(&f.miner.chain))?),
        _ => None,
    };
    let miner_npub = match (&f.miner.npub, &expected_script) {
        (Some(n), _) => {
            let pk = parse_pubkey(n)?;
            if key.as_ref().is_some_and(|k| k.pubkey() != pk) {
                bail!("nsec_file does not match miner.npub");
            }
            pk
        }
        // Mining as the address binds it by construction, so rule 5's bound
        // script is the address's.
        (None, Some(script)) => address_miner_id(script),
        (None, None) => bail!("set miner.npub, or miner.payout_address for an address miner"),
    };
    let sources: Box<dyn Sources> = match (f.sources.network, f.sources.bitcoind) {
        (Some(network), None) => Box::new(HttpSources {
            hub_api: f.hub.api_base,
            network_api: network,
            publish: f.evidence.publish,
        }),
        (None, Some(n)) => {
            let rpc = hub_api::bitcoind::BitcoindRpc::new(
                &hub_api::config::BitcoindCfg {
                    rpc_url: n.rpc_url,
                    rpc_cookie: n.rpc_cookie.map(|c| expand(&c)),
                    rpc_user: n.rpc_user,
                    rpc_password: n.rpc_password,
                    ..Default::default()
                },
                &f.miner.chain,
            )?;
            let mut src =
                NodeSources::new(f.hub.api_base, rpc, expected_script.clone(), n.from_height);
            if let Some(api) = &n.p2pool_api {
                src = src.with_p2pool(
                    hub_api::p2pool_api::NodeApi::new(
                        api,
                        n.p2pool_user.as_deref(),
                        n.p2pool_password.as_deref(),
                        &f.miner.chain,
                    ),
                    Default::default(),
                );
            }
            Box::new(src)
        }
        _ => bail!("set exactly one of sources.network or sources.bitcoind"),
    };
    Ok((
        AuditConfig {
            miner_npub,
            miner_key: key,
            hub_npub: parse_pubkey(&f.hub.hub_npub)?,
            expected_script,
            donation_bps: f.miner.donation_bps,
            accepted_shares: None,
            grace_blocks: f.rules.grace_blocks,
            credit_tolerance_ppm: f.rules.credit_tolerance_ppm,
            chain: f.miner.chain,
        },
        sources,
        f.alerts,
    ))
}

fn print(r: &Report) {
    println!("hub    {}", r.hub_npub);
    println!("miner  {}", r.miner_npub);
    println!(
        "receipts {}  snapshots {}  blocks {}",
        r.receipts, r.snapshots_checked, r.blocks_checked
    );
    if r.blocks_checked > 0 {
        println!(
            "due {} sats, received {} sats",
            r.expected_sats, r.received_sats
        );
    }
    for (rule, st) in &r.rules {
        println!(
            "rule {rule}: {}",
            serde_json::to_string(st).unwrap().trim_matches('"')
        );
    }
    for f in &r.failures {
        println!("  FAIL rule {} {:?}: {}", f.rule, f.snapshot_seq, f.detail);
    }
}

fn alert(cfg: &AlertsCfg, r: &Report) {
    if !cfg.webhook.is_empty() && !r.ok() {
        let _ = ureq::post(&cfg.webhook).send_json(serde_json::to_value(r).unwrap());
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let (mut cfg, src, alerts) = load(&cli.config)?;
    match cli.cmd {
        Cmd::Run { accepted, json } => {
            cfg.accepted_shares = accepted;
            let r = audit(&cfg, src.as_ref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print(&r);
            }
            alert(&alerts, &r);
            if !r.ok() && alerts.exit_nonzero_on_violation {
                std::process::exit(2);
            }
        }
        Cmd::Evidence => {
            let r = audit(&cfg, src.as_ref())?;
            for e in &r.evidence {
                println!("{}", serde_json::to_string(e)?);
            }
            if !r.ok() && alerts.exit_nonzero_on_violation {
                std::process::exit(2);
            }
        }
        Cmd::Watch { interval } => loop {
            match audit(&cfg, src.as_ref()) {
                Ok(r) => {
                    if r.ok() {
                        eprintln!(
                            "ok: {} receipts, {} snapshots, {} blocks",
                            r.receipts, r.snapshots_checked, r.blocks_checked
                        );
                    } else {
                        print(&r);
                        alert(&alerts, &r);
                    }
                }
                Err(e) => eprintln!("audit failed to run: {e:#}"),
            }
            std::thread::sleep(std::time::Duration::from_secs(interval));
        },
    }
    Ok(())
}
