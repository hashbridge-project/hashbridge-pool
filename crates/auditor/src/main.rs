//! `auditor run | watch | evidence` (Phase plan 1.6). Exit code 2 when a rule fails.

use anyhow::{bail, Context, Result};
use auditor::{audit, AuditConfig, EsploraReader, HttpSources, NodeSources, Report, Sources};
use clap::{Parser, Subcommand};
use hubledger::keys::{address_miner_id, parse_pubkey};
use hubledger::types::Path;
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
    /// The path to audit, federation or upstream; overrides `[miner] path`.
    #[arg(long, global = true)]
    path: Option<String>,
    /// The split your workers use, `auto` or the upstream percent (rule 10);
    /// overrides `[miner] split`.
    #[arg(long, global = true)]
    split: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the rules once and print a report.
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
    /// The path whose ledger to audit: federation (default) or upstream. The
    /// upstream path runs rules 1 to 5, 8 and 9, rule 3 against the hub's
    /// signed snapshot headers (TDR 06 §5.1).
    path: Option<String>,
    /// The split your workers' passwords name (`split=`, TDR 06 §5.3): the
    /// upstream percent, 0 to 100, or `"auto"`. Set, the federation audit
    /// runs rule 10 against it.
    split: Option<hub_api::config::SplitSetting>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubCfg {
    api_base: String,
    hub_npub: String,
}

/// Set one of `network` (the devnet's read API), `bitcoind` or `esplora`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesCfg {
    /// Sharechain + chain + relay read API.
    network: Option<String>,
    /// The miner's own node; the hub's blocks and payouts are read from the chain.
    bitcoind: Option<NodeCfg>,
    /// An Esplora API in place of a node (spec §8's community hub miner).
    esplora: Option<EsploraCfg>,
    /// NIP-01 relays: rule 3 compares the hub's headers against what it published
    /// there, and evidence goes there if `[evidence] publish`.
    #[serde(default)]
    relays: Vec<String>,
}

/// The chain from an Esplora API; see `auditor::esplora` for what it can't vouch for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EsploraCfg {
    url: String,
    /// First height to scan. Every later block is read in full, so keep it recent.
    #[serde(default)]
    from_height: u32,
    p2pool_api: Option<String>,
    p2pool_user: Option<String>,
    p2pool_password: Option<String>,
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
    /// Where the auditor keeps the hub's upstream terms chain between runs
    /// (rule 8: a history the hub rewrote fails). Unset, each run starts
    /// from what the hub serves.
    terms_file: Option<String>,
    /// Your copy of the federation's parameter file. Set, a hub on any other
    /// federation is refused.
    network_file: Option<String>,
    /// Where the auditor keeps what it has read between runs: the hub-share proofs,
    /// which cannot change, and the blocks scanned, so that a run reads only new ones.
    state_file: Option<String>,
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

fn parse_path(s: &str) -> Result<Path> {
    Path::parse(s).with_context(|| format!("path is federation or upstream, not {s}"))
}

/// What `load` returns: the audit settings, the sources, the alerts and the
/// terms file.
type Loaded = (AuditConfig, Box<dyn Sources>, AlertsCfg, Option<String>);

/// The terms chain kept in `file`, if any.
fn read_federation_id(file: &str) -> Result<String> {
    let text = std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
    let p = fed_sidecar::network::NetworkParams::parse(&text)
        .map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
    Ok(p.federation_id())
}

fn read_terms(file: Option<&str>) -> Result<Vec<hubledger::nostr::Event>> {
    match file.map(expand) {
        Some(f) if std::path::Path::new(&f).exists() => Ok(serde_json::from_str(
            &std::fs::read_to_string(&f).with_context(|| format!("reading {f}"))?,
        )
        .with_context(|| format!("{f}: a JSON list of kind-1383 events"))?),
        _ => Ok(vec![]),
    }
}

/// Keep the terms chain the hub served when rule 8 passed on it.
fn keep_terms(file: Option<&str>, r: &Report) {
    let Some(f) = file.map(expand) else { return };
    if r.terms.is_empty() || r.rules.get(&8) != Some(&auditor::Status::Pass) {
        return;
    }
    let json = serde_json::to_string_pretty(&r.terms).unwrap_or_default();
    if let Err(e) = std::fs::write(&f, json) {
        eprintln!("keeping the terms in {f}: {e}");
    }
}

/// A declared split: `auto` or the upstream percent.
fn parse_split(s: &hub_api::config::SplitSetting) -> Result<hub_api::split::Split> {
    s.split()
        .context("miner.split (or --split) is \"auto\" or an upstream percent, 0 to 100")
}

fn load(path: &str, ledger: Option<&str>, split: Option<&str>) -> Result<Loaded> {
    let f: FileCfg =
        toml::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?)?;
    let split = match split {
        Some(s) => Some(parse_split(&hub_api::config::SplitSetting::Name(s.into()))?),
        None => f.miner.split.as_ref().map(parse_split).transpose()?,
    };
    let ledger = match ledger.or(f.miner.path.as_deref()) {
        Some(p) => parse_path(p)?,
        None => Path::Federation,
    };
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
    let chain = f.miner.chain.clone();
    let (relays, publish) = (f.sources.relays, f.evidence.publish);
    let state_file = f.rules.state_file.as_deref().map(expand);
    let with_node_api = |src: NodeSources,
                         api: Option<String>,
                         user: Option<String>,
                         password: Option<String>| match api {
        Some(api) => src.with_p2pool(
            hub_api::p2pool_api::NodeApi::new(&api, user.as_deref(), password.as_deref(), &chain),
            Default::default(),
        ),
        None => src,
    };
    let sources: Box<dyn Sources> = match (f.sources.network, f.sources.bitcoind, f.sources.esplora)
    {
        (Some(network), None, None) => Box::new(HttpSources {
            hub_api: f.hub.api_base,
            network_api: network,
            publish,
        }),
        (None, Some(n), None) => {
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
            let src = NodeSources::new(f.hub.api_base, rpc, expected_script.clone(), n.from_height)
                .with_relays(relays, publish)
                .with_state_file(state_file.clone());
            Box::new(with_node_api(
                src,
                n.p2pool_api,
                n.p2pool_user,
                n.p2pool_password,
            ))
        }
        (None, None, Some(e)) => {
            let reader = EsploraReader::new(&e.url, &f.miner.chain);
            let src = NodeSources::new(
                f.hub.api_base,
                reader,
                expected_script.clone(),
                e.from_height,
            )
            .with_state_file(state_file.clone())
            .with_relays(relays, publish);
            Box::new(with_node_api(
                src,
                e.p2pool_api,
                e.p2pool_user,
                e.p2pool_password,
            ))
        }
        _ => bail!("set exactly one of sources.network, sources.bitcoind or sources.esplora"),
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
            path: ledger,
            known_terms: read_terms(f.rules.terms_file.as_deref())?,
            federation_id: f
                .rules
                .network_file
                .as_deref()
                .map(read_federation_id)
                .transpose()?,
            split,
        },
        sources,
        f.alerts,
        f.rules.terms_file,
    ))
}

fn print(r: &Report) {
    println!("hub    {}", r.hub_npub);
    println!("miner  {}", r.miner_npub);
    println!("path   {}", r.path.as_str());
    println!(
        "receipts {}  snapshots {}  blocks {}",
        r.receipts, r.snapshots_checked, r.blocks_checked
    );
    if r.blocks_checked > 0 || r.upstream_due_sats > 0 {
        println!(
            "due {} sats ({} upstream), received {} sats",
            r.expected_sats, r.upstream_due_sats, r.received_sats
        );
    }
    if r.upstream_days_checked > 0 {
        println!("upstream days recomputed {}", r.upstream_days_checked);
    }
    if r.relay_headers_checked > 0 {
        println!("relay headers compared {}", r.relay_headers_checked);
    }
    if r.snapshots_pruned_meanwhile > 0 {
        println!(
            "left out {} upstream snapshots the hub deleted between listing and serving them, as its retention may",
            r.snapshots_pruned_meanwhile
        );
    }
    if r.blocks_before_retention > 0 {
        println!(
            "left out {} blocks older than the hub keeps hub-shares for",
            r.blocks_before_retention
        );
    }
    if !r.fallbacks.is_empty() {
        let ms: u64 = r
            .fallbacks
            .iter()
            .map(|f| f.end_ms.unwrap_or(r.checked_ms).saturating_sub(f.start_ms))
            .sum();
        println!(
            "standalone {} times, {} minutes in all, its node gone: rule 7 leaves that work out",
            r.fallbacks.len(),
            ms / 60_000
        );
    }
    if r.unexplained_blocks > 0 {
        println!(
            "unexplained blocks {} ({} sats to the hub): this node's share chain has no window for them",
            r.unexplained_blocks, r.unexplained_sats
        );
    }
    for (rule, st) in &r.rules {
        println!(
            "rule {rule}: {}",
            serde_json::to_string(st).unwrap().trim_matches('"')
        );
    }
    if let Some(sp) = &r.split {
        println!("split {} (rule 10)", sp.declared);
        for d in &sp.days {
            let pct =
                |b: Option<u16>| b.map_or("-".to_string(), |b| format!("{:.2}%", b as f64 / 100.0));
            println!(
                "  {}  {} receipts{}  upstream {}  target {}{}",
                hub_api::sv2_upstream::day_label(d.day),
                d.receipts,
                if d.left_out > 0 {
                    format!(" ({} in outages left out)", d.left_out)
                } else {
                    String::new()
                },
                pct(d.upstream_bps),
                pct(d.target_bps),
                match d.fails {
                    Some(true) => "  FAIL",
                    Some(false) => "  ok",
                    None => "  not judged",
                }
            );
        }
        if let Some(p) = &sp.period {
            println!(
                "  {} to {}: {} receipts, upstream {}, target {}{}",
                hub_api::sv2_upstream::day_label(p.first_day),
                hub_api::sv2_upstream::day_label(p.last_day),
                p.receipts,
                p.upstream_bps
                    .map_or("-".to_string(), |b| format!("{:.2}%", b as f64 / 100.0)),
                p.target_bps
                    .map_or("-".to_string(), |b| format!("{:.2}%", b as f64 / 100.0)),
                match p.fails {
                    Some(true) => "  FAIL",
                    Some(false) => "  ok",
                    None => "  not judged (under 15,000 receipts)",
                }
            );
        }
        for o in &sp.outages {
            println!(
                "  outage {} .. {} left out: {}",
                o.start_ms,
                o.end_ms.map_or("open".to_string(), |e| e.to_string()),
                o.reason
            );
        }
        for n in &sp.notes {
            println!("  note: {n}");
        }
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
    let (mut cfg, src, alerts, terms_file) =
        load(&cli.config, cli.path.as_deref(), cli.split.as_deref())?;
    let terms_file = terms_file.as_deref();
    match cli.cmd {
        Cmd::Run { accepted, json } => {
            cfg.accepted_shares = accepted;
            let r = audit(&cfg, src.as_ref())?;
            keep_terms(terms_file, &r);
            src.save_state();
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
            keep_terms(terms_file, &r);
            src.save_state();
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
                    keep_terms(terms_file, &r);
                    src.save_state();
                    if !r.terms.is_empty() && r.rules.get(&8) == Some(&auditor::Status::Pass) {
                        cfg.known_terms = r.terms.clone();
                    }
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
