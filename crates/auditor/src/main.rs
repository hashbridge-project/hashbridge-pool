//! `auditor run | watch | evidence | forget` (Phase plan 1.6). Exit code 2 when a
//! rule fails, or when the hub leaves the audit unable to run (an answer not signed
//! by it, a list that never ends, one the audit cannot work with); 1 when the
//! auditor cannot run for its own reasons (its settings, its sources, a hub it
//! cannot reach).

use anyhow::{anyhow, bail, Context, Result};
use auditor::state::{self, Memory};
use auditor::{
    audit_guarded, AuditConfig, EsploraReader, HttpSources, NodeSources, Report, Sources,
};
use clap::{Parser, Subcommand};
use fed_sidecar::payee::Limits;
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
    /// Your own pool username for Arrangement 2 (`upstream=<pool_user>`, rules 10 & 11);
    /// overrides `[miner] account`.
    #[arg(long, global = true)]
    account: Option<String>,
    /// Path to JSON/TOML `{ "YYYY-MM-DD": <accepted_work> }` (UTC dates) pool
    /// statement file for rule 11(b); overrides `[miner.account] pool_days_file`.
    #[arg(long, global = true)]
    pool_days_file: Option<String>,
    /// Optional start time (`YYYY-MM-DD` UTC or Unix ms) scoping Arrangement 2
    /// mismatch checks (`L1`); overrides `[miner] account_since_ms`.
    #[arg(long, global = true)]
    account_since: Option<String>,
    /// Your mode B eHash wallet (hb-miner's `--wallet` file), whose redemptions rule
    /// 12(d) checks; overrides `[miner] ehash_wallet_file`.
    #[arg(long, global = true)]
    ehash_wallet: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the rules once and print a report.
    Run {
        /// Shares your miner saw accepted, for the receipt-parity check.
        #[arg(long)]
        accepted: Option<String>,
        /// Require exact equality for a drained worker.
        #[arg(long, conflicts_with = "accepted")]
        accepted_exact: Option<u64>,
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
    /// Forget what this auditor has seen of the hub (`[rules] state_file`'s audit
    /// part: the fee, rate and minimum it first published, its terms at the last
    /// read, its upstream path and the upstream dues kept), as after a change the
    /// operator announced. The chain scan is kept.
    Forget {
        /// Forget the chain scan instead, and keep what was seen of the hub.
        #[arg(long)]
        scan: bool,
    },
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
    /// Arrangement 2 (B#6) pool account: either a string (`account = "alice.s19"`)
    /// or a `[miner.account]` table (`user = "alice.s19"`, `pool_days_file = "..."`).
    account: Option<MinerAccountCfg>,
    /// Optional pool statement file (UTC dates) for rule 11(b) when `account` is a string.
    pool_days_file: Option<String>,
    /// Optional Arrangement-2 start timestamp (Unix ms, `L1`) scoping arrangement
    /// mismatch checks so switching between Arrangement 1 and 2 does not fail on
    /// historical receipts.
    account_since_ms: Option<u64>,
    /// Your mode B eHash wallet file (hb-miner's `--wallet`): rule 12(d) checks that
    /// each redemption in it was paid on chain as the hub's receipt promised.
    ehash_wallet_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MinerAccountCfg {
    User(String),
    Table(MinerAccountTable),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct MinerAccountTable {
    user: Option<String>,
    pool_days_file: Option<String>,
    since_ms: Option<u64>,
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
    /// A block you know is on the chain, from your wallet or a second explorer:
    /// the explorer's chain must hold it, and difficulty after it is held to its.
    anchor_height: Option<u32>,
    anchor_hash: Option<String>,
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
    /// which cannot change, and the blocks scanned, so that a run reads only new ones;
    /// and what it has seen of the hub, which the next run holds it to (the fee and
    /// payout minimum it first published, its terms chain at the last read, its
    /// upstream path, each upstream day's due). Runs that share it take turns.
    state_file: Option<String>,
    /// The most of your due a hub may hold back unpaid, whatever distribution minimum
    /// it publishes (default 10,000,000 sats).
    max_unpaid_sats: Option<u64>,
    /// The longest a hub's distribution interval may keep an upstream due waiting
    /// (default 7 days, the spec's).
    max_interval_days: Option<u32>,
    /// The most days after an upstream day a hub's terms may put its settlement
    /// (default 7, the most a hub takes).
    max_settle_days: Option<u32>,
    /// The most of a UTC day's outage time, as the hub lists it, that rule 10
    /// leaves out (default 21,600 s, 6 h): work in outage time past it counts.
    max_outage_secs_per_day: Option<u64>,
    /// The longest rule 5 waits a mode B miner's eHash hold before it counts a block's
    /// due, whatever the hub publishes (default 14 days, at most 30).
    max_ehash_hold_days: Option<f64>,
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
/// terms and state files.
struct Loaded {
    cfg: AuditConfig,
    src: Box<dyn Sources>,
    alerts: AlertsCfg,
    terms_file: Option<String>,
    state_file: Option<String>,
}

/// The federation by the miner's copy of its parameter file, which must be for the chain
/// audited and hold rules this build has: rules 5 to 7 rebuild windows by them.
fn read_network(file: &str, chain: &str) -> Result<fed_sidecar::network::NetworkParams> {
    let text = std::fs::read_to_string(expand(file)).map_err(|e| anyhow!("{file}: {e}"))?;
    let p =
        fed_sidecar::network::NetworkParams::parse(&text).map_err(|e| anyhow!("{file}: {e}"))?;
    if p.chain != chain {
        bail!("{file} is for {}, miner.chain is {chain}", p.chain);
    }
    p.check_build().map_err(|e| anyhow!("{file}: {e}"))?;
    Ok(p)
}

/// The terms chain kept in `file`, if any.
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

/// `p2pool_api` as the miner set it, unless it is still what `hb-miner init` prints
/// for a federated hub: an audit without it would judge no federated block.
fn node_api(api: Option<String>) -> Result<Option<String>> {
    match api {
        Some(a) if a.contains(['<', '>', ' ']) => bail!(
            "p2pool_api is {a:?}: set it to the HashBridge node read API your hub's operator \
             publishes, or leave it out, and no federated block is audited"
        ),
        a => Ok(a),
    }
}

fn parse_account_since(s: &str) -> Result<u64> {
    if let Ok(ms) = s.trim().parse::<u64>() {
        return Ok(ms);
    }
    let day = auditor::account::parse_date_day(s.trim()).with_context(|| {
        format!("--account-since must be YYYY-MM-DD (UTC) or Unix ms, got {s:?}")
    })?;
    Ok(day.saturating_mul(auditor::split::DAY_MS))
}

fn load(
    path: &str,
    ledger: Option<&str>,
    split: Option<&str>,
    account: Option<&str>,
    pool_days_file: Option<&str>,
    account_since: Option<&str>,
    ehash_wallet: Option<&str>,
) -> Result<Loaded> {
    let f: FileCfg =
        toml::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?)?;
    let split = match split {
        Some(s) => Some(parse_split(&hub_api::config::SplitSetting::Name(s.into()))?),
        None => f.miner.split.as_ref().map(parse_split).transpose()?,
    };
    let (cfg_account, cfg_pool_days, cfg_since_ms) = match &f.miner.account {
        Some(MinerAccountCfg::User(u)) => (
            Some(u.clone()),
            f.miner.pool_days_file.clone(),
            f.miner.account_since_ms,
        ),
        Some(MinerAccountCfg::Table(t)) => (
            t.user.clone(),
            t.pool_days_file.clone().or(f.miner.pool_days_file.clone()),
            t.since_ms.or(f.miner.account_since_ms),
        ),
        None => (
            None,
            f.miner.pool_days_file.clone(),
            f.miner.account_since_ms,
        ),
    };
    let account_since_ms = match account_since {
        Some(s) => Some(parse_account_since(s)?),
        None => cfg_since_ms,
    };
    let account = account.map(str::to_string).or(cfg_account);
    if let Some(ref u) = account {
        if !hubledger::account::valid_pool_user(u) {
            bail!("miner.account (or --account) {u:?} is not a valid pool_user");
        }
    }
    let pool_days_file = pool_days_file
        .map(str::to_string)
        .or(cfg_pool_days)
        .map(|p| std::path::PathBuf::from(expand(&p)));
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
    if let Some(d) = f.rules.max_ehash_hold_days {
        if !d.is_finite() || !(0.0..=30.0).contains(&d) {
            bail!("rules.max_ehash_hold_days must be 0 to 30, not {d}");
        }
    }
    let ehash_wallet_file = ehash_wallet
        .map(str::to_string)
        .or(f.miner.ehash_wallet_file.clone())
        .map(|p| std::path::PathBuf::from(expand(&p)));
    let chain = f.miner.chain.clone();
    let (relays, publish) = (f.sources.relays, f.evidence.publish);
    let state_file = f.rules.state_file.as_deref().map(expand);
    let network = f
        .rules
        .network_file
        .as_deref()
        .map(|file| read_network(file, &chain))
        .transpose()?;
    let limits = network.as_ref().map(|p| p.limits());
    let with_node_api = |src: NodeSources,
                         api: Option<String>,
                         user: Option<String>,
                         password: Option<String>| match api {
        Some(api) => src.with_p2pool(
            hub_api::p2pool_api::NodeApi::new(&api, user.as_deref(), password.as_deref(), &chain)
                .with_limits(limits.unwrap_or_else(|| Limits::for_chain(&chain))),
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
                node_api(n.p2pool_api)?,
                n.p2pool_user,
                n.p2pool_password,
            ))
        }
        (None, None, Some(e)) => {
            let mut reader = EsploraReader::new(&e.url, &f.miner.chain);
            match (e.anchor_height, &e.anchor_hash) {
                (Some(height), Some(hash)) => {
                    let hash = hubledger::btc::from_display_hex(hash)
                        .context("sources.esplora.anchor_hash: a block hash, 64 hex digits")?;
                    reader = reader.with_anchor(height, hubledger::Key32(hash));
                }
                (None, None) => {}
                _ => bail!("set both of sources.esplora.anchor_height and anchor_hash, or neither"),
            }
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
                node_api(e.p2pool_api)?,
                e.p2pool_user,
                e.p2pool_password,
            ))
        }
        _ => bail!("set exactly one of sources.network, sources.bitcoind or sources.esplora"),
    };
    Ok(Loaded {
        cfg: AuditConfig {
            miner_npub,
            miner_key: key,
            hub_npub: parse_pubkey(&f.hub.hub_npub)?,
            expected_script,
            donation_bps: f.miner.donation_bps,
            accepted_mode: Default::default(),
            accepted_shares: None,
            grace_blocks: f.rules.grace_blocks,
            credit_tolerance_ppm: f.rules.credit_tolerance_ppm,
            chain: f.miner.chain,
            path: ledger,
            known_terms: read_terms(f.rules.terms_file.as_deref())?,
            federation_id: network.as_ref().map(|p| p.federation_id()),
            limits,
            split,
            account,
            pool_days_file,
            account_since_ms,
            max_unpaid_sats: f.rules.max_unpaid_sats,
            max_interval_days: f.rules.max_interval_days,
            max_settle_days: f.rules.max_settle_days,
            max_outage_secs_per_day: f.rules.max_outage_secs_per_day,
            genesis_share_hash: network.map(|p| p.genesis_share_hash),
            clock: Default::default(),
            ehash_wallet_file,
            max_ehash_hold_days: f.rules.max_ehash_hold_days,
        },
        src: sources,
        alerts: f.alerts,
        terms_file: f.rules.terms_file,
        state_file,
    })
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
        let ms = r.fallbacks.iter().fold(0u64, |a, f| {
            a.saturating_add(f.end_ms.unwrap_or(r.checked_ms).saturating_sub(f.start_ms))
        });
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
    for (i, p) in r.upstream_pools.iter().enumerate() {
        println!(
            "upstream pool {i} {} ({}): {}",
            p.name, p.mining_url, p.label
        );
    }
    if let Some(sp) = &r.split {
        println!("split {} (rule 10)", sp.declared);
        for d in &sp.days {
            let pct =
                |b: Option<u16>| b.map_or("-".to_string(), |b| format!("{:.2}%", b as f64 / 100.0));
            println!(
                "  {}  {} receipts{}  upstream {}  target {}{}",
                auditor::day_label(d.day),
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
                auditor::day_label(p.first_day),
                auditor::day_label(p.last_day),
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
                "  outage listed {} .. {}: {}",
                o.start_ms,
                o.end_ms.map_or("open".to_string(), |e| e.to_string()),
                o.reason
            );
        }
        if !sp.outages.is_empty() {
            println!(
                "  (at most {} s of each day's listed outage time is left out, the earliest: max_outage_secs_per_day)",
                sp.max_outage_secs_per_day
            );
        }
        for n in &sp.notes {
            println!("  note: {n}");
        }
    }
    if let Some(ac) = &r.account {
        println!(
            "account {} (rule 11): {} receipts checked, {} pool shares checked",
            ac.account_id.map_or("-".to_string(), |a| a.short()),
            ac.receipts_checked,
            ac.pool_shares_checked
        );
        for d in &ac.days_checked {
            println!(
                "  {}  hub accepted {} ({} shares)  pool statement {}  {}",
                auditor::day_label(d.day),
                d.hub_accepted_work,
                d.hub_accepted_shares,
                d.pool_accepted_work,
                if d.fails { "FAIL" } else { "ok" }
            );
        }
    }
    for n in &r.notes {
        println!("note: {n}");
    }
    for f in &r.failures {
        println!("  FAIL rule {} {:?}: {}", f.rule, f.snapshot_seq, f.detail);
    }
}

fn alert(cfg: &AlertsCfg, r: &Report) {
    let has_not_judged = r.rules.values().any(|s| *s == auditor::Status::NotJudged);
    if cfg.webhook.is_empty() || (r.failures.is_empty() && !has_not_judged) {
        return;
    }
    send_webhook(cfg, r);
}

fn send_webhook(cfg: &AlertsCfg, r: &Report) {
    if cfg.webhook.is_empty() {
        return;
    }
    // Written straight to text: a JSON tree (`serde_json::Value`) cannot carry every
    // number a report can hold, and a report that fails is sent whatever it holds.
    match serde_json::to_string(r) {
        Ok(body) => {
            let _ = ureq::post(&cfg.webhook)
                .set("Content-Type", "application/json")
                .send_string(&body);
        }
        Err(e) => eprintln!("the report could not be written for the webhook: {e}"),
    }
}

/// An audit the hub stopped: said and sent where a failed rule would be. There is no
/// evidence to sign, since what the hub sent is not its signed word.
fn hub_stopped(cfg: &AuditConfig, alerts: &AlertsCfg, e: &anyhow::Error) {
    println!("hub    {}", cfg.hub_npub);
    println!("miner  {}", cfg.miner_npub);
    println!("the hub left the audit unable to run: {e:#}");
    if !alerts.webhook.is_empty() {
        let _ = ureq::post(&alerts.webhook).send_json(serde_json::json!({
            "hub_npub": cfg.hub_npub,
            "miner_npub": cfg.miner_npub,
            "path": cfg.path,
            "checked_ms": hubledger::util::now_ms(),
            "hub_fault": format!("{e:#}"),
        }));
    }
}

/// One run, its state kept: the scan by the sources, the hub by `memory`. With a
/// state file, the run holds its lock throughout and starts from what it holds,
/// which another run may have written since.
fn run_once(
    cfg: &AuditConfig,
    src: &dyn Sources,
    memory: &mut Memory,
    terms_file: Option<&str>,
    state_file: Option<&str>,
) -> Result<Report> {
    let _held = state_file
        .map(state::lock)
        .transpose()
        .map_err(|e| anyhow!(e))?;
    if let Some(file) = state_file {
        *memory = state::read_memory(file).map_err(|e| anyhow!(e))?;
    }
    let r = audit_guarded(cfg, src, memory)?;
    keep_terms(terms_file, &r);
    src.save_state();
    *memory = r.memory.clone();
    if let Some(file) = state_file {
        if let Err(e) = state::write_memory(file, memory) {
            eprintln!("keeping what this audit saw of the hub in {file}: {e}");
        }
    }
    Ok(r)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let reload = || {
        load(
            &cli.config,
            cli.path.as_deref(),
            cli.split.as_deref(),
            cli.account.as_deref(),
            cli.pool_days_file.as_deref(),
            cli.account_since.as_deref(),
            cli.ehash_wallet.as_deref(),
        )
    };
    let Loaded {
        mut cfg,
        mut src,
        alerts,
        terms_file,
        state_file,
    } = reload()?;
    let (terms_file, state_file) = (terms_file.as_deref(), state_file.as_deref());
    let mut memory = Memory::default();
    let exit = |code| {
        if alerts.exit_nonzero_on_violation {
            std::process::exit(code)
        }
    };
    let run = |cfg: &AuditConfig, src: &dyn Sources, memory: &mut Memory| {
        let r = run_once(cfg, src, memory, terms_file, state_file);
        if let Err(e) = &r {
            if auditor::hub_fault(e) {
                hub_stopped(cfg, &alerts, e);
            }
        }
        r
    };
    match cli.cmd {
        Cmd::Forget { scan } => {
            let Some(file) = state_file else {
                bail!("[rules] state_file is not set: there is nothing kept to forget");
            };
            let _held = state::lock(file).map_err(|e| anyhow!(e))?;
            let part = if scan { "scan" } else { "audit" };
            state::forget(file, part).map_err(|e| anyhow!(e))?;
            println!(
                "{file}: {}",
                if scan {
                    "the chain scan is forgotten; the next run reads the chain from the start"
                } else {
                    "what this auditor had seen of the hub is forgotten; the next run is a first one"
                }
            );
        }
        Cmd::Run {
            accepted,
            accepted_exact,
            json,
        } => {
            if let Some(raw) = accepted {
                let (n, mode) = auditor::parse_counter(&raw)?;
                cfg.accepted_mode = mode;
                cfg.accepted_shares = Some(n);
            } else if let Some(n) = accepted_exact {
                cfg.accepted_mode = auditor::AcceptedMode::Exact;
                cfg.accepted_shares = Some(n);
            }
            let r = match run(&cfg, src.as_ref(), &mut memory) {
                Ok(r) => r,
                Err(e) if auditor::hub_fault(&e) => {
                    exit(2);
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print(&r);
            }
            alert(&alerts, &r);
            if let Some(code) = report_exit_code(&r) {
                exit(code);
            }
        }
        Cmd::Evidence => {
            let r = match run(&cfg, src.as_ref(), &mut memory) {
                Ok(r) => r,
                Err(e) if auditor::hub_fault(&e) => {
                    exit(2);
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            for e in &r.evidence {
                println!("{}", serde_json::to_string(e)?);
            }
            if let Some(code) = report_exit_code(&r) {
                exit(code);
            }
        }
        Cmd::Watch { interval } => {
            let mut previous = None;
            loop {
                match run(&cfg, src.as_ref(), &mut memory) {
                    Ok(r) => {
                        if !r.terms.is_empty() && r.rules.get(&8) == Some(&auditor::Status::Pass) {
                            cfg.known_terms = r.terms.clone();
                        }
                        let severity = r.rule7_severity;
                        let mut intervals: Vec<_> = r
                            .fallbacks
                            .iter()
                            .map(|f| (f.start_ms, f.end_ms, f.snapshots.clone()))
                            .collect();
                        intervals.sort();
                        let changed = previous.as_ref().is_some_and(|(_, old)| *old != intervals);
                        if changed && r.ok() {
                            // Even a small newly excluded fallback can be material.
                            send_webhook(&alerts, &r);
                        }
                        if severity.is_none()
                            || !r.failures.is_empty()
                            || changed
                            || previous.as_ref().is_none_or(|(rank, _)| severity > *rank)
                            || r.rules.iter().any(|(&rule, &status)| {
                                rule != 7 && status == auditor::Status::NotJudged
                            })
                        {
                            handle_watch_report(&r, &alerts);
                        }
                        previous = Some((severity, intervals));
                    }
                    // A panic may have left the sources' state half changed: the next run
                    // reads with new ones.
                    Err(e) if e.is::<auditor::Panicked>() => match reload() {
                        Ok(fresh) => src = fresh.src,
                        Err(e) => eprintln!("reloading the sources after a panic: {e:#}"),
                    },
                    Err(e) if auditor::hub_fault(&e) => {}
                    Err(e) => eprintln!("audit failed to run: {e:#}"),
                }
                std::thread::sleep(std::time::Duration::from_secs(interval));
            }
        }
    }
    Ok(())
}

/// Process exit code for a completed audit report (`Cmd::Run` and `Cmd::Evidence`):
/// `Some(2)` on any rule failure, `Some(3)` when nothing failed but a rule was
/// `not_judged`, and `None` (exit 0) when all judged rules passed.
fn report_exit_code(r: &Report) -> Option<i32> {
    if !r.failures.is_empty() {
        Some(2)
    } else if r.has_not_judged() {
        Some(3)
    } else {
        None
    }
}

/// Handle a completed audit report inside `Cmd::Watch`: print status and fire
/// the configured webhook for both failures and `NotJudged` reports.
fn handle_watch_report(r: &Report, alerts: &AlertsCfg) {
    if r.ok() {
        eprintln!(
            "ok: {} receipts, {} snapshots, {} blocks",
            r.receipts, r.snapshots_checked, r.blocks_checked
        );
    } else if r.failures.is_empty() {
        eprintln!(
            "not judged: {} receipts, {} snapshots, {} blocks",
            r.receipts, r.snapshots_checked, r.blocks_checked
        );
        alert(alerts, r);
    } else {
        print(r);
        alert(alerts, r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    /// A webhook that takes one POST and hands its body back.
    fn webhook() -> (String, std::sync::mpsc::Receiver<String>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", l.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = tx.send(String::from_utf8(body).unwrap());
        });
        (url, rx)
    }

    #[test]
    fn the_parameter_file_is_held_to_the_chain_and_this_build() {
        let networks = concat!(env!("CARGO_MANIFEST_DIR"), "/../../networks");
        let live = format!("{networks}/legacy/testnet4-v1.toml");
        let next = format!("{networks}/testnet4.toml");
        let read = |file: &str, chain: &str| read_network(file, chain);
        assert_eq!(
            read(&live, "testnet4").unwrap().limits(),
            Limits::legacy("testnet4")
        );
        assert_eq!(
            read(&next, "testnet4").unwrap().limits(),
            Limits::for_chain("testnet4")
        );
        let e = read(&live, "signet").unwrap_err().to_string();
        assert!(e.contains("is for testnet4, miner.chain is signet"), "{e}");
        // Rules no build has: an audit by them would judge windows no node pays.
        let text = std::fs::read_to_string(&next).unwrap();
        let file = std::env::temp_dir().join(format!("hb-aud-net-{}.toml", std::process::id()));
        for (from, to, key) in [
            (
                "ruleset_version = 2",
                "ruleset_version = 3",
                "ruleset_version",
            ),
            ("max_payees = 16", "max_payees = 256", "max_payees"),
            (
                "window_shares = 120960",
                "window_shares = 25920",
                "window_shares",
            ),
        ] {
            assert!(text.contains(from));
            std::fs::write(&file, text.replace(from, to)).unwrap();
            let e = read(file.to_str().unwrap(), "testnet4").unwrap_err();
            assert!(e.to_string().contains(key), "{e}");
        }
        let _ = std::fs::remove_file(&file);
    }

    /// A report that fails goes to the webhook whatever it holds. One that held a
    /// number a JSON tree cannot carry (a u128 past u64, which a hub's `alpha_fp`
    /// could put in what the run remembers) panicked here instead, after the report
    /// was printed and before it was sent: `watch` ended and the miner was never told.
    #[test]
    fn a_failing_report_reaches_the_webhook_whatever_it_holds() {
        let mut r: Report = serde_json::from_value(serde_json::json!({
            "hub_npub": "11".repeat(32),
            "miner_npub": "22".repeat(32),
            "path": "federation",
            "checked_ms": 1,
            "rules": {},
            "failures": [{ "rule": 5, "snapshot_seq": null, "detail": "underpaid" }],
            "receipts": 0,
            "snapshots_checked": 0,
            "blocks_checked": 0,
            "expected_sats": 0,
            "received_sats": 0,
            "blocks_before_retention": 0,
            "evidence": [],
        }))
        .unwrap();
        r.memory.first_seen = Some(auditor::state::HubPolicy {
            seen_ms: 1,
            fee_bps: 100,
            donation_bps: 0,
            tolerance_sats: 0,
            receipts_retention_days: 30,
            interval_s: 0,
            alpha_fp: Some(1u128 << 64),
            q_work: None,
            rescale_log2_threshold: None,
        });
        let (url, got) = webhook();
        let cfg = AlertsCfg {
            webhook: url,
            exit_nonzero_on_violation: false,
        };
        alert(&cfg, &r);
        let body = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the webhook was posted to");
        let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sent["failures"][0]["rule"], 5);
        assert_eq!(sent["failures"][0]["detail"], "underpaid");
    }

    #[test]
    fn a_not_judged_report_also_reaches_the_webhook() {
        let r: Report = serde_json::from_value(serde_json::json!({
            "hub_npub": "11".repeat(32),
            "miner_npub": "22".repeat(32),
            "path": "federation",
            "checked_ms": 1,
            "rules": { "7": "not_judged" },
            "failures": [],
            "receipts": 0,
            "snapshots_checked": 0,
            "blocks_checked": 0,
            "expected_sats": 0,
            "received_sats": 0,
            "blocks_before_retention": 0,
            "evidence": [],
        }))
        .unwrap();
        let (url, got) = webhook();
        let cfg = AlertsCfg {
            webhook: url,
            exit_nonzero_on_violation: false,
        };
        alert(&cfg, &r);
        let body = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("NotJudged report must post to webhook");
        let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sent["rules"]["7"], "not_judged");
    }

    /// Y3 / E3: `Cmd::Watch`'s report handler fires the webhook on `NotJudged`
    /// reports (no failures, but at least one rule `not_judged`).
    #[test]
    fn watch_alerts_on_not_judged_report() {
        let r: Report = serde_json::from_value(serde_json::json!({
            "hub_npub": "11".repeat(32),
            "miner_npub": "22".repeat(32),
            "path": "federation",
            "checked_ms": 1,
            "rules": { "7": "not_judged" },
            "failures": [],
            "receipts": 0,
            "snapshots_checked": 0,
            "blocks_checked": 0,
            "expected_sats": 0,
            "received_sats": 0,
            "blocks_before_retention": 0,
            "evidence": [],
        }))
        .unwrap();
        assert!(!r.ok() && r.failures.is_empty());
        let (url, got) = webhook();
        let cfg = AlertsCfg {
            webhook: url,
            exit_nonzero_on_violation: false,
        };
        handle_watch_report(&r, &cfg);
        let body = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("Cmd::Watch must post NotJudged report to webhook");
        let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sent["rules"]["7"], "not_judged");
    }

    /// Z4 / R5: `report_exit_code` returns `Some(3)` on `NotJudged` (no failures),
    /// `Some(2)` on rule failure, and `None` (exit 0) on a clean pass.
    #[test]
    fn exit_code_is_3_on_not_judged_2_on_failure_and_none_on_pass() {
        let mk = |rules: serde_json::Value, failures: serde_json::Value| -> Report {
            serde_json::from_value(serde_json::json!({
                "hub_npub": "11".repeat(32),
                "miner_npub": "22".repeat(32),
                "path": "federation",
                "checked_ms": 1,
                "rules": rules,
                "failures": failures,
                "receipts": 0,
                "snapshots_checked": 0,
                "blocks_checked": 0,
                "expected_sats": 0,
                "received_sats": 0,
                "blocks_before_retention": 0,
                "evidence": [],
            }))
            .unwrap()
        };
        let pass = mk(
            serde_json::json!({ "1": "pass", "7": "n/a" }),
            serde_json::json!([]),
        );
        assert_eq!(report_exit_code(&pass), None);

        let nj = mk(
            serde_json::json!({ "1": "pass", "7": "not_judged" }),
            serde_json::json!([]),
        );
        assert_eq!(report_exit_code(&nj), Some(3));

        let fail = mk(
            serde_json::json!({ "5": "fail", "7": "not_judged" }),
            serde_json::json!([{ "rule": 5, "snapshot_seq": null, "detail": "underpaid" }]),
        );
        assert_eq!(report_exit_code(&fail), Some(2));
    }
}
