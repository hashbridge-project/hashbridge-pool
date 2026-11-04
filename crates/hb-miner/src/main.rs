//! `hb-miner init` (Phase plan 1.12) and `hb-miner mine`.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use hb_miner::client::{self, MinerConfig, MinerStats};
use hb_miner::{binding_event, BindingSpec};
use hubledger::canon::Envelope;
use hubledger::keys::parse_pubkey;
use hubledger::SigningKey;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "hb-miner", version, about = "HashBridge miner tools")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create or import a Nostr key, bind a payout address on a hub, print the stratum line.
    Init {
        /// Hub API base URL, e.g. https://hub.example
        #[arg(long)]
        hub_api: String,
        /// Payout address (segwit) for this chain.
        #[arg(long)]
        payout_address: Option<String>,
        /// Payout scriptPubKey as hex (instead of an address).
        #[arg(long)]
        payout_script: Option<String>,
        /// Short username for firmware that caps username length (3-24 chars, a-z0-9-).
        #[arg(long)]
        alias: Option<String>,
        /// Project donation in basis points (default: the hub's; 0 opts out).
        #[arg(long)]
        donation_bps: Option<u16>,
        /// Import an existing key (nsec or hex) instead of generating one.
        #[arg(long)]
        import: Option<String>,
        /// Where the key lives.
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value = "worker1")]
        worker: String,
        /// Make your per-miner page public (no NIP-98 needed).
        #[arg(long)]
        public: bool,
        /// Also publish the binding here, besides the relays the hub lists. Repeat for more.
        #[arg(long)]
        relay: Vec<String>,
        /// Bind for any hub (`d = any`) instead of this hub only.
        #[arg(long)]
        any_hub: bool,
    },
    /// Mine with the CPU against a stratum endpoint (signet/regtest/devnet).
    Mine {
        #[arg(long)]
        url: String,
        #[arg(long)]
        user: String,
        #[arg(long, default_value = "x")]
        password: String,
        #[arg(long, default_value_t = 1)]
        threads: usize,
    },
}

fn default_key_file() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".hashbridge").join("miner.nsec")
}

fn load_or_create_key(import: Option<String>, path: &PathBuf) -> Result<(SigningKey, bool)> {
    if let Some(k) = import {
        return Ok((SigningKey::parse(&k)?, true));
    }
    if path.exists() {
        return Ok((SigningKey::parse(&std::fs::read_to_string(path)?)?, false));
    }
    let k = SigningKey::generate();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, k.nsec())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((k, true))
}

#[allow(clippy::too_many_arguments)]
fn init(
    hub_api: String,
    payout_address: Option<String>,
    payout_script: Option<String>,
    alias: Option<String>,
    donation_bps: Option<u16>,
    import: Option<String>,
    key_file: Option<PathBuf>,
    worker: String,
    public: bool,
    any_hub: bool,
    relay: Vec<String>,
) -> Result<()> {
    let base = hub_api.trim_end_matches('/').to_string();
    let env: Envelope = ureq::get(&format!("{base}/hub"))
        .call()
        .context("reaching the hub")?
        .into_json()?;
    if !env.verify() {
        bail!("the hub's /hub response is not signed by its key");
    }
    let info = &env.body;
    let chain = info["chain"].as_str().unwrap_or("regtest").to_string();
    let hub = parse_pubkey(info["pubkey"].as_str().unwrap_or(""))?;
    if hub != env.hub_npub {
        bail!("hub announces a different key than it signs with");
    }

    let script = match (&payout_address, &payout_script) {
        (Some(a), None) => hubledger::btc::address_to_script(a, Some(&chain))?,
        (None, Some(s)) => hex::decode(s)?,
        _ => bail!("give exactly one of --payout-address or --payout-script"),
    };
    let key_path = key_file.unwrap_or_else(default_key_file);
    let (key, new) = load_or_create_key(import, &key_path)?;
    let now = hubledger::util::now_ms() / 1000;
    let ev = binding_event(
        &key,
        &BindingSpec {
            hub: if any_hub { None } else { Some(hub) },
            payout_script: &script,
            address: payout_address.as_deref(),
            donation_bps,
            alias: alias.as_deref(),
            chain: &chain,
            public,
        },
        now,
    );
    let resp = ureq::post(&format!("{base}/binding")).send_json(serde_json::to_value(&ev)?);
    match resp {
        Ok(_) => {}
        Err(ureq::Error::Status(_, r)) => bail!(
            "hub rejected the binding: {}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => return Err(e.into()),
    }
    // The hub's relays and the miner's own, so the binding outlives this hub's say-so.
    let mut relays = relay;
    for r in info["relays"].as_array().into_iter().flatten() {
        if let Some(r) = r.as_str().filter(|r| !relays.iter().any(|o| o == r)) {
            relays.push(r.to_string());
        }
    }
    let on_relays = hub_api::relay::publish_all(&relays, &ev);

    let stratum = info["stratum"]["federation"]
        .as_str()
        .unwrap_or("host:3333");
    let host = base
        .split("://")
        .nth(1)
        .unwrap_or(&base)
        .split(['/', ':'])
        .next()
        .unwrap_or("hub");
    let port = stratum.rsplit(':').next().unwrap_or("3333");
    let user = match &alias {
        Some(a) => format!("{a}.{worker}"),
        None => format!("{}.{worker}", key.npub()),
    };
    println!(
        "{} key: {}",
        if new { "Saved new" } else { "Using" },
        key_path.display()
    );
    println!("Your npub: {}", key.npub());
    println!("Binding published to the hub (event {}).", &ev.id[..16]);
    if !relays.is_empty() {
        println!("Binding on {on_relays} of {} relays.", relays.len());
    }
    println!();
    println!("Point your miner at:");
    println!("  URL:      stratum+tcp://{host}:{port}");
    println!("  Username: {user}");
    println!("  Password: x");
    println!();
    println!("Audit this hub with an auditor.toml like:");
    println!(
        "[miner]\nnpub = \"{}\"\nnsec_file = \"{}\"\npayout_script = \"{}\"\nchain = \"{chain}\"",
        key.npub(),
        key_path.display(),
        hex::encode(&script)
    );
    if let Some(b) = donation_bps {
        println!("donation_bps = {b}");
    }
    println!("[hub]\napi_base = \"{base}\"\nhub_npub = \"{}\"\n[sources]\nnetwork = \"<sharechain/chain read API>\"", hubledger::keys::npub_encode(&hub));
    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Init {
            hub_api,
            payout_address,
            payout_script,
            alias,
            donation_bps,
            import,
            key_file,
            worker,
            public,
            any_hub,
            relay,
        } => init(
            hub_api,
            payout_address,
            payout_script,
            alias,
            donation_bps,
            import,
            key_file,
            worker,
            public,
            any_hub,
            relay,
        ),
        Cmd::Mine {
            url,
            user,
            password,
            threads,
        } => {
            client::check_url(&url)?;
            let stop = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(MinerStats::default());
            let s2 = stats.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(10));
                tracing::info!(
                    accepted = s2.accepted.load(Ordering::Relaxed),
                    rejected = s2.rejected.load(Ordering::Relaxed),
                    stale = s2.stale.load(Ordering::Relaxed),
                    mhs = s2.hashes.swap(0, Ordering::Relaxed) as f64 / 10.0 / 1e6,
                    "miner"
                );
            });
            client::mine_forever(
                &MinerConfig {
                    url,
                    user,
                    password,
                    threads,
                },
                stop,
                stats,
            );
            Ok(())
        }
    }
}
