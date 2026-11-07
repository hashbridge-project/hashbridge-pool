//! `hb-hub`: run a standalone hub against a bitcoind (spec §4, "Standalone it is a
//! solo/PPLNS community pool"). Federation membership needs the P2Poolv2-based
//! sidecar (Phase 2); until then `hb-devnet` runs federated hubs in one process.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use hub_api::bitcoind::BitcoindRpc;
use hub_api::store::Store;
use hub_api::{api, stratum, Engine, HubConfig};
use hubledger::SigningKey;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(name = "hb-hub", version, about = "HashBridge hub")]
struct Cli {
    #[arg(long, short, default_value = "hub.toml")]
    config: String,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a new wallet's descriptors, and print its first address: set that as
    /// `identity.payout_address`, and this file as `wallet.descriptor_file`.
    NewWallet {
        /// mainnet, testnet4, signet or regtest
        #[arg(long)]
        chain: String,
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Run the hub (default).
    Run,
    /// Validate the config and print it resolved, its passwords and tokens blanked.
    ConfigCheck,
    /// Hand the hub to a new signing key (kind 1382). Stop the hub first; it then
    /// runs on the new key, and from each path's next snapshot on only that key signs.
    RotateKey {
        /// The new key, as a hex secret or nsec. Created if the file does not exist.
        #[arg(long)]
        new_key_file: std::path::PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    // Its first address goes in the config, so this one runs without one.
    if let Some(Cmd::NewWallet { chain, out }) = &cli.cmd {
        return new_wallet(chain, out);
    }
    let cfg = HubConfig::from_toml(&std::fs::read_to_string(&cli.config)?)?;
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::ConfigCheck => {
            let key = cfg.hub_key()?;
            println!("{}", toml::to_string_pretty(&cfg.redacted())?);
            println!("# hub npub: {}", key.npub());
            println!("# payout script: {}", hex::encode(cfg.payout_script()?));
            if let Some(u) = &cfg.upstream {
                let list = hub_api::pools::PoolList::builtin(&cfg.network.chain);
                for (i, p) in u.pools().iter().enumerate() {
                    println!(
                        "# upstream pool {i} {}: {}",
                        p.name,
                        hub_api::pools::describe(&list.label(&p.pool, &p.jds, &p.authority_pubkey))
                    );
                }
                if let Some(w) = u.failover_warning() {
                    println!("# warning: {w}");
                }
            }
            Ok(())
        }
        Cmd::RotateKey { new_key_file } => rotate_key(&cfg, &new_key_file),
        Cmd::NewWallet { .. } => unreachable!("handled above"),
        Cmd::Run => run(cfg).await,
    }
}

fn rotate_key(cfg: &HubConfig, new_key_file: &std::path::Path) -> Result<()> {
    let db = cfg
        .storage
        .db_path
        .as_deref()
        .context("storage.db_path is not set: this hub keeps nothing to rotate")?;
    let old = cfg.hub_key()?;
    let new = if new_key_file.exists() {
        SigningKey::parse(&std::fs::read_to_string(new_key_file)?)?
    } else {
        let key = SigningKey::generate();
        write_secret(new_key_file, &key.nsec())?;
        println!("Wrote a new key to {}", new_key_file.display());
        key
    };
    let mut store = Store::open(Some(db), &cfg.storage.synchronous, old.pubkey())?;
    // A running hub would keep signing with the old key past the line drawn here. It
    // takes a snapshot every refresh, which shows from any container or machine.
    let now_ms = hubledger::util::now_ms();
    if let Some(last) = store.last_snapshot_ms()? {
        let age = now_ms.saturating_sub(last) / 1000;
        if age < 90 {
            anyhow::bail!(
                "this database took a snapshot {age} s ago: stop the hub first. \
                 If it is stopped, try again in {} s",
                90 - age
            );
        }
    }
    let now_s = now_ms / 1000;
    let (rotation, _) = store.rotate_key(&old, &new, &cfg.network.chain, now_s)?;
    println!("Hub key rotated: {} -> {}", old.npub(), new.npub());
    println!("Rotation event {}", rotation.id);
    println!(
        "Effective from snapshot {} (federation) and {} (upstream).",
        rotation.tag("effective_seq").unwrap_or("?"),
        rotation.tag("effective_seq_upstream").unwrap_or("?"),
    );
    println!("Now set identity.hub_nsec_file to the new key and start the hub. Its relays");
    println!("get both events; miners' auditors follow the chain from the key they know.");
    Ok(())
}

fn new_wallet(chain: &str, out: &std::path::Path) -> Result<()> {
    if out.exists() {
        anyhow::bail!("{} exists: it may hold funds", out.display());
    }
    let (external, change) = hub_api::wallet::new_descriptors(chain)?;
    let address = hub_api::wallet::first_address(&external, &change, chain)?;
    write_secret(out, &format!("{external}\n{change}\n"))?;
    println!(
        "Wrote {}. It holds the hub's hot key: back it up.",
        out.display()
    );
    println!("First address: {address}");
    Ok(())
}

fn write_secret(path: &std::path::Path, secret: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(secret.as_bytes())?;
    Ok(())
}

async fn run(cfg: HubConfig) -> Result<()> {
    let key = cfg.hub_key()?;
    let chain = Arc::new(BitcoindRpc::new(&cfg.bitcoind, &cfg.network.chain)?);
    tracing::info!(npub = %key.npub(), chain = %cfg.network.chain, "starting hub");
    let engine = Arc::new(Mutex::new(Engine::new(
        cfg.clone(),
        key,
        chain,
        None,
        None,
    )?));

    if cfg.wallet.descriptor_file.is_some() {
        let node = Arc::new(BitcoindRpc::new(&cfg.bitcoind, &cfg.network.chain)?);
        let upstream = cfg.upstream_payout_script()?;
        let wallet = hub_api::wallet::HubWallet::open(
            &cfg.wallet,
            &cfg.network.chain,
            &cfg.payout_script()?,
            upstream.as_deref(),
            node,
        )?;
        let e = engine.clone();
        std::thread::spawn(move || hub_api::wallet::run(e, wallet));
    }

    // One job feed per path (TDR 06 §5.1): the federation's, from the node or
    // the hub's own template, and the upstream path's, from the hub's template.
    // A listener follows its path's feed, or both on a split port (§5.3).
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    if let Some(url) = &cfg.sidecar.node_url {
        let payout_address =
            hub_api::bitcoind::script_to_address(&cfg.payout_script()?, &cfg.network.chain)?;
        tracing::info!(%url, %payout_address, "serving work from the HashBridge node (ADR-006)");
        tokio::spawn(hub_api::node_link::run(
            engine.clone(),
            tx.clone(),
            hub_api::node_link::NodeLinkCfg {
                url: url.clone(),
                token: cfg.sidecar.node_token.clone().unwrap_or_default(),
                payout_address,
            },
        ));
    }
    if cfg.sidecar.node_url.is_some() {
        match &cfg.sidecar.api_url {
            Some(api_url) => {
                tracing::info!(%api_url, "paying federated blocks from the node's window");
                tokio::spawn(hub_api::fedwatch::run(
                    engine.clone(),
                    hub_api::fedwatch::FedWatchCfg {
                        api_url: api_url.clone(),
                        api_user: cfg.sidecar.api_user.clone(),
                        api_password: cfg.sidecar.api_password.clone(),
                        params: Default::default(),
                        poll_ms: 5_000,
                    },
                ));
            }
            None => {
                tracing::warn!("sidecar.api_url is not set: federated blocks will not be paid out")
            }
        }
    }
    tokio::spawn(stratum::run_driver(
        engine.clone(),
        tx,
        cfg.bitcoind.tip_poll_ms,
    ));
    if engine.lock().unwrap().upstream_enabled() {
        match &cfg.upstream {
            // The pool's custom jobs, with solo jobs in its outages (TDR 06 §5.2).
            Some(u) => {
                tracing::info!(pool = %u.pool, jds = %u.jds, "serving the upstream path: custom jobs for the SV2 pool");
                tokio::spawn(hub_api::sv2_upstream::run(engine.clone(), up_tx.clone()));
            }
            None => tracing::info!(
                "serving the upstream path: solo jobs on the hub's template (no [upstream] pool)"
            ),
        }
        tokio::spawn(stratum::run_upstream_driver(
            engine.clone(),
            up_tx,
            cfg.bitcoind.tip_poll_ms,
        ));
    }
    // The upstream FPPS accounting (TDR 06 step 5): days settled and the
    // pool's payments read, the chain reads outside the engine lock.
    if engine.lock().unwrap().upstream_accounting_enabled() {
        tokio::spawn(hub_api::engine::fpps::run(
            engine.clone(),
            cfg.bitcoind.tip_poll_ms,
        ));
    }
    // split=auto's daily federation fraction (TDR 06 step 6): the share
    // chain read from the node's API, outside the engine lock.
    if engine.lock().unwrap().auto_available() {
        tracing::info!("split=auto: the federation fraction follows the share chain");
        tokio::spawn(hub_api::engine::split_auto::run(
            engine.clone(),
            cfg.bitcoind.tip_poll_ms.max(1_000),
        ));
    }
    // Each connection is a file descriptor: the listeners' caps are held to
    // what the process may open, less what the hub needs besides.
    let ports = stratum::fit_to_open_files(&cfg.stratum);
    for s in &ports {
        let l = tokio::net::TcpListener::bind(&s.listen).await?;
        tracing::info!(listen = %s.listen, path = %s.path, max_sessions = s.max_sessions, "stratum listening");
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
    }
    for url in &cfg.identity.relays {
        let (engine, url) = (engine.clone(), url.clone());
        std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || hub_api::relay::run(engine, url))?;
    }
    let l = tokio::net::TcpListener::bind(&cfg.api.listen).await?;
    tracing::info!(listen = %cfg.api.listen, public_base_url = %cfg.api.public_base_url, "api listening");
    if let Some(warning) = api::origin_warning(&cfg.api) {
        tracing::warn!("{warning}");
    }
    let api = tokio::spawn(api::serve(engine.clone(), l));
    tokio::select! {
        r = api => { r??; }
        _ = tokio::signal::ctrl_c() => { tracing::info!("shutting down"); }
        _ = hub_api::poisoned(engine.clone(), std::time::Duration::from_secs(1)) => {
            // A panic under the engine's lock: every task that takes it now
            // panics too. Exit, so that the restart policy brings the hub back
            // from its database, which has every share and payout already.
            tracing::error!("a task panicked holding the engine's lock: exiting, to be restarted");
            std::process::exit(70);
        }
    }
    engine.lock().unwrap().persist();
    Ok(())
}
