//! `hb-hub`: run a standalone hub against a bitcoind (spec §4, "Standalone it is a
//! solo/PPLNS community pool"). Federation membership needs the P2Poolv2-based
//! sidecar (Phase 2); until then `hb-devnet` runs federated hubs in one process.

use anyhow::Result;
use clap::{Parser, Subcommand};
use hub_api::bitcoind::BitcoindRpc;
use hub_api::{api, stratum, Engine, HubConfig};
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
    /// Run the hub (default).
    Run,
    /// Validate the config and print it resolved.
    ConfigCheck,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = HubConfig::from_toml(&std::fs::read_to_string(&cli.config)?)?;
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::ConfigCheck => {
            let key = cfg.hub_key()?;
            println!("{}", toml::to_string_pretty(&cfg)?);
            println!("# hub npub: {}", key.npub());
            println!("# payout script: {}", hex::encode(cfg.payout_script()?));
            Ok(())
        }
        Cmd::Run => run(cfg).await,
    }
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

    let (tx, rx) = tokio::sync::watch::channel(None);
    if let Some(url) = &cfg.sidecar.stratum_url {
        let user = match &cfg.sidecar.stratum_user {
            Some(u) => u.clone(),
            None => {
                hub_api::bitcoind::script_to_address(&cfg.payout_script()?, &cfg.network.chain)?
            }
        };
        tracing::info!(%url, %user, "proxying miners into the P2Poolv2 node (ADR-005)");
        tokio::spawn(hub_api::upstream::run(
            engine.clone(),
            tx.clone(),
            hub_api::upstream::UpstreamCfg {
                url: url.clone(),
                user,
                password: cfg.sidecar.stratum_password.clone(),
            },
        ));
    }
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
    if cfg.sidecar.stratum_url.is_some() || cfg.sidecar.node_url.is_some() {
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
    for s in &cfg.stratum {
        let l = tokio::net::TcpListener::bind(&s.listen).await?;
        tracing::info!(listen = %s.listen, path = %s.path, "stratum listening");
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), rx.clone()));
    }
    let l = tokio::net::TcpListener::bind(&cfg.api.listen).await?;
    tracing::info!(listen = %cfg.api.listen, "api listening");
    let api = tokio::spawn(api::serve(engine.clone(), l));
    tokio::select! {
        r = api => { r??; }
        _ = tokio::signal::ctrl_c() => { tracing::info!("shutting down"); }
    }
    engine.lock().unwrap().persist();
    Ok(())
}
