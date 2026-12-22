//! `hb-hub`: run a standalone hub against a bitcoind (spec §4, "Standalone it is a
//! solo/PPLNS community pool"). Federation membership needs the P2Poolv2-based
//! sidecar (Phase 2); until then `hb-devnet` runs federated hubs in one process.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use hub_api::bitcoind::BitcoindRpc;
use hub_api::store::Store;
use hub_api::wallet::HubWallet;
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
        /// Encrypt it (HBENC1) under this key file, created if it does not exist: set it as
        /// `wallet.descriptor_key_file`.
        #[arg(long)]
        key_file: Option<std::path::PathBuf>,
        /// Encrypt it under the passphrase in this environment variable: set its name as
        /// `wallet.descriptor_passphrase_env`.
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Also write the public descriptors here, for a watch-only hub (`wallet.psbt_dir`)
        /// whose signer keeps `--out`.
        #[arg(long)]
        watch_only_out: Option<std::path::PathBuf>,
    },
    /// Encrypt a plain descriptor file (HBENC1, ChaCha20-Poly1305) under a key file or a
    /// passphrase. The plain file is left as it is: delete it once the encrypted one loads.
    EncryptWallet {
        #[arg(long = "in")]
        input: std::path::PathBuf,
        #[arg(long)]
        out: std::path::PathBuf,
        /// The key file, 32 bytes raw or 64 hex digits; created if it does not exist.
        #[arg(long)]
        key_file: Option<std::path::PathBuf>,
        /// The environment variable holding the passphrase.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Sign a PSBT a watch-only hub wrote to `wallet.psbt_dir` with the private descriptors,
    /// for the hub to check and send. Name the output `<kind>-<txid>.signed.psbt` beside it.
    SignPsbt {
        /// The private descriptor file (plain or encrypted).
        #[arg(long)]
        wallet: std::path::PathBuf,
        #[arg(long = "in")]
        input: std::path::PathBuf,
        #[arg(long)]
        out: std::path::PathBuf,
        #[arg(long)]
        key_file: Option<std::path::PathBuf>,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Write a fresh Stratum V2 Noise authority secret key file (mode 0600 on Unix)
    /// and print its base58check version-1 `authority_pubkey` to stdout.
    Sv2Key {
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Write a fresh mode B mint seed (`[ehash] seed_file`): 32 random bytes as 64 hex
    /// characters, mode 0600 on Unix. An existing file is kept unless `--force`.
    EhashInit {
        #[arg(long)]
        out: std::path::PathBuf,
        /// Replace an existing seed: every token its keysets signed becomes worthless
        /// to this hub.
        #[arg(long)]
        force: bool,
    },
    /// Run the hub (default).
    Run,
    /// Validate the config and print it resolved, its passwords and tokens blanked.
    ConfigCheck,
    /// Lift a miner's suspension from the hub's upstream path, or, without `--miner`, start
    /// the 24 h over in which the pool must accept what the hub sends it: for a stop whose
    /// cause is mended. Stop the hub first.
    UpstreamReset {
        /// The miner's public key, 64 hex digits, as the alert names it.
        #[arg(long)]
        miner: Option<String>,
    },
    /// Hold what the wallet spent to the database, and account for what it lacks. For a hub
    /// that froze its payments: its database is older than its wallet (a backup restored), or
    /// the wallet was used outside it. Stop the hub first. Without an option that writes, it
    /// says what is unaccounted for.
    Reconcile {
        /// Say what the other options would do, and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Write back each payment the chain has and the database lost, debiting its miners.
        #[arg(long)]
        adopt: bool,
        /// Credit back this recorded payment, whose coins another transaction has spent.
        #[arg(long, value_name = "TXID")]
        void_conflicted: Vec<String>,
        /// This spend of the wallet's coins was yours, and paid no miner.
        #[arg(long, value_name = "TXID")]
        ignore_operator_spend: Vec<String>,
        /// The highest snapshot number a relay or an auditor holds from this hub: the next one
        /// is numbered past it.
        #[arg(long, value_name = "SEQ")]
        snapshot_seq: Option<u32>,
    },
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
    match &cli.cmd {
        Some(Cmd::NewWallet {
            chain,
            out,
            key_file,
            passphrase_env,
            watch_only_out,
        }) => {
            let secret = wallet_secret(key_file.as_deref(), passphrase_env.as_deref(), true)?;
            return new_wallet(chain, out, secret.as_ref(), watch_only_out.as_deref());
        }
        Some(Cmd::EncryptWallet {
            input,
            out,
            key_file,
            passphrase_env,
        }) => {
            let secret = wallet_secret(key_file.as_deref(), passphrase_env.as_deref(), true)?
                .context("--key-file or --passphrase-env")?;
            return encrypt_wallet(input, out, &secret);
        }
        Some(Cmd::SignPsbt {
            wallet,
            input,
            out,
            key_file,
            passphrase_env,
        }) => {
            let secret = wallet_secret(key_file.as_deref(), passphrase_env.as_deref(), false)?;
            let text = hub_api::walletcrypt::read_descriptor_text(
                &wallet.to_string_lossy(),
                secret.as_ref(),
            )?;
            let signed = hub_api::wallet::sign_psbt(&text, &std::fs::read(input)?)?;
            hub_api::walletcrypt::write_private(out, &signed)?;
            println!("Signed {} into {}", input.display(), out.display());
            return Ok(());
        }
        Some(Cmd::Sv2Key { out }) => {
            return sv2_key(out);
        }
        Some(Cmd::EhashInit { out, force }) => {
            return ehash_init(out, *force);
        }
        _ => {}
    }
    let cfg = HubConfig::from_toml(&std::fs::read_to_string(&cli.config)?)?;
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::ConfigCheck => {
            let key = cfg.hub_key()?;
            println!("{}", toml::to_string_pretty(&cfg.redacted())?);
            println!("# hub npub: {}", key.npub());
            println!("# payout script: {}", hex::encode(cfg.payout_script()?));
            if let Some(sv2_kp) = cfg.sv2_authority_key()? {
                println!("# sv2 authority pubkey: {}", sv2_kp.encode_pubkey());
            }
            if let Some(line) = hub_api::config::ehash_summary(&cfg) {
                let file = cfg.ehash.seed_file.as_deref().unwrap_or_default();
                let seed = hub_api::config::load_ehash_seed(file)?;
                if *seed == key.secret_bytes() {
                    anyhow::bail!("[ehash] seed_file {file} holds the hub's own secret key");
                }
                println!("# {line}");
                if let Err(e) = hub_api::config::ehash_gate(&cfg, |k| std::env::var(k).ok()) {
                    println!("# warning: {e}");
                }
            }
            if let Some(u) = &cfg.upstream {
                let list = hub_api::pools::PoolList::builtin(&cfg.network.chain);
                for (i, p) in u.pools().iter().enumerate() {
                    println!(
                        "# upstream pool {i} {}: {}",
                        p.name,
                        hub_api::pools::describe(&list.label_with_protocol(
                            &p.protocol,
                            &p.pool,
                            &p.jds,
                            &p.authority_pubkey
                        ))
                    );
                }
                if let Some(w) = u.failover_warning() {
                    println!("# warning: {w}");
                }
                for w in u.backup_fee_warnings() {
                    println!("# warning: {w}");
                }
                if let Some(w) = u.miner_accounts_warning() {
                    println!("# warning: {w}");
                }
            }
            Ok(())
        }
        Cmd::RotateKey { new_key_file } => rotate_key(&cfg, &new_key_file),
        Cmd::UpstreamReset { miner } => {
            let miner = miner
                .map(|m| {
                    hubledger::Key32::from_hex(&m)
                        .map_err(|e| anyhow::anyhow!("--miner {m}: 64 hex digits: {e}"))
                })
                .transpose()?;
            let db = cfg
                .storage
                .db_path
                .as_deref()
                .context("storage.db_path is not set: this hub keeps nothing to reset")?;
            // A running hub keeps these in memory, and would write over this.
            let _lock = hub_api::store::lock_database(db)?;
            let mut store =
                Store::open(Some(db), &cfg.storage.synchronous, cfg.hub_key()?.pubkey())?;
            println!(
                "{}",
                match (store.reset_upstream(miner.as_ref())?, &miner) {
                    (true, Some(m)) => format!("miner {} may mine upstream again", m.hex()),
                    (false, Some(m)) => format!("nothing is held against miner {}", m.hex()),
                    (_, None) => "the pool's 24 h start over".to_string(),
                }
            );
            Ok(())
        }
        Cmd::Reconcile {
            dry_run,
            adopt,
            void_conflicted,
            ignore_operator_spend,
            snapshot_seq,
        } => {
            let txids = |l: Vec<String>| -> Result<Vec<hubledger::Key32>> {
                l.iter()
                    .map(|s| {
                        hubledger::btc::from_display_hex(s)
                            .map(hubledger::Key32)
                            .map_err(|e| anyhow::anyhow!("{s} is not a txid: {e:?}"))
                    })
                    .collect()
            };
            let ask = hub_api::reconcile::Ask {
                dry_run,
                adopt,
                void_conflicted: txids(void_conflicted)?,
                ignore_operator_spend: txids(ignore_operator_spend)?,
                snapshot_seq,
            };
            // The RPC client and the wallet block.
            tokio::task::spawn_blocking(move || reconcile(&cfg, &ask)).await?
        }
        Cmd::NewWallet { .. }
        | Cmd::EncryptWallet { .. }
        | Cmd::SignPsbt { .. }
        | Cmd::Sv2Key { .. }
        | Cmd::EhashInit { .. } => {
            unreachable!("handled above")
        }
        Cmd::Run => {
            if cfg.network.chain == "mainnet"
                && std::env::var("HB_ALLOW_MAINNET").as_deref() != Ok("1")
            {
                anyhow::bail!(
                    "mainnet is not enabled without HB_ALLOW_MAINNET=1 \
                     (no release has been audited for real funds)"
                );
            }
            run(cfg).await
        }
    }
}

fn reconcile(cfg: &HubConfig, ask: &hub_api::reconcile::Ask) -> Result<()> {
    let db = cfg
        .storage
        .db_path
        .as_deref()
        .context("storage.db_path is not set: this hub keeps nothing to reconcile")?;
    anyhow::ensure!(
        std::path::Path::new(db).exists(),
        "{db} does not exist: nothing to reconcile"
    );
    // A running hub keeps its ledger in memory, and would write over this.
    let _lock = (!ask.dry_run)
        .then(|| hub_api::store::lock_database(db))
        .transpose()?;
    // A dry run reads: it neither upgrades the database nor writes the wallet's own files.
    let hub = cfg.hub_key()?.pubkey();
    let mut store = if ask.dry_run {
        Store::open_inspect(db, hub)?
    } else {
        Store::open(Some(db), &cfg.storage.synchronous, hub)?
    };
    let now_ms = hubledger::util::now_ms();
    store.set_witness_file(cfg.wallet.witness_file.as_ref().map(Into::into));
    let fresh = hubledger::scoring::ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
    let (mut state, meta) = store.load(fresh)?;
    let payout = cfg.payout_script()?;
    let cold = cfg
        .wallet
        .cold_sweep_address
        .as_deref()
        .map(|a| hubledger::btc::address_to_script(a, Some(&cfg.network.chain)))
        .transpose()
        .map_err(|e| anyhow::anyhow!("wallet.cold_sweep_address: {e:?}"))?;
    let own = hub_api::reconcile::Own {
        payout_script: &payout,
        cold_script: cold.as_deref(),
        witness_file: cfg.wallet.witness_file.as_deref().map(std::path::Path::new),
        now_ms,
    };
    let node = BitcoindRpc::new(&cfg.bitcoind, &cfg.network.chain)?;
    let report = if cfg.wallet.descriptor_file.is_some() {
        let upstream = cfg.upstream_payout_script()?;
        let (w, chain, upstream) = (&cfg.wallet, &cfg.network.chain, upstream.as_deref());
        let node = Arc::new(node);
        if ask.dry_run {
            let mut seen = HubWallet::open_inspect(w, chain, &payout, upstream, node)?;
            seen.wallet.sync()?;
            hub_api::reconcile::reconcile(&mut store, &mut state, meta, &seen.wallet, &own, ask)?
        } else {
            let mut wallet = HubWallet::open(w, chain, &payout, upstream, node)?;
            wallet.sync()?;
            hub_api::reconcile::reconcile(&mut store, &mut state, meta, &wallet, &own, ask)?
        }
    } else if ask.dry_run {
        let node = node.inspecting();
        hub_api::reconcile::reconcile(&mut store, &mut state, meta, &node, &own, ask)?
    } else {
        hub_api::reconcile::reconcile(&mut store, &mut state, meta, &node, &own, ask)?
    };
    for l in &report.lines {
        println!("{l}");
    }
    if report.open.is_empty() {
        if ask.dry_run {
            println!("Nothing was written.");
        }
        return Ok(());
    }
    for o in &report.open {
        println!("STILL OPEN: {o}");
    }
    anyhow::bail!("{} things are unaccounted for", report.open.len())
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
    // The new key must not be the mint's seed: the hub would refuse to start with both.
    if cfg.ehash.enabled {
        let file = cfg.ehash.seed_file.as_deref().unwrap_or_default();
        let seed = hub_api::config::load_ehash_seed(file)?;
        if *seed == new.secret_bytes() {
            anyhow::bail!(
                "the new key is [ehash] seed_file {file}'s seed: the hub's key and the mint's \
                 seed must differ"
            );
        }
    }
    let _lock = hub_api::store::lock_database(db)?;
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

/// The secret `--key-file` or `--passphrase-env` names; a key file that does not exist is
/// made, when `create`.
fn wallet_secret(
    key_file: Option<&std::path::Path>,
    passphrase_env: Option<&str>,
    create: bool,
) -> Result<Option<hub_api::walletcrypt::WalletSecret>> {
    if let Some(f) = key_file {
        if create && !f.exists() {
            hub_api::walletcrypt::new_key_file(f)?;
            println!(
                "Wrote a new key file {}: back it up apart from the wallet.",
                f.display()
            );
        }
    }
    let key_file = key_file.map(|f| f.to_string_lossy().into_owned());
    hub_api::walletcrypt::WalletSecret::from_config(key_file.as_deref(), passphrase_env)
}

fn new_wallet(
    chain: &str,
    out: &std::path::Path,
    secret: Option<&hub_api::walletcrypt::WalletSecret>,
    watch_only_out: Option<&std::path::Path>,
) -> Result<()> {
    if out.exists() {
        anyhow::bail!("{} exists: it may hold funds", out.display());
    }
    let (external, change) = hub_api::wallet::new_descriptors(chain)?;
    let address = hub_api::wallet::first_address(&external, &change, chain)?;
    let text = zeroize::Zeroizing::new(format!("{}\n{}\n", *external, *change));
    match secret {
        Some(s) => {
            let sealed = hub_api::walletcrypt::encrypt(text.as_bytes(), s)?;
            hub_api::walletcrypt::write_private(out, &sealed)?;
        }
        None => write_secret(out, &text)?,
    }
    println!(
        "Wrote {}{}. It holds the hub's hot key: back it up.",
        out.display(),
        if secret.is_some() { ", encrypted" } else { "" }
    );
    if let Some(w) = watch_only_out {
        let (ext, chg) = hub_api::wallet::public_descriptors(&external, &change, chain)?;
        write_secret(w, &format!("{ext}\n{chg}\n"))?;
        println!(
            "Wrote {}: the public descriptors, for a hub with wallet.psbt_dir whose signer keeps {}.",
            w.display(),
            out.display()
        );
    }
    println!("First address: {address}");
    Ok(())
}

fn encrypt_wallet(
    input: &std::path::Path,
    out: &std::path::Path,
    secret: &hub_api::walletcrypt::WalletSecret,
) -> Result<()> {
    if out.exists() {
        anyhow::bail!("{} exists", out.display());
    }
    let text = hub_api::walletcrypt::read_descriptor_text(&input.to_string_lossy(), None)?;
    let sealed = hub_api::walletcrypt::encrypt(text.as_bytes(), secret)?;
    // It must open before the plain file is let go.
    let back = hub_api::walletcrypt::decrypt(&sealed, secret)?;
    anyhow::ensure!(
        *back == *text,
        "the encrypted file does not open to the same text"
    );
    hub_api::walletcrypt::write_private(out, &sealed)?;
    println!(
        "Wrote {}. Point wallet.descriptor_file at it, with wallet.descriptor_key_file or \
         wallet.descriptor_passphrase_env, and delete {} once the hub loads it.",
        out.display(),
        input.display()
    );
    Ok(())
}

fn sv2_key(out: &std::path::Path) -> Result<()> {
    if out.exists() {
        anyhow::bail!("{} exists", out.display());
    }
    let kp = hub_api::config::Sv2AuthorityKey::generate();
    let secret = zeroize::Zeroizing::new(format!("{}\n", kp.encode_secret()));
    write_secret(out, &secret)?;
    println!("{}", kp.encode_pubkey());
    Ok(())
}

fn ehash_init(out: &std::path::Path, force: bool) -> Result<()> {
    if out.exists() && !force {
        anyhow::bail!(
            "{} exists: a mint's seed is never replaced by accident (--force replaces it, \
             and every token its keysets signed with it)",
            out.display()
        );
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed[..]);
    let text = zeroize::Zeroizing::new(format!("{}\n", hex::encode(&seed[..])));
    // Written beside it and renamed over it: a full disk leaves the old seed, or none.
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    write_secret(&tmp, &text)?;
    if let Err(e) = std::fs::rename(&tmp, out) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    println!("Wrote a mode B mint seed to {}", out.display());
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
    let mut f = options.open(path)?;
    f.write_all(secret.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

async fn run(cfg: HubConfig) -> Result<()> {
    hub_api::config::ehash_gate(&cfg, |k| std::env::var(k).ok())?;
    let key = cfg.hub_key()?;
    if cfg.ehash.enabled {
        tracing::warn!(
            chain = %cfg.network.chain,
            "EXPERIMENTAL MODE B eHash ENABLED: this hub is a Cashu mint for its mode B miners \
             (amendment 54); tokens are claims on this hub alone"
        );
    }
    let sv2_authority = cfg.sv2_authority_key()?;
    // Held until the process ends.
    let _db_lock = cfg
        .storage
        .db_path
        .as_deref()
        .map(hub_api::store::lock_database)
        .transpose()?;
    let chain = Arc::new(BitcoindRpc::new(&cfg.bitcoind, &cfg.network.chain)?);
    tracing::info!(npub = %key.npub(), chain = %cfg.network.chain, "starting hub");
    let engine = Arc::new(Mutex::new(Engine::new_with_sv2_pubkey(
        cfg.clone(),
        key,
        chain,
        None,
        None,
        sv2_authority.as_ref().map(|k| k.encode_pubkey()),
    )?));
    // Nothing is paid, or signed anew, until the wallet and the relays were asked whether this
    // database is as new as the hub (B9).
    engine.lock().unwrap().hold_until_reconciled();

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
                let watch = hub_api::fedwatch::FedWatchCfg {
                    api_url: api_url.clone(),
                    api_user: cfg.sidecar.api_user.clone(),
                    api_password: cfg.sidecar.api_password.clone(),
                    params: Default::default(),
                    poll_ms: 5_000,
                };
                tokio::spawn(hub_api::node_health::run(engine.clone(), watch.clone()));
                tokio::spawn(hub_api::fedwatch::run(engine.clone(), watch));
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
            // Miners' own accounts have links of their own (`accounts`).
            Some(_) if !cfg.operator_fpps() => tracing::info!(
                "serving the upstream path to miners' own pool accounts only: the hub mines for \
                 no account of its own, and owes nobody FPPS (allow_operator_fpps)"
            ),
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
        tracing::info!(
            listen = %s.listen,
            protocol = %s.protocol,
            path = %s.path,
            max_sessions = s.max_sessions,
            "stratum listening"
        );
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        if s.protocol == "sv2" {
            let kp = sv2_authority
                .clone()
                .context("identity.sv2_authority_key_file required for protocol = \"sv2\"")?;
            tokio::spawn(hub_api::sv2_ingress::serve(
                engine.clone(),
                l,
                s.clone(),
                feeds,
                kp,
            ));
        } else {
            tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
        }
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
    let shutdown = async {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    tokio::select! {
        r = api => { r??; }
        _ = shutdown => { tracing::info!("shutting down"); }
        _ = hub_api::poisoned(engine.clone(), std::time::Duration::from_secs(1)) => {
            // A panic under the engine's lock: every task that takes it now
            // panics too. Exit, so that the restart policy brings the hub back
            // from its database, which has every share and payout already.
            tracing::error!("a task panicked holding the engine's lock: exiting, to be restarted");
            std::process::exit(70);
        }
    }
    engine.lock().unwrap().stop_block_submitter();
    engine.lock().unwrap().persist();
    Ok(())
}
