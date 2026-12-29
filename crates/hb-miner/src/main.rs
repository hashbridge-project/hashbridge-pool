//! `hb-miner init` (Phase plan 1.12) and `hb-miner mine`.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use hb_miner::client::{self, MinerConfig, MinerStats};
use hb_miner::ehash::{self as wallet, MintAmount, Session};
use hb_miner::{binding_event_with_mode, BindingSpec};
use hubledger::canon::Envelope;
use hubledger::keys::parse_pubkey;
use hubledger::nostr::PayoutMode;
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
        /// Overwrite an existing --key-file if --import names a different key.
        #[arg(long)]
        force: bool,
        /// Where the key lives.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Override the Stratum port printed in connection instructions.
        #[arg(long, value_parser = parse_nonzero_port)]
        stratum_port: Option<u16>,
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
        /// Payout mode: `a` on chain (the default), or `b` in eHash tokens minted
        /// against the settled balance (experimental; the hub must offer it).
        #[arg(long, default_value = "a", value_parser = parse_mode)]
        mode: PayoutMode,
    },
    /// Mint eHash (mode B) against your settled balance on the hub into a wallet file.
    EhashMint {
        #[arg(long)]
        hub_api: String,
        /// Your Nostr key (nsec or hex), as `init` saved it.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// The wallet file (JSON, mode 0600).
        #[arg(long)]
        wallet: PathBuf,
        /// Sats to mint (a pending mint this run finishes counts toward it).
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        amount: Option<u64>,
        /// Mint everything the hub says is mintable.
        #[arg(long)]
        all: bool,
        /// The hub's key (npub or hex): pinned, and every signed answer must be by it.
        #[arg(long)]
        hub_npub: Option<String>,
    },
    /// Show the wallet's proofs, checked with the hub; with --key-file, the mintable balance too.
    EhashBalance {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        hub_api: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        hub_npub: Option<String>,
        /// Do not contact the hub.
        #[arg(long)]
        offline: bool,
    },
    /// Take an amount out of the wallet as a cashuB token, printed on stdout.
    EhashSend {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        memo: Option<String>,
        #[arg(long)]
        hub_api: Option<String>,
        #[arg(long)]
        hub_npub: Option<String>,
    },
    /// Receive a cashuA/cashuB token from this wallet's hub, swapping it into fresh proofs.
    EhashReceive {
        #[arg(long)]
        wallet: PathBuf,
        /// Needed for a wallet bound to no hub yet: a token's own URL is not followed.
        #[arg(long)]
        hub_api: Option<String>,
        #[arg(long)]
        hub_npub: Option<String>,
        /// The token; `-` or nothing reads it from stdin (keeps it out of the process
        /// list and shell history).
        token: Option<String>,
    },
    /// Redeem eHash into an on-chain payment from the hub's next distribution.
    EhashRedeem {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        address: String,
        /// Sats to redeem (default: everything in the wallet).
        #[arg(long)]
        amount: Option<u64>,
        #[arg(long)]
        hub_api: Option<String>,
        #[arg(long)]
        hub_npub: Option<String>,
    },
    /// Finish interrupted mints, swaps and redemptions; set aside spent proofs; fetch redemption txids.
    EhashRestore {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        hub_api: Option<String>,
        /// Lets a mint the hub never received be sent again.
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        hub_npub: Option<String>,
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

fn parse_mode(s: &str) -> Result<PayoutMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "a" => Ok(PayoutMode::A),
        "b" => Ok(PayoutMode::B),
        _ => Err(format!("{s:?}: the payout mode is a or b")),
    }
}

fn parse_nonzero_port(s: &str) -> Result<u16, String> {
    let p: u16 = s
        .parse()
        .map_err(|_| format!("{s:?}: expected a port number 1..=65535"))?;
    if p == 0 {
        return Err("port must be 1..=65535".into());
    }
    Ok(p)
}

fn read_key(path: Option<PathBuf>) -> Result<SigningKey> {
    wallet::read_key_file(&path.unwrap_or_else(default_key_file))
}

fn parse_hub_npub(s: Option<String>) -> Result<Option<hubledger::Key32>> {
    s.map(|n| hubledger::keys::parse_pubkey(&n))
        .transpose()
        .context("--hub-npub must be an npub or 64 hex characters of a key")
}

/// A token from stdin, bounded as a token is.
fn read_token_stdin() -> Result<String> {
    let mut s = String::new();
    let mut input =
        std::io::Read::take(std::io::stdin(), hubledger::ehash::MAX_TOKEN_LEN as u64 + 2);
    std::io::Read::read_to_string(&mut input, &mut s).context("reading the token from stdin")?;
    let t = s.trim().to_string();
    wallet::wipe_string(&mut s);
    anyhow::ensure!(!t.is_empty(), "no token on stdin");
    Ok(t)
}

fn print_notes(s: &mut Session) {
    for n in s.notes.drain(..) {
        eprintln!("{n}");
    }
}

fn default_key_file() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".hashbridge").join("miner.nsec")
}

fn set_key_mode_0600(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting mode 0600 on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_key_atomic(path: &std::path::Path, key: &SigningKey, force: bool) -> Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} names no file", path.display()))?
        .to_string_lossy();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut created = None;
    for attempt in 0..32u32 {
        let tmp = dir.join(format!(
            ".{name}.tmp-{}-{nonce}-{attempt}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", tmp.display())),
        }
    }
    let (tmp, mut f) = created.context("could not create a temporary key file")?;
    let res = (|| -> Result<()> {
        std::io::Write::write_all(&mut f, key.nsec().as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    let renamed = res.and_then(|_| {
        #[cfg(windows)]
        if force {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(path, perms);
                }
                if let Err(e) = std::fs::remove_file(path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        return Err(e).with_context(|| format!("removing {}", path.display()));
                    }
                }
            }
        }
        #[cfg(not(windows))]
        let _ = force;
        std::fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))
    });
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return renamed;
    }
    set_key_mode_0600(path)?;
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn load_or_create_key(
    import: Option<String>,
    path: &std::path::Path,
    force: bool,
) -> Result<(SigningKey, bool)> {
    if let Some(k) = import {
        let imported = SigningKey::parse(&k).context("parsing --import key")?;
        if path.symlink_metadata().is_ok() {
            if !force {
                let raw = std::fs::read_to_string(path).with_context(|| {
                    format!(
                        "key file {} already exists and could not be read; pass --force to overwrite",
                        path.display()
                    )
                })?;
                match SigningKey::parse(&raw) {
                    Ok(existing) if existing.pubkey() == imported.pubkey() => {
                        set_key_mode_0600(path)?;
                        return Ok((imported, false));
                    }
                    Ok(existing) => {
                        bail!(
                            "key file {} already exists with a different key ({}); pass --force to overwrite",
                            path.display(),
                            existing.npub()
                        );
                    }
                    Err(e) => {
                        bail!(
                            "key file {} already exists and is not a valid key ({e}); pass --force to overwrite",
                            path.display()
                        );
                    }
                }
            }
            write_key_atomic(path, &imported, true)?;
            return Ok((imported, true));
        }
        write_key_atomic(path, &imported, false)?;
        return Ok((imported, true));
    }
    if path.exists() {
        return Ok((SigningKey::parse(&std::fs::read_to_string(path)?)?, false));
    }
    let k = SigningKey::generate();
    write_key_atomic(path, &k, false)?;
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
    force: bool,
    key_file: Option<PathBuf>,
    stratum_port: Option<u16>,
    worker: String,
    public: bool,
    any_hub: bool,
    relay: Vec<String>,
    mode: PayoutMode,
) -> Result<()> {
    let base = hub_api.trim_end_matches('/').to_string();
    // `/hub` is a few kilobytes; a hub that sends more is not read to the end.
    let env: Envelope = serde_json::from_reader(std::io::Read::take(
        ureq::get(&format!("{base}/hub"))
            .call()
            .context("reaching the hub")?
            .into_reader(),
        1 << 20,
    ))
    .context("the hub's /hub answer")?;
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
    let (key, new) = load_or_create_key(import, &key_path, force)?;
    let now = hubledger::util::now_ms() / 1000;
    let ev = binding_event_with_mode(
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
        mode,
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

    let (host, port) = stratum_endpoint(&base, info, stratum_port);
    let user = match &alias {
        Some(a) => format!("{a}.{worker}"),
        None => format!("{}.{worker}", key.npub()),
    };
    let p2pool_api = info["p2pool_api"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    println!(
        "{} key: {}",
        if new { "Saved new" } else { "Using" },
        key_path.display()
    );
    println!("Your npub: {}", key.npub());
    println!("Binding published to the hub (event {}).", &ev.id[..16]);
    if mode == PayoutMode::B {
        println!(
            "Payout mode B: mint your settled balance as eHash with `hb-miner ehash-mint --all`; what you leave unminted is paid on chain after the hub's hold_days."
        );
    }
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
    print!(
        "{}",
        auditor_toml(&Printed {
            npub: &key.npub(),
            nsec_file: &key_path.display().to_string(),
            script: &script,
            donation_bps,
            chain: &chain,
            hub_api: &base,
            hub_npub: &hubledger::keys::npub_encode(&hub),
            relays: &relays,
            federated: info["mode"] == "federated" || !info["federation_id"].is_null(),
            p2pool_api,
            interval_days: info["distribution"]["interval_days"].as_f64(),
            tip: chain_tip(&base),
        })
    );
    Ok(())
}

fn stratum_host(hub_url: &str) -> String {
    let without_scheme = hub_url.split_once("://").map_or(hub_url, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return format!("[{v6}]");
        }
    }
    match host_port.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            h.to_string()
        }
        _ => {
            if host_port.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host_port}]")
            } else if host_port.is_empty() {
                "hub".to_string()
            } else {
                host_port.to_string()
            }
        }
    }
}

fn stratum_endpoint(
    hub_url: &str,
    info: &serde_json::Value,
    port_override: Option<u16>,
) -> (String, u16) {
    let host = stratum_host(hub_url);
    let port = port_override
        .or_else(|| {
            ["federation", "split", "upstream"]
                .into_iter()
                .find_map(|key| {
                    info["stratum"][key]
                        .as_str()
                        .and_then(|listen| listen.rsplit_once(':'))
                        .and_then(|(_, p)| p.parse::<u16>().ok())
                        .filter(|&p| p > 0)
                })
        })
        .unwrap_or(3333);
    (host, port)
}

/// The chain's height as the hub's `/health` last read it, for where the audit
/// starts: blocks from before the miner mined here are none of its concern. `None`
/// when the hub does not say.
fn chain_tip(base: &str) -> Option<u32> {
    let r = ureq::get(&format!("{base}/health")).call().ok()?;
    let v: serde_json::Value =
        serde_json::from_reader(std::io::Read::take(r.into_reader(), 1 << 16)).ok()?;
    v["bitcoind"]["height"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
}

/// What `init` prints an auditor.toml from.
struct Printed<'a> {
    npub: &'a str,
    nsec_file: &'a str,
    script: &'a [u8],
    donation_bps: Option<u16>,
    chain: &'a str,
    hub_api: &'a str,
    hub_npub: &'a str,
    relays: &'a [String],
    /// The hub is on a federation (`/hub`'s `mode` or `federation_id`).
    federated: bool,
    /// The node read API advertised by `/hub` (`p2pool_api`), if any.
    p2pool_api: Option<&'a str>,
    /// `/hub`'s `distribution.interval_days`.
    interval_days: Option<f64>,
    /// The chain's height now, by the hub.
    tip: Option<u32>,
}

fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{007F}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The blocks after maturity rule 5 waits before an unpaid due fails it: the hub's
/// distribution interval, as blocks of ten minutes (at most 30 days of them), and a
/// day for the payment to confirm.
fn grace_blocks(interval_days: Option<f64>) -> u32 {
    let days = interval_days
        .filter(|d| d.is_finite())
        .unwrap_or(7.0)
        .clamp(0.0, 30.0);
    (days * 144.0).ceil() as u32 + 144
}

/// An auditor.toml that reads the chain from the miner's own node (or, commented, an
/// Esplora), as the miner guide does: the hub is the one thing it does not trust. For
/// a federated hub it names the node read API, which only its operator can give: an
/// audit without it judges no federated block, so it is left to fail until set.
fn auditor_toml(p: &Printed) -> String {
    let (port, dir) = match p.chain {
        "mainnet" => (8332, ""),
        "testnet4" => (48332, "testnet4/"),
        "signet" => (38332, "signet/"),
        _ => (18443, "regtest/"),
    };
    let esplora = match p.chain {
        "mainnet" => "https://mempool.space/api",
        "testnet4" => "https://mempool.space/testnet4/api",
        "signet" => "https://mempool.space/signet/api",
        _ => "http://127.0.0.1:3002",
    };
    let donation = p
        .donation_bps
        .map_or(String::new(), |b| format!("donation_bps = {b}\n"));
    let relays: Vec<String> = p.relays.iter().map(|r| toml_string(r)).collect();
    let from = match p.tip {
        Some(h) => format!(
            "from_height = {h}            # the chain's tip as you ran init, by the hub (your \
             node shows it too): blocks before you mined here are not yours to audit\n"
        ),
        None => "from_height = 0                 # the block you started mining at: every \
                 block from it on is read\n"
            .into(),
    };
    let node = if p.federated {
        match p.p2pool_api.map(str::trim).filter(|s| !s.is_empty()) {
            Some(api) => format!(
                "p2pool_api = {}   # HashBridge node read API advertised by /hub\n",
                toml_string(api)
            ),
            None => "# p2pool_api = \"https://hub.example/node\"   # ask this federated hub's \
                     operator for their HashBridge node read API; without it no federated block is audited\n"
                .into(),
        }
    } else {
        "# p2pool_api = \"<a HashBridge node's read API>\"   # for a federated hub\n".into()
    };
    let grace = grace_blocks(p.interval_days);
    format!(
        "[miner]\nnpub = {}\nnsec_file = {}\npayout_script = {}\n\
         chain = {}\n{donation}\n\
         [hub]\napi_base = {}\nhub_npub = {}\n\n\
         [sources]\nrelays = [{}]\n\n\
         [sources.bitcoind]              # your own node, the strongest check\n\
         rpc_url = \"http://127.0.0.1:{port}\"\n\
         rpc_cookie = \"~/.bitcoin/{dir}.cookie\"\n\
         {from}{node}\n\
         # No node? Instead of [sources.bitcoind] (on mainnet only: elsewhere an explorer's\n\
         # blocks cost nothing to make, and the audit takes them on its word):\n\
         # [sources.esplora]\n\
         # url = \"{esplora}\"\n\
         # from_height = 0\n\
         # anchor_height = 0             # a block you know is on the chain...\n\
         # anchor_hash = \"\"             # ...and its hash\n\n\
         [rules]\nstate_file = \"~/.hashbridge/audit-state.json\"\n\
         grace_blocks = {grace}             # after maturity: the hub's distribution interval and a day\n\n\
         [evidence]\n\
         publish = false                 # true once a run has passed: a misconfigured auditor's\n\
         #                                 evidence would accuse the hub falsely\n",
        toml_string(p.npub),
        toml_string(p.nsec_file),
        toml_string(&hex::encode(p.script)),
        toml_string(p.chain),
        toml_string(p.hub_api),
        toml_string(p.hub_npub),
        relays.join(", "),
    )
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
            force,
            key_file,
            stratum_port,
            worker,
            public,
            any_hub,
            relay,
            mode,
        } => init(
            hub_api,
            payout_address,
            payout_script,
            alias,
            donation_bps,
            import,
            force,
            key_file,
            stratum_port,
            worker,
            public,
            any_hub,
            relay,
            mode,
        ),
        Cmd::EhashMint {
            hub_api,
            key_file,
            wallet: path,
            amount,
            all,
            hub_npub,
        } => {
            let key = read_key(key_file)?;
            let mut s = Session::open(&path, Some(&hub_api), parse_hub_npub(hub_npub)?)?;
            let amount = match amount {
                Some(n) if !all => MintAmount::Sats(n),
                _ => MintAmount::All,
            };
            let r = wallet::mint(&mut s, &key, amount);
            print_notes(&mut s);
            let n = r?;
            println!(
                "Minted {n} sat. The wallet holds {} sat.",
                s.wallet.balance()
            );
            Ok(())
        }
        Cmd::EhashBalance {
            wallet: path,
            hub_api,
            key_file,
            hub_npub,
            offline,
        } => {
            let key = key_file.map(|k| read_key(Some(k))).transpose()?;
            let mut s = Session::open(&path, hub_api.as_deref(), parse_hub_npub(hub_npub)?)?;
            let r = wallet::balance(&mut s, key.as_ref(), !offline);
            print_notes(&mut s);
            let r = r?;
            println!("Balance: {} sat", r.total);
            for (id, (n, sats)) in &r.by_keyset {
                println!("  keyset {id}: {n} proofs, {sats} sat");
            }
            if r.pending > 0 {
                println!(
                    "Pending: {} sat in unfinished requests (run ehash-restore)",
                    r.pending
                );
            }
            if let Some(st) = &r.states {
                for (state, (n, sats)) in st {
                    println!("  hub says {state}: {n} proofs, {sats} sat");
                }
            }
            if let Some(m) = r.mintable_sats {
                println!("Mintable on the hub: {m} sat");
            }
            Ok(())
        }
        Cmd::EhashSend {
            wallet: path,
            amount,
            memo,
            hub_api,
            hub_npub,
        } => {
            let mut s = Session::open(&path, hub_api.as_deref(), parse_hub_npub(hub_npub)?)?;
            let r = wallet::send(&mut s, amount, memo);
            print_notes(&mut s);
            let token = r?;
            eprintln!(
                "Sent {amount} sat; the wallet holds {} sat. The token:",
                s.wallet.balance()
            );
            println!("{token}");
            Ok(())
        }
        Cmd::EhashReceive {
            wallet: path,
            hub_api,
            hub_npub,
            token,
        } => {
            let mut given = token;
            let token = wallet::SecretString(match given.as_deref() {
                None | Some("-") => read_token_stdin()?,
                Some(t) => t.to_string(),
            });
            if let Some(g) = given.as_mut() {
                wallet::wipe_string(g);
            }
            let mut s = Session::open(&path, hub_api.as_deref(), parse_hub_npub(hub_npub)?)?;
            let r = wallet::receive(&mut s, &token.0);
            drop(token);
            print_notes(&mut s);
            let n = r?;
            println!(
                "Received {n} sat. The wallet holds {} sat.",
                s.wallet.balance()
            );
            Ok(())
        }
        Cmd::EhashRedeem {
            wallet: path,
            address,
            amount,
            hub_api,
            hub_npub,
        } => {
            let mut s = Session::open(&path, hub_api.as_deref(), parse_hub_npub(hub_npub)?)?;
            let r = wallet::redeem(&mut s, &address, amount);
            print_notes(&mut s);
            let r = r?;
            println!(
                "Redemption {} queued: {} sat to {}, paid by the hub's next distribution.",
                r.redeem_id, r.sats, r.address
            );
            println!("The hub's signed receipt is in {}.", path.display());
            Ok(())
        }
        Cmd::EhashRestore {
            wallet: path,
            hub_api,
            key_file,
            hub_npub,
        } => {
            let key = key_file.map(|k| read_key(Some(k))).transpose()?;
            let mut s = Session::open(&path, hub_api.as_deref(), parse_hub_npub(hub_npub)?)?;
            let r = wallet::restore(&mut s, key.as_ref());
            print_notes(&mut s);
            let r = r?;
            println!(
                "Finished {} mints, {} swaps and {} redemptions ({} sat).",
                r.mints_finished, r.swaps_finished, r.redeems_finished, r.recovered_sats
            );
            if r.archived_spent > 0 {
                println!(
                    "Moved {} sat of proofs the hub reports spent to spent_proofs.",
                    r.archived_spent
                );
            }
            if r.txids_found > 0 {
                println!("{} redemptions are now paid on chain.", r.txids_found);
            }
            for l in &r.left {
                println!("Left: {l}");
            }
            println!("The wallet holds {} sat.", s.wallet.balance());
            Ok(())
        }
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
            let from = hubledger::util::now_ms();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(10));
                tracing::info!(
                    accepted = s2.accepted.load(Ordering::Relaxed),
                    audit = %format!("--accepted {}@{from}..{}",s2.accepted.load(Ordering::Relaxed),hubledger::util::now_ms()),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What `init` prints is a config the auditor reads, on the miner's own node:
    /// not a network API that would vouch for the chain in the hub's place.
    fn printed(federated: bool, tip: Option<u32>) -> Printed<'static> {
        Printed {
            npub: "npub1x",
            nsec_file: "/m/miner.nsec",
            script: &[0, 0x14, 1],
            donation_bps: Some(0),
            chain: "signet",
            hub_api: "https://hub.example",
            hub_npub: "npub1hub",
            relays: &[],
            federated,
            p2pool_api: None,
            interval_days: Some(7.0),
            tip,
        }
    }

    #[test]
    fn the_printed_auditor_config_reads_the_chain_itself() {
        let relays = ["wss://relay.example".to_string()];
        let toml = auditor_toml(&Printed {
            relays: &relays,
            ..printed(false, Some(260_000))
        });
        let v: toml::Value = toml::from_str(&toml).unwrap();
        assert!(v["sources"].get("network").is_none(), "{toml}");
        let node = &v["sources"]["bitcoind"];
        assert_eq!(node["rpc_url"].as_str(), Some("http://127.0.0.1:38332"));
        assert_eq!(node["from_height"].as_integer(), Some(260_000));
        assert!(node.get("p2pool_api").is_none(), "a standalone hub: {toml}");
        assert_eq!(
            v["sources"]["relays"][0].as_str(),
            Some("wss://relay.example")
        );
        assert_eq!(v["miner"]["donation_bps"].as_integer(), Some(0));
        assert!(v["rules"]["state_file"].is_str());
    }

    /// Rule 5 waits out the hub's distribution and the payment's confirmation, and
    /// nothing is published before a run has passed. When `/hub` advertises
    /// `p2pool_api`, it is emitted directly; otherwise `p2pool_api` is commented out.
    #[test]
    fn the_printed_config_waits_for_payments_and_publishes_nothing_yet() {
        let v: toml::Value = toml::from_str(&auditor_toml(&printed(false, None))).unwrap();
        assert_eq!(v["rules"]["grace_blocks"].as_integer(), Some(7 * 144 + 144));
        assert_eq!(v["evidence"]["publish"].as_bool(), Some(false));
        assert_eq!(
            v["sources"]["bitcoind"]["from_height"].as_integer(),
            Some(0)
        );

        let without_api = auditor_toml(&printed(true, None));
        let v_without: toml::Value = toml::from_str(&without_api).unwrap();
        assert!(
            v_without["sources"]["bitcoind"].get("p2pool_api").is_none(),
            "missing p2pool_api should be commented out, not invalid literal: {without_api}"
        );
        assert!(without_api.contains("# p2pool_api = "), "{without_api}");

        let with_api = auditor_toml(&Printed {
            p2pool_api: Some("https://hub.example/node"),
            ..printed(true, None)
        });
        let v_with: toml::Value = toml::from_str(&with_api).unwrap();
        assert_eq!(
            v_with["sources"]["bitcoind"]["p2pool_api"].as_str(),
            Some("https://hub.example/node")
        );

        assert_eq!(grace_blocks(Some(0.0)), 144);
        assert_eq!(grace_blocks(Some(1e300)), 30 * 144 + 144);
    }

    #[test]
    fn auditor_toml_escapes_windows_paths_and_special_chars() {
        let win_path = r#"C:\Users\Alice\.hashbridge\"miner".nsec"#;
        let relays = ["wss://relay.example/\"x\"\n[evil]".to_string()];
        let toml = auditor_toml(&Printed {
            nsec_file: win_path,
            relays: &relays,
            p2pool_api: Some("https://hub.example/node?a=\"1\"\\b"),
            ..printed(true, Some(10))
        });
        let v: toml::Value = toml::from_str(&toml).unwrap();
        assert_eq!(v["miner"]["nsec_file"].as_str(), Some(win_path));
        assert_eq!(v["sources"]["relays"][0].as_str(), Some(relays[0].as_str()));
        assert_eq!(
            v["sources"]["bitcoind"]["p2pool_api"].as_str(),
            Some("https://hub.example/node?a=\"1\"\\b")
        );
    }

    #[test]
    fn import_key_persists_atomically_and_guards_existing_keys() {
        let dir = std::env::temp_dir().join(format!(
            "hb-miner-import-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nested").join("miner.nsec");
        let k1 = SigningKey::from_seed("miner-1");
        let k2 = SigningKey::from_seed("miner-2");

        // Importing into a missing path writes the key file atomically with 0600 on Unix.
        let (loaded, is_new) = load_or_create_key(Some(k1.nsec()), &path, false).unwrap();
        assert!(is_new);
        assert_eq!(loaded.pubkey(), k1.pubkey());
        assert_eq!(wallet::read_key_file(&path).unwrap().pubkey(), k1.pubkey());

        // Re-importing the same key (even as hex) keeps the file and returns is_new=false.
        let (loaded_same, is_new_same) =
            load_or_create_key(Some(hex::encode(k1.secret_bytes())), &path, false).unwrap();
        assert!(!is_new_same);
        assert_eq!(loaded_same.pubkey(), k1.pubkey());

        // Importing a different key without --force fails and leaves k1 intact on disk.
        let err = load_or_create_key(Some(k2.nsec()), &path, false).unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");
        assert_eq!(wallet::read_key_file(&path).unwrap().pubkey(), k1.pubkey());

        // Importing a different key with --force overwrites atomically.
        let (loaded_forced, is_new_forced) =
            load_or_create_key(Some(k2.nsec()), &path, true).unwrap();
        assert!(is_new_forced);
        assert_eq!(loaded_forced.pubkey(), k2.pubkey());
        assert_eq!(wallet::read_key_file(&path).unwrap().pubkey(), k2.pubkey());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stratum_endpoint_handles_ipv6_split_upstream_and_override() {
        let split_info = serde_json::json!({
            "stratum": {
                "federation": null,
                "split": "0.0.0.0:3340",
                "upstream": null,
            }
        });
        assert_eq!(
            stratum_endpoint("http://[::1]:8080", &split_info, None),
            ("[::1]".to_string(), 3340)
        );
        assert_eq!(
            stratum_endpoint("https://[2001:db8::1]/api", &split_info, Some(4444)),
            ("[2001:db8::1]".to_string(), 4444)
        );

        let upstream_only = serde_json::json!({
            "stratum": {
                "federation": null,
                "split": null,
                "upstream": "[::]:3355",
            }
        });
        assert_eq!(
            stratum_endpoint("https://hub.example:8443", &upstream_only, None),
            ("hub.example".to_string(), 3355)
        );
    }
}
