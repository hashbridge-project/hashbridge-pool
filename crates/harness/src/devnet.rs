//! Wire a whole federation in one process: SimChain, Federation, N hubs (each
//! with real Stratum and API listeners), CPU miners, and the network read API.

use crate::chain::SimChain;
use crate::netapi::{self, NetState};
use anyhow::Result;
use auditor::{AuditConfig, HttpSources, Report};
use fed_sidecar::federation::{FedParams, Federation, SHARE_VERSION};
use hb_miner::client::{MinerConfig, MinerStats};
use hb_miner::{binding_event_with_mode, BindingSpec};
use hub_api::config::*;
use hub_api::sidecar::{InProcessLink, SidecarLink};
use hub_api::{api, stratum, Engine, SharedEngine};
use hubledger::nostr::PayoutMode;
use hubledger::target::{target_from_difficulty, to_compact};
use hubledger::util::Clock;
use hubledger::{Key32, SigningKey};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct DevnetConfig {
    pub hubs: usize,
    pub miners_per_hub: usize,
    pub threads_per_miner: usize,
    /// First port; hub i uses stratum `base + 10i`, API `base + 10i + 1`; the network
    /// API uses `base + 9`. 0 = ephemeral ports.
    pub base_port: u16,
    pub bind_host: String,
    pub local_difficulty: f64,
    pub federation_difficulty: f64,
    pub bitcoin_difficulty: f64,
    pub window_shares: usize,
    pub coinbase_maturity: u32,
    /// Seconds between blocks found by "the rest of the network"; 0 disables.
    pub external_block_secs: f64,
    pub fee_bps: u16,
    pub donation_bps: u16,
    pub distribution_min_sats: u64,
    pub cheats: Vec<(usize, CheatFlags)>,
    /// Hubs that run without a sidecar link (standalone).
    pub standalone_hubs: Vec<usize>,
    /// `[wallet] rbf_after_blocks` and `max_outputs_per_tx` of every hub (amendment 47).
    pub rbf_after_blocks: u32,
    pub max_outputs_per_tx: usize,
    /// `[ehash]` of every hub (amendment 54): `enabled` is set and a seed written for
    /// each hub. `None`: no hub mints.
    pub ehash: Option<EhashCfg>,
    /// Miners, by their index in `Devnet::miners`, that bind mode B.
    pub mode_b_miners: Vec<usize>,
    /// The time of the chain, every hub and the auditor, which a test may move.
    pub clock: Clock,
}

impl Default for DevnetConfig {
    fn default() -> Self {
        Self {
            hubs: 3,
            miners_per_hub: 2,
            threads_per_miner: 1,
            base_port: 0,
            bind_host: "127.0.0.1".into(),
            local_difficulty: 1.0 / 4096.0,
            federation_difficulty: 1.0 / 512.0,
            bitcoin_difficulty: 1.0 / 64.0,
            window_shares: 60,
            coinbase_maturity: 3,
            external_block_secs: 2.0,
            fee_bps: 100,
            donation_bps: 100,
            distribution_min_sats: 1000,
            cheats: vec![],
            standalone_hubs: vec![],
            rbf_after_blocks: 6,
            max_outputs_per_tx: 2_000,
            ehash: None,
            mode_b_miners: vec![],
            clock: Clock::default(),
        }
    }
}

pub struct HubHandle {
    pub index: usize,
    pub key: SigningKey,
    pub engine: SharedEngine,
    pub link: Option<Arc<InProcessLink>>,
    pub api_url: String,
    pub stratum_addr: String,
    pub payout_script: Vec<u8>,
}

pub struct MinerHandle {
    pub hub: usize,
    pub key: SigningKey,
    pub user: String,
    pub payout_script: Vec<u8>,
    pub donation_bps: Option<u16>,
    pub stats: Arc<MinerStats>,
    pub stop: Arc<AtomicBool>,
}

pub struct Devnet {
    pub cfg: DevnetConfig,
    pub chain: Arc<SimChain>,
    pub fed: Arc<Mutex<Federation>>,
    pub hubs: Vec<HubHandle>,
    pub miners: Vec<MinerHandle>,
    pub network_url: String,
    pub relay: Arc<Mutex<Vec<hubledger::nostr::Event>>>,
    stop: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub fn p2wpkh_for(seed: &[u8]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&hubledger::sha256(seed)[..20]);
    s
}

/// A fresh mint seed for devnet hub `i`, in a file of its own (mode 0600).
fn ehash_seed(i: usize) -> Result<String> {
    let path = std::env::temp_dir().join(format!(
        "hb-devnet-ehash-{}-{}-{i}.seed",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    let seed = hubledger::sha256(format!("devnet ehash seed {i} {}", path.display()).as_bytes());
    std::fs::write(&path, format!("{}\n", hex::encode(seed)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path.to_string_lossy().into_owned())
}

fn bits(d: f64) -> u32 {
    to_compact(target_from_difficulty(d))
}

async fn listen(host: &str, port: u16) -> Result<(tokio::net::TcpListener, String)> {
    let l = tokio::net::TcpListener::bind((host, port)).await?;
    let a = l.local_addr()?;
    Ok((l, format!("{}:{}", host, a.port())))
}

impl Devnet {
    pub async fn start(cfg: DevnetConfig) -> Result<Self> {
        let chain = Arc::new(SimChain::with_clock(
            bits(cfg.bitcoin_difficulty),
            cfg.coinbase_maturity,
            cfg.clock.clone(),
        ));
        let project_script = p2wpkh_for(b"hashbridge project donation");
        let fed = Arc::new(Mutex::new(Federation::new(
            FedParams {
                share_version: SHARE_VERSION,
                window_shares: cfg.window_shares,
                chain: "regtest".into(),
                project_script,
                federation_bits: bits(cfg.federation_difficulty),
                coinbase_maturity: cfg.coinbase_maturity,
            },
            chain.clone(),
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        let port = |off: u16| {
            if cfg.base_port == 0 {
                0
            } else {
                cfg.base_port + off
            }
        };

        let relay = Arc::new(Mutex::new(Vec::new()));
        let (nl, naddr) = listen(&cfg.bind_host, port(9)).await?;
        let network_url = format!("http://{naddr}");
        let ns = NetState {
            chain: chain.clone(),
            fed: fed.clone(),
            relay: relay.clone(),
        };
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(nl, netapi::router(ns)).await;
        }));

        let mut hubs = Vec::new();
        for i in 0..cfg.hubs {
            let key = SigningKey::from_seed(&format!("devnet-hub-{i}"));
            let payout_script = p2wpkh_for(format!("devnet-hub-{i}").as_bytes());
            let (sl, saddr) = listen(&cfg.bind_host, port(10 * i as u16 + 10)).await?;
            let (al, aaddr) = listen(&cfg.bind_host, port(10 * i as u16 + 11)).await?;
            let cheats = cfg
                .cheats
                .iter()
                .find(|(h, _)| *h == i)
                .map(|c| c.1.clone())
                .unwrap_or_default();
            let hub_cfg = HubConfig {
                network: NetworkCfg {
                    chain: "regtest".into(),
                    params_file: None,
                },
                bitcoind: BitcoindCfg {
                    template_refresh_secs: 2,
                    tip_poll_ms: 100,
                    ..Default::default()
                },
                identity: IdentityCfg {
                    hub_nsec_file: None,
                    hub_nsec: Some(hex::encode(key.secret_bytes())),
                    sv2_authority_key_file: None,
                    payout_address: None,
                    payout_script: Some(hex::encode(&payout_script)),
                    payout_change_delay_blocks: 5,
                    fee_bps: cfg.fee_bps,
                    donation_bps: cfg.donation_bps,
                    project_address: None,
                    relays: vec![format!("{network_url}/relay")],
                },
                stratum: vec![StratumCfg {
                    listen: saddr.clone(),
                    start_difficulty: cfg.local_difficulty,
                    min_difficulty: cfg.local_difficulty,
                    max_difficulty: cfg.local_difficulty,
                    ..Default::default()
                }],
                split: SplitCfg::default(),
                upstream: None,
                ledger: LedgerCfg::default(),
                sidecar: SidecarCfg::default(),
                wallet: WalletCfg {
                    distribution_interval_days: 0.0,
                    distribution_min_sats: cfg.distribution_min_sats,
                    dust_sats: 1000,
                    coinbase_maturity: cfg.coinbase_maturity,
                    rbf_after_blocks: cfg.rbf_after_blocks,
                    max_outputs_per_tx: cfg.max_outputs_per_tx,
                    ..WalletCfg::default()
                },
                api: ApiCfg {
                    listen: aaddr.clone(),
                    public_base_url: format!("http://{aaddr}"),
                    nip98_for_miner_pages: true,
                    rate_limit_rps: 0,
                    ..ApiCfg::default()
                },
                storage: StorageCfg {
                    simulated_load: true,
                    ..Default::default()
                },
                ehash: match &cfg.ehash {
                    Some(e) => EhashCfg {
                        enabled: true,
                        seed_file: Some(ehash_seed(i)?),
                        ..e.clone()
                    },
                    None => EhashCfg::default(),
                },
                cheats,
            };
            let (link, params) = if cfg.standalone_hubs.contains(&i) {
                (None, None)
            } else {
                let l = Arc::new(InProcessLink::new(
                    fed.clone(),
                    key.pubkey(),
                    payout_script.clone(),
                ));
                let p = fed
                    .lock()
                    .unwrap()
                    .register_hub(key.pubkey(), payout_script.clone());
                (Some(l), Some(p))
            };
            let engine = Arc::new(Mutex::new(Engine::with_clock(
                hub_cfg.clone(),
                key.clone(),
                chain.clone(),
                link.clone().map(|l| l as Arc<dyn SidecarLink>),
                params,
                cfg.clock.clone(),
            )?));
            let (tx, rx) = tokio::sync::watch::channel(None);
            tasks.push(tokio::spawn(stratum::run_driver(engine.clone(), tx, 100)));
            let (e2, scfg) = (engine.clone(), hub_cfg.stratum[0].clone());
            tasks.push(tokio::spawn(async move {
                let feeds = stratum::Feeds::single(hubledger::types::Path::Federation, rx);
                let _ = stratum::serve(e2, sl, scfg, feeds).await;
            }));
            let e3 = engine.clone();
            tasks.push(tokio::spawn(async move {
                let _ = api::serve(e3, al).await;
            }));
            hubs.push(HubHandle {
                index: i,
                key,
                engine,
                link,
                api_url: format!("http://{aaddr}"),
                stratum_addr: saddr,
                payout_script,
            });
        }

        {
            let fed = fed.clone();
            let stop = stop.clone();
            tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    fed.lock().unwrap().tick();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }));
        }
        if cfg.external_block_secs > 0.0 {
            let (chain, stop, secs) = (chain.clone(), stop.clone(), cfg.external_block_secs);
            tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                    chain.advance(1);
                }
            }));
        }

        let mut net = Devnet {
            cfg,
            chain,
            fed,
            hubs,
            miners: vec![],
            network_url,
            relay,
            stop,
            tasks,
        };
        net.bind_miners()?;
        Ok(net)
    }

    fn bind_miners(&mut self) -> Result<()> {
        let now = hubledger::util::now_ms() / 1000;
        for h in &self.hubs {
            for j in 0..self.cfg.miners_per_hub {
                let key = SigningKey::from_seed(&format!("devnet-miner-{}-{j}", h.index));
                let script = p2wpkh_for(format!("devnet-miner-{}-{j}", h.index).as_bytes());
                let donation_bps = if j % 3 == 2 { Some(0) } else { None };
                let alias = if j % 2 == 1 {
                    Some(format!("m{}-{j}", h.index))
                } else {
                    None
                };
                let mode = if self.cfg.mode_b_miners.contains(&self.miners.len()) {
                    PayoutMode::B
                } else {
                    PayoutMode::A
                };
                let ev = binding_event_with_mode(
                    &key,
                    &BindingSpec {
                        hub: Some(h.key.pubkey()),
                        payout_script: &script,
                        address: None,
                        donation_bps,
                        alias: alias.as_deref(),
                        chain: "regtest",
                        public: false,
                    },
                    mode,
                    now,
                );
                h.engine
                    .lock()
                    .unwrap()
                    .apply_binding(&ev)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let user = match &alias {
                    Some(a) => format!("{a}.rig"),
                    None => format!("{}.rig", key.npub()),
                };
                self.miners.push(MinerHandle {
                    hub: h.index,
                    key,
                    user,
                    payout_script: script,
                    donation_bps,
                    stats: Arc::new(MinerStats::default()),
                    stop: Arc::new(AtomicBool::new(true)),
                });
            }
        }
        Ok(())
    }

    /// Start every miner's CPU threads.
    pub fn start_mining(&self) {
        for m in &self.miners {
            if !m.stop.swap(false, Ordering::SeqCst) {
                continue; // already running
            }
            let cfg = MinerConfig {
                url: self.hubs[m.hub].stratum_addr.clone(),
                user: m.user.clone(),
                password: "x".into(),
                threads: self.cfg.threads_per_miner,
            };
            let (stop, stats) = (m.stop.clone(), m.stats.clone());
            std::thread::spawn(move || hb_miner::client::mine_forever(&cfg, stop, stats));
        }
    }

    pub fn stop_mining(&self) {
        for m in &self.miners {
            m.stop.store(true, Ordering::SeqCst);
        }
    }

    pub fn blocks_found(&self) -> usize {
        self.fed.lock().unwrap().blocks().len()
            + self
                .hubs
                .iter()
                .map(|h| h.engine.lock().unwrap().state.standalone_blocks.len())
                .sum::<usize>()
    }

    /// Wait until `pred` holds, polling every 200 ms, up to `timeout`.
    pub async fn wait_for(&self, timeout: Duration, mut pred: impl FnMut(&Devnet) -> bool) -> bool {
        let t0 = std::time::Instant::now();
        while t0.elapsed() < timeout {
            if pred(self) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        pred(self)
    }

    pub fn audit_config(&self, m: &MinerHandle, grace_blocks: u32) -> AuditConfig {
        AuditConfig {
            miner_npub: m.key.pubkey(),
            miner_key: Some(m.key.clone()),
            hub_npub: self.hubs[m.hub].key.pubkey(),
            expected_script: Some(m.payout_script.clone()),
            donation_bps: m.donation_bps,
            accepted_mode: Default::default(),
            accepted_shares: Some(m.stats.accepted.load(Ordering::Relaxed)),
            grace_blocks,
            credit_tolerance_ppm: 0,
            chain: "regtest".into(),
            path: hubledger::types::Path::Federation,
            known_terms: vec![],
            federation_id: None,
            limits: None,
            split: None,
            account: None,
            pool_days_file: None,
            account_since_ms: None,
            max_unpaid_sats: None,
            max_interval_days: None,
            max_settle_days: None,
            max_outage_secs_per_day: None,
            genesis_share_hash: None,
            ehash_wallet_file: None,
            max_ehash_hold_days: None,
            clock: self.cfg.clock.clone(),
        }
    }

    pub fn sources(&self, hub: usize) -> HttpSources {
        HttpSources {
            hub_api: self.hubs[hub].api_url.clone(),
            network_api: self.network_url.clone(),
            publish: true,
        }
    }

    /// Run the auditor for one miner (blocking HTTP, off the async runtime).
    pub async fn audit(&self, miner: usize, grace_blocks: u32) -> Result<Report> {
        let m = &self.miners[miner];
        let cfg = self.audit_config(m, grace_blocks);
        let src = self.sources(m.hub);
        tokio::task::spawn_blocking(move || auditor::audit(&cfg, &src)).await?
    }

    pub fn hub_of(&self, miner: usize) -> Key32 {
        self.hubs[self.miners[miner].hub].key.pubkey()
    }

    pub fn shutdown(&self) {
        self.stop_mining();
        self.stop.store(true, Ordering::SeqCst);
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for Devnet {
    fn drop(&mut self) {
        self.shutdown();
    }
}
