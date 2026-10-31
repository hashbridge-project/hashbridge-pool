//! `hub.toml` (Reference schemas, "Config schema"). Unknown keys are an error.
//! Only keys this build implements are accepted; the rest of the reference file
//! (upstream path, mint, wallet descriptor) is rejected until it is built.

use anyhow::{bail, Context, Result};
use hubledger::scoring::DEFAULT_ALPHA_FP;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    #[serde(default)]
    pub network: NetworkCfg,
    #[serde(default)]
    pub bitcoind: BitcoindCfg,
    pub identity: IdentityCfg,
    #[serde(default = "default_stratum")]
    pub stratum: Vec<StratumCfg>,
    #[serde(default)]
    pub ledger: LedgerCfg,
    #[serde(default)]
    pub sidecar: SidecarCfg,
    #[serde(default)]
    pub wallet: WalletCfg,
    #[serde(default)]
    pub api: ApiCfg,
    #[serde(default)]
    pub storage: StorageCfg,
    /// Fault injection for the cheating-hub harness. Never set in production.
    #[serde(default)]
    pub cheats: CheatFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkCfg {
    /// mainnet | testnet4 | signet | regtest
    pub chain: String,
}

impl Default for NetworkCfg {
    fn default() -> Self {
        Self {
            chain: "regtest".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BitcoindCfg {
    pub rpc_url: String,
    pub rpc_cookie: Option<String>,
    pub rpc_user: Option<String>,
    pub rpc_password: Option<String>,
    /// bitcoind wallet used for mode A distribution (`sendmany`).
    pub wallet: Option<String>,
    pub template_refresh_secs: u64,
    /// How often to poll the tip for new blocks (ZMQ hashblock is not wired yet).
    pub tip_poll_ms: u64,
}

impl Default for BitcoindCfg {
    fn default() -> Self {
        Self {
            rpc_url: "http://127.0.0.1:18443".into(),
            rpc_cookie: None,
            rpc_user: None,
            rpc_password: None,
            wallet: None,
            template_refresh_secs: 30,
            tip_poll_ms: 1000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCfg {
    /// File holding the hub's nsec (or 64 hex chars).
    pub hub_nsec_file: Option<String>,
    /// Inline key, for devnets only.
    pub hub_nsec: Option<String>,
    /// Hub payout destination: a segwit address, or `payout_script` as hex.
    pub payout_address: Option<String>,
    pub payout_script: Option<String>,
    #[serde(default = "d_144")]
    pub payout_change_delay_blocks: u32,
    #[serde(default = "d_100")]
    pub fee_bps: u16,
    #[serde(default = "d_100")]
    pub donation_bps: u16,
    /// Where the hub pays the project donation it collects (ADR-004). A federated
    /// hub takes it from the federation's params; set here, it must agree.
    pub project_address: Option<String>,
    #[serde(default)]
    pub relays: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StratumCfg {
    pub listen: String,
    /// federation | upstream (upstream is not implemented in this build)
    pub path: String,
    pub version_rolling: bool,
    pub vardiff_target_secs: u64,
    pub start_difficulty: f64,
    pub min_difficulty: f64,
    /// 0 = no cap
    pub max_difficulty: f64,
    pub alias_usernames: bool,
}

impl Default for StratumCfg {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:3333".into(),
            path: "federation".into(),
            version_rolling: true,
            vardiff_target_secs: 15,
            start_difficulty: 1024.0,
            min_difficulty: 1.0 / 65536.0,
            max_difficulty: 0.0,
            alias_usernames: true,
        }
    }
}

fn default_stratum() -> Vec<StratumCfg> {
    vec![StratumCfg::default()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LedgerCfg {
    /// Q64.64 decimal string; published in GET /hub so auditors reuse it.
    pub alpha_fp: String,
    pub rescale_log2_threshold: u32,
}

impl Default for LedgerCfg {
    fn default() -> Self {
        Self {
            alpha_fp: DEFAULT_ALPHA_FP.to_string(),
            rescale_log2_threshold: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SidecarCfg {
    pub fallback_after_missed_refreshes: u32,
    /// The node's JSON API (`host:port` or URL). Set with `node_url`, the hub
    /// pays federated blocks from the node's sharechain window (ADR-005 step 3).
    pub api_url: Option<String>,
    /// Basic auth for that API, when the node sets `[api] auth_user`.
    pub api_user: Option<String>,
    pub api_password: Option<String>,
    /// IPC address (`host:port`) of the hub's HashBridge node (ADR-006 step 3).
    /// Set, the hub serves the node's work, commits its ledger root in each job
    /// through the link, and falls back to standalone while the link is down;
    /// unset, the hub runs standalone.
    pub node_url: Option<String>,
    /// The token the node's `[hub_ipc]` expects.
    pub node_token: Option<String>,
}

impl Default for SidecarCfg {
    fn default() -> Self {
        Self {
            fallback_after_missed_refreshes: 1,
            api_url: None,
            api_user: None,
            api_password: None,
            node_url: None,
            node_token: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WalletCfg {
    pub distribution_interval_days: f64,
    pub distribution_min_sats: u64,
    /// Balances below this are carried forward rather than paid.
    pub dust_sats: u64,
    pub coinbase_maturity: u32,
}

impl Default for WalletCfg {
    fn default() -> Self {
        Self {
            distribution_interval_days: 7.0,
            distribution_min_sats: 50_000,
            dust_sats: 1_000,
            coinbase_maturity: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApiCfg {
    pub listen: String,
    pub public_base_url: String,
    pub nip98_for_miner_pages: bool,
    pub rate_limit_rps: u32,
}

impl Default for ApiCfg {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".into(),
            public_base_url: "http://127.0.0.1:8080".into(),
            nip98_for_miner_pages: true,
            rate_limit_rps: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageCfg {
    /// SQLite database (WAL mode). None = an in-memory database, for tests and devnets.
    pub db_path: Option<String>,
    /// SQLite `synchronous`: "normal" (default) makes every share's commit survive a
    /// hub crash and fsyncs at WAL checkpoints; "full" also fsyncs every commit, so it
    /// survives power loss but caps the share rate at about 1 / fsync latency.
    pub synchronous: String,
    /// How long `shares` rows are kept: a duration ("24h", "2d") or
    /// "max(N windows, <duration>)", where a window is the ledger's decay window of
    /// 1/(1-alpha) shares. Shares referenced by a hub-share are never pruned.
    pub retention_shares: String,
    /// Receipts are deleted this many days after the block that paid their snapshot
    /// matured (Reference schemas `retention.receipts_days_after_maturity`).
    pub receipts_days_after_maturity: u32,
}

impl Default for StorageCfg {
    fn default() -> Self {
        Self {
            db_path: None,
            synchronous: "normal".into(),
            retention_shares: "max(2 windows, 24h)".into(),
            receipts_days_after_maturity: 30,
        }
    }
}

/// Parsed `retention_shares`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareRetention {
    pub windows: u64,
    pub min_ms: u64,
}

fn parse_duration_ms(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().last() {
        Some((i, 'h')) => (&s[..i], 3_600_000),
        Some((i, 'd')) => (&s[..i], 86_400_000),
        Some((i, 'm')) => (&s[..i], 60_000),
        _ => bail!("duration {s:?} must end in m, h or d"),
    };
    let n: u64 = num
        .trim()
        .parse()
        .with_context(|| format!("duration {s:?}"))?;
    Ok(n * mult)
}

impl StorageCfg {
    pub fn share_retention(&self) -> Result<ShareRetention> {
        let s = self.retention_shares.trim();
        if let Some(inner) = s.strip_prefix("max(").and_then(|r| r.strip_suffix(')')) {
            let (w, d) = inner
                .split_once(',')
                .context("retention_shares: expected max(N windows, <duration>)")?;
            let windows: u64 = w
                .trim()
                .strip_suffix("windows")
                .or_else(|| w.trim().strip_suffix("window"))
                .context("retention_shares: expected \"N windows\"")?
                .trim()
                .parse()
                .context("retention_shares: window count")?;
            return Ok(ShareRetention {
                windows,
                min_ms: parse_duration_ms(d)?,
            });
        }
        Ok(ShareRetention {
            windows: 0,
            min_ms: parse_duration_ms(s)?,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CheatFlags {
    /// Receipt issued, credit silently not applied (every 4th share).
    pub drop_share: bool,
    /// Credit only half the share weight (receipts honest about the credit).
    pub undercount: bool,
    /// Distribute 90% of what is due.
    pub underpay: bool,
    /// Put the hub's own script in every miner's leaf.
    pub substitute_script: bool,
    /// Credit the share but keep no receipt (every 3rd share).
    pub withhold_receipt: bool,
    /// Serve snapshot headers that do not match the committed root.
    pub stale_proof: bool,
    /// List every miner at half its part in the payee lists (TDR 05 §4).
    pub short_list: bool,
    /// Credit a miner who does not exist three times each accepted share's
    /// weight, diluting every real miner (ADR-006 F2).
    pub phantom_miner: bool,
}

impl CheatFlags {
    pub fn any(&self) -> bool {
        self.drop_share
            || self.undercount
            || self.underpay
            || self.substitute_script
            || self.withhold_receipt
            || self.stale_proof
            || self.short_list
            || self.phantom_miner
    }
}

fn d_144() -> u32 {
    144
}
fn d_100() -> u16 {
    100
}

impl HubConfig {
    pub fn from_toml(s: &str) -> Result<Self> {
        let cfg: HubConfig = match toml::from_str(s) {
            Ok(cfg) => cfg,
            // The ADR-005 Stratum proxy's keys (ADR-006 step 6 removed it).
            Err(e) if e.message().starts_with("unknown field `stratum_") => {
                return Err(e).context(
                    "sidecar.stratum_url, stratum_user and stratum_password are gone with the \
                     Stratum proxy: set sidecar.node_url and node_token for a HashBridge node",
                )
            }
            Err(e) => return Err(e).context("parsing hub.toml"),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if !["mainnet", "testnet4", "testnet", "signet", "regtest"]
            .contains(&self.network.chain.as_str())
        {
            bail!("network.chain must be mainnet, testnet4, signet or regtest");
        }
        if self.identity.fee_bps > 10_000 || self.identity.donation_bps > 10_000 {
            bail!("fee_bps and donation_bps must be at most 10000");
        }
        if self.stratum.is_empty() {
            bail!("at least one [[stratum]] listener is required");
        }
        for s in &self.stratum {
            match s.path.as_str() {
                "federation" => {}
                "upstream" => bail!(
                    "path = \"upstream\" (SV2 Job Declaration) is not implemented in this build"
                ),
                other => bail!("unknown stratum path {other}"),
            }
            if s.min_difficulty < 1.0 / 65536.0 {
                bail!("min_difficulty below 1/65536 gives shares zero weight");
            }
        }
        if self.sidecar.node_url.is_some() && self.sidecar.node_token.is_none() {
            bail!("sidecar.node_url needs sidecar.node_token, the token in the node's [hub_ipc]");
        }
        self.alpha_fp()?;
        self.payout_script()?;
        if !["full", "normal"].contains(&self.storage.synchronous.as_str()) {
            bail!("storage.synchronous must be full or normal");
        }
        self.storage.share_retention()?;
        Ok(())
    }

    pub fn alpha_fp(&self) -> Result<u128> {
        let a: u128 = self
            .ledger
            .alpha_fp
            .parse()
            .context("ledger.alpha_fp must be a decimal integer")?;
        if a == 0 || a >= 1u128 << 64 {
            bail!("ledger.alpha_fp must be in (0, 2^64)");
        }
        Ok(a)
    }

    pub fn payout_script(&self) -> Result<Vec<u8>> {
        match (&self.identity.payout_address, &self.identity.payout_script) {
            (Some(a), None) => Ok(hubledger::btc::address_to_script(
                a,
                Some(&self.network.chain),
            )?),
            (None, Some(h)) => Ok(hex::decode(h).context("payout_script must be hex")?),
            _ => bail!("set exactly one of identity.payout_address or identity.payout_script"),
        }
    }

    pub fn hub_key(&self) -> Result<hubledger::SigningKey> {
        let raw = match (&self.identity.hub_nsec_file, &self.identity.hub_nsec) {
            (Some(f), None) => {
                std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?
            }
            (None, Some(k)) => k.clone(),
            _ => bail!("set exactly one of identity.hub_nsec_file or identity.hub_nsec"),
        };
        Ok(hubledger::SigningKey::parse(&raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_parses() {
        let c = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
            "#,
        )
        .unwrap();
        assert_eq!(c.stratum.len(), 1);
        assert_eq!(c.alpha_fp().unwrap(), DEFAULT_ALPHA_FP);
    }

    #[test]
    fn unknown_keys_rejected() {
        let e = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "03"
            payout_script = "00"
            bogus = 1
            "#,
        );
        assert!(e.is_err());
    }

    #[test]
    fn proxy_keys_point_to_the_node_link() {
        let e = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "00"
            [sidecar]
            stratum_url = "127.0.0.1:3333"
            "#,
        );
        assert!(e
            .unwrap_err()
            .to_string()
            .contains("node_url and node_token"));
    }

    #[test]
    fn upstream_path_rejected() {
        let e = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "00"
            [[stratum]]
            path = "upstream"
            "#,
        );
        assert!(e.unwrap_err().to_string().contains("not implemented"));
    }

    #[test]
    fn share_retention_parses() {
        let mut st = StorageCfg::default();
        assert_eq!(
            st.share_retention().unwrap(),
            ShareRetention {
                windows: 2,
                min_ms: 86_400_000
            }
        );
        st.retention_shares = "36h".into();
        assert_eq!(st.share_retention().unwrap().min_ms, 36 * 3_600_000);
        st.retention_shares = "2 days".into();
        assert!(st.share_retention().is_err());
    }
}

#[cfg(test)]
mod example_tests {
    #[test]
    fn example_hub_toml_parses() {
        let c = super::HubConfig::from_toml(include_str!("../../../examples/hub.toml")).unwrap();
        assert_eq!(c.network.chain, "signet");
        assert_eq!(c.payout_script().unwrap().len(), 34);
        assert_eq!(c.storage.db_path.as_deref(), Some("/data/hub/hub.sqlite"));
        assert_eq!(c.storage.receipts_days_after_maturity, 30);
    }
}
