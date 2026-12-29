//! `hub.toml` (Reference schemas, "Config schema"). Unknown keys are an error.
//! Only keys this build implements are accepted; the rest of the reference file
//! (mint, wallet descriptor, TDR 06 §5.10's backup pools) is rejected until it
//! is built.

use crate::split::{Serves, Split, ALL_BPS};
use anyhow::{bail, Context, Result};
use hubledger::scoring::DEFAULT_ALPHA_V2_FP;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroize;

/// Upper bound shared by Stratum target selection and work-clock validation.
pub(crate) const MAX_DIFFICULTY: u32 = 1_073_000_000;

/// Loaded SV2 Noise authority key pair: 32-byte x-only public key and
/// 32-byte secret key (zeroized on drop, redacted in `Debug`).
#[derive(Clone)]
pub struct Sv2AuthorityKey {
    pub public: [u8; 32],
    secret: [u8; 32],
}

impl std::fmt::Debug for Sv2AuthorityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sv2AuthorityKey")
            .field("public", &self.encode_pubkey())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Drop for Sv2AuthorityKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Sv2AuthorityKey {
    /// Derive the x-only public key from a 32-byte secret key and verify the
    /// pair with `noise_sv2::Responder`.
    pub fn from_secret_bytes(mut secret: [u8; 32]) -> Result<Self> {
        let res = (|| -> Result<Self> {
            let sk = hubledger::SigningKey::from_secret_bytes(&secret)
                .map_err(|e| anyhow::anyhow!("invalid SV2 authority secret key: {e}"))?;
            let public = sk.pubkey().0;
            sv2_link::noise_sv2::Responder::from_authority_kp(
                &public,
                &secret,
                std::time::Duration::from_secs(3600),
            )
            .map_err(|e| anyhow::anyhow!("invalid SV2 authority keypair: {e:?}"))?;
            Ok(Self { public, secret })
        })();
        secret.zeroize();
        res
    }

    /// Parse an SRI base58check authority secret key.
    pub fn parse(s: &str) -> Result<Self> {
        let mut secret = sv2_link::parse_authority_secret(s)
            .map_err(|e| anyhow::anyhow!("invalid SV2 authority secret key: {e}"))?;
        let res = Self::from_secret_bytes(secret);
        secret.zeroize();
        res
    }

    /// Generate a fresh random SV2 authority keypair.
    pub fn generate() -> Self {
        let sk = hubledger::SigningKey::generate();
        let mut secret = sk.secret_bytes();
        let kp = Self::from_secret_bytes(secret).expect("fresh secp256k1 keypair is valid");
        secret.zeroize();
        kp
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Base58check version-1 `authority_pubkey`.
    pub fn encode_pubkey(&self) -> String {
        sv2_link::encode_authority_pubkey(&self.public)
    }

    /// Base58check 32-byte `authority_secret_key` (SRI format).
    pub fn encode_secret(&self) -> String {
        sv2_link::encode_authority_secret(&self.secret)
    }
}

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
    /// The per-worker split on `path = "split"` ports (TDR 06 §5.3, §5.10).
    #[serde(default)]
    pub split: SplitCfg,
    /// The SV2 pool the upstream path mines for (TDR 06 §5.2, §5.10).
    /// Absent, upstream jobs are solo jobs paying the hub (step 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamCfg>,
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
    /// Experimental mode B eHash (B#8, amendment 54): the hub as a Cashu mint for its
    /// mode B miners. Off unless `enabled`, and then only with `HB_EXPERIMENTAL_EHASH=1`.
    #[serde(default)]
    pub ehash: EhashCfg,
    /// Fault injection for the cheating-hub harness. Never set in production.
    #[serde(default)]
    pub cheats: CheatFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkCfg {
    /// mainnet | testnet4 | signet | regtest
    pub chain: String,
    /// The federation's parameter file (`networks/<chain>.toml`). Set, the hub publishes
    /// its hash as `federation_id` and refuses a node on any other share chain.
    pub params_file: Option<String>,
}

impl Default for NetworkCfg {
    fn default() -> Self {
        Self {
            chain: "regtest".into(),
            params_file: None,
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
    /// bitcoind wallet used for mode A distribution: it signs, and the hub records and sends.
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
    /// File holding the hub's Stratum V2 Noise authority secret key (SRI
    /// base58check, created by `hb-hub sv2-key --out <FILE>`). Required
    /// whenever any `[[stratum]]` listener sets `protocol = "sv2"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_authority_key_file: Option<PathBuf>,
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
    /// `sv1` (default) or `sv2`: one protocol per port.
    pub protocol: String,
    /// federation | upstream | split: the paths this port serves. A
    /// `federation` or `upstream` port mines its one path (TDR 06 step 1); a
    /// `split` port serves both and routes each worker by the split its
    /// password names, else `[split] default` (step 2). A port that serves
    /// the upstream path runs the upstream pipeline: solo jobs paying the
    /// hub, credited to the upstream ledger, until the SV2 link (step 3).
    pub path: String,
    /// SV1 only: enable BIP-310 version rolling (default `true` when omitted
    /// on an SV1 port). Refused on `protocol = "sv2"` ports, where SV2
    /// negotiates version rolling in `SetupConnection`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_rolling: Option<bool>,
    pub vardiff_target_secs: u64,
    pub start_difficulty: f64,
    pub min_difficulty: f64,
    /// 0 = no cap
    pub max_difficulty: f64,
    pub alias_usernames: bool,
    /// Open connections this port takes at once. With that many, a new one
    /// takes the place of the one longest without an accepted share (one
    /// with none first), which is closed. 0 = no cap but the process's
    /// open-file limit.
    pub max_sessions: u32,
    /// Open connections from one address (an IPv6 /64 counts as one); more
    /// are refused. 0 = no cap: a farm behind NAT is one address, and so is
    /// every miner behind rootless Docker's port forwarding or a proxy.
    pub max_sessions_per_ip: u32,
    /// Workers one connection may authorize (a pass-through proxy authorizes
    /// every machine behind it). Past each connection's first, they come
    /// from a pool of four per `max_sessions`: some 0.3 KB each. 0 = no cap.
    pub max_workers_per_session: u32,
    /// A connection with no authorized worker this long after it opened is
    /// closed. 0 = never.
    pub authorize_timeout_secs: u64,
    /// A connection with no share accepted for this long is closed, though
    /// never sooner than five `vardiff_target_secs`, nor while vardiff is
    /// still lowering a slow miner's difficulty. 0 = never.
    pub idle_timeout_secs: u64,
}

impl Default for StratumCfg {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:3333".into(),
            protocol: "sv1".into(),
            path: "federation".into(),
            version_rolling: None,
            vardiff_target_secs: 15,
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            alias_usernames: true,
            max_sessions: 50_000,
            max_sessions_per_ip: 64,
            max_workers_per_session: 4096,
            authorize_timeout_secs: 60,
            idle_timeout_secs: 600,
        }
    }
}

impl StratumCfg {
    /// Whether BIP-310 version rolling is enabled on an SV1 listener (default `true`).
    pub fn version_rolling_enabled(&self) -> bool {
        self.version_rolling.unwrap_or(true)
    }
}

fn default_stratum() -> Vec<StratumCfg> {
    vec![StratumCfg::default()]
}

/// `[split] default`: `"auto"` or an upstream percent, as a string or an
/// integer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SplitSetting {
    Percent(u32),
    Name(String),
}

impl SplitSetting {
    pub fn split(&self) -> Option<Split> {
        match self {
            SplitSetting::Percent(p) if *p <= 100 => Some(Split::Fixed(*p as u16 * 100)),
            SplitSetting::Percent(_) => None,
            SplitSetting::Name(n) => Split::parse(n.trim()),
        }
    }
}

/// The per-worker split (TDR 06 §5.3, §5.4, §5.10). Published in the
/// upstream terms (kind 1383) with `[upstream]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SplitCfg {
    /// The split of a worker on a split port whose password names none
    /// (`x`): `"auto"` or the upstream percent, 0 to 100. `"auto"` on a
    /// split port needs `[upstream]` and `[sidecar] api_url`.
    pub default: SplitSetting,
    /// `split=auto`: the federation block rate (per 30 days) at which an auto
    /// worker mines only the federation (TDR 06 §5.4, `target`).
    pub auto_target_blocks_per_month: u32,
    /// `split=auto`: the least federation fraction, basis points (`floor`).
    pub auto_floor_bps: u16,
    /// `split=auto`: the share chain's target spacing in seconds, from which
    /// the expected federation blocks are counted.
    pub auto_share_interval_secs: u32,
}

impl Default for SplitCfg {
    fn default() -> Self {
        Self {
            default: SplitSetting::Name("auto".into()),
            auto_target_blocks_per_month: 10,
            auto_floor_bps: 1_000,
            auto_share_interval_secs: 10,
        }
    }
}

impl SplitCfg {
    /// The `split=auto` parameters.
    pub fn auto_params(&self) -> hubledger::split_auto::AutoParams {
        hubledger::split_auto::AutoParams {
            share_interval_s: self.auto_share_interval_secs,
            target_blocks_per_month: self.auto_target_blocks_per_month,
            floor_bps: self.auto_floor_bps,
        }
    }
}

/// `[upstream]`: the hub's link to its upstream pools: an SV2 Job Declaration
/// client in full-template mode (TDR 06 §5.2, §5.10; TDR 06a), or with
/// `protocol = "sv1"` a Stratum V1 client mining the pool's own template
/// (`pool_template`, `btcpool`'s `btcagent` `0x7F` binary submissions when the
/// pool offers them, amendment 50). Arrangement 1:
/// one extended channel under the hub's own account, paid FPPS. The primary
/// pool's keys are here, its backups in `[[upstream.backup]]`, tried in order
/// when the active pool stops taking jobs (TDR 06b). The pools and the terms
/// (`scheme`, `pool_fee_bps`, `payout_address`, `settle_days`) are published
/// as the hub's upstream terms (TDR 06 §5.6, kind 1383); what miners are owed
/// reads the primary's fee whichever pool the hub is on. Arrangement 2 is
/// refused until it is built.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamCfg {
    /// The primary pool's name in the terms and logs. Default: the host of
    /// `pool`, what the terms carried before names existed.
    pub name: Option<String>,
    /// The pool's mining endpoint, `host:port` (SV2, or Stratum V1 with
    /// `protocol = "sv1"`).
    pub pool: String,
    /// The pool's Job Declarator Server, `host:port`; SV2 only.
    pub jds: String,
    /// The pool's SV2 authority public key (base58check, version 1): both
    /// connections' Noise certificates must verify under it. SV2 only.
    pub authority_pubkey: String,
    /// The hub's account at the pool (`OpenExtendedMiningChannel.user_identity`
    /// and the tokens' `user_identifier`; with SV1, `mining.authorize`'s
    /// username, an account or `account.worker`).
    pub user_identity: String,
    /// The primary pool's protocol: `sv2` (the default) or `sv1`. Published
    /// in the terms (`PoolTerms.protocol`, only when `sv1`).
    pub protocol: String,
    /// SV1 only, operational: `auto` (probe `btcpool`'s `btcagent` mode and
    /// fall back to plain Stratum V1), `btcagent` (require it) or `off`.
    pub agent: String,
    /// SV1 only: `mining.authorize`'s password. An operational secret: never
    /// serialized, printed, published or served.
    #[serde(skip_serializing)]
    pub password: String,
    /// `full_template` (SV2: the hub declares its own template, the only
    /// mode SRI's JDS takes, TDR 06a §0) or `pool_template` (SV1: the pool's
    /// `mining.notify` jobs). Omitted: the primary's protocol's.
    /// `coinbase_only` is refused until a pool needs it.
    pub mode: Option<String>,
    /// The channel's nominal hashrate in h/s, from which the pool sets its
    /// first target. 0: the pool starts at the easiest target the hub takes
    /// (the lowest `min_difficulty` of its upstream ports), then vardiff.
    pub nominal_hashrate: f64,
    /// How long upstream jobs fall back to solo jobs paying the hub when no
    /// pool takes custom jobs (the pool or its JDS unreachable, or refusing
    /// them), counted from the outage's start whatever pools were tried;
    /// after that, every port routes all work to the federation until a pool
    /// takes jobs again.
    pub outage_solo_secs: u64,
    /// How long the active pool has to take a custom job after its trouble
    /// began (or after the hub moved to it) before the hub moves to the next
    /// pool (TDR 06b §4.4). Operational, not a term.
    pub failover_secs: u64,
    /// How long the primary must pass the hub's probes, while the hub mines
    /// for a backup, before the hub goes back to it at the next tip (TDR 06b
    /// §4.5); 0 never goes back on its own. Operational, not a term.
    pub failback_secs: u64,
    /// Backup pools, tried in this order after the primary.
    pub backup: Vec<PoolCfg>,
    /// Allocated mining-job tokens kept on hand (SRI: a few, not a stockpile).
    pub token_pool: usize,
    /// Put `OP_RETURN "HBR1" || upstream root` in upstream coinbases.
    pub commit_root: bool,
    /// TCP connect and each Noise handshake read.
    pub connect_timeout_secs: u64,
    /// `SetupConnection`, the channel and the first token.
    pub reply_timeout_secs: u64,
    /// From a declaration to `DeclareMiningJob.Success`.
    pub declare_timeout_secs: u64,
    /// From `SetCustomMiningJob` to its answer.
    pub custom_job_timeout_secs: u64,
    /// A submitted share with no verdict after this is unconfirmed (the pool
    /// acknowledges accepted shares in batches).
    pub share_ack_timeout_secs: u64,
    /// After a refused or timed-out job set, the next declaration waits this
    /// long, unless the tip moves first.
    pub retry_secs: u64,
    /// The pool's payout scheme: `fpps` (PPLNS pass-through is TDR 06 step 8).
    pub scheme: String,
    /// The pool's fee, in basis points: FPPS value is owed net of it.
    pub pool_fee_bps: u16,
    /// Where the pool pays the hub, a hub-wallet address; the hub records the
    /// payments to it. Default: the hub's own payout script.
    pub payout_address: Option<String>,
    /// Days after a UTC day closes before the hub settles it (writes its
    /// obligations to the ledger): 1 matches a pool that pays the previous
    /// day each morning.
    pub settle_days: u32,
    /// Arrangement 2, miners' own pool accounts at the primary pool (TDR 06 step 7,
    /// amendment 53). Turning this on publishes a terms version with `arrangements = [1, 2]`.
    pub allow_miner_accounts: bool,
    /// Maximum concurrent per-account upstream links (1..=64, default 16). Operational.
    pub max_miner_accounts: usize,
    /// Optional allowlist of `pool_user`s (or prefix before the first `'.'`), at most
    /// 256 entries. Empty allows any valid `pool_user`. Operational.
    pub allowed_miner_accounts: Vec<String>,
    /// Idle timeout (seconds) after an account link's last downstream session closes
    /// before its upstream connection is torn down (60..=86400, default 600). Operational.
    pub miner_account_idle_secs: u64,
    /// Maximum time (seconds) `mining.authorize` / `Open*MiningChannel` waits off the
    /// engine lock for the primary pool to answer a new account's open (1..=30, default 10).
    pub miner_account_open_secs: u64,
    /// Arrangement 1, the hub's own pool account: the hub is paid by the pool and owes its
    /// miners FPPS. Unset: offered everywhere but mainnet, where it must be asked for, with
    /// `max_unsettled_sats` (B11). Off, only miners' own accounts are served.
    pub allow_operator_fpps: Option<bool>,
    /// The most the hub may stand to owe for upstream work not settled yet, in sats, valued at
    /// 5/4 of the last 7 settled days' highest rate. Set, the hub also never owes past what its
    /// wallet can spend, and stops on its pools' shortfall, on work they do not accept, and on
    /// miners whose shares miss the pool's target. 0: no limits, and refused on mainnet.
    pub max_unsettled_sats: u64,
    /// Sats of the wallet kept for transaction fees, beside what is owed.
    pub fee_reserve_sats: u64,
    /// Value unsettled work at this many sats per EH (10^18 hashes) instead. 0: at 5/4 of the
    /// highest recent rate.
    pub reserve_rate_cap_sats_per_eh: u64,
    /// How far what the hub owed for settled days may pass what its pools paid it, ever, in
    /// sats. 0: `max_unsettled_sats`. Paying miners does not reset it.
    pub max_realized_shortfall_sats: u64,
}

impl Default for UpstreamCfg {
    fn default() -> Self {
        Self {
            name: None,
            pool: String::new(),
            jds: String::new(),
            authority_pubkey: String::new(),
            user_identity: String::new(),
            protocol: default_protocol(),
            agent: default_agent(),
            password: default_sv1_password(),
            mode: None,
            nominal_hashrate: 0.0,
            outage_solo_secs: 600,
            failover_secs: 60,
            failback_secs: 300,
            backup: Vec::new(),
            token_pool: 2,
            commit_root: true,
            connect_timeout_secs: 10,
            reply_timeout_secs: 10,
            declare_timeout_secs: 10,
            custom_job_timeout_secs: 10,
            share_ack_timeout_secs: 600,
            retry_secs: 5,
            scheme: "fpps".into(),
            pool_fee_bps: 0,
            payout_address: None,
            settle_days: 1,
            allow_miner_accounts: false,
            max_miner_accounts: 16,
            allowed_miner_accounts: Vec::new(),
            miner_account_idle_secs: 600,
            miner_account_open_secs: 10,
            allow_operator_fpps: None,
            max_unsettled_sats: 0,
            fee_reserve_sats: 50_000,
            reserve_rate_cap_sats_per_eh: 0,
            max_realized_shortfall_sats: 0,
        }
    }
}

/// The most backup pools a hub lists: each is in the published terms.
pub const MAX_BACKUP_POOLS: usize = 8;

fn default_scheme() -> String {
    "fpps".into()
}

fn default_protocol() -> String {
    "sv2".into()
}

fn default_agent() -> String {
    "auto".into()
}

fn default_sv1_password() -> String {
    "x".into()
}

impl std::fmt::Debug for UpstreamCfg {
    /// `password` is an operational secret: redacted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamCfg")
            .field("name", &self.name)
            .field("pool", &self.pool)
            .field("jds", &self.jds)
            .field("authority_pubkey", &self.authority_pubkey)
            .field("user_identity", &self.user_identity)
            .field("protocol", &self.protocol)
            .field("agent", &self.agent)
            .field("password", &"<redacted>")
            .field("mode", &self.mode)
            .field("nominal_hashrate", &self.nominal_hashrate)
            .field("outage_solo_secs", &self.outage_solo_secs)
            .field("failover_secs", &self.failover_secs)
            .field("failback_secs", &self.failback_secs)
            .field("backup", &self.backup)
            .field("token_pool", &self.token_pool)
            .field("commit_root", &self.commit_root)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("reply_timeout_secs", &self.reply_timeout_secs)
            .field("declare_timeout_secs", &self.declare_timeout_secs)
            .field("custom_job_timeout_secs", &self.custom_job_timeout_secs)
            .field("share_ack_timeout_secs", &self.share_ack_timeout_secs)
            .field("retry_secs", &self.retry_secs)
            .field("scheme", &self.scheme)
            .field("pool_fee_bps", &self.pool_fee_bps)
            .field("payout_address", &self.payout_address)
            .field("settle_days", &self.settle_days)
            .field("allow_miner_accounts", &self.allow_miner_accounts)
            .field("max_miner_accounts", &self.max_miner_accounts)
            .field("allowed_miner_accounts", &self.allowed_miner_accounts.len())
            .field("miner_account_idle_secs", &self.miner_account_idle_secs)
            .field("miner_account_open_secs", &self.miner_account_open_secs)
            .field("allow_operator_fpps", &self.allow_operator_fpps)
            .field("max_unsettled_sats", &self.max_unsettled_sats)
            .field("fee_reserve_sats", &self.fee_reserve_sats)
            .field(
                "reserve_rate_cap_sats_per_eh",
                &self.reserve_rate_cap_sats_per_eh,
            )
            .field(
                "max_realized_shortfall_sats",
                &self.max_realized_shortfall_sats,
            )
            .finish()
    }
}

/// One upstream pool: a `[[upstream.backup]]` table, or the primary's keys of
/// `[upstream]` ([`UpstreamCfg::pools`]).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolCfg {
    /// Unique among the hub's pools: the terms, logs, metrics and records
    /// name the pool by it.
    pub name: String,
    /// The pool's mining endpoint, `host:port` (SV2, or SV1 with
    /// `protocol = "sv1"`).
    pub pool: String,
    /// Its Job Declarator Server, `host:port`; SV2 only.
    #[serde(default)]
    pub jds: String,
    /// Its SV2 authority public key (base58check, version 1); SV2 only.
    #[serde(default)]
    pub authority_pubkey: String,
    /// The hub's account at this pool.
    pub user_identity: String,
    /// `sv2` (the default) or `sv1`.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// SV1 only, operational (not a term): `auto`, `btcagent` or `off`.
    #[serde(default = "default_agent")]
    pub agent: String,
    /// SV1 only: `mining.authorize`'s password. An operational secret: never
    /// serialized, printed, published or served.
    #[serde(default = "default_sv1_password", skip_serializing)]
    pub password: String,
    /// `fpps`, the only scheme built.
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// The pool's fee, in basis points. What miners are owed reads the
    /// primary's, whichever pool the hub is on.
    #[serde(default)]
    pub pool_fee_bps: u16,
}

impl std::fmt::Debug for PoolCfg {
    /// `password` is an operational secret: redacted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolCfg")
            .field("name", &self.name)
            .field("pool", &self.pool)
            .field("jds", &self.jds)
            .field("authority_pubkey", &self.authority_pubkey)
            .field("user_identity", &self.user_identity)
            .field("protocol", &self.protocol)
            .field("agent", &self.agent)
            .field("password", &"<redacted>")
            .field("scheme", &self.scheme)
            .field("pool_fee_bps", &self.pool_fee_bps)
            .finish()
    }
}

fn host_port(addr: &str) -> bool {
    matches!(addr.rsplit_once(':'), Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
}

impl PoolCfg {
    /// The checks every pool takes; `key` names it in errors (`upstream`,
    /// `upstream.backup[0]`). An error never quotes the password.
    pub fn validate(&self, key: &str) -> Result<()> {
        if !host_port(&self.pool) {
            bail!("{key}.pool must be host:port, not {:?}", self.pool);
        }
        if self.protocol == "sv2" && !host_port(&self.jds) {
            bail!("{key}.jds must be host:port, not {:?}", self.jds);
        }
        let id = self.user_identity.trim();
        if id.is_empty()
            || id.len() > 255
            || id != self.user_identity
            || id.bytes().any(|b| b.is_ascii_control())
        {
            bail!("{key}.user_identity must be the hub's pool account, 1 to 255 bytes");
        }
        match self.protocol.as_str() {
            "sv2" => {
                sv2_link::parse_authority_pubkey(&self.authority_pubkey)
                    .map_err(|e| anyhow::anyhow!("{key}.authority_pubkey: {e}"))?;
                // SRI reads `sri/...` identities as payout instructions (TDR 06a §4.2).
                if id.starts_with("sri/") {
                    bail!("{key}.user_identity must not use SRI's sri/... payout syntax");
                }
                if self.agent != "auto" {
                    bail!(
                        "{key}.agent is for protocol = \"sv1\" pools (btcpool's btcagent mode); \
                         an SV2 pool takes none"
                    );
                }
                if self.password != "x" {
                    bail!(
                        "{key}.password is for protocol = \"sv1\" pools (mining.authorize); an \
                         SV2 pool authenticates by its authority key and user_identity"
                    );
                }
            }
            "sv1" => {
                if !self.jds.is_empty() || !self.authority_pubkey.is_empty() {
                    bail!(
                        "{key} is protocol = \"sv1\": it has no job declarator, so jds and \
                         authority_pubkey must not be set"
                    );
                }
                if !["auto", "btcagent", "off"].contains(&self.agent.as_str()) {
                    bail!("{key}.agent must be auto, btcagent or off");
                }
                if self.password.len() > 255 || self.password.bytes().any(|b| b.is_ascii_control())
                {
                    bail!("{key}.password must be at most 255 bytes, with no control characters");
                }
            }
            p => {
                let shown = if p.len() <= 16 && p.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    format!(" {p:?}")
                } else {
                    String::new()
                };
                bail!("{key}.protocol must be sv2 or sv1, not{shown}");
            }
        }
        match self.scheme.as_str() {
            "fpps" => {}
            "pplns" => bail!(
                "{key}.scheme = \"pplns\" (pass-through) is not built (TDR 06 step 8); use fpps"
            ),
            s => bail!("{key}.scheme must be fpps, not {s:?}"),
        }
        if self.pool_fee_bps > 10_000 {
            bail!("{key}.pool_fee_bps must be at most 10000");
        }
        Ok(())
    }
}

/// A name a config gives a pool: it appears in metrics labels and records.
fn valid_pool_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl UpstreamCfg {
    /// The hub's pools in order: the primary, named `name` or else the host
    /// of `pool`, then the backups.
    pub fn pools(&self) -> Vec<PoolCfg> {
        let name = self.name.clone().unwrap_or_else(|| {
            self.pool
                .rsplit_once(':')
                .map_or(self.pool.as_str(), |(h, _)| h)
                .to_string()
        });
        let primary = PoolCfg {
            name,
            pool: self.pool.clone(),
            jds: self.jds.clone(),
            authority_pubkey: self.authority_pubkey.clone(),
            user_identity: self.user_identity.clone(),
            protocol: self.protocol.clone(),
            agent: self.agent.clone(),
            password: self.password.clone(),
            scheme: self.scheme.clone(),
            pool_fee_bps: self.pool_fee_bps,
        };
        std::iter::once(primary)
            .chain(self.backup.iter().cloned())
            .collect()
    }

    /// The effective `mode`: as set, else the primary's protocol's
    /// (`full_template` for SV2, `pool_template` for SV1).
    pub fn mode(&self) -> &str {
        match (&self.mode, self.protocol.as_str()) {
            (Some(m), _) => m,
            (None, "sv1") => "pool_template",
            (None, _) => "full_template",
        }
    }

    /// Why not every pool is tried before miners move to the federation,
    /// when it is so: `failover_secs` for each pool is longer than
    /// `outage_solo_secs`.
    pub fn failover_warning(&self) -> Option<String> {
        let n = self.pools().len() as u64;
        (self.failover_secs.saturating_mul(n) > self.outage_solo_secs).then(|| {
            format!(
                "upstream.failover_secs ({}) × {n} pools is more than outage_solo_secs ({}): \
                 miners move to the federation before every pool has been tried",
                self.failover_secs, self.outage_solo_secs
            )
        })
    }

    /// Non-blocking warnings for any backup whose `pool_fee_bps` exceeds the
    /// primary's: `hb-fpps-1` prices miner obligations off the primary's fee,
    /// so the hub absorbs the spread while failed over to a dearer backup.
    pub fn backup_fee_warnings(&self) -> Vec<String> {
        let primary = self.pool_fee_bps;
        let max_fee = self
            .backup
            .iter()
            .map(|b| b.pool_fee_bps)
            .max()
            .unwrap_or(primary);
        self.backup
            .iter()
            .filter(|b| b.pool_fee_bps > primary)
            .map(|b| {
                format!(
                    "upstream backup {} charges {} bps, above primary {} bps: while on {} \
                     the hub absorbs {} bps of miners' upstream FPPS \
                     (set upstream.pool_fee_bps = {max_fee} to carry zero failover spread)",
                    b.name,
                    b.pool_fee_bps,
                    primary,
                    b.name,
                    b.pool_fee_bps - primary,
                )
            })
            .collect()
    }

    /// Whether `pool_user` passes `allowed_miner_accounts`: empty allows any
    /// valid pool user; otherwise an exact match or a match on the prefix
    /// before the first `'.'`.
    pub fn miner_account_allowed(&self, pool_user: &str) -> bool {
        if self.allowed_miner_accounts.is_empty() {
            return true;
        }
        let prefix = pool_user.split('.').next().unwrap_or(pool_user);
        self.allowed_miner_accounts
            .iter()
            .any(|a| a == pool_user || a == prefix)
    }

    /// Startup / `config-check` warning when `allow_miner_accounts = true` with
    /// an empty allowlist (any miner may open a primary-pool session up to
    /// `max_miner_accounts`).
    pub fn miner_accounts_warning(&self) -> Option<String> {
        (self.allow_miner_accounts && self.allowed_miner_accounts.is_empty()).then(|| {
            format!(
                "upstream.allow_miner_accounts is enabled with an empty allowed_miner_accounts \
                 list: any miner may open a primary-pool session (up to max_miner_accounts = {}, \
                 at most {} live accounts per IP/IPv6 /64)",
                self.max_miner_accounts,
                crate::accounts::MAX_ACCOUNTS_PER_IP_OPEN,
            )
        })
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.name {
            if !valid_pool_name(name) {
                bail!(
                    "upstream.name must be 1 to 64 letters, digits, '.', '_' or '-', not {name:?}"
                );
            }
        }
        if self.backup.len() > MAX_BACKUP_POOLS {
            bail!("upstream.backup: at most {MAX_BACKUP_POOLS} backup pools");
        }
        let pools = self.pools();
        for (i, p) in pools.iter().enumerate() {
            let key = match i {
                0 => "upstream".to_string(),
                _ => format!("upstream.backup[{}]", i - 1),
            };
            if i == 0 && !valid_pool_name(&p.name) {
                bail!(
                    "upstream.name: the primary is named after upstream.pool's host, {:?}, which \
                     is not 1 to 64 letters, digits, '.', '_' or '-' (an IPv6 literal or a long \
                     host name): set upstream.name",
                    p.name
                );
            }
            if i > 0 && !valid_pool_name(&p.name) {
                bail!(
                    "{key}.name must be 1 to 64 letters, digits, '.', '_' or '-', not {:?}",
                    p.name
                );
            }
            p.validate(&key)?;
            if pools[..i].iter().any(|q| q.name == p.name) {
                bail!(
                    "{key}.name {:?} is not unique among the upstream pools",
                    p.name
                );
            }
            if pools[..i].iter().any(|q| q.pool == p.pool) {
                bail!("the upstream pools name {} more than once", p.pool);
            }
        }
        if !(1..=86_400).contains(&self.failover_secs) {
            bail!("upstream.failover_secs must be 1 to 86400");
        }
        if self.failback_secs > 7 * 86_400 {
            bail!("upstream.failback_secs must be 0 to 604800");
        }
        let sv1 = self.protocol == "sv1";
        match (self.mode.as_deref(), sv1) {
            (None, _) | (Some("full_template"), false) | (Some("pool_template"), true) => {}
            (Some("coinbase_only"), _) => bail!(
                "upstream.mode = \"coinbase_only\" is not built: SRI's JDS refuses it \
                 (TDR 06a §0); use full_template"
            ),
            (Some("full_template"), true) => bail!(
                "upstream.mode = \"full_template\" needs an SV2 pool's job declarator: a \
                 protocol = \"sv1\" primary mines the pool's own jobs (pool_template)"
            ),
            (Some("pool_template"), false) => bail!(
                "upstream.mode = \"pool_template\" is for a protocol = \"sv1\" primary; an \
                 SV2 primary declares its own templates (full_template)"
            ),
            (Some(m), _) => bail!(
                "upstream.mode must be full_template (sv2) or pool_template (sv1), not {:?}",
                m.chars().take(32).collect::<String>()
            ),
        }
        if !self.nominal_hashrate.is_finite() || self.nominal_hashrate < 0.0 {
            bail!("upstream.nominal_hashrate must be a hashrate in h/s, 0 or more");
        }
        if !(1..=16).contains(&self.token_pool) {
            bail!("upstream.token_pool must be 1 to 16");
        }
        if self.settle_days > 7 {
            bail!("upstream.settle_days must be 0 to 7");
        }
        if !(1..=64).contains(&self.max_miner_accounts) {
            bail!("upstream.max_miner_accounts must be 1 to 64");
        }
        if self.allowed_miner_accounts.len() > 256 {
            bail!("upstream.allowed_miner_accounts: at most 256 entries");
        }
        for entry in &self.allowed_miner_accounts {
            if !hubledger::account::valid_pool_user(entry) {
                bail!("upstream.allowed_miner_accounts entry {entry:?} is not a valid pool user");
            }
        }
        if !(60..=86_400).contains(&self.miner_account_idle_secs) {
            bail!("upstream.miner_account_idle_secs must be 60 to 86400");
        }
        if !(1..=30).contains(&self.miner_account_open_secs) {
            bail!("upstream.miner_account_open_secs must be 1 to 30");
        }
        if self.max_unsettled_sats == 0
            && (self.reserve_rate_cap_sats_per_eh > 0 || self.max_realized_shortfall_sats > 0)
        {
            bail!(
                "upstream.reserve_rate_cap_sats_per_eh and max_realized_shortfall_sats need \
                 upstream.max_unsettled_sats"
            );
        }
        if self.allow_operator_fpps == Some(false) && !self.allow_miner_accounts {
            bail!(
                "upstream.allow_operator_fpps = false leaves nothing to offer upstream: set \
                 allow_miner_accounts = true, or leave [upstream] out"
            );
        }
        for (key, v) in [
            ("connect_timeout_secs", self.connect_timeout_secs),
            ("reply_timeout_secs", self.reply_timeout_secs),
            ("declare_timeout_secs", self.declare_timeout_secs),
            ("custom_job_timeout_secs", self.custom_job_timeout_secs),
            ("share_ack_timeout_secs", self.share_ack_timeout_secs),
            ("retry_secs", self.retry_secs),
        ] {
            if v == 0 {
                bail!("upstream.{key} must be at least 1");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LedgerCfg {
    /// Q64.64 decimal string; published in GET /hub so auditors reuse it.
    pub alpha_fp: String,
    pub q_work: u64,
    pub rescale_log2_threshold: u32,
}

impl Default for LedgerCfg {
    fn default() -> Self {
        Self {
            alpha_fp: DEFAULT_ALPHA_V2_FP.to_string(),
            q_work: hubledger::scoring::Q_WORK as u64,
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
    /// A BDK wallet of its own: two descriptors, external then change, with the hot key
    /// in them. Its first address must be `identity.payout_address`. Unset, the hub pays
    /// through `bitcoind.wallet`. `hb-hub new-wallet` writes one.
    pub descriptor_file: Option<String>,
    /// Where that wallet keeps its state. It can be rebuilt from the chain from `birth_height`.
    pub state_file: Option<String>,
    /// The height to read the chain from: no later than the wallet's first coinbase. Unset,
    /// the node's tip when the wallet first looks, so restoring a wallet from its
    /// descriptors alone must set this, or it will not see what it already holds.
    pub birth_height: Option<u32>,
    /// Confirmation target for the node's fee estimate.
    pub fee_target_blocks: u32,
    /// sat/vB when the node has no estimate, as on a new signet.
    pub fallback_fee_sat_vb: f64,
    /// A distribution waits while the estimate is over this.
    pub max_fee_sat_vb: f64,
    /// Sweep what is not owed to miners here, once `cold_sweep_min_sats` of it has built up.
    pub cold_sweep_address: Option<String>,
    pub cold_sweep_min_sats: u64,
    /// Left in the hot wallet for fees.
    pub cold_keep_sats: u64,
    /// A distribution, coin merge or sweep no block has this many blocks after it (or its
    /// last fee bump) was signed is replaced (BIP-125) by one paying the same outputs at a
    /// higher fee, the fee from the hub's coins. 0: never bumped.
    pub rbf_after_blocks: u32,
    /// Each bump raises the fee rate this much, in basis points (2500: by a quarter), and
    /// always by at least 1 sat/vB, the incremental relay fee a replacement must add.
    pub rbf_step_bps: u32,
    /// No bump goes past this fee rate: a spike in the estimate cannot drain the hub.
    pub max_feerate_sat_vb: u64,
    /// The most payouts one distribution transaction carries (1 to 2,500). More due than
    /// that are paid in several transactions, each a distribution of its own.
    pub max_outputs_per_tx: usize,
    /// `descriptor_file` encrypted (`hb-hub encrypt-wallet`): the file holding its key,
    /// 32 bytes raw or as 64 hex digits, readable by the hub alone (mode 0600).
    pub descriptor_key_file: Option<String>,
    /// Or the environment variable holding the passphrase it was encrypted under.
    pub descriptor_passphrase_env: Option<String>,
    /// An external signer: the wallet is watch-only (its descriptors may be public) and
    /// each transaction is written here as `<kind>-<txid>.psbt`, recorded first, for the
    /// signer to answer with `<kind>-<txid>.signed.psbt` (or `.raw`), which the hub checks
    /// against what it recorded before it sends it.
    pub psbt_dir: Option<String>,
    /// Each entry of the spend journal is appended here too, before the transaction it
    /// records leaves: a file on a volume that is not restored with the database, from which
    /// `hb-hub reconcile` reads what a payment the database lost settled. While it cannot be
    /// written, nothing is paid.
    pub witness_file: Option<String>,
}

impl Default for WalletCfg {
    fn default() -> Self {
        Self {
            distribution_interval_days: 7.0,
            distribution_min_sats: 50_000,
            dust_sats: 1_000,
            coinbase_maturity: 100,
            descriptor_file: None,
            state_file: None,
            birth_height: None,
            fee_target_blocks: 6,
            fallback_fee_sat_vb: 2.0,
            max_fee_sat_vb: 200.0,
            cold_sweep_address: None,
            cold_sweep_min_sats: 1_000_000,
            cold_keep_sats: 1_000_000,
            rbf_after_blocks: 6,
            rbf_step_bps: 2_500,
            max_feerate_sat_vb: 500,
            max_outputs_per_tx: 2_000,
            descriptor_key_file: None,
            descriptor_passphrase_env: None,
            psbt_dir: None,
            witness_file: None,
        }
    }
}

/// `[ehash]` (B#8, blueprint §1.4, amendment 54): the hub's experimental mode B mint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EhashCfg {
    /// Also needs `HB_EXPERIMENTAL_EHASH=1` in the environment of `hb-hub run` (and
    /// `HB_ALLOW_MAINNET_EHASH=1` on mainnet), else the hub refuses to start.
    pub enabled: bool,
    /// The mint's own 32-byte secret: 32 raw bytes, or 64 hex characters. Refused if
    /// group or world can read it, or if it is the hub's signing key. `hb-hub ehash-init`
    /// writes one.
    pub seed_file: Option<String>,
    /// A mode B balance left unminted this long is paid on chain by mode A (0 to 14).
    pub hold_days: f64,
    /// The least one on-chain redemption pays; at least `wallet.distribution_min_sats`,
    /// its default.
    pub redeem_min_sats: Option<u64>,
    /// Mints are refused past this much outstanding: the experiment's exposure bound.
    pub max_outstanding_sats: u64,
    /// Outputs one mint, swap or restore request may carry (1 to 256).
    pub max_outputs: usize,
    /// Inputs one swap, redemption or state check may carry (1 to 256: what a request
    /// body of at most 128 KiB holds, DLEQ proofs and all).
    pub max_inputs: usize,
}

/// The most sats that will ever exist: no eHash bound may go past it.
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
/// The most inputs one eHash request may carry: 256 proofs with secrets and DLEQ proofs
/// are some 100 KiB, under the mint's 128 KiB body limit.
pub const MAX_EHASH_INPUTS: usize = 256;

impl Default for EhashCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            seed_file: None,
            hold_days: 7.0,
            redeem_min_sats: None,
            max_outstanding_sats: 10_000_000,
            max_outputs: 64,
            max_inputs: 256,
        }
    }
}

impl EhashCfg {
    /// `hold_days` in whole milliseconds, the one figure the engine computes with.
    pub fn hold_ms(&self) -> u64 {
        if !self.hold_days.is_finite() || self.hold_days <= 0.0 {
            return 0;
        }
        (self.hold_days.min(14.0) * 86_400_000.0).round() as u64
    }

    /// The least a redemption pays: `redeem_min_sats`, else the distribution minimum.
    pub fn redeem_min(&self, wallet: &WalletCfg) -> u64 {
        self.redeem_min_sats.unwrap_or(wallet.distribution_min_sats)
    }

    pub fn validate(&self, wallet: &WalletCfg) -> Result<()> {
        if !self.hold_days.is_finite() || !(0.0..=14.0).contains(&self.hold_days) {
            bail!("ehash.hold_days must be 0 to 14, not {}", self.hold_days);
        }
        if let Some(m) = self.redeem_min_sats {
            if m < wallet.distribution_min_sats {
                bail!(
                    "ehash.redeem_min_sats ({m}) is under wallet.distribution_min_sats ({}): a \
                     redemption is paid by a distribution, which pays no less",
                    wallet.distribution_min_sats
                );
            }
        }
        if self.enabled && self.redeem_min(wallet) < wallet.dust_sats {
            bail!(
                "the least a redemption pays ({} sats: ehash.redeem_min_sats, else \
                 wallet.distribution_min_sats) is under wallet.dust_sats ({}): a redemption \
                 below dust would never be paid",
                self.redeem_min(wallet),
                wallet.dust_sats
            );
        }
        if self.max_outstanding_sats == 0 || self.max_outstanding_sats > MAX_MONEY_SATS {
            bail!("ehash.max_outstanding_sats must be 1 to {MAX_MONEY_SATS}");
        }
        if !(1..=256).contains(&self.max_outputs) {
            bail!("ehash.max_outputs must be 1 to 256");
        }
        if !(1..=MAX_EHASH_INPUTS).contains(&self.max_inputs) {
            bail!("ehash.max_inputs must be 1 to {MAX_EHASH_INPUTS}: a request is at most 128 KiB");
        }
        if self.enabled && self.seed_file.as_deref().is_none_or(str::is_empty) {
            bail!(
                "ehash.enabled needs ehash.seed_file (create one with `hb-hub ehash-init --out <FILE>`)"
            );
        }
        Ok(())
    }
}

/// The largest seed file read: 64 hex characters and a line ending, with room to spare.
const MAX_SEED_FILE_BYTES: u64 = 1024;

/// The environment `hb-hub run` needs for `[ehash] enabled`: `HB_EXPERIMENTAL_EHASH=1`,
/// and on mainnet `HB_ALLOW_MAINNET_EHASH=1` too. `env` reads a variable.
pub fn ehash_gate(cfg: &HubConfig, env: impl Fn(&str) -> Option<String>) -> Result<()> {
    if !cfg.ehash.enabled {
        return Ok(());
    }
    let set = |k: &str| env(k).is_some_and(|v| v.trim() == "1");
    if !set("HB_EXPERIMENTAL_EHASH") {
        bail!(
            "[ehash] enabled is experimental (mode B eHash, amendment 54): set \
             HB_EXPERIMENTAL_EHASH=1 to run it, or turn it off"
        );
    }
    if cfg.network.chain == "mainnet" && !set("HB_ALLOW_MAINNET_EHASH") {
        bail!(
            "[ehash] enabled on mainnet: the mint is experimental and its tokens are worth only \
             what this hub pays; set HB_ALLOW_MAINNET_EHASH=1 as well to run it"
        );
    }
    Ok(())
}

/// `config-check`'s line for `[ehash]`.
pub fn ehash_summary(cfg: &HubConfig) -> Option<String> {
    let e = &cfg.ehash;
    e.enabled.then(|| {
        format!(
            "ehash: experimental mode B enabled (hold_days {}, redeem_min_sats {}, \
             max_outstanding_sats {}, max_outputs {}, max_inputs {})",
            e.hold_days,
            e.redeem_min(&cfg.wallet),
            e.max_outstanding_sats,
            e.max_outputs,
            e.max_inputs
        )
    })
}

/// Read an eHash seed file: 32 raw bytes, or 64 hex characters (surrounding whitespace
/// trimmed). On Unix a file group or others can read is refused.
pub fn load_ehash_seed(path: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    use std::io::Read;
    let f = std::fs::File::open(path).with_context(|| format!("reading ehash.seed_file {path}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "ehash.seed_file {path} is readable by group or others (mode {:o}): chmod 600 it",
                mode & 0o777
            );
        }
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    f.take(MAX_SEED_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_SEED_FILE_BYTES {
        bail!("ehash.seed_file {path} is too large to be a seed");
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("ehash.seed_file {path}: 32 raw bytes or 64 hex characters"))?
        .trim();
    if text.len() != 64 || hex::decode_to_slice(text, &mut seed[..]).is_err() {
        bail!("ehash.seed_file {path}: 32 raw bytes or 64 hex characters");
    }
    Ok(seed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApiCfg {
    pub listen: String,
    /// The API's public origin, which `/hub` announces: the origin (with a loopback one)
    /// a NIP-98 token for a private page must name, unless its query names the hub's
    /// key (`hub=`, `nip98`).
    pub public_base_url: String,
    pub nip98_for_miner_pages: bool,
    /// Requests a second from one client: an IPv4 address, or an IPv6 /64.
    pub rate_limit_rps: u32,
    /// Reverse proxies in front of the API, whose `X-Forwarded-For` names the client
    /// the rate limit counts: addresses, CIDR blocks, or host names (looked up every
    /// 30 s, so a container that comes up later is found). Empty, every client is
    /// its TCP peer, and behind a proxy all of them share one limit.
    pub trusted_proxies: Vec<String>,
}

impl Default for ApiCfg {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".into(),
            public_base_url: "http://127.0.0.1:8080".into(),
            nip98_for_miner_pages: true,
            rate_limit_rps: 20,
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageCfg {
    /// SQLite database (WAL mode). None = an in-memory database, for tests and devnets.
    pub db_path: Option<String>,
    /// SQLite `synchronous`: "full" (default) fsyncs every commit so issued receipts survive
    /// power loss (audit rule 2), amortized by `group_commit_ms`; "normal" fsyncs at WAL
    /// checkpoints only and survives hub crashes but can lose the last seconds on power loss.
    pub synchronous: String,
    /// Group-commit coalescing window in milliseconds for accepted Stratum shares when
    /// `db_path` is set (default 2, max 50). `0` disables timer coalescing while still
    /// draining queued shares; in-memory databases never sleep.
    pub group_commit_ms: u64,
    /// How long `shares` rows are kept: a duration ("24h", "2d") or
    /// "max(N windows, <duration>)". V2 uses the duration alone. Legacy
    /// ledgers also retain up to 131,072 rows per path for decay windows.
    /// Shares referenced by a hub-share are kept until the reference expires.
    pub retention_shares: String,
    /// Receipts are deleted this many days after the block that paid their snapshot
    /// matured (Reference schemas `retention.receipts_days_after_maturity`).
    pub receipts_days_after_maturity: u32,
    /// Hub-shares and their proofs are deleted this many days after they were sent; 0
    /// keeps them. An auditor cannot check a block older than this, so it starts there.
    /// At least 30: a share can be paid for as long as it is in the window, about 15 days.
    pub hub_share_days: u32,
    /// No new job is issued while less than this is free where `db_path` is: a block found on
    /// it could not be recorded. 0: not checked.
    #[serde(alias = "min_free_disk_mib")]
    pub min_free_mib: u64,
    /// Zero derives the remaining receipt budget from free disk above min_free_mib.
    pub max_receipts_per_day: u64,
    /// Accelerated in-process regtest fixtures only. Never read from TOML.
    #[serde(skip)]
    pub simulated_load: bool,
}

impl Default for StorageCfg {
    fn default() -> Self {
        Self {
            db_path: None,
            synchronous: "full".into(),
            group_commit_ms: 2,
            retention_shares: "max(2 windows, 24h)".into(),
            receipts_days_after_maturity: 30,
            hub_share_days: 90,
            min_free_mib: 2048,
            max_receipts_per_day: 0,
            simulated_load: false,
        }
    }
}

/// Parsed `retention_shares`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareRetention {
    pub windows: u64,
    pub min_ms: u64,
}

impl ShareRetention {
    pub(crate) fn legacy_depth(&self, ledger: &hubledger::scoring::ScoreLedger) -> Option<u64> {
        if self.windows == 0 || ledger.clock.is_some() {
            return None;
        }
        let one = hubledger::scoring::ONE_FP;
        let window = one / (one - ledger.alpha_fp).max(1);
        Some((window.saturating_mul(self.windows.into())).min(131_072) as u64)
    }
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
    pub wrong_work_decay: bool,
    pub falsified_work_clock: bool,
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
    /// Commit every miner's donation rate 500 bps above its own in its
    /// snapshot leaf, and list and split by it (amendment 15).
    pub wrong_rate: bool,
    /// Credit each miner 90% of its daily upstream obligation (U2).
    pub fpps_short: bool,
    /// Publish a terms change effective 1 h after it instead of 24 h (U1).
    pub late_terms: bool,
    /// Route every split worker (strictly between 0 and 100%, `auto`
    /// included) 300 bps more to the federation than its split (U3).
    pub skew_split: bool,
    /// Publish to relays a snapshot header other than the one the API serves.
    pub equivocate_header: bool,
    /// Declare the snapshots sent to the node standalone (`/federation/fallbacks`), so
    /// that rule 7 would leave the work credited on them out.
    pub fake_fallback: bool,
    /// Declare an upstream outage, routed at once, from the first custom job the
    /// pool takes, and never end it: every port mines the federation while the
    /// pool takes jobs (TDR 06b §4.9, rule 10).
    pub fake_outage: bool,
    /// Arrangement 2 (B#6, rule 11): divert every fourth pool-target account
    /// share instead of forwarding it on the miner's account link, while still
    /// signing `sent = true` and recording it as accepted.
    pub skim_account: bool,
    /// Mode B (B#8, rule 5): refuse every mint, and leave mode B balances out of
    /// distribution even after `hold_days`.
    pub ehash_refuse: bool,
    /// Mode B (rule 12 (b)): sign blinded messages with a key other than the one the
    /// keyset publishes for their amount.
    pub ehash_bad_sig: bool,
    /// Mode B (rule 12 (c)): leave every second signature of a mint out of the issued
    /// list and the keyset's `issued_sats`.
    pub ehash_hide_issuance: bool,
    /// Mode B (rule 12 (d)): receipt a redemption in full and queue 90% of it.
    pub ehash_short_redeem: bool,
    /// Enter no debit for every other distribution, so that the next one settles the same
    /// obligations again: what a hub restored from an old database would do (rule 5).
    pub double_settle: bool,
}

impl CheatFlags {
    pub fn any(&self) -> bool {
        self.drop_share
            || self.wrong_work_decay
            || self.falsified_work_clock
            || self.undercount
            || self.underpay
            || self.substitute_script
            || self.withhold_receipt
            || self.stale_proof
            || self.short_list
            || self.phantom_miner
            || self.wrong_rate
            || self.fpps_short
            || self.late_terms
            || self.skew_split
            || self.equivocate_header
            || self.fake_fallback
            || self.fake_outage
            || self.skim_account
            || self.ehash_refuse
            || self.ehash_bad_sig
            || self.ehash_hide_issuance
            || self.ehash_short_redeem
            || self.double_settle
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
        let mut cfg: HubConfig = match toml::from_str(s) {
            Ok(cfg) => cfg,
            // The ADR-005 Stratum proxy's keys (ADR-006 step 6 removed it).
            Err(e) if e.message().starts_with("unknown field `stratum_") => {
                return Err(e).context(
                    "sidecar.stratum_url, stratum_user and stratum_password are gone with the \
                     Stratum proxy: set sidecar.node_url and node_token for a HashBridge node",
                )
            }
            // TDR 06 step 6 replaced the fixed auto fraction.
            Err(e) if e.message().starts_with("unknown field `auto_upstream_bps`") => {
                return Err(e).context(
                    "split.auto_upstream_bps is gone: split=auto follows the share chain (TDR 06 \
                     step 6); set split.auto_target_blocks_per_month and auto_floor_bps",
                )
            }
            Err(e) => return Err(e).context("parsing hub.toml"),
        };
        if cfg.network.chain == "mainnet" || cfg.network.chain == "regtest" {
            let raw: toml::Value = toml::from_str(s)?;
            for (i, port) in cfg.stratum.iter_mut().enumerate() {
                if raw
                    .get("stratum")
                    .and_then(|ports| ports.get(i))
                    .and_then(|p| p.get("min_difficulty"))
                    .is_none()
                {
                    port.min_difficulty = if cfg.network.chain == "mainnet" {
                        1024.0
                    } else {
                        1.0 / 65536.0
                    };
                }
            }
        }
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
            match s.protocol.as_str() {
                "sv1" => {}
                "sv2" => {
                    if s.version_rolling.is_some() {
                        bail!(
                            "stratum.version_rolling is for protocol = \"sv1\" ports; SV2 \
                             negotiates version rolling in SetupConnection"
                        );
                    }
                }
                other => {
                    bail!("stratum.protocol must be sv1 or sv2, not {other:?}");
                }
            }
            if Serves::parse(&s.path).is_none() {
                bail!(
                    "unknown stratum path {}: federation, upstream or split",
                    s.path
                );
            }
            if !s.min_difficulty.is_finite()
                || !s.start_difficulty.is_finite()
                || !s.max_difficulty.is_finite()
                || s.max_difficulty < 0.0
                || s.min_difficulty > f64::from(MAX_DIFFICULTY)
                || s.max_difficulty > f64::from(MAX_DIFFICULTY)
            {
                bail!("invalid stratum difficulty for work clock")
            }
            if self.network.chain == "mainnet" && s.min_difficulty < 1024.0 {
                bail!("mainnet min_difficulty must be >= 1024")
            }
            if s.min_difficulty < 1.0 / 65536.0 {
                bail!("min_difficulty below 1/65536 gives shares zero weight");
            }
            if s.vardiff_target_secs == 0 {
                bail!(
                    "vardiff_target_secs is 0: the seconds between a worker's shares, at least 1"
                );
            }
        }
        if self.stratum.iter().any(|s| s.protocol == "sv2")
            && self
                .identity
                .sv2_authority_key_file
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty())
        {
            bail!(
                "a [[stratum]] port with protocol = \"sv2\" requires \
                 identity.sv2_authority_key_file (create one with `hb-hub sv2-key --out <FILE>`)"
            );
        }
        if self.wallet.descriptor_file.is_some() != self.wallet.state_file.is_some() {
            bail!("wallet.descriptor_file and wallet.state_file go together");
        }
        if self.wallet.cold_sweep_address.is_some() {
            if self.wallet.descriptor_file.is_none() {
                bail!("wallet.cold_sweep_address needs wallet.descriptor_file");
            }
            // A sweep's fee bump comes out of this, not out of what miners are owed.
            if self.wallet.cold_keep_sats < 10_000 {
                bail!("wallet.cold_keep_sats is under 10,000: a sweep's fee bump comes out of it");
            }
        }
        if !(self.wallet.fallback_fee_sat_vb.is_finite()
            && self.wallet.max_fee_sat_vb.is_finite()
            && self.wallet.fallback_fee_sat_vb > 0.0
            && self.wallet.max_fee_sat_vb >= self.wallet.fallback_fee_sat_vb)
        {
            bail!("wallet: fallback_fee_sat_vb above 0, and max_fee_sat_vb at least that");
        }
        if !(1..=2_500).contains(&self.wallet.max_outputs_per_tx) {
            bail!(
                "wallet.max_outputs_per_tx is {}: 1 to 2,500, under the standard weight of one \
                 transaction",
                self.wallet.max_outputs_per_tx
            );
        }
        if self.wallet.rbf_step_bps == 0 && self.wallet.rbf_after_blocks > 0 {
            bail!("wallet.rbf_step_bps is 0: a bump must raise the fee rate");
        }
        if (self.wallet.max_feerate_sat_vb as f64) < self.wallet.fallback_fee_sat_vb {
            bail!("wallet.max_feerate_sat_vb is under fallback_fee_sat_vb");
        }
        let custody = [
            (
                "descriptor_key_file",
                self.wallet.descriptor_key_file.is_some(),
            ),
            (
                "descriptor_passphrase_env",
                self.wallet.descriptor_passphrase_env.is_some(),
            ),
            ("psbt_dir", self.wallet.psbt_dir.is_some()),
        ];
        for (key, set) in custody {
            if set && self.wallet.descriptor_file.is_none() {
                bail!("wallet.{key} needs wallet.descriptor_file");
            }
        }
        if self.wallet.descriptor_key_file.is_some()
            && self.wallet.descriptor_passphrase_env.is_some()
        {
            bail!("wallet: descriptor_key_file or descriptor_passphrase_env, not both");
        }
        if (1..30).contains(&self.storage.hub_share_days) {
            bail!(
                "storage.hub_share_days is {}: 0 keeps them, or at least 30, since a share \
                 can be paid for about 15 days",
                self.storage.hub_share_days
            );
        }
        let default = self.default_split()?;
        if let Some(why) = self.split.auto_params().problem() {
            bail!(
                "split: {why} (auto_share_interval_secs and auto_target_blocks_per_month at \
                 least 1, auto_floor_bps at most {ALL_BPS})"
            );
        }
        // `split=auto` needs the share chain (the node's read API) and terms
        // that publish its parameters (TDR 06 §5.4): a split port's default
        // cannot be auto without them, and `split=auto` is refused at
        // authorize.
        let split_port = self.stratum.iter().any(|s| Self::serves(s) == Serves::Both);
        if split_port && default == Split::Auto && !self.auto_offered() {
            bail!(
                "[split] default = \"auto\" needs [upstream] (its terms publish the auto \
                 parameters) and [sidecar] api_url (the node's read API, whose share chain \
                 gives the federation fraction); set [split] default to an upstream percent"
            );
        }
        if let Some(u) = &self.upstream {
            u.validate()?;
            self.upstream_payout_script()?;
            if self.network.chain == "mainnet" {
                if u.allow_operator_fpps == Some(true) && u.max_unsettled_sats == 0 {
                    bail!(
                        "upstream.allow_operator_fpps on mainnet needs max_unsettled_sats: the \
                         most the hub may owe its miners before a day is settled, which its \
                         wallet must cover"
                    );
                }
                if u.allow_operator_fpps != Some(true) && !u.allow_miner_accounts {
                    bail!(
                        "[upstream] on mainnet: set allow_miner_accounts = true, so that miners \
                         mine to their own pool accounts and the hub owes them nothing; or \
                         allow_operator_fpps = true with max_unsettled_sats, and the hub owes \
                         them FPPS whatever the pool pays it"
                    );
                }
            }
            if !self
                .stratum
                .iter()
                .any(|s| Self::serves(s).has(hubledger::types::Path::Upstream))
            {
                bail!("[upstream] needs a [[stratum]] port with path = \"upstream\" or \"split\"");
            }
        }
        if self.sidecar.node_url.is_some() && self.sidecar.node_token.is_none() {
            bail!("sidecar.node_url needs sidecar.node_token, the token in the node's [hub_ipc]");
        }
        self.ehash.validate(&self.wallet)?;
        if !hubledger::scoring::valid_work_terms(self.ledger.q_work.into(), self.alpha_fp()?) {
            bail!("ledger.q_work must be in 2^16..=2^40 and ledger.alpha_fp in 2^63..=2^64-2^24");
        }
        if self.ledger.rescale_log2_threshold > 32 {
            bail!(
                "ledger.rescale_log2_threshold is {}: must be at most 32",
                self.ledger.rescale_log2_threshold
            );
        }
        // Use exactly the compact target that a capped session can issue.
        // Truncation makes its weight slightly larger than difficulty << 16.
        let cap = hubledger::target::diff1_target() / MAX_DIFFICULTY;
        let required = hubledger::target::share_weight(hubledger::target::to_compact(cap));
        let max_weight = hubledger::scoring::ScoreLedger::new(
            self.alpha_fp()?,
            self.ledger.rescale_log2_threshold,
        )
        .with_work_clock(self.ledger.q_work.into())
        .max_weight();
        if max_weight < u128::from(required) {
            bail!("ledger.q_work and ledger.alpha_fp allow weight {max_weight}, below {required} for maximum Stratum difficulty {MAX_DIFFICULTY}");
        }
        if self.bitcoind.template_refresh_secs == 0 || self.bitcoind.template_refresh_secs > 300 {
            bail!(
                "bitcoind.template_refresh_secs is {}: must be between 1 and 300 seconds",
                self.bitcoind.template_refresh_secs
            );
        }
        self.payout_script()?;
        if !["full", "normal"].contains(&self.storage.synchronous.as_str()) {
            bail!("storage.synchronous must be full or normal");
        }
        if self.storage.group_commit_ms > 50 {
            bail!("storage.group_commit_ms must be at most 50");
        }
        self.storage.share_retention()?;
        if crate::nip98::origin(&self.api.public_base_url).is_none() {
            bail!(
                "api.public_base_url must be an http:// or https:// URL, not {:?}",
                self.api.public_base_url
            );
        }
        for p in &self.api.trusted_proxies {
            if let Err(e) = crate::api::TrustedProxy::parse(p) {
                bail!("api.trusted_proxies: {p:?} is not {e}");
            }
        }
        Ok(())
    }

    /// The config with its secrets (RPC and node passwords, the IPC token, an inline
    /// hub key) blanked, for printing.
    pub fn redacted(&self) -> HubConfig {
        let mut c = self.clone();
        let hide = |s: &mut Option<String>| {
            if s.is_some() {
                *s = Some("<redacted>".into());
            }
        };
        hide(&mut c.bitcoind.rpc_password);
        hide(&mut c.sidecar.api_password);
        hide(&mut c.sidecar.node_token);
        hide(&mut c.identity.hub_nsec);
        // Never serialized either; cleared so no copy of it is held here.
        if let Some(u) = c.upstream.as_mut() {
            u.password = "<redacted>".into();
            for b in &mut u.backup {
                b.password = "<redacted>".into();
            }
        }
        c
    }

    /// Whether arrangement 1 is offered: miners on the hub's own pool account, owed FPPS by it.
    /// On mainnet only where the operator asks for it (B11).
    pub fn operator_fpps(&self) -> bool {
        self.upstream.as_ref().is_some_and(|u| {
            u.allow_operator_fpps
                .unwrap_or(self.network.chain != "mainnet")
        })
    }

    /// The script the upstream pool pays the hub: `[upstream] payout_address`,
    /// else the hub's own payout script. `None` without `[upstream]`.
    pub fn upstream_payout_script(&self) -> Result<Option<Vec<u8>>> {
        let Some(u) = &self.upstream else {
            return Ok(None);
        };
        Ok(Some(match &u.payout_address {
            Some(a) => hubledger::btc::address_to_script(a, Some(&self.network.chain))
                .with_context(|| format!("upstream.payout_address {a}"))?,
            None => self.payout_script()?,
        }))
    }

    /// Whether a split port offers `split=auto` (TDR 06 §5.4): with
    /// `[upstream]`, whose terms publish its parameters, and the node's read
    /// API (`[sidecar] api_url`), where the hub reads the share chain.
    pub fn auto_offered(&self) -> bool {
        self.upstream.is_some() && self.sidecar.api_url.is_some()
    }

    /// `[split] default`, parsed.
    pub fn default_split(&self) -> Result<Split> {
        self.split
            .default
            .split()
            .context("split.default must be \"auto\" or an upstream percent, 0 to 100")
    }

    /// The paths a `[[stratum]]` listener serves (validated).
    pub fn serves(s: &StratumCfg) -> Serves {
        Serves::parse(&s.path).unwrap_or(Serves::One(hubledger::types::Path::Federation))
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

    /// Load the hub's SV2 Noise authority keypair from
    /// `identity.sv2_authority_key_file`, when configured.
    pub fn sv2_authority_key(&self) -> Result<Option<Sv2AuthorityKey>> {
        let Some(path) = &self.identity.sv2_authority_key_file else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .with_context(|| {
                    format!("reading identity.sv2_authority_key_file {}", path.display())
                })?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                bail!(
                    "identity.sv2_authority_key_file {} is readable by others (mode {:o}): chmod 600 it",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let raw = zeroize::Zeroizing::new(std::fs::read_to_string(path).with_context(|| {
            format!("reading identity.sv2_authority_key_file {}", path.display())
        })?);
        let kp = Sv2AuthorityKey::parse(&raw).with_context(|| {
            format!("parsing identity.sv2_authority_key_file {}", path.display())
        })?;
        Ok(Some(kp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_ehash(chain: &str, ehash: &str) -> Result<HubConfig> {
        HubConfig::from_toml(&format!(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
            [network]
            chain = "{chain}"
            [ehash]
            {ehash}
            "#
        ))
        .and_then(|c| c.validate().map(|()| c))
    }

    /// `[ehash]`'s bounds, its defaults, and the environment `run` needs.
    #[test]
    fn ehash_settings_and_gates() {
        let off = with_ehash("regtest", "").unwrap();
        assert!(!off.ehash.enabled);
        assert!(ehash_summary(&off).is_none());
        ehash_gate(&off, |_| None).unwrap();
        let on = with_ehash(
            "regtest",
            "enabled = true\nseed_file = \"/s\"\nhold_days = 2.5",
        )
        .unwrap();
        assert_eq!(on.ehash.hold_ms(), 216_000_000);
        assert_eq!(
            on.ehash.redeem_min(&on.wallet),
            on.wallet.distribution_min_sats
        );
        assert!(ehash_summary(&on)
            .unwrap()
            .contains("experimental mode B enabled"));
        let env = |vars: &'static [&'static str]| {
            move |k: &str| vars.contains(&k).then(|| "1".to_string())
        };
        assert!(ehash_gate(&on, env(&[])).is_err());
        ehash_gate(&on, env(&["HB_EXPERIMENTAL_EHASH"])).unwrap();
        let main = with_ehash("mainnet", "enabled = true\nseed_file = \"/s\"").unwrap();
        let e = ehash_gate(&main, env(&["HB_EXPERIMENTAL_EHASH"])).unwrap_err();
        assert!(e.to_string().contains("HB_ALLOW_MAINNET_EHASH"), "{e}");
        ehash_gate(
            &main,
            env(&["HB_EXPERIMENTAL_EHASH", "HB_ALLOW_MAINNET_EHASH"]),
        )
        .unwrap();
        for bad in [
            "enabled = true",
            "enabled = true\nseed_file = \"/s\"\nhold_days = 15.0",
            "enabled = true\nseed_file = \"/s\"\nhold_days = -1.0",
            "enabled = true\nseed_file = \"/s\"\nmax_outputs = 0",
            "enabled = true\nseed_file = \"/s\"\nmax_outputs = 257",
            "enabled = true\nseed_file = \"/s\"\nmax_inputs = 1025",
            "enabled = true\nseed_file = \"/s\"\nmax_outstanding_sats = 0",
            "enabled = true\nseed_file = \"/s\"\nredeem_min_sats = 1",
            "enabled = true\nseed_file = \"/s\"\nmint_url = \"x\"",
        ] {
            assert!(with_ehash("regtest", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_ehash_seed_file_is_read_and_checked() {
        let dir = std::env::temp_dir().join(format!("hb-seed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            p.to_string_lossy().into_owned()
        };
        let hexs = format!("{}\n", "ab".repeat(32));
        assert_eq!(
            *load_ehash_seed(&write("hex", hexs.as_bytes())).unwrap(),
            [0xab; 32]
        );
        assert_eq!(*load_ehash_seed(&write("raw", &[7; 32])).unwrap(), [7; 32]);
        assert!(load_ehash_seed(&write("short", b"abcd")).is_err());
        assert!(load_ehash_seed(&write("big", &[b'a'; 4096])).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = write("open", hexs.as_bytes());
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_ehash_seed(&p).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
        assert_eq!(c.alpha_fp().unwrap(), DEFAULT_ALPHA_V2_FP);
        assert_eq!(c.ledger.q_work, 67_108_864);
        let mut alternate = c;
        alternate.ledger.q_work *= 2;
        assert!(alternate.validate().is_ok());
        alternate.ledger.q_work = 65536;
        assert!(alternate
            .validate()
            .unwrap_err()
            .to_string()
            .contains("maximum Stratum difficulty"));
        alternate.ledger.q_work = 67_108_864;
        alternate.ledger.alpha_fp = (1u128 << 63).to_string();
        assert!(alternate
            .validate()
            .unwrap_err()
            .to_string()
            .contains("maximum Stratum difficulty"));
        alternate.ledger.q_work = 0;
        assert!(alternate.validate().is_err());
    }

    #[test]
    fn a_share_interval_of_zero_is_refused() {
        let check = |secs: u64| {
            HubConfig::from_toml(&format!(
                r#"
                [identity]
                hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
                payout_script = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
                [[stratum]]
                path = "federation"
                listen = "0.0.0.0:3333"
                vardiff_target_secs = {secs}
                "#
            ))
            .and_then(|c| c.validate())
        };
        check(60).unwrap();
        let e = check(0).unwrap_err().to_string();
        assert!(e.contains("vardiff_target_secs"), "{e}");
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

    /// TDR 06 steps 1 and 2: a listener serves the federation, the upstream
    /// path or both (`split`); an incomplete `[upstream]` is refused.
    #[test]
    fn listener_paths() {
        let c = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "00"
            [[stratum]]
            listen = "0.0.0.0:3333"
            [[stratum]]
            listen = "0.0.0.0:3334"
            path = "upstream"
            [[stratum]]
            listen = "0.0.0.0:3335"
            path = "split"
            [split]
            default = 0
            "#,
        )
        .unwrap();
        assert_eq!(c.stratum[0].path, "federation");
        assert_eq!(c.stratum[1].path, "upstream");
        assert_eq!(HubConfig::serves(&c.stratum[2]), Serves::Both);
        let e = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "00"
            [[stratum]]
            path = "both"
            "#,
        );
        assert!(format!("{:#}", e.unwrap_err()).contains("unknown stratum path"));
        let e = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "00"
            [upstream]
            pool = "pool.example:3333"
            "#,
        );
        assert!(
            format!("{:#}", e.unwrap_err()).contains("upstream.jds must be host:port"),
            "an incomplete [upstream]"
        );
    }

    /// A config with `[[stratum]] path = port` and an `[upstream]` section of
    /// the given lines.
    fn with_upstream(port: &str, upstream: &[&str]) -> Result<HubConfig> {
        let mut lines = vec![
            "[identity]",
            "hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"",
            "payout_script = \"00\"",
            "[[stratum]]",
        ];
        let path = format!("path = \"{port}\"");
        lines.push(&path);
        // Without the node's read API a split port's default cannot be auto.
        if port == "split" {
            lines.push("[split]");
            lines.push("default = 0");
        }
        lines.push("[upstream]");
        lines.extend_from_slice(upstream);
        HubConfig::from_toml(&lines.join("\n"))
    }

    const POOL: [&str; 4] = [
        "pool = \"pool.example:33333\"",
        "jds = \"pool.example:33334\"",
        "authority_pubkey = \"9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72\"",
        "user_identity = \"hub1\"",
    ];

    /// B11: on mainnet the hub owes nobody FPPS unless its operator says so and to what limit.
    #[test]
    fn b11_arrangement_1_is_off_on_mainnet_until_asked_for_with_a_limit() {
        let parse = |chain: &str, extra: &[&str]| {
            let up: Vec<&str> = POOL.iter().chain(extra).copied().collect();
            let mut text = vec!["[network]".to_string(), format!("chain = \"{chain}\"")];
            text.push(
                [
                    "[identity]",
                    "hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"",
                    "payout_script = \"00\"",
                    "[[stratum]]",
                    "path = \"split\"",
                    "[split]",
                    "default = 0",
                    "[upstream]",
                ]
                .join("\n"),
            );
            text.extend(up.iter().map(|s| s.to_string()));
            HubConfig::from_toml(&text.join("\n"))
        };
        for (chain, extra, offered) in [
            ("testnet4", &[][..], true),
            ("mainnet", &["allow_miner_accounts = true"], false),
            (
                "mainnet",
                &["allow_operator_fpps = true", "max_unsettled_sats = 1"],
                true,
            ),
            (
                "regtest",
                &["allow_operator_fpps = false", "allow_miner_accounts = true"],
                false,
            ),
        ] {
            let c = parse(chain, extra).unwrap_or_else(|e| panic!("{chain} {extra:?}: {e:#}"));
            assert_eq!(c.operator_fpps(), offered, "{chain} {extra:?}");
        }
        for (chain, extra, says) in [
            ("mainnet", &[][..], "allow_miner_accounts = true"),
            (
                "mainnet",
                &["max_unsettled_sats = 1"],
                "allow_operator_fpps = true",
            ),
            (
                "mainnet",
                &["allow_operator_fpps = true"],
                "max_unsettled_sats",
            ),
            (
                "mainnet",
                &["allow_operator_fpps = true", "allow_miner_accounts = true"],
                "max_unsettled_sats",
            ),
            (
                "signet",
                &["allow_operator_fpps = false"],
                "nothing to offer",
            ),
            (
                "signet",
                &["max_realized_shortfall_sats = 1"],
                "max_unsettled_sats",
            ),
            ("signet", &["max_unsettled = 1"], "unknown field"),
        ] {
            let e = format!("{:#}", parse(chain, extra).unwrap_err());
            assert!(e.contains(says), "{chain} {extra:?}: {e}");
        }
    }

    /// TDR 06 §5.10, steps 3 to 5: `[upstream]` names the pool, its JDS, its
    /// authority key and the hub's account; everything else has a default
    /// (the terms: FPPS, no pool fee, paid to the hub's payout address, days
    /// settled a day after they close); PPLNS, arrangement 2, backups and
    /// coinbase-only are refused.
    #[test]
    fn upstream_settings() {
        let parse = |port: &str, extra: &[&str]| {
            let mut lines = POOL.to_vec();
            lines.extend_from_slice(extra);
            with_upstream(port, &lines)
        };
        let c = parse("split", &[]).unwrap();
        let u = c.upstream.as_ref().unwrap();
        assert_eq!(
            (u.mode(), u.outage_solo_secs, u.token_pool, u.commit_root),
            ("full_template", 600, 2, true)
        );
        assert_eq!(
            (
                u.scheme.as_str(),
                u.pool_fee_bps,
                u.settle_days,
                &u.payout_address
            ),
            ("fpps", 0, 1, &None)
        );
        assert_eq!(
            c.upstream_payout_script().unwrap(),
            Some(c.payout_script().unwrap())
        );
        let script = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let addr = hubledger::btc::script_to_address(&script, "regtest").unwrap();
        let line = format!("payout_address = \"{addr}\"");
        let c = parse(
            "upstream",
            &[
                "outage_solo_secs = 60",
                "nominal_hashrate = 1e12",
                "pool_fee_bps = 200",
                "settle_days = 0",
                &line,
            ],
        )
        .unwrap();
        assert_eq!(c.upstream_payout_script().unwrap().unwrap(), script);
        let u = c.upstream.unwrap();
        assert_eq!(
            (u.outage_solo_secs, u.pool_fee_bps, u.settle_days),
            (60, 200, 0)
        );
        for (port, extra, says) in [
            ("federation", "", "needs a [[stratum]] port"),
            ("split", "mode = \"coinbase_only\"", "not built"),
            ("split", "mode = \"other\"", "full_template"),
            ("split", "scheme = \"pplns\"", "step 8"),
            ("split", "scheme = \"pps\"", "must be fpps"),
            ("split", "pool_fee_bps = 10001", "pool_fee_bps"),
            ("split", "settle_days = 8", "settle_days"),
            ("split", "max_miner_accounts = 0", "max_miner_accounts"),
            ("split", "max_miner_accounts = 65", "max_miner_accounts"),
            (
                "split",
                "miner_account_idle_secs = 59",
                "miner_account_idle_secs",
            ),
            (
                "split",
                "miner_account_idle_secs = 86401",
                "miner_account_idle_secs",
            ),
            (
                "split",
                "miner_account_open_secs = 0",
                "miner_account_open_secs",
            ),
            (
                "split",
                "miner_account_open_secs = 31",
                "miner_account_open_secs",
            ),
            (
                "split",
                "allowed_miner_accounts = [\"sri/solo\"]",
                "allowed_miner_accounts",
            ),
            (
                "split",
                "payout_address = \"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\"",
                "payout_address",
            ),
            ("split", "failover_secs = 0", "failover_secs"),
            (
                "split",
                "failover_secs = 18446744073709551",
                "failover_secs",
            ),
            ("split", "failback_secs = 604801", "failback_secs"),
            ("split", "name = \"has space\"", "upstream.name"),
            ("split", "token_pool = 0", "token_pool"),
            ("split", "retry_secs = 0", "retry_secs"),
            ("split", "nominal_hashrate = -1.0", "nominal_hashrate"),
        ] {
            let e = format!("{:#}", parse(port, &[extra]).unwrap_err());
            assert!(e.contains(says), "{extra}: {e}");
        }
        for (key, value, says) in [
            (
                "authority_pubkey",
                "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH73",
                "authority_pubkey",
            ),
            ("user_identity", "sri/solo/x", "sri/"),
            ("user_identity", "", "user_identity"),
            ("pool", "pool.example", "upstream.pool must be host:port"),
        ] {
            let line = format!("{key} = \"{value}\"");
            let lines: Vec<&str> = POOL
                .iter()
                .copied()
                .filter(|l| !l.starts_with(key))
                .chain([line.as_str()])
                .collect();
            let e = format!("{:#}", with_upstream("split", &lines).unwrap_err());
            assert!(e.contains(says), "{key}: {e}");
        }
    }

    #[test]
    fn miner_accounts_allowlist_and_warning() {
        let mut open = POOL.to_vec();
        open.push("allow_miner_accounts = true");
        let open_cfg = with_upstream("split", &open).unwrap();
        let open_u = open_cfg.upstream.as_ref().unwrap();
        assert!(open_u.allow_miner_accounts);
        assert_eq!(
            (
                open_u.max_miner_accounts,
                open_u.miner_account_idle_secs,
                open_u.miner_account_open_secs,
            ),
            (16, 600, 10)
        );
        assert!(open_u.miner_accounts_warning().is_some());
        assert!(open_u.miner_account_allowed("Alice.S21"));

        let mut gated = POOL.to_vec();
        gated.extend_from_slice(&[
            "allow_miner_accounts = true",
            "max_miner_accounts = 8",
            "miner_account_idle_secs = 120",
            "miner_account_open_secs = 5",
            "allowed_miner_accounts = [\"Alice\", \"bob.rig1\"]",
        ]);
        let gated_cfg = with_upstream("split", &gated).unwrap();
        let gated_u = gated_cfg.upstream.as_ref().unwrap();
        assert!(gated_u.miner_accounts_warning().is_none());
        assert!(gated_u.miner_account_allowed("Alice"));
        assert!(gated_u.miner_account_allowed("Alice.S21"));
        assert!(!gated_u.miner_account_allowed("alice.S21"));
        assert!(gated_u.miner_account_allowed("bob.rig1"));
        assert!(!gated_u.miner_account_allowed("bob.rig2"));
        assert!(!gated_u.miner_account_allowed("charlie"));
    }

    /// A backup pool's table, `[[upstream.backup]]`.
    /// Amendment 50: `protocol = "sv1"` pools (primary or backup) take no JDS or
    /// authority key, mine `pool_template`, take `agent` and a password that
    /// never prints; SV2 pools refuse SV1's keys, and an IPv6-literal primary
    /// must be named.
    #[test]
    fn sv1_upstream_settings() {
        let sv1 = [
            "pool = \"stratum.example:3333\"",
            "user_identity = \"acct.hub1\"",
            "protocol = \"sv1\"",
            "password = \"secret-not-leaked\"",
        ];
        let c = with_upstream("split", &sv1).unwrap();
        let u = c.upstream.as_ref().unwrap();
        assert_eq!((u.mode(), u.agent.as_str()), ("pool_template", "auto"));
        assert_eq!(u.pools()[0].protocol, "sv1");
        assert_eq!(u.pools()[0].password, "secret-not-leaked");
        assert_eq!(
            c.redacted().upstream.unwrap().password,
            "<redacted>",
            "redacted() clears the password"
        );
        for shown in [
            format!("{u:?}"),
            format!("{:?}", u.pools()[0]),
            toml::to_string_pretty(&c.redacted()).unwrap(),
            serde_json::to_string(u).unwrap(),
        ] {
            assert!(!shown.contains("secret-not-leaked"), "{shown}");
        }
        assert_eq!(
            with_upstream("split", &POOL)
                .unwrap()
                .upstream
                .unwrap()
                .mode(),
            "full_template"
        );
        let mut lines = sv1.to_vec();
        lines.push("mode = \"pool_template\"");
        lines.push("agent = \"btcagent\"");
        with_upstream("split", &lines).unwrap();
        let sv1_backup = "[[upstream.backup]]\nname = \"v1\"\npool = \"v1.example:3333\"\n\
                          user_identity = \"acct\"\nprotocol = \"sv1\"\nagent = \"off\"";
        let mut lines = POOL.to_vec();
        lines.push(sv1_backup);
        let u = with_upstream("split", &lines).unwrap().upstream.unwrap();
        assert_eq!(
            (u.pools()[1].protocol.as_str(), u.pools()[1].agent.as_str()),
            ("sv1", "off")
        );
        for (extra, says) in [
            (vec!["mode = \"full_template\""], "pool_template"),
            (vec!["jds = \"stratum.example:3334\""], "jds and"),
            (vec!["agent = \"maybe\""], "auto, btcagent or off"),
            (vec!["password = \"a\\nb\""], "control characters"),
            (vec!["protocol = \"sv3\""], "sv2 or sv1"),
        ] {
            let k = extra[0].split(' ').next().unwrap();
            let mut lines: Vec<&str> = sv1.iter().copied().filter(|l| !l.starts_with(k)).collect();
            lines.extend(extra);
            let e = format!("{:#}", with_upstream("split", &lines).unwrap_err());
            assert!(e.contains(says), "{lines:?}: {e}");
            assert!(!e.contains("secret-not-leaked"), "{e}");
        }
        for (extra, says) in [
            ("mode = \"pool_template\"", "pool_template"),
            ("agent = \"btcagent\"", "upstream.agent"),
            ("password = \"pw\"", "upstream.password"),
        ] {
            let mut lines = POOL.to_vec();
            lines.push(extra);
            let e = format!("{:#}", with_upstream("split", &lines).unwrap_err());
            assert!(e.contains(says), "{extra}: {e}");
        }
        let v6 = [
            "pool = \"[::1]:3333\"",
            "user_identity = \"acct\"",
            "protocol = \"sv1\"",
        ];
        let e = format!("{:#}", with_upstream("split", &v6).unwrap_err());
        assert!(e.contains("set upstream.name"), "{e}");
        let mut lines = v6.to_vec();
        lines.push("name = \"local\"");
        with_upstream("split", &lines).unwrap();
    }

    fn backup(name: &str, host: &str) -> String {
        format!(
            "[[upstream.backup]]\nname = \"{name}\"\npool = \"{host}:3333\"\njds = \"{host}:3334\"\n\
             authority_pubkey = \"9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72\"\n\
             user_identity = \"hub1\"\npool_fee_bps = 300"
        )
    }

    /// TDR 06b §4.1: backups take the seven pool keys, in order after the
    /// primary; names and endpoints are unique, only FPPS is built, at most
    /// eight backups.
    #[test]
    fn upstream_backups_parse_and_validate() {
        let parse = |tables: &[String]| {
            let mut lines: Vec<&str> = POOL.to_vec();
            lines.extend(tables.iter().map(String::as_str));
            with_upstream("split", &lines)
        };
        let c = parse(&[backup("b1", "b1.example"), backup("b2", "b2.example")]).unwrap();
        let u = c.upstream.unwrap();
        let pools = u.pools();
        assert_eq!(
            pools.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pool.example", "b1", "b2"]
        );
        assert_eq!(
            (
                pools[1].pool.as_str(),
                pools[1].scheme.as_str(),
                pools[1].pool_fee_bps
            ),
            ("b1.example:3333", "fpps", 300)
        );
        assert_eq!((u.failover_secs, u.failback_secs), (60, 300));
        let nine: Vec<String> = (0..9)
            .map(|i| backup(&format!("b{i}"), &format!("b{i}.example")))
            .collect();
        for (tables, says) in [
            (
                vec![backup("b1", "b1.example"), backup("b1", "b2.example")],
                "not unique",
            ),
            (vec![backup("pool.example", "b1.example")], "not unique"),
            (
                vec![backup("b1", "b1.example").replace("b1.example:3333", "pool.example:33333")],
                "more than once",
            ),
            (
                vec![format!(
                    "{}\nscheme = \"pplns\"",
                    backup("b1", "b1.example")
                )],
                "upstream.backup[0].scheme",
            ),
            (
                vec![format!(
                    "{}\nmode = \"full_template\"",
                    backup("b1", "b1.example")
                )],
                "unknown field",
            ),
            (vec![backup("b 1", "b1.example")], "upstream.backup[0].name"),
            (nine, "at most 8"),
        ] {
            let e = format!("{:#}", parse(&tables).unwrap_err());
            assert!(e.contains(says), "{tables:?}: {e}");
        }
    }

    /// An `[upstream]` written before backups existed parses as one pool,
    /// named the host of its endpoint (what its terms already say).
    #[test]
    fn an_old_upstream_config_is_unchanged() {
        let c = with_upstream("split", &POOL).unwrap();
        let u = c.upstream.unwrap();
        let pools = u.pools();
        assert_eq!(pools.len(), 1);
        assert_eq!(
            (
                pools[0].name.as_str(),
                pools[0].pool.as_str(),
                pools[0].user_identity.as_str()
            ),
            ("pool.example", "pool.example:33333", "hub1")
        );
        assert_eq!(u.failover_warning(), None);
        let mut lines = POOL.to_vec();
        lines.push("name = \"examplepool\"");
        let u = with_upstream("split", &lines).unwrap().upstream.unwrap();
        assert_eq!(u.pools()[0].name, "examplepool");
    }

    /// Not every pool is tried before miners move to the federation: a warning.
    #[test]
    fn failover_warning_when_pools_outlast_the_solo_window() {
        let mut lines = POOL.to_vec();
        lines.push("failover_secs = 300");
        let b = [backup("b1", "b1.example"), backup("b2", "b2.example")];
        lines.extend(b.iter().map(String::as_str));
        let u = with_upstream("split", &lines).unwrap().upstream.unwrap();
        assert!(u.failover_warning().unwrap().contains("outage_solo_secs"));
    }

    /// TDR 06 §5.4 and §5.10: `[split] default` is auto or a percent, and
    /// the auto parameters are checked; a split port's default is auto only
    /// on a hub with `[upstream]` and the node's read API; the old fixed
    /// fraction's key points to the new ones.
    #[test]
    fn split_settings() {
        let parse = |extra: &str| {
            HubConfig::from_toml(&format!(
                "[identity]\n\
                 hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
                 payout_script = \"00\"\n{extra}\n"
            ))
        };
        let c = parse("").unwrap();
        assert_eq!(c.default_split().unwrap(), Split::Auto);
        assert_eq!(
            c.split.auto_params(),
            hubledger::split_auto::AutoParams {
                share_interval_s: 10,
                target_blocks_per_month: 10,
                floor_bps: 1_000
            }
        );
        assert!(!c.auto_offered());
        for (toml, want) in [
            ("[split]\ndefault = 50", Split::Fixed(5000)),
            ("[split]\ndefault = \"70\"", Split::Fixed(7000)),
            ("[split]\ndefault = 0", Split::FEDERATION),
            (
                "[split]\ndefault = \"auto\"\nauto_target_blocks_per_month = 400\nauto_floor_bps = 0",
                Split::Auto,
            ),
            // Auto on a federation port: the hub decides, and it mines the federation.
            ("[split]\ndefault = \"auto\"\n[[stratum]]\npath = \"federation\"", Split::Auto),
        ] {
            let c = parse(toml).unwrap();
            assert_eq!(c.default_split().unwrap(), want, "{toml}");
        }
        for (toml, says) in [
            ("[split]\ndefault = 101", "split.default"),
            ("[split]\ndefault = \"half\"", "split.default"),
            (
                "[split]\nauto_upstream_bps = 2500",
                "auto_target_blocks_per_month",
            ),
            ("[split]\nauto_floor_bps = 10001", "auto_floor_bps at most"),
            (
                "[split]\nauto_target_blocks_per_month = 0",
                "target_blocks_per_month is 0",
            ),
            (
                "[split]\nauto_share_interval_secs = 0",
                "share_interval_s is 0",
            ),
            (
                "[[stratum]]\npath = \"both\"",
                "federation, upstream or split",
            ),
            // A split port without [upstream] or the node's read API.
            ("[[stratum]]\npath = \"split\"", "needs [upstream]"),
        ] {
            let e = format!("{:#}", parse(toml).unwrap_err());
            assert!(e.contains(says), "{toml}: {e}");
        }
        // A split port with a fixed default needs neither.
        let c = parse("[[stratum]]\npath = \"split\"\n[split]\ndefault = 25").unwrap();
        assert_eq!(c.default_split().unwrap(), Split::Fixed(2500));
        // With both, auto is offered.
        let c = parse(&format!(
            "[[stratum]]\npath = \"split\"\n[sidecar]\napi_url = \"127.0.0.1:46884\"\n[upstream]\n{}",
            POOL.join("\n")
        ))
        .unwrap();
        assert!(c.auto_offered());
        assert_eq!(c.default_split().unwrap(), Split::Auto);
        // [upstream] alone is not enough.
        let e = parse(&format!(
            "[[stratum]]\npath = \"split\"\n[upstream]\n{}",
            POOL.join("\n")
        ))
        .unwrap_err();
        assert!(format!("{e:#}").contains("api_url"), "{e:#}");
    }

    /// `config-check` prints the config with its passwords and tokens blanked, and
    /// the API's proxies and public origin are checked.
    #[test]
    fn secrets_are_redacted_and_api_settings_checked() {
        let base = "[identity]\n\
             hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"00\"\n";
        let c = HubConfig::from_toml(&format!(
            "{base}[bitcoind]\nrpc_password = \"rpc-secret\"\n\
             [sidecar]\nnode_url = \"node:7070\"\nnode_token = \"ipc-secret\"\n\
             api_password = \"api-secret\"\n\
             [api]\ntrusted_proxies = [\"caddy\", \"172.16.0.0/12\", \"::1\"]\n"
        ))
        .unwrap();
        let shown = toml::to_string_pretty(&c.redacted()).unwrap();
        for secret in ["rpc-secret", "ipc-secret", "api-secret", "0000000000000003"] {
            assert!(!shown.contains(secret), "{secret} in\n{shown}");
        }
        assert!(shown.contains("<redacted>"));
        assert_eq!(c.bitcoind.rpc_password.as_deref(), Some("rpc-secret"));
        for (api, says) in [
            ("trusted_proxies = [\"10.0.0.0/40\"]", "trusted_proxies"),
            (
                "trusted_proxies = [\"::ffff:172.18.0.0/16\"]",
                "trusted_proxies",
            ),
            ("trusted_proxies = [\"a b\"]", "trusted_proxies"),
            ("public_base_url = \"hub.example\"", "public_base_url"),
        ] {
            let e = HubConfig::from_toml(&format!("{base}[api]\n{api}\n")).unwrap_err();
            assert!(format!("{e:#}").contains(says), "{api}: {e:#}");
        }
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
        let policy = st.share_retention().unwrap();
        let v1 = hubledger::scoring::ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        assert_eq!(policy.legacy_depth(&v1), Some(131_072));
        let v2 = hubledger::scoring::ScoreLedger::new(DEFAULT_ALPHA_V2_FP, 32)
            .with_work_clock(hubledger::scoring::Q_WORK);
        assert_eq!(policy.legacy_depth(&v2), None);
        assert_eq!(policy.min_ms, 86_400_000);
        st.retention_shares = "36h".into();
        assert_eq!(st.share_retention().unwrap().min_ms, 36 * 3_600_000);
        st.retention_shares = "2 days".into();
        assert!(st.share_retention().is_err());
    }

    #[test]
    fn storage_defaults_and_group_commit_bounds() {
        let st = StorageCfg::default();
        assert_eq!(st.synchronous, "full");
        assert_eq!(st.group_commit_ms, 2);
        let parse = |extra: &str| {
            HubConfig::from_toml(&format!(
                "[identity]\n\
                 hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
                 payout_script = \"00\"\n[storage]\n{extra}\n"
            ))
        };
        let c = parse("group_commit_ms = 0").unwrap();
        assert_eq!(c.storage.synchronous, "full");
        assert_eq!(c.storage.group_commit_ms, 0);
        assert_eq!(
            parse("group_commit_ms = 50")
                .unwrap()
                .storage
                .group_commit_ms,
            50
        );
        assert_eq!(
            parse("synchronous = \"normal\"")
                .unwrap()
                .storage
                .synchronous,
            "normal"
        );
        let e = parse("group_commit_ms = 51").unwrap_err().to_string();
        assert!(e.contains("group_commit_ms"), "{e}");
    }

    #[test]
    fn backup_fee_warnings_flags_only_dearer_backups() {
        let mk_backup = |name: &str, fee: u16| PoolCfg {
            name: name.into(),
            pool: format!("{name}.example:3333"),
            jds: String::new(),
            authority_pubkey: String::new(),
            user_identity: "hub1".into(),
            protocol: "sv1".into(),
            agent: "auto".into(),
            password: "x".into(),
            scheme: "fpps".into(),
            pool_fee_bps: fee,
        };
        let u = UpstreamCfg {
            name: Some("primary".into()),
            pool: "primary.example:3333".into(),
            protocol: "sv1".into(),
            user_identity: "hub1".into(),
            pool_fee_bps: 200,
            backup: vec![
                mk_backup("cheaper", 150),
                mk_backup("equal", 200),
                mk_backup("dearer1", 250),
                mk_backup("dearer2", 325),
            ],
            ..UpstreamCfg::default()
        };
        let warnings = u.backup_fee_warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("dearer1 charges 250 bps, above primary 200 bps"));
        assert!(warnings[0].contains("absorbs 50 bps"));
        assert!(warnings[0].contains("upstream.pool_fee_bps = 325"));
        assert!(warnings[1].contains("dearer2 charges 325 bps, above primary 200 bps"));
        assert!(warnings[1].contains("absorbs 125 bps"));

        let none_dearer = UpstreamCfg {
            pool_fee_bps: 325,
            ..u
        };
        assert!(none_dearer.backup_fee_warnings().is_empty());
    }

    #[test]
    fn sv2_ingress_config_and_authority_key() {
        // SRI example pair round-trips through Sv2AuthorityKey (secp256k1 0.29 <-> 0.28).
        let kp = Sv2AuthorityKey::parse(sv2_link::key::SRI_EXAMPLE_AUTHORITY.1).unwrap();
        assert_eq!(kp.encode_pubkey(), sv2_link::key::SRI_EXAMPLE_AUTHORITY.0);
        assert_eq!(kp.encode_secret(), sv2_link::key::SRI_EXAMPLE_AUTHORITY.1);
        assert!(
            !format!("{kp:?}").contains(sv2_link::key::SRI_EXAMPLE_AUTHORITY.1),
            "Debug must redact secret"
        );
        let fresh = Sv2AuthorityKey::generate();
        let parsed = Sv2AuthorityKey::parse(&fresh.encode_secret()).unwrap();
        assert_eq!(parsed.public, fresh.public);
        assert!(Sv2AuthorityKey::parse("not-a-valid-key").is_err());

        let base = "[identity]\n\
             hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"00\"\n";

        // Missing sv2_authority_key_file is refused.
        let e = HubConfig::from_toml(&format!(
            "{base}[[stratum]]\nlisten = \"0.0.0.0:3336\"\nprotocol = \"sv2\"\n"
        ))
        .unwrap_err();
        assert!(format!("{e:#}").contains("sv2_authority_key_file"), "{e:#}");

        // Valid SV2 port with authority key file and omitted version_rolling passes.
        let c = HubConfig::from_toml(&format!(
            "{base}sv2_authority_key_file = \"sv2-authority.key\"\n\
             [[stratum]]\nlisten = \"0.0.0.0:3333\"\n\
             [[stratum]]\nlisten = \"0.0.0.0:3336\"\nprotocol = \"sv2\"\npath = \"split\"\n\
             [split]\ndefault = 50\n"
        ))
        .unwrap();
        assert_eq!(c.stratum[0].protocol, "sv1");
        assert!(c.stratum[0].version_rolling_enabled());
        assert_eq!(c.stratum[1].protocol, "sv2");
        assert_eq!(
            c.identity.sv2_authority_key_file.as_deref(),
            Some(std::path::Path::new("sv2-authority.key"))
        );

        // Explicit version_rolling on SV2 (true or false) is refused.
        for vr in ["false", "true"] {
            let e = HubConfig::from_toml(&format!(
                "{base}sv2_authority_key_file = \"sv2-authority.key\"\n\
                 [[stratum]]\nlisten = \"0.0.0.0:3336\"\nprotocol = \"sv2\"\n\
                 version_rolling = {vr}\n"
            ))
            .unwrap_err();
            assert!(format!("{e:#}").contains("version_rolling"), "{vr}: {e:#}");
        }

        // Unknown protocol is refused.
        let e = HubConfig::from_toml(&format!(
            "{base}[[stratum]]\nlisten = \"0.0.0.0:3336\"\nprotocol = \"sv3\"\n"
        ))
        .unwrap_err();
        assert!(format!("{e:#}").contains("sv1 or sv2"), "{e:#}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("hb-sv2-key-perms-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("authority.key");
            std::fs::write(&path, format!("{}\n", fresh.encode_secret())).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

            let mut cfg = HubConfig::from_toml(&format!(
                "{base}sv2_authority_key_file = {path:?}\n\
                 [[stratum]]\nlisten = \"0.0.0.0:3336\"\nprotocol = \"sv2\"\n"
            ))
            .unwrap();
            let err = cfg.sv2_authority_key().unwrap_err();
            assert!(format!("{err:#}").contains("chmod 600"), "{err:#}");

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = cfg.sv2_authority_key().unwrap().unwrap();
            assert_eq!(loaded.public, fresh.public);
            cfg.identity.sv2_authority_key_file = None;
            assert!(cfg.sv2_authority_key().unwrap().is_none());
            let _ = std::fs::remove_dir_all(&dir);
        }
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
        assert_eq!(c.storage.synchronous, "full");
        assert_eq!(c.storage.group_commit_ms, 2);
        assert_eq!(c.storage.receipts_days_after_maturity, 30);
        assert!(c.upstream.is_none());
    }

    /// The commented `[upstream]` example parses once uncommented, with the
    /// port serving both paths.
    #[test]
    fn example_upstream_section_parses() {
        let mut text = String::new();
        let mut section = false;
        for line in include_str!("../../../examples/hub.toml").lines() {
            let l = line.trim_end_matches('\r');
            section = (section && !l.is_empty()) || l == "# [upstream]";
            match l.strip_prefix("# ") {
                Some(rest) if section && !l.starts_with("#  ") => text.push_str(rest),
                _ => text.push_str(l),
            }
            text.push('\n');
        }
        // A split port whose default is auto also needs the node's read API.
        let text = text
            .replace("path = \"federation\"", "path = \"split\"")
            .replace("# api_url = ", "api_url = ");
        let c = super::HubConfig::from_toml(&text).unwrap();
        let u = c.upstream.unwrap();
        assert_eq!((u.user_identity.as_str(), u.retry_secs), ("hub1", 5));
        assert_eq!(
            (u.scheme.as_str(), u.pool_fee_bps, u.settle_days),
            ("fpps", 200, 1)
        );
        assert!(u.payout_address.is_some());
        let pools = u.pools();
        assert_eq!(
            pools.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["examplepool", "otherpool"]
        );
        assert_eq!((u.failover_secs, u.failback_secs), (60, 300));
        assert_eq!(u, super::UpstreamCfg { ..u.clone() });
    }

    /// The commented `[ehash]` example (amendment 54) parses and validates once
    /// uncommented.
    #[test]
    fn example_ehash_section_parses() {
        let mut text = String::new();
        let mut section = false;
        for line in include_str!("../../../examples/hub.toml").lines() {
            let l = line.trim_end_matches('\r');
            section = (section && !l.is_empty()) || l == "# [ehash]";
            match l.strip_prefix("# ") {
                Some(rest) if section => text.push_str(rest),
                _ => text.push_str(l),
            }
            text.push('\n');
        }
        let c = super::HubConfig::from_toml(&text).unwrap();
        let e = &c.ehash;
        assert!(e.enabled);
        assert_eq!(e.seed_file.as_deref(), Some("/etc/hashbridge/ehash.seed"));
        assert_eq!(e.hold_ms(), 7 * 86_400_000);
        assert_eq!(e.redeem_min(&c.wallet), 50_000);
        assert_eq!(
            (e.max_outstanding_sats, e.max_outputs, e.max_inputs),
            (10_000_000, 64, 256)
        );
    }

    #[test]
    fn r5_template_refresh_secs_caps_enforced() {
        let base = include_str!("../../../examples/hub.toml");
        let with_refresh = |secs: u64| {
            let mut c = super::HubConfig::from_toml(base).unwrap();
            c.bitcoind.template_refresh_secs = secs;
            c.validate()
        };
        assert!(with_refresh(0).is_err(), "0s must be rejected");
        assert!(with_refresh(1).is_ok(), "1s must be accepted");
        assert!(with_refresh(300).is_ok(), "300s must be accepted");
        assert!(with_refresh(301).is_err(), "301s must be rejected");
    }
}
