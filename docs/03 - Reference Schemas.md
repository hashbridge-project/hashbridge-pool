# Reference schemas

The byte- and key-level contracts between crates, hub, node, miner, auditor, and relays: configuration files, SQLite schema v19, auditor state format v2, the seven Nostr event kinds, and the signed hub HTTP API. Consolidated from the live Rust implementation (`hubledger`, `fed-sidecar`, `hub-api`, `auditor`), `docs/openapi.yaml`, `docs/nip-draft.md`, and Amendments 1–64 (including the ruleset-2 / work-clock / B9 / B11 / V6 folds).

## Config schema

Five files. Every config struct uses `#[serde(deny_unknown_fields)]`: unknown keys or unimplemented draft keys are a load-time error, never silently ignored. Each key is tagged **C** (consensus: every hub on a federation must agree), **P** (hub policy: published in `GET /hub` or kind `1383`, audited), or **O** (operational: local only). `hb-hub config-check` validates the configuration and prints secrets blanked.

### 1. `networks/<chain>.toml` — federation launch parameters (`fed_sidecar::network::NetworkParams`)

Hashed via `TaggedHash("hubledger/federation", canonical_json(file_without_seeds))` into `federation_id` (pinned in `fixtures/v1/network-params.json` and `pyledger`). `hb-hub` checks its compiled payout constants against this file (`check_build`) and refuses any `hashbridge-node` whose `Welcome` names a different `network` or `genesis_share_hash`.

```toml
schema = 1                           # C  must be 1
chain = "mainnet"                    # C  mainnet | testnet4 | signet | regtest
share_interval_secs = 10             # C  ASERT retarget goal
asert_halflife_secs = 600            # C  ASERT difficulty halflife (seconds)
window_shares = 120960               # C  PPLNS window (~14 days)
maturity_skip = 6048                 # C  maturity skip (~16.8 hours)
uncle_depth = 3                      # C  max uncle reference depth
ruleset_version = 2                  # C  absent: ruleset 1 (256 payees, 3 uncles); 1 itself is never written
max_uncles = 3                       # C  most uncles a share may name, 0..=3; written with ruleset_version, never without
max_payees = 16                      # C  max entries in a share's payee list (256 under ruleset 1)
max_outputs = 500                    # C  max payout-script coinbase outputs; payee-only folds first, then post-fold fallback cap (Amendments 59/61)
dust_sats = 10000                    # C  10000 on mainnet; 546 on test networks
floor_bits = "1b384bd7"              # C  easiest share target (8 lowercase hex digits)
genesis_time = 1776855600            # C  ASERT anchor timestamp (Unix seconds)
genesis_share_hash = "<64 lowercase hex>"  # C  commits genesis_time & floor_bits
seeds = []                           # O  libp2p multiaddrs (excluded from federation_id)
```

*(Draft keys `network_magic`, `share_version`, `project_address`, `activation_threshold_pct`, and `activation_window_shares` are not part of the schema and are rejected.)*

`ruleset_version` and `max_uncles` are written together: a file with neither is ruleset 1 (256 payees, 3 uncles) and preserves its historical `federation_id`; a file with only one, or explicitly writing ruleset 1, is refused; `max_uncles` is `0..=3`. `federation_id` commits both keys (neither is committed in the genesis hash), so a ruleset-2 chain (16 payees) requires its own genesis ceremony. The shipped `networks/testnet4.toml` is the future ruleset-2 chain; `networks/legacy/testnet4-v1.toml` is the live public ruleset-1 chain, and `hub-up.sh` / `join.sh` select the legacy file for `--chain testnet4` until that ceremony. The hub compares a node's `/health` rules (`ruleset_version`, `max_payees`, `max_uncles`) to this file when the node names them; `node_rules` / `hb_node_other_rules` marks a mismatch. Without `[rules] network_file`, the auditor refuses to judge a hub whose `/network` rules differ from its build (Amendment 61).

### 2. `pools/<chain>.toml` — vetted upstream pool list (`hub_api::pools::PoolEntry`)

Compiled into `hb-hub` and `auditor` for `mainnet`, `signet`, and `testnet4` (all currently ship empty until pools pass `pools/README.md` verification; regtest has none). A configured SV2 pool is labelled **`vetted`** when its `pool`, `jds`, and `authority_pubkey` match one SV2 entry; an SV1 pool (Amendment 50) when its `pool` matches an SV1 entry's `mining_url`; otherwise **`custom`** (with a `near_miss` warning if an endpoint matches an entry of either protocol). Labels inform only and never gate connections.

```toml
[[pool]]
name = "examplepool"                 # unique in file
protocol = "sv2"                     # optional: "sv2" (default) or "sv1"
mining_url = "pool.example:3333"     # host:port
jds_url = "pool.example:3334"        # host:port; SV2 only (an "sv1" entry must omit it)
authority_pubkey = "9auq..."         # base58check v1 SV2 authority pubkey; SV2 only
scheme = "fpps"                      # only "fpps" is accepted
pool_fee_bps = 250                   # 0..=10000
verified = "2026-12-01"              # YYYY-MM-DD
verified_with = "0.2.0"              # HashBridge version
signup = "https://pool.example"      # optional
notes = ""                           # optional
```

### 3. `hub.toml` — the hub daemon (`hub_api::config::HubConfig`)

```toml
[network]
chain = "mainnet"                    # C  mainnet | testnet4 | testnet | signet | regtest (default "regtest")
params_file = "/etc/hashbridge/networks/mainnet.toml"  # C  optional; pins federation_id & genesis

[bitcoind]
rpc_url = "http://127.0.0.1:8332"    # O  default "http://127.0.0.1:18443"
rpc_cookie = "/data/bitcoin/.cookie" # O  optional; or rpc_user + rpc_password
rpc_user = ""                        # O  optional
rpc_password = ""                    # O  optional
wallet = "hub"                       # O  optional; bitcoind wallet for Mode A when [wallet] descriptor_file unset
template_refresh_secs = 30           # O  job-set refresh & snapshot cadence
tip_poll_ms = 1000                   # O  new-block polling interval (ms)

[identity]
hub_nsec_file = "/secrets/hub.nsec"  # O  path to hub nsec or 64 hex chars (hot signing key)
# hub_nsec = ""                      # O  inline key (devnets only)
# sv2_authority_key_file = "/secrets/sv2-authority.key"  # O  SRI base58check SV2 Noise authority secret key (mode 0600 on Unix; created by `hb-hub sv2-key --out <FILE>`); required when any [[stratum]] uses protocol = "sv2"
payout_address = "bc1q..."           # C  segwit address (or payout_script hex); committed in shares
# payout_script = ""                 # C  optional hex scriptPubKey alternative to payout_address
payout_change_delay_blocks = 144     # P  blocks before a miner's binding script change takes effect
fee_bps = 100                        # P  hub fee (0..=10000; 0-200 suggested)
donation_bps = 100                   # P  default project donation rate (0 disables)
project_address = "bc1q..."          # P  optional; donation recipient (no donation charged if unset)
relays = ["wss://relay.example"]     # P  NIP-01 relays (policy: at least two)

[[stratum]]                          # one or more listeners
listen = "0.0.0.0:3333"              # O  default "0.0.0.0:3333"
protocol = "sv1"                     # P  "sv1" (default) | "sv2"; one protocol per port
path = "split"                       # P  "federation" | "upstream" | "split" (default "federation")
version_rolling = true               # O  SV1 only: ASICBoost (default true when omitted on sv1; refused on protocol = "sv2")
vardiff_target_secs = 15             # O  target seconds per local share per worker
start_difficulty = 1024.0            # O  initial session difficulty
min_difficulty = 0.0000152587890625  # O  floor under difficulty ceilings (default 1/65536)
max_difficulty = 0.0                 # O  0.0 = no cap (still capped by path ceiling)
alias_usernames = true               # P  accept registered alias.worker usernames
max_sessions = 50000                 # O  evicts longest-idle (no accepted share first) when full; 0 = OS fd limit
max_sessions_per_ip = 0              # O  0 = off; IPv6 counted per /64 (SV2 extra channels still default to 1,024 per IP / /64)
max_workers_per_session = 4096       # O  0 = no cap (SV2 caps channels per connection at min(val, 256))
authorize_timeout_secs = 60          # O  close unauthorized / channelless connections after N secs; 0 = never
idle_timeout_secs = 600              # O  never under 5 * vardiff_target_secs; 0 = never

[split]                              # per-worker split defaults; published in kind 1383 terms with [upstream]
default = "auto"                     # P  "auto" or integer upstream percent 0..=100 ("auto" needs [upstream] + [sidecar] api_url)
auto_target_blocks_per_month = 10    # P  hb-auto-2 target block rate per 30 days
auto_floor_bps = 1000                # P  hb-auto-2 minimum federation fraction (basis points)
auto_share_interval_secs = 10        # P  sharechain target spacing for hb-auto-2

[upstream]                           # optional; requires a "split" or "upstream" [[stratum]] port
name = "primary"                     # P  optional (defaults to host of `pool`, which must then be 1-64 [A-Za-z0-9._-]: set it for an IPv6 literal)
protocol = "sv2"                     # P  "sv2" (default) or "sv1" (published as PoolTerms.protocol only when "sv1")
pool = "pool.example:3333"           # P  mining endpoint (host:port), SV2 or Stratum V1
jds = "pool.example:3334"            # P  SV2 Job Declarator Server (host:port); refused on "sv1"
authority_pubkey = "9auq..."         # P  base58check v1 SV2 authority key; refused on "sv1"
user_identity = "hub-account"        # P  hub's pool account (1-255 bytes, no control chars; "sri/..." refused on sv2)
agent = "auto"                       # O  sv1 only: "auto" (probe btcagent 0x7F mode, else plain SV1), "btcagent", "off"
password = "x"                       # -  sv1 only: mining.authorize password (<= 255 bytes); secret, never serialized, served or published
mode = "full_template"               # O  optional: "full_template" (sv2 default) or "pool_template" (sv1 default); each refused on the other protocol; "coinbase_only" refused
nominal_hashrate = 0.0               # O  initial channel hashrate hint in h/s (0 = start at min_difficulty)
outage_solo_secs = 600               # P  solo fallback window before every port routes to federation
failover_secs = 60                   # O  1..=86400; trouble duration before moving to next pool
failback_secs = 300                  # O  0..=604800; passing probe window before returning to primary (0 = stay)
token_pool = 2                       # O  1..=16 allocated mining-job tokens
commit_root = true                   # P  include OP_RETURN "HBR1" || upstream_root in upstream coinbase (SV2 only; /hub shows false while an sv1 pool is active)
connect_timeout_secs = 10            # O  >= 1
reply_timeout_secs = 10              # O  >= 1
declare_timeout_secs = 10            # O  >= 1
custom_job_timeout_secs = 10         # O  >= 1
share_ack_timeout_secs = 600         # O  >= 1
retry_secs = 5                       # O  >= 1
scheme = "fpps"                      # P  must be "fpps" ("pplns" refused)
pool_fee_bps = 0                     # P  0..=10000; primary fee governs miner FPPS obligation
payout_address = "bc1q..."           # P  optional; defaults to hub payout script
settle_days = 1                      # P  0..=7 days after UTC day close to settle FPPS
allow_miner_accounts = false         # P  arrangement 2 (terms publish arrangements = [1, 2], amendment 53)
max_miner_accounts = 16              # O  1..=64 concurrent per-account primary pool links
allowed_miner_accounts = []          # O  empty = any valid pool_user (startup warning); else <= 256 exact users or prefixes before '.'
miner_account_idle_secs = 600        # O  60..=86400; close 0-session account links after N idle seconds
miner_account_open_secs = 10         # O  1..=30; max seconds authorize/open-channel waits for pool open reply
# allow_operator_fpps = true         # P  arrangement 1; unset = off on mainnet (offered elsewhere); mainnet requires true + max_unsettled_sats
max_unsettled_sats = 0               # P  B11 unsettled-work ceiling; 0 = no B11 stop off mainnet
fee_reserve_sats = 50000             # O  wallet sats kept for fees beside obligations
reserve_rate_cap_sats_per_eh = 0     # O  value unsettled work at this cap instead of 5/4 recent rate
max_realized_shortfall_sats = 0      # P  lifetime pool-paid shortfall ceiling; 0 = max_unsettled_sats

[[upstream.backup]]                  # optional, up to 8 backups tried in order (each sv2 or sv1)
name = "backup-1"                    # P  unique across primary + backups
protocol = "sv2"                     # P  "sv2" (default) or "sv1"
pool = "backup.example:3333"         # P  unique across primary + backups
jds = "backup.example:3334"          # P  host:port (sv2 only)
authority_pubkey = "9auq..."         # P  base58check v1 (sv2 only)
user_identity = "hub-account-2"      # P  1-255 bytes; "sri/..." refused on sv2
agent = "auto"                       # O  sv1 only: "auto" | "btcagent" | "off"
password = "x"                       # -  sv1 only; secret
scheme = "fpps"                      # P  default "fpps"
pool_fee_bps = 150                   # P  default 0

[ehash]                              # experimental Mode B (amendment 54); needs HB_EXPERIMENTAL_EHASH=1 (+ HB_ALLOW_MAINNET_EHASH=1 on mainnet)
enabled = false                      # P  publishes payout_modes ["A","B"] and /hub ehash {...}
seed_file = "/etc/hashbridge/ehash.seed"  # -  32 bytes or 64 hex, 0600, never the hub key (hb-hub ehash-init)
hold_days = 7.0                      # P  0..=14; unminted mode B balance paid by mode A after this
redeem_min_sats = 50000              # P  default and floor [wallet] distribution_min_sats
max_outstanding_sats = 10000000      # P  1..=2.1e15; mints refused past it (11005)
max_outputs = 64                     # O  1..=256 per mint/swap/restore
max_inputs = 256                     # O  1..=256 per swap/redemption/checkstate

[ledger]
alpha_fp = "18446743798831644672"    # P  v2 decay = 1 - 2^-26 per whole work quantum
q_work = 67108864                    # P  work units per decay quantum (Q_WORK = 1024 * 2^16)
rescale_log2_threshold = 32          # P  rescale when D_fp < 2^threshold

[sidecar]                            # Hub IPC v3 + node read API (replaces legacy socket/stratum_url)
fallback_after_missed_refreshes = 1  # P  missed refreshes before standalone fallback
node_url = "127.0.0.1:7070"          # O  optional; hashbridge-node Hub IPC v3 host:port (unset = standalone)
node_token = "<shared secret>"       # O  optional; matches hashbridge-node [hub_ipc] token
api_url = "http://127.0.0.1:46884"   # O  optional; hashbridge-node REST read API (needed for fedwatch & split=auto)
api_user = ""                        # O  optional Basic auth user
api_password = ""                    # O  optional Basic auth password

[wallet]
distribution_interval_days = 7.0     # P  max days between Mode A payouts
distribution_min_sats = 50000        # P  pay miner when balance reaches this
dust_sats = 1000                     # P  carry forward balances below this
coinbase_maturity = 100              # P  confirmations before spending coinbase (auditor caps at 100)
descriptor_file = ""                 # O  optional BDK hot descriptor file (unset = use bitcoind.wallet)
state_file = ""                      # O  optional BDK persistence file
birth_height = 0                     # O  optional BDK scan start height (required on restore)
fee_target_blocks = 6                # O  estimatesmartfee target
fallback_fee_sat_vb = 2.0            # O  sat/vB when node has no fee estimate
max_fee_sat_vb = 200.0               # O  defer distributions above this fee rate
cold_sweep_address = ""              # O  optional BDK sweep destination (replaces cold_sweep_script)
cold_sweep_min_sats = 1000000        # O  minimum surplus before sweeping
cold_keep_sats = 1000000             # O  reserve kept in hot wallet for tx fees
rbf_after_blocks = 6                 # O  BIP-125 fee bump of a distribution/merge/sweep no block has after N blocks (0 = never)
rbf_step_bps = 2500                  # O  each bump raises the fee rate this much (and always >= 1 sat/vB over the old rate rounded up)
max_feerate_sat_vb = 500             # O  no automatic bump past this fee rate
max_outputs_per_tx = 2000            # O  1..=2500 payouts per distribution transaction; more are paid in several, each its own distribution
descriptor_key_file = ""             # O  optional key file (32 bytes raw or 64 hex, mode 0600) of an HBENC1-encrypted descriptor_file
descriptor_passphrase_env = ""       # O  optional env var holding its passphrase instead (PBKDF2-HMAC-SHA256, >= 200,000 rounds)
psbt_dir = ""                        # O  optional external signer: watch-only wallet (public descriptors allowed), PSBTs out, signed PSBTs/raw txs in
witness_file = ""                     # O  optional append-only spend-journal copy on a volume not restored with the DB; payments stop if unwritable

[api]
listen = "0.0.0.0:8080"              # O  serves API, /ui/, /health, and /metrics
public_base_url = "https://hub.example"  # P  http(s) URL announced in /hub; NIP-98 origin fallback
nip98_for_miner_pages = true         # P  require NIP-98 on /miner/:miner & /upstream/days/:miner
rate_limit_rps = 20                  # O  requests/s per IPv4 or IPv6 /48 (/health exempt; 0 = off)
trusted_proxies = ["caddy"]          # O  IPs, CIDRs, or hostnames (re-resolved every 30 s) for X-Forwarded-For

[storage]
db_path = "/data/hub/hub.db"         # O  optional (unset = in-memory SQLite for tests)
synchronous = "full"                 # O  "full" (default, power-loss-safe) | "normal" (payments always use FULL)
group_commit_ms = 2                  # O  Stratum share group-commit window (0..=50 ms; 0 = immediate)
retention_shares = "max(2 windows, 24h)"  # O  v2 uses elapsed duration (24h); legacy also keeps up to 131,072 rows/path for decay
receipts_days_after_maturity = 30    # P  days kept after paying block maturity / FPPS settlement
hub_share_days = 90                  # P  days kept for hub_shares & hub_share_proofs (0 = keep, else >= 30)
min_free_mib = 2048                  # O  pause new jobs below this free-disk reserve (0 = off)
max_receipts_per_day = 0             # O  0 = derive UTC-day receipt budget from free disk above min_free_mib
```

**Scoring and B11 configuration notes (Amendments 62–63):**

- Fresh ledgers are created with the scoring-v2 work clock `{q_work, alpha_fp, work_carry, cum_work_quanta}`. Defaults are `Q_WORK = 67,108,864` and `DEFAULT_ALPHA_V2_FP = 18446743798831644672` (`2^64 - 2^38`, ~2^68 hashes). The tuple must be valid for the largest weight a Stratum target can produce after compact rounding and is frozen in SQLite; changing config later does not rewrite it. Existing ledgers without a clock keep their historical per-share `alpha_fp` (legacy default `18446462598732840960`, `1 - 2^-16`).
- Mainnet rejects `[upstream]` unless `allow_operator_fpps = true` with `max_unsettled_sats > 0`, or `allow_miner_accounts = true`; arrangement 1 is off there by default. When `max_unsettled_sats > 0`, unsigned receipts stop at the configured exposure limits and route to federation; `/health` reports the state and `/upstream/outages` records the outage.
- `retention_shares` is interpreted as an elapsed-time bound for v2 ledgers. Legacy ledgers additionally retain up to `131,072` rows per path for decay windows. `min_free_mib` guards found-block persistence; `max_receipts_per_day = 0` derives a daily receipt budget from free disk above that reserve (zero disables the disk-derived budget only when `min_free_mib = 0`).

*(Note: `[retention]`, `[mint]`, and `[metrics]` from the original draft are not top-level tables in `HubConfig`. Prometheus metrics are served at `GET /metrics` on `[api] listen`, retention settings live in `[storage]`, and `[cheats]` is reserved exclusively for `crates/harness`. Legacy `[sidecar] stratum_url`, `stratum_user`, `stratum_password`, and `[split] auto_upstream_bps` are explicitly rejected with migration hints.)*

### 4. `node.toml` — the HashBridge sharechain node (`hashbridge-node`, replacing `sidecar.toml`)

`hashbridge-node` (MIT OR Apache-2.0 P2Poolv2 fork) owns the libp2p sharechain, RocksDB store (`PayeeLists` CF), Bitcoin template construction, Hub IPC v3 server, and read-only REST API. Example generated by `scripts/hub-up.sh`:

```toml
[network]
listen_address = "/ip4/0.0.0.0/tcp/6884"
dial_peers = ["/dns4/seed1.example/tcp/6884"]
dns_seed = false
node_key_file = "/p2poolv2/data/node_key"
max_pending_incoming = 10
max_pending_outgoing = 10
max_established_incoming = 50
max_established_outgoing = 50
max_established_per_peer = 2
max_workbase_per_second = 10
max_userworkbase_per_second = 10
max_miningshare_per_second = 100
max_inventory_per_second = 100
max_transaction_per_second = 100
max_requests_per_second = 100
dial_timeout_secs = 30

[store]
path = "/p2poolv2/data/store.db"

[stratum]
zmqpubhashblock = "tcp://bitcoind:28332"
network = "bitcoin"                  # bitcoin | testnet4 | signet | regtest
version_mask = "1fffffe0"
pool_signature = "HashBridge-node/36-bytes/HBR1+root.."

[bitcoinrpc]
url = "http://bitcoind:8332"
username = "hb"
password = "<secret>"

[logging]
file = "/p2poolv2/logs/p2pool.log"
console = true
level = "info"

[api]
hostname = "0.0.0.0"
port = 46884
trusted_proxies = ["10.233.248.2/32"] # Caddy on the private audit network; V6 per-client limits
trust_loopback_proxy = false           # true adds loopback networks to trusted_proxies
auth_user = "hb"                       # optional Basic auth user for admin routes (/metrics, /peers, /blocked_ips)
auth_token = "<salt>$<hmac>"           # salted HMAC token for admin routes; CLI uses auth_password
# auth_password = "<secret>"           # raw client-side password, not read by the node server
cors_allowed = false

[hub_ipc]
listen = "tcp://0.0.0.0:7070"
token = "<shared secret matching hub.toml [sidecar] node_token>"
wait_for_chain_sync = true           # false only on the first node bootstrapping a new chain
```

**V6 public read gateway (Amendment 63):** On a federated TLS install, `scripts/hub-up.sh` sets `HB_NODE_API=true` unless `--no-node-api` is given. Caddy exposes only GET/HEAD `/node/health`, `/node/chain_info`, `/node/shares`, `/node/share_headers`, and `/node/share`, strips `/node`, rewrites `X-Forwarded-For`, and removes authorization headers before proxying to `node-audit:46884`; all other `/node*` paths are 404. The node trusts only Caddy's private address (`10.233.248.2/32` in the generated Compose network) for client-IP headers. These five are public read routes; admin routes (`/metrics`, `/peers`, `/blocked_ips`) remain outside the proxy and require `auth_user` with the salted HMAC `auth_token`. `/hub` then advertises `p2pool_api = "<public_base_url>/node"`. Existing installs must merge `trusted_proxies`, `auth_user`, and `auth_token` into `config/node.toml`; the private subnet, Caddy address, and trusted /32 must be changed together.

### 5. `auditor.toml` — the miner-side verifier (`crates/auditor/src/main.rs`)

```toml
[miner]
npub = "npub1..."                    # optional; omit for an address miner (derived from payout_address/script)
nsec_file = "~/.hashbridge/miner.nsec"  # optional; signs NIP-98 requests & kind 1381 evidence
payout_address = "bc1q..."           # optional; or payout_script (hex)
# payout_script = ""
donation_bps = 100                   # optional; defaults to hub's first-seen rate
chain = "mainnet"                    # default "regtest"
path = "federation"                  # optional; "federation" (default) | "upstream" (overridden by --path)
split = "auto"                       # optional; "auto" or 0..=100 (enables Rule 10 on federation audit; --split)
account = "alice.s19"                # optional; Arrangement 2 pool_user (enables Rule 11 & Rule 10 account checks; --account)
# pool_days_file = "pool-days.json"  # optional; JSON/TOML { "YYYY-MM-DD": { "work": <u128>, "shares": <u64> } | <u128> } (UTC dates); { "work", "shares" } recommended over bare work for the tightest Rule 11(b) variance bound (--pool-days-file)
# account_since_ms = 0               # optional; Unix ms scoping Arrangement 1 vs 2 mismatch checks (--account-since)
# Or use the table form:
# [miner.account]
# user = "alice.s19"
# pool_days_file = "pool-days.json"  # UTC "YYYY-MM-DD" dates -> { "work", "shares" } (recommended over bare work for the tightest variance bound) or bare work u128
# since_ms = 0                       # optional Unix ms start for arrangement mismatch checks

[hub]
api_base = "https://hub.example"
hub_npub = "npub1..."                # any key in the hub's rotation chain

[sources]                            # set EXACTLY ONE of: network, [sources.bitcoind], or [sources.esplora]
# network = "http://127.0.0.1:3330"  # devnet combined read API
relays = ["wss://relay.example"]     # Rule 3 equivocation checks, hidden kind-1382 checks, evidence publishing

[sources.bitcoind]                   # option A: miner's own Bitcoin node
rpc_url = "http://127.0.0.1:8332"
rpc_cookie = "/data/bitcoin/.cookie" # or rpc_user + rpc_password
# rpc_user = ""
# rpc_password = ""
from_height = 880000                 # first height to scan
p2pool_api = "http://hub.example:46884"  # optional; hashbridge-node read API for federated blocks & split=auto
# p2pool_user = ""
# p2pool_password = ""

# [sources.esplora]                  # option B: Esplora HTTP API (rebuilds headers, verifies PoW/retargets/merkle)
# url = "https://blockstream.info/api"
# from_height = 880000
# anchor_height = 880000             # optional known block pinning difficulty (mainnet falls back to block 900,000; rolls retargets via state_file)
# anchor_hash = "<64 hex display order>"
# p2pool_api = "http://hub.example:46884"
# p2pool_user = ""
# p2pool_password = ""

[rules]
credit_tolerance_ppm = 0             # Rule 2 rounding tolerance (ppm)
grace_blocks = 144                   # blocks past maturity/settlement before unpaid balance fails Rule 5
terms_file = "~/.hashbridge/terms.json"     # optional legacy terms cache
network_file = "/etc/hashbridge/networks/mainnet.toml"  # optional; pins federation_id & genesis_share_hash
state_file = "~/.hashbridge/auditor-state.json"         # format v2: scan cache + pinned hub policy/terms/dues
max_unpaid_sats = 10000000           # cap on hub's distribution_min_sats tolerance
max_interval_days = 7                # cap on hub's distribution_interval_days for upstream dues
max_settle_days = 7                  # cap on hub's terms settle_days for upstream dues
max_outage_secs_per_day = 21600      # Rule 10 cap on excluded outage time per UTC day (6 h)

[alerts]
webhook = ""                         # POSTs report or {hub_npub, miner_npub, path, checked_ms, hub_fault}
exit_nonzero_on_violation = true     # exit 2 on rule fail or hub_fault; exit 3 on not_judged; exit 1 on auditor/network error

[evidence]
publish = false                      # publish kind 1381 evidence to [sources] relays on failure
```

**Audit counter/grading interfaces (Amendments 63):** `hb-auditor run --accepted <n>` supplies a live accepted-share lower bound; `--accepted <n>@<to>` or `<n>@<from>..<to>` supplies a timestamped range with 60 s clock slack and bounded in-flight excess; `--accepted-exact <n>` requires equality for a drained worker. `[rules] network_file` pins the chain's consensus rules; without it, a hub running a different ruleset than the auditor build is an error rather than a judgment under wrong limits. Rule 7 reports `rule7_severity = "critical" | "warning" | "incomplete" | null` with `not_judged` coverage; exit 3 means a rule was not judged.

## Database schema

### Hub SQLite schema v19 (`crates/hub-api/src/store.rs`)

SQLite WAL mode. Schema version is recorded in `hub_meta` (`key = 'schema_version'`, value `'19'`). Opening an older database (versions 1–18) upgrades it in place: tables and indexes it lacks are created first (`IF NOT EXISTS`, so an open that was cut short is safe to repeat), then what depends on its version is changed in one transaction with the new version number; opening a database with a higher version than the binary knows is refused before any write. `u128` values are stored as decimal strings (`TEXT`). Foreign keys are not enforced in DDL because `shares` is pruned well before `receipts` and `hub_shares`. Distributions (`put_distribution`), BDK sweeps, UTXO consolidations (`put_wallet_tx`), fee bumps (`put_bump`), spend-journal rows and allocations (`spend_journal`, `spend_allocations`), PSBTs for the external signer (`put_psbt`) and their signed answers (`finish_psbt`), and block-level shares for the node (`put_node_submit`) or an SV1 pool (`put_sv1_block`, `put_account_sv1_block`) always commit with `PRAGMA synchronous = FULL` regardless of `[storage] synchronous`. Heavy HTTP read endpoints (`/snapshots`, `/hubshares`, `/hubshare/:share`, `/hubshares/proofs`) execute on a second query-only connection (`Store::open_reader`) outside the engine mutex.

```sql
-- hub identity, key rotations, metadata
CREATE TABLE IF NOT EXISTS key_rotations (
  n            INTEGER PRIMARY KEY,
  rotation     TEXT NOT NULL,
  confirmation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hub_meta (
  key             TEXT PRIMARY KEY,
  value           TEXT NOT NULL
);

-- miners, aliases, bindings
-- Address miners store event_id = address_miner_id (32 bytes) and raw_event = 'null' (JSON null).
CREATE TABLE IF NOT EXISTS miners (
  npub            BLOB PRIMARY KEY,
  alias           TEXT,
  first_seen_ms   INTEGER NOT NULL,
  last_seen_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS aliases (
  alias           TEXT PRIMARY KEY,
  npub            BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS bindings (
  event_id        BLOB PRIMARY KEY,
  npub            BLOB NOT NULL,
  payout_script   BLOB NOT NULL,
  donation_bps    INTEGER,
  alias           TEXT,
  created_ms      INTEGER NOT NULL,
  effective_block INTEGER NOT NULL,
  raw_event       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS bindings_npub_eff ON bindings (npub, effective_block DESC);
CREATE TABLE IF NOT EXISTS binding_state (
  npub            BLOB PRIMARY KEY,
  active_event    BLOB,
  pending_event   BLOB
);

-- stratum workers and shares
CREATE TABLE IF NOT EXISTS workers (
  id              INTEGER PRIMARY KEY,
  npub            BLOB NOT NULL,
  name            TEXT NOT NULL,
  path            TEXT NOT NULL CHECK (path IN ('federation','upstream')),
  local_target    INTEGER NOT NULL DEFAULT 0,
  last_share_ms   INTEGER,
  accepted        INTEGER NOT NULL DEFAULT 0,
  stale           INTEGER NOT NULL DEFAULT 0,
  rejected        INTEGER NOT NULL DEFAULT 0,
  best_share_diff REAL NOT NULL DEFAULT 0,
  UNIQUE (npub, name, path)
);
CREATE TABLE IF NOT EXISTS shares (
  id              INTEGER PRIMARY KEY,
  worker_id       INTEGER NOT NULL,
  path            TEXT NOT NULL,
  job_id          INTEGER NOT NULL,
  template_id     INTEGER NOT NULL,
  version         INTEGER NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  extranonce2     BLOB NOT NULL,
  share_hash      BLOB NOT NULL UNIQUE,
  local_target    INTEGER NOT NULL,        -- compact nBits u32
  weight          INTEGER NOT NULL,        -- floor(2^16 * T_diff1 / target)
  snapshot_seq    INTEGER NOT NULL,
  meets_federation INTEGER NOT NULL DEFAULT 0,
  meets_bitcoin   INTEGER NOT NULL DEFAULT 0,
  accepted_ms     INTEGER NOT NULL,
  UNIQUE (job_id, version, ntime, nonce, extranonce2)
);
CREATE INDEX IF NOT EXISTS shares_worker_time ON shares (worker_id, accepted_ms);
CREATE INDEX IF NOT EXISTS shares_path_id ON shares (path, id);

-- per-path PPLNS score ledger, receipts, versioned snapshots, rescales
CREATE TABLE IF NOT EXISTS scores (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  stored_score    TEXT NOT NULL,           -- u128 decimal string
  PRIMARY KEY (npub, path)
);
CREATE TABLE IF NOT EXISTS route_groups (
  day             INTEGER NOT NULL,
  miner           BLOB NOT NULL,
  account         BLOB NOT NULL,
  split           TEXT NOT NULL,
  fed             TEXT NOT NULL,
  up              TEXT NOT NULL,
  scope           TEXT NOT NULL,           -- v18: '' for a signed-binding daily pin; else the split label
  PRIMARY KEY (day, miner, account, scope)
);
CREATE TABLE IF NOT EXISTS receipt_counts (
  day             INTEGER PRIMARY KEY,
  n               INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_state (
  path            TEXT PRIMARY KEY,
  d_fp            TEXT NOT NULL,           -- Q64.64 decimal string
  scale_gen       INTEGER NOT NULL,
  total_stored    TEXT NOT NULL,
  work_clock      TEXT,                    -- v17: JSON {q_work,alpha_fp,work_carry,cum_work_quanta}; NULL = legacy
  next_snapshot_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
  seq             INTEGER PRIMARY KEY,     -- monotonic API paging cursor
  share_hash      BLOB NOT NULL UNIQUE,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  scale_gen       INTEGER NOT NULL,
  local_target    INTEGER NOT NULL,        -- compact nBits u32
  d_fp_after      TEXT NOT NULL,
  stored_score_after TEXT NOT NULL,
  total_stored_after TEXT NOT NULL,
  unix_ms         INTEGER NOT NULL,
  sig             BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_npub_path_seq ON receipts (npub, path, seq);
CREATE INDEX IF NOT EXISTS receipts_upstream_work ON receipts (unix_ms, npub, local_target)
  WHERE path = 'upstream';
CREATE TABLE IF NOT EXISTS snapshots (
  snapshot_seq    INTEGER NOT NULL,
  path            TEXT NOT NULL,
  scale_gen       INTEGER NOT NULL,
  d_at_snapshot   TEXT NOT NULL,
  total_stored    TEXT NOT NULL,
  leaf_count      INTEGER NOT NULL,
  tree_root       BLOB NOT NULL,
  hub_ledger_root BLOB NOT NULL,
  donation_bps_committed INTEGER NOT NULL,
  template_id     INTEGER NOT NULL,
  taken_at_ms     INTEGER NOT NULL,
  leaves          BLOB NOT NULL,           -- CompactSize(n) || canonical leaves for `version`
  referenced_by   BLOB,                    -- hub-share/block hash once referenced; NULL = prunable
  work_clock      TEXT,                    -- v17: signed scoring-v2 WorkClock; NULL = legacy scoring
  version         INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (snapshot_seq, path)
);
CREATE INDEX IF NOT EXISTS snapshots_prunable ON snapshots (template_id) WHERE referenced_by IS NULL;
CREATE INDEX IF NOT EXISTS snapshots_path_seq ON snapshots (path, snapshot_seq);
CREATE TABLE IF NOT EXISTS rescales (
  path            TEXT NOT NULL,
  scale_gen_new   INTEGER NOT NULL,
  scale_gen_old   INTEGER NOT NULL,
  factor_fp       TEXT NOT NULL,
  at_snapshot_seq INTEGER NOT NULL,
  sig             BLOB NOT NULL,
  PRIMARY KEY (path, scale_gen_new)
);

-- federation hub-shares, proofs, fallbacks, standalone blocks
CREATE TABLE IF NOT EXISTS hub_shares (
  share_hash      BLOB PRIMARY KEY,
  snapshot_seq    INTEGER NOT NULL,
  height          INTEGER NOT NULL,
  sent_ms         INTEGER NOT NULL,
  acked           INTEGER NOT NULL DEFAULT 0,
  accepted        INTEGER,
  reason          TEXT,
  block_hash      BLOB
);
CREATE INDEX IF NOT EXISTS hub_shares_seq ON hub_shares (snapshot_seq);
-- What retention may take, by age: it walks this and never reads one without a verdict.
CREATE INDEX IF NOT EXISTS hub_shares_prune_idx ON hub_shares (sent_ms)
  WHERE block_hash IS NULL AND accepted IS NOT NULL;
-- Hub-shares the node has not had its last word on (version 19): 'queued' ones it is to be
-- sent (again), 'undecided' ones it has, or may have, and the share chain is yet to show.
CREATE TABLE IF NOT EXISTS node_submits (
  share_hash      BLOB PRIMARY KEY,
  node_job_id     TEXT NOT NULL,
  extranonce2     BLOB NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  version         INTEGER NOT NULL,
  is_block        INTEGER NOT NULL,
  created_ms      INTEGER NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued', 'undecided'))
);
CREATE INDEX IF NOT EXISTS node_submits_state ON node_submits (state, created_ms);
-- Block-level shares an SV1 pool has yet to answer for (version 19), beside their
-- `pool_shares` or `account_pool_shares` rows. They are of a running session, the operator's
-- (`account_id` '') or that of a miner's own account (its id in hex, and its link's `epoch`):
-- a pool takes no share of another, so what a stopped hub left is closed when the file is
-- opened. `version_bits` is the header's version XOR the pool job's: the bits the miner
-- flipped, in both SV1 modes (plain SV1 sends the version's own bits under the mask).
CREATE TABLE IF NOT EXISTS sv1_submits (
  share_hash      BLOB PRIMARY KEY,
  session         INTEGER NOT NULL,
  pool_job_id     TEXT NOT NULL,
  extranonce2     BLOB NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  version_bits    INTEGER NOT NULL,
  created_ms      INTEGER NOT NULL,
  account_id      TEXT NOT NULL DEFAULT '',
  epoch           INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hub_share_proofs (
  share_hash      BLOB PRIMARY KEY,
  header          BLOB NOT NULL,           -- 80-byte Bitcoin header
  coinbase        BLOB NOT NULL,           -- raw coinbase tx
  branch          BLOB NOT NULL            -- merkle branch hashes
);
CREATE TABLE IF NOT EXISTS federation_fallbacks (
  id              INTEGER PRIMARY KEY,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  reason          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fallback_snapshots (
  snapshot_seq    INTEGER PRIMARY KEY,
  fallback_id     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS standalone_blocks (
  block_hash      BLOB PRIMARY KEY,
  height          INTEGER NOT NULL,
  value           INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  paid            INTEGER NOT NULL DEFAULT 0,
  path            TEXT NOT NULL DEFAULT 'federation'
);

-- payouts, accounting ledger, distributions, wallet txs
CREATE TABLE IF NOT EXISTS window_payouts (
  block_hash      BLOB PRIMARY KEY,
  path            TEXT NOT NULL,
  height          INTEGER,
  total_sats      INTEGER NOT NULL,
  donation_sats   INTEGER NOT NULL,
  received_ms     INTEGER NOT NULL,
  matured_ms      INTEGER
);
CREATE TABLE IF NOT EXISTS payout_shares (
  block_hash      BLOB NOT NULL,
  share_hash      BLOB NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (block_hash, share_hash)
);
CREATE INDEX IF NOT EXISTS payout_shares_seq ON payout_shares (snapshot_seq);
CREATE TABLE IF NOT EXISTS ledger_entries (  -- append-only, permanent on disk; HubState holds a bounded recent window in RAM
  id              INTEGER PRIMARY KEY,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('credit','hub_fee','donation','payout','dust_carry')),
  sats            INTEGER NOT NULL,
  block_hash      BLOB,
  snapshot_seq    INTEGER,
  txid            BLOB,
  created_ms      INTEGER NOT NULL,
  period_day      INTEGER                  -- UTC day number for upstream FPPS entries
);
CREATE INDEX IF NOT EXISTS entries_npub ON ledger_entries (npub, created_ms);
CREATE TABLE IF NOT EXISTS account_balances ( -- schema v12: durable running SUM(sats) per account and path for O(miners) startup load
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  balance_sats    INTEGER NOT NULL,
  PRIMARY KEY (npub, path)
);
CREATE INDEX IF NOT EXISTS entries_block ON ledger_entries (block_hash)
  WHERE block_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS distributions (
  txid            BLOB PRIMARY KEY,
  created_ms      INTEGER NOT NULL,
  broadcast_ms    INTEGER,
  confirmed_height INTEGER,
  fee_sats        INTEGER NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('built','broadcast','confirmed','replaced','psbt')),
  raw             BLOB                     -- signed raw tx from bitcoind wallet, its newest fee bump (BDK uses wallet_txs)
);
-- Schema 13: every transaction signed for one payment (seq 0 the first, then each BIP-125 fee
-- bump), written with synchronous = FULL before it is sent. `origin` is the first one's txid,
-- which `distributions` and `wallet_txs` key the payment by until a block has one of them; then
-- the payment (its row, its `distribution_outputs`, its payout `ledger_entries`) is re-keyed to
-- the txid the block has.
CREATE TABLE IF NOT EXISTS tx_candidates (
  txid            BLOB PRIMARY KEY,
  origin          BLOB NOT NULL,
  kind            TEXT NOT NULL,           -- 'distribution' | 'consolidation' | 'sweep'
  seq             INTEGER NOT NULL,
  raw             BLOB NOT NULL,
  feerate_sat_vb  REAL,
  fee_sats        INTEGER,
  created_height  INTEGER,                 -- the tip when signed: the next bump waits rbf_after_blocks from it
  created_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tx_candidates_origin ON tx_candidates (origin, seq);
-- Schema 13: a payment with candidates confirmed and not yet PAYMENT_FINALITY (6) blocks deep,
-- watched at each block: `txid` is what its rows are keyed by now. A reorganisation re-keys it
-- to the candidate the new chain has, or back to `origin`, unconfirmed, to send again and bump.
CREATE TABLE IF NOT EXISTS payment_watch (
  origin          BLOB PRIMARY KEY,
  txid            BLOB NOT NULL,
  kind            TEXT NOT NULL,
  confirmed_height INTEGER
);
-- Schema 13: what the external signer ([wallet] psbt_dir) has yet to sign, recorded before
-- `<kind>-<txid>.psbt` is written. A distribution is in `distributions` as 'psbt', its ledger
-- entries written, until the answer is checked against `psbt` and recorded as signed.
CREATE TABLE IF NOT EXISTS wallet_psbts (
  txid            BLOB PRIMARY KEY,
  kind            TEXT NOT NULL,           -- 'distribution' | 'consolidation' | 'sweep' | 'bump'
  origin          BLOB NOT NULL,           -- for a bump, the payment it replaces a transaction of
  psbt            BLOB NOT NULL,
  feerate_sat_vb  REAL,
  fee_sats        INTEGER,
  created_height  INTEGER,
  created_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS distribution_outputs (
  txid            BLOB NOT NULL,
  vout            INTEGER NOT NULL,        -- the output's index; miners sharing one output are told apart above bit 17, which the API masks off
  npub            BLOB NOT NULL,
  script          BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);
CREATE INDEX IF NOT EXISTS distribution_outputs_npub ON distribution_outputs (npub);
CREATE TABLE IF NOT EXISTS wallet_txs (
  txid            BLOB PRIMARY KEY,
  raw             BLOB NOT NULL,
  kind            TEXT NOT NULL,           -- 'distribution' | 'sweep' | 'consolidation'
  created_ms      INTEGER NOT NULL,
  confirmed       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS wallet_txs_unconfirmed ON wallet_txs (kind) WHERE confirmed = 0;
CREATE TABLE IF NOT EXISTS pay_scripts (
  npub            BLOB PRIMARY KEY,
  script          BLOB NOT NULL
);

-- SV2 upstream shares, outages, backup pool periods, FPPS settlement, split=auto
CREATE TABLE IF NOT EXISTS pool_shares (
  share_hash      BLOB PRIMARY KEY,
  job_id          INTEGER NOT NULL,
  pool_job_id     INTEGER NOT NULL,
  channel_id      INTEGER NOT NULL,
  target          INTEGER NOT NULL,        -- compact pool target nBits
  seq             INTEGER,
  verdict         TEXT NOT NULL CHECK (verdict IN
                    ('pending','submitted','accepted','rejected','unconfirmed','dropped')),
  code            TEXT,
  ack_seq         INTEGER,
  block           INTEGER NOT NULL DEFAULT 0,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL,
  pool            TEXT                     -- pool name (NULL for pre-schema-11 rows)
);
CREATE INDEX IF NOT EXISTS pool_shares_created ON pool_shares (created_ms);
CREATE TABLE IF NOT EXISTS pool_share_day_counts ( -- schema v12: finalized UTC day rollups preserved before pruning pool_shares
  day             INTEGER NOT NULL,
  verdict         TEXT NOT NULL,
  code            TEXT NOT NULL DEFAULT '',
  target          INTEGER NOT NULL,
  pool            TEXT NOT NULL DEFAULT '',
  count           INTEGER NOT NULL,
  PRIMARY KEY (day, verdict, code, target, pool)
);
CREATE TABLE IF NOT EXISTS upstream_outages (
  id              INTEGER PRIMARY KEY,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  routed_ms       INTEGER,                 -- when routing moved to federation
  reason          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS upstream_outages_end ON upstream_outages (end_ms) WHERE end_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS upstream_pool_periods (
  id              INTEGER PRIMARY KEY,
  pool            TEXT NOT NULL,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  end_reason      TEXT
);
CREATE INDEX IF NOT EXISTS upstream_pool_periods_end ON upstream_pool_periods (end_ms) WHERE end_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS upstream_terms (
  seq             INTEGER PRIMARY KEY,
  event_id        TEXT NOT NULL UNIQUE,
  created_at      INTEGER NOT NULL,
  effective_from  INTEGER NOT NULL,
  raw_event       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_rates (
  day             INTEGER PRIMARY KEY,
  source          TEXT NOT NULL CHECK (source IN ('day','previous','tip')),
  from_day        INTEGER NOT NULL,
  blocks          INTEGER NOT NULL,
  first_height    INTEGER,
  last_height     INTEGER,
  subsidy_sats    INTEGER NOT NULL,
  fees_sats       INTEGER NOT NULL,
  reward_sats     INTEGER NOT NULL,
  bits            INTEGER NOT NULL,
  settled_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_days (
  day             INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  terms_seq       INTEGER NOT NULL,
  work            TEXT NOT NULL,           -- u128 decimal share_weight sum
  receipts        INTEGER NOT NULL,
  snapshot_seq    INTEGER,
  donation_bps    INTEGER NOT NULL,
  value_sats      INTEGER NOT NULL,
  gross_sats      INTEGER NOT NULL,
  donation_sats   INTEGER NOT NULL,
  fee_sats        INTEGER NOT NULL,
  net_sats        INTEGER NOT NULL,
  settled_ms      INTEGER NOT NULL,
  PRIMARY KEY (day, npub, terms_seq)
);
CREATE INDEX IF NOT EXISTS upstream_days_npub ON upstream_days (npub, day);
CREATE INDEX IF NOT EXISTS upstream_days_seq ON upstream_days (snapshot_seq)
  WHERE snapshot_seq IS NOT NULL;
CREATE TABLE IF NOT EXISTS upstream_payments (
  txid            BLOB NOT NULL,
  vout            INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  height          INTEGER NOT NULL,
  block_hash      BLOB NOT NULL,
  block_time      INTEGER NOT NULL,
  day             INTEGER NOT NULL,
  seen_ms         INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);
CREATE TABLE IF NOT EXISTS block_rewards (
  height          INTEGER PRIMARY KEY,
  block_hash      BLOB NOT NULL,
  block_time      INTEGER NOT NULL,
  subsidy         INTEGER NOT NULL,
  totalfee        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS split_auto (
  day             INTEGER PRIMARY KEY,
  from_day        INTEGER NOT NULL,
  terms_seq       INTEGER NOT NULL,
  share_interval_s INTEGER NOT NULL,
  target_blocks_per_month INTEGER NOT NULL,
  floor_bps       INTEGER NOT NULL,
  lo_height       INTEGER NOT NULL,
  hi_height       INTEGER NOT NULL,
  shares          INTEGER NOT NULL,
  left_out        INTEGER NOT NULL,
  first_height    INTEGER,
  first_time      INTEGER,
  last_height     INTEGER,
  last_time       INTEGER,
  mean_q64        TEXT,
  expected_milli  TEXT,
  f_bps           INTEGER NOT NULL,
  computed_ms     INTEGER NOT NULL
);
-- Schema v14 (Amendment 53 — Arrangement 2 miner-owned pool accounts):
CREATE TABLE IF NOT EXISTS miner_accounts (
  npub            BLOB NOT NULL,
  account_id      BLOB NOT NULL,
  pool            TEXT NOT NULL,
  first_seen_ms   INTEGER NOT NULL,
  last_seen_ms    INTEGER NOT NULL,
  PRIMARY KEY (npub, account_id)
);
CREATE TABLE IF NOT EXISTS account_receipts (
  seq             INTEGER PRIMARY KEY,
  share_hash      BLOB NOT NULL UNIQUE,
  hub_npub        BLOB NOT NULL,
  npub            BLOB NOT NULL,
  account_id      BLOB NOT NULL,
  local_target    INTEGER NOT NULL,
  pool_target     INTEGER NOT NULL,
  sent            INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  sig             BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS account_receipts_npub_seq ON account_receipts (npub, seq);
CREATE INDEX IF NOT EXISTS account_receipts_npub_time ON account_receipts (npub, unix_ms);
CREATE TABLE IF NOT EXISTS account_pool_shares (
  share_hash      BLOB PRIMARY KEY,
  account_id      BLOB NOT NULL,
  npub            BLOB NOT NULL,
  job_id          INTEGER NOT NULL,
  pool_job_id     INTEGER NOT NULL,
  channel_id      INTEGER NOT NULL,
  target          INTEGER NOT NULL,
  seq             INTEGER,
  verdict         TEXT NOT NULL,
  code            TEXT,
  ack_seq         INTEGER,
  block           INTEGER NOT NULL,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL,
  pool            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_pool_shares_npub_time ON account_pool_shares (npub, created_ms);
CREATE INDEX IF NOT EXISTS account_pool_shares_acct_time ON account_pool_shares (account_id, created_ms);
CREATE TABLE IF NOT EXISTS account_outages (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id      BLOB NOT NULL,
  start_ms        INTEGER NOT NULL,
  end_ms          INTEGER,
  reason          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS account_outages_acct_time ON account_outages (account_id, start_ms);
-- Schema v15 (Amendment 54 — Mode B eHash, experimental): bindings gain
-- payout_mode TEXT NOT NULL DEFAULT 'A', and ledger_entries.kind gains 'ehash_mint' and
-- 'ehash_redeem' (rebuilt by id from v14).
-- Schema 15: since when an account's balance (both paths) has been above zero, kept
-- with the entries that move it. Mode B holds a balance this long before mode A pays it.
CREATE TABLE IF NOT EXISTS account_positive_since (
  npub            BLOB PRIMARY KEY,
  since_ms        INTEGER NOT NULL
);
-- Schema 15 (B#8): the hub's mode B mint. An issuance is one POST /ehash/blind, its id
-- by content; every blind signature the hub made is in ehash_blinded under the
-- issuance or swap it came from (origin); every proof burned is in ehash_spent.
CREATE TABLE IF NOT EXISTS ehash_issuances (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  id              BLOB NOT NULL UNIQUE,
  npub            BLOB NOT NULL,
  keyset_day      INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  ledger_entry_ids TEXT NOT NULL,
  auth_event      TEXT NOT NULL,
  unix_ms         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ehash_issuances_npub ON ehash_issuances (npub, seq);
CREATE TABLE IF NOT EXISTS ehash_blinded (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  b               BLOB NOT NULL UNIQUE,
  keyset_day      INTEGER NOT NULL,
  amount          INTEGER NOT NULL,
  c               BLOB NOT NULL,
  dleq_e          BLOB NOT NULL,
  dleq_s          BLOB NOT NULL,
  origin          BLOB NOT NULL,
  output_idx      INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  listed          INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ehash_blinded_day_seq ON ehash_blinded (keyset_day, seq);
CREATE INDEX IF NOT EXISTS idx_ehash_blinded_origin ON ehash_blinded (origin, output_idx);
CREATE TABLE IF NOT EXISTS ehash_spent (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  y               BLOB NOT NULL UNIQUE,
  keyset_day      INTEGER NOT NULL,
  amount          INTEGER NOT NULL,
  origin          BLOB NOT NULL,
  unix_ms         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ehash_spent_day_seq ON ehash_spent (keyset_day, seq);
CREATE INDEX IF NOT EXISTS idx_ehash_spent_origin ON ehash_spent (origin);
CREATE TABLE IF NOT EXISTS ehash_redemptions (
  id              BLOB PRIMARY KEY,
  script          BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  unix_ms         INTEGER NOT NULL,
  queued_sats     INTEGER
);
CREATE TABLE IF NOT EXISTS ehash_keysets (
  day             INTEGER PRIMARY KEY,
  id              TEXT NOT NULL UNIQUE,
  issued_sats     INTEGER NOT NULL,
  burned_sats     INTEGER NOT NULL
);
-- Schema v16 (Amendment 62 — found blocks, B9 spend journal, B11 exposure):
CREATE TABLE IF NOT EXISTS pending_blocks (
  block_hash      BLOB PRIMARY KEY,
  prev_hash       BLOB NOT NULL,
  height          INTEGER NOT NULL,
  path            TEXT NOT NULL,
  job_id          INTEGER NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  raw_block       BLOB NOT NULL,
  dispatches      TEXT NOT NULL,
  submit_only     INTEGER NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued','accepted','rejected','superseded')),
  reason          TEXT,
  released_ms     INTEGER,
  created_ms      INTEGER NOT NULL,
  updated_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_blocks_queued ON pending_blocks (created_ms)
  WHERE state = 'queued';
CREATE INDEX IF NOT EXISTS pending_blocks_seq ON pending_blocks (path, snapshot_seq)
  WHERE state = 'queued';
CREATE TABLE IF NOT EXISTS spend_journal (
  seq             INTEGER PRIMARY KEY,
  prev_digest     BLOB NOT NULL,
  kind            TEXT NOT NULL,
  origin_txid     BLOB NOT NULL,
  candidate_txid  BLOB NOT NULL,
  anchor_in       TEXT,
  anchor_out      TEXT,
  raw_sha256      BLOB NOT NULL,
  created_ms      INTEGER NOT NULL,
  digest          BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_journal_candidate ON spend_journal (candidate_txid);
CREATE INDEX IF NOT EXISTS spend_journal_origin ON spend_journal (origin_txid);
CREATE TABLE IF NOT EXISTS spend_allocations (
  origin_txid     BLOB NOT NULL,
  idx             INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  obligation_id   BLOB NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (origin_txid, idx)
);
CREATE INDEX IF NOT EXISTS spend_allocations_npub ON spend_allocations (npub, origin_txid);
CREATE TABLE IF NOT EXISTS account_settled (
  npub            BLOB NOT NULL,
  path            TEXT NOT NULL,
  settled_sats    INTEGER NOT NULL,
  PRIMARY KEY (npub, path)
);
CREATE TABLE IF NOT EXISTS upstream_open_work (
  day             INTEGER NOT NULL,
  terms_seq       INTEGER NOT NULL,
  npub            BLOB NOT NULL,
  work            TEXT NOT NULL,
  PRIMARY KEY (day, terms_seq, npub)
);
CREATE TABLE IF NOT EXISTS upstream_luck (
  npub            BLOB PRIMARY KEY,
  expected_q32    TEXT NOT NULL,
  hits            INTEGER NOT NULL,
  since_ms        INTEGER NOT NULL,
  suspended_ms    INTEGER,
  suspended_ip    TEXT
);
CREATE TABLE IF NOT EXISTS upstream_forwarding (
  hour            INTEGER PRIMARY KEY,
  credited        TEXT NOT NULL,
  expected_q32    TEXT NOT NULL
);
-- v16 also adds these hub_meta keys: anchor_script, anchor_outpoint,
-- anchor_baseline, payments_frozen, ledger_frozen, reconciled_height,
-- forwarding_since_ms (all TEXT values in hub_meta).
```

**Schema version progression:** v1 (initial) -> v2 (address-miner bindings with `raw_event = 'null'`) -> v3 (`snapshots.version`) -> v4 (`standalone_blocks.path`, `receipts_npub_path_seq`) -> v5 (`pool_shares`, `upstream_outages`) -> v6 (`upstream_terms`, `upstream_rates`, `upstream_days`, `upstream_payments`, `ledger_entries.period_day`) -> v7 (`split_auto`) -> v8 (`key_rotations`) -> v9 (`distributions.raw`) -> v10 (`federation_fallbacks`, `fallback_snapshots`) -> v11 (`pool_shares.pool`, `upstream_pool_periods`) -> v12 (`account_balances`, `pool_share_day_counts`, pruning indexes `snapshots_path_seq`, `payout_shares_seq`, `upstream_outages_end`, `upstream_pool_periods_end`, `upstream_days_seq`) -> v13 (`tx_candidates`, `wallet_psbts`, `payment_watch`, `distributions.status` gains `'psbt'`: the table is rebuilt in place for its CHECK, rows in their order; amendment 47) -> v14 (`miner_accounts`, `account_receipts`, `account_pool_shares`, `account_outages`, `hub_meta.next_account_receipt_seq`; amendment 53) -> v15 (`bindings.payout_mode`, `ledger_entries.kind` gains `ehash_mint` and `ehash_redeem`: the table is rebuilt by id; `account_positive_since`, seeded for balances above zero at the migration; `ehash_issuances`, `ehash_blinded`, `ehash_spent`, `ehash_redemptions`, `ehash_keysets`; amendment 54) -> v16 (`pending_blocks`, `spend_journal`, `spend_allocations`, `account_settled`, B11 `upstream_open_work` / `upstream_luck` / `upstream_forwarding`, and payment-guard `hub_meta` keys; ADR-0010/B9/B11, amendment 62) -> v17 (`route_groups(day, miner, account, split, fed, up)` daily routing totals, `receipt_counts`, and nullable `ledger_state.work_clock` / `snapshots.work_clock`; work-clock scoring and daily route pins, amendment 63) -> v18 (routing-scope isolation: `route_groups` gains `scope` and primary key `(day, miner, account, scope)`. Signed-binding daily pins use `scope = ''`; unsigned address-only workers use their declared split label, preserving v17 totals while isolating each unsigned split. Share retention is elapsed-time for v2 with a 131,072-row legacy cap, and pruning examines at most one batch per tick; amendment 63) -> v19 (`node_submits`, the hub-shares the node has not decided, and `sv1_submits`, the block-level shares an SV1 pool has not answered for, on the operator's session or a miner's own account; both created empty, and `hub_shares.accepted` is NULL until a share is decided; retention walks the partial index `hub_shares_prune_idx`; amendment 64). Added without version bumps (older builds ignore them): `hub_share_proofs`, `wallet_txs`, `block_rewards`, and indexes `shares_path_id`, `hub_shares_seq`, `entries_block`, `distribution_outputs_npub`, `receipts_upstream_work`, `wallet_txs_unconfirmed`.

**Retention jobs:**
- **Incremental (100 ms timer, ≤ 50 share rows / 5 snapshots per tick):** deletes `shares` older than `[storage] retention_shares` not referenced by `hub_shares`. V18 examines at most one bounded rowid batch and probes references by hash, so even a long run of referenced hub-shares cannot turn a tick into a full-path scan. V2 ledgers use the elapsed-time portion of `retention_shares` (24 h by default); legacy ledgers may also retain up to 131,072 rows per path for decay windows. Deletes unreferenced `snapshots` whose `template_id` is stale (keeping live, referenced, newest, and each UTC day's closing upstream snapshot while within retention).
- **Periodic (daily, bounded batches of 50 rows / 5 snapshots):** deletes `receipts` `receipts_days_after_maturity` days after their paying block matured (federation) or UTC day settled (upstream); deletes non-block `hub_shares` and `hub_share_proofs` older than `[storage] hub_share_days` (default 90, 0 keeps them); deletes `block_rewards` once no unsettled FPPS day can count them; evicts unworked bindings older than 30 days (or oldest above 5,000) and releases expired aliases after 30 days; and once past `max(hub_share_days, receipts_days_after_maturity + 35)` days (and past unsettled FPPS days), prunes finalized `pool_shares` (atomically rolling day counts into `pool_share_day_counts`), closed `upstream_outages` and `upstream_pool_periods`, and expired non-block referenced / upstream day-closing `snapshots` using a per-path persistent `snapshots_ancient_cursor:<path>` in `hub_meta`.
- **Never deleted:** `ledger_entries` (kept permanent on disk while `HubState` bounds its in-memory `VecDeque` to 4,096 entries and loads `account_balances` in `O(miners)`), `account_balances`, `pool_share_day_counts`, `distributions`, `distribution_outputs`, `window_payouts`, `payout_shares`, `rescales`, `key_rotations`, `upstream_terms`, `upstream_rates`, `upstream_days`, `split_auto`, `federation_fallbacks`, block `hub_shares`, or block snapshots. B9's `spend_journal`, `spend_allocations`, and `account_settled` are durable forensic/settlement records. `pending_blocks` rows are also kept after resolution, though the raw block bytes are dropped once `bitcoind` has answered.

### `hashbridge-node` storage

`hashbridge-node` uses its own RocksDB database (`[store] path`), adding the `PayeeLists` column family (populated when storing share bodies and pruned with share bodies) and removing P2Poolv2's six sharechain-transaction column families.

### Auditor state file (`[rules] state_file`, JSON format v2, `auditor::state`)

Replaces the draft SQLite auditor cache. Locked via `{file}.lock` (`flock` on Unix) and written atomically via temp file + rename:

```json
{
  "version": 2,
  "scan": { "...": "cached hub-share proofs & scanned chain blocks up to 12 below tip" },
  "audit": {
    "hub": "<hub pubkey hex>",
    "first_seen": {
      "seen_ms": 1761600000000,
      "fee_bps": 100,
      "donation_bps": 100,
      "tolerance_sats": 50000,
      "receipts_retention_days": 30,
      "interval_s": 604800,
      "alpha_fp": "18446743798831644672",
      "q_work": "67108864",
      "rescale_log2_threshold": 32
    },
    "terms_read": { "signed_at_ms": 1761600000000, "ids": ["<event_id>"] },
    "upstream_seen_ms": 1761600000000,
    "upstream_dues": {
      "miner": "<miner id hex>",
      "days": [{ "day": 20390, "terms_seq": 1, "net_sats": 123456, "receipts": 500 }]
    }
  }
}
```

`first_seen` pins the hub's scoring terms (`alpha_fp`, `q_work` where present, and rescale threshold) alongside fee/donation/minimum/interval policy. A scoring-v2 hub cannot silently change `q_work` or `alpha_fp`; a legacy state file may omit `q_work`. Use `auditor forget` only for a deliberate, operator-announced change.

## Nostr event schemas

Seven provisional NIP-01 event kinds (documented in `docs/nip-draft.md`). Binary values are lowercase hex; `content` carries canonical struct bytes (Spec §6) or canonical JSON where specified.

| Kind | Name | Signed by | Replaceability | `d` tag |
| --- | --- | --- | --- | --- |
| `38380` | Payout binding | Miner | Addressable | hub pubkey (hex or npub), or `any` |
| `38381` | Snapshot header | Hub | Addressable | `<path>:<snapshot_seq>` |
| `38382` | Hub announcement | Hub | Addressable | `hub` |
| `1380` | Rescale | Hub | Regular | — |
| `1381` | Evidence | Miner (auditor) | Regular | — |
| `1382` | Key rotation + confirmation | Old hub key, then new hub key | Regular | — |
| `1383` | Upstream terms | Hub | Regular | — |

**`38380` — Payout binding.** Bounds enforced on `POST /binding` and relays (Amendment 40): ≤ 4,096 bytes serialized JSON, ≤ 16 tags, empty `content`, `created_at <= hub_now + 600 s`, standard script (P2PKH, P2SH, P2WPKH, P2WSH, P2TR) agreeing with `addr`, ≤ 6 applied per hour per key, ≤ 5,000 unworked keys (30-day retention; oldest by hub clock evicted when full), `alias` 3–24 chars `[a-z0-9-]` (not parseable as an address, unique per hub, held 30 days after release; omitted `alias` keeps existing alias), `donation_bps` optional `0..=10000`, optional `["public", "true"]`, `payout_change_delay_blocks` applied to script changes (refused while hub has no tip).

```json
{
  "kind": 38380,
  "pubkey": "<miner x-only pubkey hex>",
  "created_at": 1761600000,
  "tags": [
    ["d", "<hub pubkey hex or 'any'>"],
    ["p", "<hub pubkey hex>"],
    ["script", "<standard scriptPubKey hex>"],
    ["addr", "bc1q..."],
    ["donation_bps", "100"],
    ["alias", "example-farm"],
    ["public", "false"],
    ["chain", "mainnet"]
  ],
  "content": "",
  "sig": "<hex>"
}
```

**`38381` — Snapshot header.** Published for every upstream snapshot and every referenced federation snapshot (unreferenced federation snapshots are skipped after a 10-minute grace window). `content` is canonical `SnapshotHeader` bytes (117 B v1, 118 B v2, or 183 B v2 with the scoring v2 work clock) in lowercase hex; `created_at = taken_at_ms / 1000`.

```json
{
  "kind": 38381,
  "pubkey": "<hub pubkey hex>",
  "tags": [
    ["d", "federation:184233"],
    ["path", "federation"],
    ["seq", "184233"],
    ["scale_gen", "3"],
    ["root", "<hub_ledger_root hex>"],
    ["tree_root", "<hex>"],
    ["total_stored", "<decimal u128>"],
    ["leaf_count", "412"],
    ["chain", "mainnet"],
    ["share", "<hub-share hash hex, when referenced>"]
  ],
  "content": "<SnapshotHeader hex>"
}
```

**`38382` — Hub announcement.** Re-published whenever tags change or every 24 h. When any `[[stratum]]` listener uses `protocol = "sv2"`, it emits one `["sv2_listen", path, listen, authority_pubkey]` tag per SV2 port and one 2-element `["sv2", authority_pubkey]` tag (never advertising SV2 ports under `["stratum", ...]`).

```json
{
  "kind": 38382,
  "tags": [
    ["d", "hub"],
    ["api", "https://hub.example"],
    ["fee_bps", "100"],
    ["donation_bps", "100"],
    ["project_address", "bc1q..."],
    ["payout_mode", "A"],
    ["federation_id", "<hex>"],
    ["chain", "mainnet"],
    ["version", "0.1.0"],
    ["stratum", "split", "0.0.0.0:3333"],
    ["sv2_listen", "split", "0.0.0.0:3336", "9auq..."],
    ["sv2", "9auq..."],
    ["relay", "wss://relay.example"]
  ],
  "content": ""
}
```

**`1380` — Rescale.** `content` is canonical signed `Rescale` bytes (121 B) in hex. Tags: `["path", ...]`, `["scale_gen_old", ...]`, `["scale_gen_new", ...]`, `["factor_fp", "<decimal u128>"]`, `["at_seq", "<at_snapshot_seq>"]`.

**`1381` — Evidence.** Published by `auditor` when a rule fails (`[evidence] publish = true`). Tags: `["p", "<hub pubkey>"]`, `["rule", "1".."10"]`, `["path", "federation"|"upstream"]`, `["seq", ...]`, optional `["share", ...]`, `["block", ...]`, `["chain", ...]`. `content` is self-contained JSON with receipts, headers, proofs, expected vs received values, and notes.

**`1382` — Key rotation (`hubledger::keyrot`, Amendment 22).** A pair of events, both required:
- *Rotation (signed by old hub key):* empty `content`; tags `["new_pubkey", "<hex>"]`, `["effective_seq", "<federation seq>"]`, `["effective_seq_upstream", "<upstream seq>"]`, `["chain", "<chain>"]`.
- *Confirmation (signed by new hub key):* empty `content`; tag `["e", "<rotation event id>"]`.

**`1383` — Upstream terms (`hubledger::fpps`, Amendments 19, 20, 43).** Hash-chained by `prev`. Tags: `["seq", "<1..>"]`, `["effective_from", "<unix_s>"]`, `["method", "hb-fpps-1"]`, `["chain", "<chain>"]`, and (for `seq > 1`) `["prev", "<prev event id>"]`. Version 1 takes effect at `created_at`; every later version takes effect `>= created_at + 86400`. `content` is canonical JSON of `Terms`:

```json
{
  "seq": 1,
  "prev": null,
  "effective_from": 1761600000,
  "pools": [
    {
      "name": "primary",
      "mining_url": "pool.example:3333",
      "jds_url": "pool.example:3334",
      "authority_pubkey": "9auq...",
      "user_identity": "hub-account",
      "scheme": "fpps",
      "pool_fee_bps": 200
    }
  ],
  "arrangements": [1],
  "hub_fee_bps": 100,
  "donation_bps": 100,
  "settle_days": 1,
  "fpps_method": "hb-fpps-1",
  "payout_address": "bc1q...",
  "split": {
    "default": "auto",
    "share_interval_s": 10,
    "target_blocks_per_month": 10,
    "floor_bps": 1000
  }
}
```

## API schemas

JSON over HTTP(S) (`crates/hub-api/src/api.rs`, `docs/openapi.yaml`). Every successful JSON response except `GET /health` is wrapped in a signed `Envelope` (`api_version = 1`):

```json
{
  "hub_npub": "<hex>",
  "api_version": 1,
  "signed_at_ms": 1761600000000,
  "body": {},
  "sig": "<BIP-340 hex over TaggedHash('hubledger/api', canonical_json(body) || signed_at_ms_le64)>"
}
```

Errors are unsigned: `{ "error": { "code": "<code_str>", "message": "<detail>" } }`.
Codes and HTTP statuses: `bad_request` (400), `unauthorized` (401), `not_found` (404), `gone` (410, pruned), `rate_limited` (429 + `Retry-After: 1`), `mode_disabled` (501), `internal` (500). Request bodies are capped at 64 KiB (`POST /binding` at 16 KiB wire / 4 KiB event JSON; 413 on excess). Window queries (`from`, `to` in ms) clamp any timestamp more than 24 h ahead of the hub's clock. `{miner}` accepts `npub1...`, 64-hex ledger id, or a Bitcoin address on the hub's chain.

**Authentication (NIP-98, Amendment 41 & 53):** `GET /miner/{miner}`, `GET /upstream/days/{miner}`, `GET /upstream/accounts/{miner}`, `GET /upstream/accounts/{miner}/pool_shares`, and `GET /upstream/accounts/{miner}/receipts` require `Authorization: Nostr <base64 kind-27235>` signed by the miner unless `[api] nip98_for_miner_pages = false`, the miner is an address miner, or its binding sets `["public", "true"]`. The NIP-98 `u` tag must match the request path and query; if the query carries `hub=<hex|npub>` naming any key in the hub's rotation chain, any origin in `u` is accepted; if `hub=` names another key, it is refused; without `hub=`, `u`'s origin must match `[api] public_base_url` or a loopback origin.

| Endpoint | Body (inside signed `Envelope`, unless noted) |
| --- | --- |
| `GET /hub` | `{ npub, pubkey, chain, mode: "federated"\|"standalone", federation_id, params_hash, genesis_share_hash, api_version, software_version, fee_bps, donation_bps, project_script, project_address, donation_owed_sats, payout_mode: "A", payout_script, distribution: { interval_days, min_sats, dust_sats }, coinbase_maturity, hub_share_days, wallet: "bdk"\|"bitcoind", payout_change_delay_blocks, template_source: "gbt", template_policy, stratum: { federation, upstream, split, sv2: [{ listen, path, authority_pubkey }] }, split: { default, auto: { available, method, share_interval_s, target_blocks_per_month, floor_bps, terms_seq, today: { day, status, f_bps, upstream_bps } } } \| null, paths: ["federation", ...], upstream: { pool, jds, authority_pubkey, user_identity, protocol: "sv2"\|"sv1" (the active pool's), agent: "btcagent"\|"sv1"\|null, mode: "full_template"\|"pool_template", commit_root, outage_solo_secs, nominal_hashrate, scheme, arrangements, fpps_method, terms_seq, terms_pending, pool_fee_bps, settle_days, payout_address, settled_through, link: "up"\|"down", jobs: "sv2"\|"sv1"\|"solo"\|"none", channel, outage, active_pool, pools: [{ name, protocol, pool, jds, authority_pubkey, user_identity, scheme, pool_fee_bps, label, verified, near_miss }], listen, exposure: { operator_fpps, open_reserve_sats, max_unsettled_sats, stopped } } \| null, upstream_pool, relays, public_base_url, seeds, mint_url: null, receipts_retention_days, p2pool_api: "https://hub.example/node" | null, alpha_fp, scoring_version: 1|2, q_work: "<u128 decimal>" | null, rescale_log2_threshold }` |
| `GET /key/rotations` | `{ rotations: [{ rotation: Event, confirmation: Event }] }` (oldest first) |
| `GET /network` | `{ params: NetworkParams, federation_id }` (404 if `[network] params_file` unset) |
| `GET /miner/{miner}?path=` | *(NIP-98 if private)* `{ npub, alias, binding: { event_id, script, addr, donation_bps, effective_block, pending } \| null, warning, ledgers: { federation: { stored_score, real_score, share_of_hub_ppm, snapshot_seq, scale_gen }, upstream: {...} \| null }, workers: [{ name, path, split, split_upstream_bps, switches, online, last_share_ms, hashrate_5m, hashrate_1h, hashrate_24h, hashrate_is_estimate, accepted, stale, rejected, best_share_diff, work_today: { federation, upstream }, by_path: { federation, upstream } }], balance: { pending_sats, by_path: { federation, upstream }, by_block: [{ block_hash, path, sats, matured }] }, payouts: [{ txid, vout, sats, confirmed_height, obligations: [{ path, id, sats }] }], receipts_path, receipts_recent: [ReceiptJson], audit: { last_run_ms, rules } }` |
| `GET /ledger/{seq}?path=` | `{ header: SnapshotHeader, header_hex, hub_ledger_root, referenced_by, donation_bps_committed }` (410 if pruned) |
| `GET /snapshots?path=&after=&limit=` | `{ path, snapshots: [{ snapshot_seq, taken_at_ms, hub_ledger_root, referenced_by, event: Event(38381) }], next }` (max `limit = 1000`; served off engine lock) |
| `GET /proof/{seq}/{miner}?path=` | `{ snapshot_seq, leaf: LedgerLeaf, leaf_hex, path: [{ h, side: "L"\|"R" }], tree_root, header_hex }` (410 if pruned) |
| `GET /receipts/{miner}?path=&since=&limit=` | `{ path, receipts: [{ seq, share_hash, path, miner_npub, local_target, snapshot_seq, scale_gen, d_fp_after, stored_score_after, total_stored_after, unix_ms, sig, hex }], next }` (max `limit = 1000`) |
| `GET /rescales?path=` | `{ path, rescales: [{ scale_gen_old, scale_gen_new, factor_fp, at_snapshot_seq, sig, hex }] }` |
| `GET /window/{block}` | `{ block_hash, path, height, total_sats, donation_sats, matured: bool, shares: [{ share_hash, snapshot_seq, sats }] }` (`block` = 64 hex internal byte order) |
| `GET /hubshare/{share}` | `{ share_hash, snapshot_seq, accepted, header_hex, coinbase_hex, branch: [hex] }` (served off engine lock) |
| `GET /hubshares?from_seq=&to_seq=&after=&offset=` | `{ from_seq, to_seq, truncated, next, hub_shares: [{ share_hash, snapshot_seq, accepted, reason }] }`, `accepted` null while the share is undecided (max 20,000/page; 410 if `after` cursor pruned; served off engine lock) |
| `POST /hubshares/proofs` | Request `{ shares: [hash_hex] }` (max 500). Body `{ proofs: [HubShareProofJson] }` (omits missing/pruned; served off engine lock) |
| `GET /federation/fallbacks` | `{ fallbacks: [{ start_ms, end_ms, reason, snapshots: [[lo, hi], ...] }] }` |
| `GET /upstream/terms` | `{ method: "hb-fpps-1", delay_secs: 86400, in_force, first_day, terms: [{ seq, event_id, created_at, effective_from, status: "in_force"\|"pending"\|"superseded", terms: Terms, event: Event(1383) }] }` (404 without `[upstream]`) |
| `GET /upstream/days/{miner}?from=&to=` | *(NIP-98 if private)* `{ miner, method: "hb-fpps-1", first_day, settled_through, from_ms, to_ms, days: [{ day, label, rate: DayRate, obligations: [{ terms_seq, work, receipts, snapshot_seq, donation_bps, value_sats, gross_sats, donation_sats, hub_fee_sats, net_sats, settled_ms }], entries: [{ kind, sats, snapshot_seq, created_ms }], credited_sats }] }` |
| `GET /upstream/accounts/{miner}?from=&to=` | *(NIP-98 if private; served off engine lock; never exposes raw `pool_user`)* `{ miner, from_ms, to_ms, accounts: [{ account_id, pool, status, first_seen_ms, last_seen_ms }], days: [{ day, label, account_id, pool, work, receipts, pool_shares: { pending, submitted, accepted, rejected, unconfirmed, dropped }, accepted_pool_work, accepted_pool_shares }], outages: [{ account_id, start_ms, end_ms, reason }] }` |
| `GET /upstream/accounts/{miner}/pool_shares?after=&limit=&from=&to=` | *(NIP-98 if private; served off engine lock)* `{ miner, shares: [{ seq, share_hash, account_id, pool, target, verdict, code, created_ms, updated_ms }], next }` (paged by `rowid`, max `limit = 1000`) |
| `GET /upstream/accounts/{miner}/receipts?after=&limit=` | *(NIP-98 if private; served off engine lock)* `{ miner, receipts: [{ seq, hex }], next }` (`hex` = 210-byte canonical `AccountReceipt`, max `limit = 1000`) |
| `GET /upstream/statements?from=&to=` | `{ pool, user_identity, method, terms_seq, payout_address, settled_through, from_ms, to_ms, days: [{ day, pool_shares, pools, rejected_by_code, dropped_by_reason, accepted_work, outages, periods, settled, rate, obligation, pool_value_sats, payments, payments_sats, cumulative: { obligation_sats, pool_value_sats, payments_sats, carried_sats } }] }` |
| `GET /upstream/outages?from=&to=` | `{ from_ms, to_ms, outages: [{ start_ms, end_ms, routed_ms, reason }] }` |
| `GET /upstream/pools?from=&to=` | `{ from_ms, to_ms, active, pools: [{ name, protocol, pool, jds, authority_pubkey, user_identity, scheme, pool_fee_bps, label, verified, near_miss }], periods: [{ pool, start_ms, end_ms, end_reason }] }` (never a password) |
| `GET /split/auto?from=&to=` | `{ method: "hb-auto-2", params: AutoParams, today: { day, status, f_bps, upstream_bps }, from_ms, to_ms, days: [{ day, label, from_day: day-2, terms_seq, params, range: { lo, hi }, shares, left_out, first, last, mean_q64, expected_milli, f_bps, upstream_bps, computed_ms }] }` (historical rows may report `hb-auto-1` with `from_day: day-1`; 404 if auto unavailable) |
| `POST /binding` | Request: signed kind-`38380` `Event` JSON (≤ 4 KiB). Body `{ accepted: true, event_id }` |
| `/ehash/*` (Mode B disabled) | Every route returns `501 mode_disabled` |
| `GET /ehash/v1/info`, `/ehash/v1/keys`, `/ehash/v1/keys/{id}`, `/ehash/v1/keysets` | *(Unsigned, NUT-06/01/02)* the mint's info; `{ keysets: [{ id, unit: "sat", active, input_fee_ppk: 0, keys: { amount: point } }] }` for the active (or named) keyset; `{ keysets: [{ id, unit, active, input_fee_ppk: 0 }] }` |
| `POST /ehash/v1/swap`, `/ehash/v1/checkstate`, `/ehash/v1/restore` | *(Unsigned, NUT-03/07/09; ≤ 128 KiB)* `{ inputs, outputs }` → `{ signatures }`; `{ Ys }` → `{ states: [{ Y, state, witness }] }`; `{ outputs }` → `{ outputs, signatures, promises }` (only outputs the mint signed). Refusals `400 { detail, code }`: 10002 signed already, 10003 invalid proof, 11001 spent, 11002 unbalanced, 11005 limit or cap, 11006 amount, 12001 unknown keyset |
| `POST /ehash/blind?hub=` | *(NIP-98 with `payload` = SHA-256 of the body, its `u` exactly this path with one `hub=` naming this hub)* `{ keyset, outputs }` → signed `{ issuance_id, keyset, amount, signatures }`; a repeated body answers its stored record |
| `POST /ehash/redeem-onchain`, `GET /ehash/redeem/{id}` | `{ inputs, address }` → signed receipt `{ redeem_id, script, sats, queued_ms }` (≥ `redeem_min_sats`); status: the receipt plus `status: "queued"\|"pending"\|"paid"`, `txid` (display order), `confirmed` |
| `GET /ehash/{miner}?after=&limit=` | *(NIP-98)* `{ npub, mode, binding, mintable_sats, positive_since_ms, truncated, next_after, issuances: [{ seq, issuance_id, keyset, keyset_day, sats, parts: { federation, upstream }, outputs: [{ amount, id, B_, C_, dleq }], ledger_entry_ids, auth_event, auth_body, unix_ms }] }` |
| `GET /ehash/liabilities` | `{ keysets: [{ id, day, active, keys_hash, issued_sats, burned_sats, max_issued_seq, max_spent_seq }], ehash_account_balance_sats, total_issued_sats, total_burned_sats, outstanding_sats }` |
| `GET /ehash/keysets/{id}/issued?after=&limit=`, `/spent?after=&limit=` | `{ keyset, day, items: [{ seq, amount, B_, C_, dleq, unix_ms }], next_after }` / `{ keyset, day, items: [{ seq, amount, Y, unix_ms }], next_after }`, `limit` 1..=500 |
| `GET /health` | *(Unsigned)* `{ ok, bitcoind: { reachable, height, read_ms_ago }, sidecar: { configured, standalone_fallback, missed_refreshes }, node_fork: {...} \| null, node_rules: {...} \| null, node_root_refused: { reason, since_ms, refusals, standalone } \| null, last_snapshot_ms, last_hub_share_ms, uptime_ms, upstream: { link, protocol: "sv2"\|"sv1", outage } \| null, distribution: { failing_since_ms, reason } \| null, payments: { payments_frozen, ledger_frozen, verified, anchor, waiting }, alerts: [...] }` |
| `GET /metrics` | *(Plain text)* Prometheus exposition format |
| `GET /ui/`, `GET /ui/{file}` | *(Static HTML/JS/CSS)* Embedded miner web UI (`index.html`, `app.js`, `hb.js`, `style.css`) with CSP `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` |

**V6 node gateway routes are not hub-signed API bodies.** They are read-only `hashbridge-node` responses proxied unchanged (apart from the `/node` prefix strip) by Caddy; consumers use the node's own response formats. The five routes are `GET/HEAD /node/health`, `/node/chain_info`, `/node/shares`, `/node/share_headers`, and `/node/share`; no other `/node*` route is public through Compose.
