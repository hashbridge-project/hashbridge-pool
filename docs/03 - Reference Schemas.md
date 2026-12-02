# Reference schemas

The byte- and key-level contracts a developer would otherwise have to invent: configuration, storage, Nostr events and the hub API. Everything here is a first version; the Phase 0 code reading (TDR) may change the parts marked *provisional*, and every change lands here and in the fixtures in the same PR.

## Config schema

Four files. Each key is tagged **C** (consensus: every hub on the federation must agree, lives in `params.toml` or is committed in shares), **P** (hub policy: published in `GET /hub`, auditors read it) or **O** (operational: local only). A key that changes meaning gets a migration (definition of done, Phase plan).

**`params.toml` — federation consensus parameters.** Hashed (SHA-256 of the canonical file) into `federation_id`; committed in the genesis share; changed only through the version-bit process.

``` toml
schema = 1                           # C  this file's format
chain = "mainnet"                    # C  mainnet | testnet4 | signet | regtest
network_magic = "0x48425030"         # C  P2P magic for this federation
share_version = 1                    # C  share block format; v1 = P2Poolv2 + hub_ledger_root
share_interval_secs = 10             # C  retarget goal
window_shares = 25920                # C  PPLNS window, provisional
uncle_depth = 3                      # C  provisional
max_outputs = 256                    # C  coinbase outputs to hubs, provisional
dust_sats = 1000                     # C  below this an output is not created
project_address = "bc1q..."          # C  donation recipient; a consensus parameter
genesis_share_hash = "<hex>"         # C
seeds = ["seed1.example:9333", "seed2.example:9333", "seed3.example:9333"]   # O-ish, shipped with the file
activation_threshold_pct = 75        # C  version-bit activation
activation_window_shares = 2016      # C
```

**`hub.toml` — the share engine.**

``` toml
[network]
chain = "mainnet"                    # C  must equal params.toml
params_file = "/etc/hashbridge/params.toml"   # C

[bitcoind]
rpc_url = "http://127.0.0.1:8332"    # O
rpc_cookie = "/data/bitcoin/.cookie" # O  or rpc_user + rpc_password
zmq_hashblock = "tcp://127.0.0.1:28332"       # O  new-block push; required
template_source = "gbt"              # O  gbt | ipc (Core IPC / sv2-tp)
template_refresh_secs = 30           # O  job-set refresh; also a snapshot cadence

[identity]
hub_nsec_file = "/secrets/hub.nsec"  # O  hot key: receipts, snapshots, API, Nostr
payout_script = "bc1q..."            # C  per hub; committed in every share
payout_change_delay_blocks = 144     # P  new script takes effect after this many blocks
fee_bps = 100                        # P  hub fee, 0–200 suggested
donation_bps = 100                   # P  project donation default; 0 disables
relays = ["wss://relay.example"]     # P  where the hub publishes

[[stratum]]                           # one table per listener; two listeners = two paths
listen = "0.0.0.0:3333"              # O
path = "federation"                  # P  federation | upstream
version_rolling = true               # O
vardiff_target_secs = 15             # O  one local share per worker per this interval
vardiff_min = 1024                   # O
vardiff_max = 0                      # O  0 = no cap
alias_usernames = true               # P  accept alias.worker as well as npub.worker

[[stratum]]
listen = "0.0.0.0:3334"
path = "upstream"

[upstream]                            # only used by path = "upstream" listeners
jd_client_endpoint = "127.0.0.1:34265"       # O  SRI jd_client
pool = "stratum2+tcp://pool.example:3336/<pubkey>" # O
account = "<upstream account>"       # O

[ledger]
alpha_fp = "18446462598732840960"    # P  Q64.64 as a decimal string; published, auditors reuse it
window_local_shares = 0              # P  0 = derive as 3 x expected hub-share interval
rescale_log2_threshold = 32          # P  rescale when D_fp < 2^32
upstream_ledger = true               # P  keep a second score table for the upstream path

[storage]
db_path = "/data/hub/hub.sqlite"     # O  SQLite WAL database
synchronous = "full"                 # O  full (default, power-loss-safe) | normal
group_commit_ms = 2                  # O  Stratum share group-commit window (0..=50 ms)
retention_shares = "max(2 windows, 24h)"       # O
receipts_days_after_maturity = 30    # P  auditors depend on it; publish
hub_share_days = 90                  # P  0 keeps hub-shares; at least 30

[sidecar]
socket = "/run/hashbridge/sidecar.sock"      # O
fallback_after_missed_refreshes = 1  # P  then standalone coinbase + alert

[wallet]
descriptor_file = "/secrets/wallet.desc"     # O  BDK descriptor, separate from bitcoind's wallet
distribution_interval_days = 7       # P
distribution_min_sats = 50000        # P  pay a miner once pending balance crosses this
fee_target_blocks = 6                # O
cold_sweep_script = ""               # O  hub fee swept here when set

[api]
listen = "0.0.0.0:8080"              # O  put Caddy in front for TLS
public_base_url = "https://hub.example"      # P
nip98_for_miner_pages = true         # P
rate_limit_rps = 20                  # O

[mint]                                # mode B only
enabled = false                      # P
cdk_mintd_url = "http://127.0.0.1:3338"      # O
unit = "ehash"                       # P

[metrics]
prometheus_listen = "0.0.0.0:9090"   # O
```

**`sidecar.toml` — the federation node.**

``` toml
[network]
chain = "mainnet"                    # C
params_file = "/etc/hashbridge/params.toml"   # C

[p2p]
listen = "0.0.0.0:9333"              # O
max_peers = 1000                     # O  P2Poolv2's design target
pinned_peers = []                    # O  always-connect peers; at least one out-of-band
ban_score_threshold = 100            # O

[bitcoind]                            # the same node as the hub
rpc_url = "http://127.0.0.1:8332"
rpc_cookie = "/data/bitcoin/.cookie"
zmq_hashblock = "tcp://127.0.0.1:28332"

[hub]
socket = "/run/hashbridge/sidecar.sock"      # O
hub_npub = "npub1..."                # P  must match hub.toml's key
payout_script = "bc1q..."            # C  must match hub.toml

[validation]
proposal_validate_new_hub_blocks = 3 # P  full proposal-mode validation until a hub has this many accepted blocks
proposal_sample_rate = 0.05          # P  then sample this fraction

[storage]
data_dir = "/data/sidecar"           # O
prune_shares_after_window = true     # O
snapshot_retention = "referenced"    # O

[metrics]
prometheus_listen = "0.0.0.0:9091"
```

**`auditor.toml` — the miner-side verifier.**

``` toml
[miner]
npub = "npub1..."
nsec_file = "~/.hashbridge/miner.nsec"       # for NIP-98 requests and evidence signing
payout_script = "bc1q..."            # what the binding should say
donation_bps = 100                   # what the binding should say

[hub]
api_base = "https://hub.example"
hub_npub = "npub1..."

[sources]
sharechain = "http://127.0.0.1:9334" # a sidecar's read API, or a public explorer
bitcoin = "http://127.0.0.1:8332"    # bitcoind RPC, or an Esplora base URL
relays = ["wss://relay.example"]

[rules]
credit_tolerance_ppm = 10            # rule 2 rounding tolerance
max_snapshot_lag = 2                 # rule 1: receipts must appear within this many snapshots

[alerts]
webhook = ""
exit_nonzero_on_violation = true

[evidence]
publish = true
relays = ["wss://relay.example"]
```

**Rules that apply to every file.** Unknown keys are an error, not a warning. Every key has a default except secrets, `payout_script` and `project_address`. The hub refuses to start if `params.toml`’s hash differs from the sidecar’s, if `payout_script` differs between hub and sidecar, or if a **C** key in `hub.toml` disagrees with `params.toml`. `hb-hub config check` prints the resolved config with each key’s tag.

## Database schema

Engine: whatever Hydrapool uses (TDR 02-hub decides; the DDL below is portable SQL). Three principles: receipts, snapshots and ledger entries are append-only; scores are stored as 39-digit decimal strings or 16-byte blobs so u128 survives every driver; every table a miner can audit has a `path` column so federation and upstream ledgers never mix.

**Hub.**

``` sql
-- identity
CREATE TABLE miners (
  npub            BLOB(32) PRIMARY KEY,
  alias           TEXT UNIQUE,              -- optional short username
  first_seen_ms   INTEGER NOT NULL,
  last_seen_ms    INTEGER NOT NULL
);
CREATE TABLE bindings (                      -- one row per accepted binding event
  event_id        BLOB(32) PRIMARY KEY,
  npub            BLOB(32) NOT NULL REFERENCES miners,
  payout_script   BLOB NOT NULL,
  donation_bps    INTEGER,                  -- NULL = hub default
  alias           TEXT,
  created_ms      INTEGER NOT NULL,
  effective_block INTEGER NOT NULL,         -- change-delay rule
  raw_event       TEXT NOT NULL             -- the signed JSON, for evidence
);
CREATE INDEX bindings_npub_eff ON bindings (npub, effective_block DESC);

-- stratum
CREATE TABLE workers (
  id              INTEGER PRIMARY KEY,
  npub            BLOB(32) NOT NULL REFERENCES miners,
  name            TEXT NOT NULL,
  path            TEXT NOT NULL CHECK (path IN ('federation','upstream')),
  local_target    BLOB(32) NOT NULL,        -- current vardiff
  last_share_ms   INTEGER,
  UNIQUE (npub, name, path)
);
CREATE TABLE shares (
  id              INTEGER PRIMARY KEY,
  worker_id       INTEGER NOT NULL REFERENCES workers,
  path            TEXT NOT NULL,
  job_id          BLOB(8) NOT NULL,
  template_id     INTEGER NOT NULL,
  version         INTEGER NOT NULL,
  ntime           INTEGER NOT NULL,
  nonce           INTEGER NOT NULL,
  extranonce2     BLOB NOT NULL,
  share_hash      BLOB(32) NOT NULL UNIQUE, -- double-SHA256 of the header
  local_target    BLOB(32) NOT NULL,
  weight          INTEGER NOT NULL,         -- floor(2^16 * T_diff1 / target)
  snapshot_seq    INTEGER NOT NULL,         -- latest snapshot when accepted
  meets_federation INTEGER NOT NULL DEFAULT 0,
  meets_bitcoin   INTEGER NOT NULL DEFAULT 0,
  accepted_ms     INTEGER NOT NULL,
  UNIQUE (job_id, version, ntime, nonce, extranonce2)   -- the dedupe key
);
CREATE INDEX shares_worker_time ON shares (worker_id, accepted_ms);

-- ledger
CREATE TABLE scores (
  npub            BLOB(32) NOT NULL REFERENCES miners,
  path            TEXT NOT NULL,
  stored_score    TEXT NOT NULL,            -- u128 as decimal string
  PRIMARY KEY (npub, path)
);
CREATE TABLE ledger_state (                  -- one row per path
  path            TEXT PRIMARY KEY,
  d_fp            TEXT NOT NULL,            -- Q64.64 as decimal string
  scale_gen       INTEGER NOT NULL,
  total_stored    TEXT NOT NULL,
  next_snapshot_seq INTEGER NOT NULL
);
CREATE TABLE receipts (                      -- append-only
  share_hash      BLOB(32) PRIMARY KEY REFERENCES shares (share_hash),
  npub            BLOB(32) NOT NULL,
  path            TEXT NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  scale_gen       INTEGER NOT NULL,
  stored_score_after TEXT NOT NULL,
  total_stored_after TEXT NOT NULL,
  unix_ms         INTEGER NOT NULL,
  sig             BLOB(64) NOT NULL
);
CREATE INDEX receipts_npub_seq ON receipts (npub, snapshot_seq);
CREATE TABLE snapshots (
  snapshot_seq    INTEGER NOT NULL,
  path            TEXT NOT NULL,
  scale_gen       INTEGER NOT NULL,
  d_at_snapshot   TEXT NOT NULL,
  total_stored    TEXT NOT NULL,
  leaf_count      INTEGER NOT NULL,
  tree_root       BLOB(32) NOT NULL,
  hub_ledger_root BLOB(32) NOT NULL,
  donation_bps_committed INTEGER NOT NULL,  -- score-weighted average at the snapshot
  template_id     INTEGER NOT NULL,
  taken_at_ms     INTEGER NOT NULL,
  leaves          BLOB NOT NULL,            -- canonical serialized leaves, sorted by npub
  referenced_by   BLOB(32),                 -- hub-share hash once referenced; NULL = prunable
  PRIMARY KEY (snapshot_seq, path)
);
CREATE INDEX snapshots_prunable ON snapshots (referenced_by) WHERE referenced_by IS NULL;
CREATE TABLE rescales (
  path            TEXT NOT NULL,
  scale_gen_new   INTEGER NOT NULL,
  scale_gen_old   INTEGER NOT NULL,
  factor_fp       TEXT NOT NULL,
  at_snapshot_seq INTEGER NOT NULL,
  sig             BLOB(64) NOT NULL,
  PRIMARY KEY (path, scale_gen_new)
);

-- federation and payouts
CREATE TABLE hub_shares (
  share_hash      BLOB(32) PRIMARY KEY REFERENCES shares (share_hash),
  snapshot_seq    INTEGER NOT NULL,
  height          INTEGER NOT NULL,
  sent_ms         INTEGER NOT NULL,
  acked           INTEGER NOT NULL DEFAULT 0,
  accepted        INTEGER,
  reason          TEXT,
  block_hash      BLOB(32)                  -- set when it was also a block
);
CREATE TABLE window_payouts (                -- one row per block that paid this hub
  block_hash      BLOB(32) PRIMARY KEY,
  path            TEXT NOT NULL,            -- federation; upstream payments use the same table with the pool's reference
  height          INTEGER,
  total_sats      INTEGER NOT NULL,
  donation_sats   INTEGER NOT NULL,
  received_ms     INTEGER NOT NULL,
  matured_ms      INTEGER
);
CREATE TABLE payout_shares (                 -- V_s per hub-share for that block
  block_hash      BLOB(32) NOT NULL REFERENCES window_payouts,
  share_hash      BLOB(32) NOT NULL,
  snapshot_seq    INTEGER NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (block_hash, share_hash)
);
CREATE TABLE ledger_entries (                -- append-only, permanent on disk; HubState holds a bounded recent window in RAM
  id              INTEGER PRIMARY KEY,
  npub            BLOB(32) NOT NULL,
  path            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('credit','hub_fee','donation','payout','dust_carry')),
  sats            INTEGER NOT NULL,         -- negative for fee, donation, payout
  block_hash      BLOB(32),
  snapshot_seq    INTEGER,
  txid            BLOB(32),
  created_ms      INTEGER NOT NULL,
  period_day      INTEGER
);
CREATE INDEX entries_npub ON ledger_entries (npub, created_ms);
CREATE TABLE account_balances (              -- schema v12: durable running SUM(sats) per account and path for O(miners) startup load
  npub            BLOB(32) NOT NULL,
  path            TEXT NOT NULL,
  balance_sats    INTEGER NOT NULL,
  PRIMARY KEY (npub, path)
);
CREATE TABLE pool_share_day_counts (         -- schema v12: finalized UTC day rollups preserved before pruning pool_shares
  day             INTEGER NOT NULL,
  verdict         TEXT NOT NULL,
  code            TEXT NOT NULL DEFAULT '',
  target          INTEGER NOT NULL,
  pool            TEXT NOT NULL DEFAULT '',
  count           INTEGER NOT NULL,
  PRIMARY KEY (day, verdict, code, target, pool)
);
CREATE TABLE distributions (
  txid            BLOB(32) PRIMARY KEY,
  created_ms      INTEGER NOT NULL,
  broadcast_ms    INTEGER,
  confirmed_height INTEGER,
  fee_sats        INTEGER NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('built','broadcast','confirmed','replaced'))
);
CREATE TABLE distribution_outputs (
  txid            BLOB(32) NOT NULL REFERENCES distributions,
  vout            INTEGER NOT NULL,
  npub            BLOB(32) NOT NULL,
  sats            INTEGER NOT NULL,
  PRIMARY KEY (txid, vout)
);

-- mode B only
CREATE TABLE ehash_keysets (
  keyset_id       TEXT PRIMARY KEY,
  path            TEXT NOT NULL,
  opened_snapshot INTEGER NOT NULL,
  closed_share    BLOB(32),                 -- hub-share that closed it
  units_issued    INTEGER NOT NULL DEFAULT 0,
  paid_block      BLOB(32),
  sats_per_unit_fp TEXT                     -- set at redemption
);
CREATE TABLE ehash_issued (
  share_hash      BLOB(32) PRIMARY KEY,
  npub            BLOB(32) NOT NULL,
  keyset_id       TEXT NOT NULL REFERENCES ehash_keysets,
  blinded_message BLOB NOT NULL,
  blinded_sig     BLOB,
  issued_ms       INTEGER NOT NULL
);
```

**Sidecar** (beside P2Poolv2’s own share-block store, which it owns):

``` sql
CREATE TABLE referenced_snapshots (snapshot_seq INTEGER, path TEXT, share_hash BLOB(32), PRIMARY KEY (snapshot_seq, path));
CREATE TABLE window_payout_log (block_hash BLOB(32) PRIMARY KEY, computed_ms INTEGER, coinbase_hex TEXT, total_sats INTEGER, donation_sats INTEGER, outputs_json TEXT);
CREATE TABLE peer_scores (peer_id TEXT PRIMARY KEY, ban_score INTEGER, last_seen_ms INTEGER);
```

**Auditor** (local cache plus verdicts):

``` sql
CREATE TABLE receipts_cache  (share_hash BLOB(32) PRIMARY KEY, raw BLOB, snapshot_seq INTEGER, scale_gen INTEGER, stored_score_after TEXT, verified INTEGER);
CREATE TABLE snapshots_cache (snapshot_seq INTEGER PRIMARY KEY, header BLOB, leaf BLOB, path_json TEXT, committed_root BLOB(32), source TEXT);
CREATE TABLE verdicts (snapshot_seq INTEGER, rule INTEGER, passed INTEGER, detail TEXT, checked_ms INTEGER, PRIMARY KEY (snapshot_seq, rule));
CREATE TABLE evidence (event_id BLOB(32) PRIMARY KEY, rule INTEGER, snapshot_seq INTEGER, published_ms INTEGER, raw_event TEXT);
```

**Retention jobs.** Hourly: delete `shares` older than `retention_shares` that are not referenced by `hub_shares`; delete `snapshots` with `referenced_by IS NULL` whose `template_id` is stale (keeping each UTC day's closing snapshot on the upstream path while within retention). Daily: delete `receipts` older than `receipts_days_after_maturity` past the maturity of the last block that paid their epoch (and upstream receipts of settled days past that window); delete non-block `hub_shares` and proofs older than `hub_share_days`; and once past `cutoff_days = max(hub_share_days, receipts_days_after_maturity + 35)` (and past any unsettled FPPS days), prune in bounded batches (50 rows / 5 snapshots): finalized `pool_shares` (rolling their day totals into `pool_share_day_counts` in the same transaction so `/upstream/statements` stays intact), closed `upstream_outages` and `upstream_pool_periods`, and expired non-block referenced / upstream day-closing `snapshots` that are neither live/newest nor referenced by remaining `hub_shares`/`federation_fallbacks`/`standalone_blocks` or unmatured/recent payouts. Never delete `ledger_entries` (kept permanent on disk while `HubState` holds a bounded recent window in RAM and loads `account_balances` in `O(miners)`), `account_balances`, `pool_share_day_counts`, `distributions`, `window_payouts`, `rescales`, block `hub_shares`, or block snapshots. Sizing: at 2,000 workers and one share per 15 s per worker, `shares` grows ~133 rows/s, about 2.3 GB/day at ~200 bytes per row before indexes, which is why the retention window is short and `receipts` carry the audit, not `shares`.

## Nostr event schemas

Six event kinds. Kind numbers are *provisional* (chosen inside NIP-01’s ranges: 1xxx regular, 3xxxx addressable) until the NIP draft in Phase 3.6 is registered. All binary fields are lowercase hex. `content` carries the canonical serialized struct (Section 6 of the spec) where one exists, so a verifier hashes the bytes, not the JSON.

| Kind  | Name             | Signed by                           | Replaceability | `d` tag                 |
|-------|------------------|-------------------------------------|----------------|-------------------------|
| 38380 | Payout binding   | Miner                               | Addressable    | hub npub, or `any`      |
| 38381 | Snapshot header  | Hub                                 | Addressable    | `<path>:<snapshot_seq>` |
| 38382 | Hub announcement | Hub                                 | Addressable    | `hub`                   |
| 1380  | Rescale          | Hub                                 | Regular        | —                       |
| 1381  | Evidence         | Miner (auditor)                     | Regular        | —                       |
| 1382  | Key rotation     | Hub (old key), confirmed by new key | Regular        | —                       |

**38380 — Payout binding.** The hub applies the most recent event whose `created_at` is at least `payout_change_delay_blocks` old in block terms; a newer one is queued. A binding with `d = any` applies to every hub unless a hub-specific one exists.

``` json
{
  "kind": 38380,
  "pubkey": "<miner x-only pubkey hex>",
  "created_at": 1761600000,
  "tags": [
    ["d", "<hub npub hex>"],
    ["p", "<hub npub hex>"],
    ["script", "<scriptPubKey hex>"],
    ["addr", "bc1q..."],
    ["donation_bps", "100"],
    ["alias", "example-farm"],
    ["chain", "mainnet"]
  ],
  "content": "",
  "sig": "<hex>"
}
```

Rules: `script` and `addr` must agree; `alias` is 3–24 characters `[a-z0-9-]`, unique per hub, first-come; `donation_bps` optional, 0–10000; a hub ignores events older than any it has already applied for that npub.

**38381 — Snapshot header.** Published for every snapshot a hub-share references (and optionally for all), so proofs survive the hub going offline. `content` is the canonical `SnapshotHeader` bytes; the tags duplicate its fields for relay-side filtering.

``` json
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
    ["share", "<hub-share hash hex, when referenced>"],
    ["chain", "mainnet"]
  ],
  "content": "<SnapshotHeader hex>"
}
```

**38382 — Hub announcement.** The same fields as `GET /hub`, so a miner can discover and compare hubs through relays alone.

``` json
{
  "kind": 38382,
  "tags": [
    ["d", "hub"],
    ["api", "https://hub.example"],
    ["stratum", "federation", "stratum+tcp://hub.example:3333"],
    ["stratum", "upstream", "stratum+tcp://hub.example:3334"],
    ["fee_bps", "100"],
    ["donation_bps", "100"],
    ["project_address", "bc1q..."],
    ["payout_mode", "A"],
    ["federation_id", "<params hash hex>"],
    ["chain", "mainnet"],
    ["version", "0.3.0"],
    ["relay", "wss://relay.example"]
  ],
  "content": ""
}
```

**1380 — Rescale.** `content` is the canonical signed `Rescale` struct; tags: `path`, `scale_gen_old`, `scale_gen_new`, `factor_fp` (decimal), `at_seq`.

**1381 — Evidence.** Published by an auditor when a rule fails. Everything needed to re-run the check is inside; nothing requires the hub’s cooperation to verify.

``` json
{
  "kind": 1381,
  "pubkey": "<miner pubkey hex>",
  "tags": [
    ["p", "<hub pubkey hex>"],
    ["rule", "5"],
    ["path", "federation"],
    ["seq", "184233"],
    ["share", "<hub-share hash hex>"],
    ["block", "<block hash hex>"],
    ["chain", "mainnet"]
  ],
  "content": "{\"receipts\":[\"<hex>\"],\"header\":\"<hex>\",\"leaf\":\"<hex>\",\"path\":[{\"h\":\"<hex>\",\"side\":\"L\"}],\"binding_event\":\"<json>\",\"expected_sats\":12345,\"received_sats\":0,\"txids\":[],\"note\":\"no payout within policy window\"}"
}
```

**1382 — Key rotation.** Signed by the old hub key with tags `new_pubkey`, `effective_seq`; the new key publishes the same event id in a `["e", ...]`-tagged confirmation. Auditors accept receipts from the new key only after both exist.

**Relay policy.** A hub publishes to at least two relays it lists in `GET /hub` and 38382; auditors read from those plus their own. Hubs should run one relay themselves (any NIP-01 relay) so evidence against them cannot be censored by a relay they choose.

## API schemas

JSON over HTTPS. Every successful response is wrapped in a signed envelope so an auditor can keep it as evidence; the signature is over the canonical JSON (RFC 8785) of `body`. Errors are not signed.

``` json
{ "hub_npub": "<hex>", "api_version": 1, "signed_at_ms": 1761600000000, "body": { }, "sig": "<BIP-340 hex over TaggedHash('hubledger/api', canonical_json(body) || signed_at_ms_le64)>" }
```

``` json
{ "error": { "code": "not_found", "message": "no snapshot 184233 on path federation" } }
```

Codes: `bad_request`, `unauthorized`, `not_found`, `gone` (pruned), `rate_limited`, `mode_disabled` (e.g. ehash on a mode A hub), `internal`. Pagination uses `?limit=` (max 1000) and an opaque `next` cursor in the body.

**Authentication.** Public: `/hub`, `/ledger/*`, `/proof/*`, `/rescales`, `/receipts/*` (receipts are public by design; they contain no amounts, only scores). NIP-98: `/miner/*` and `/ehash/*` require an `Authorization: Nostr <base64 event>` header per NIP-98 signed by the npub in the path, unless the miner has opted in to a public page via a `["public", "true"]` tag in its binding.

| Endpoint                                   | Body                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
|--------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `GET /hub`                                 | `{ npub, chain, federation_id, params_hash, api_version, software_version, fee_bps, donation_bps, project_address, payout_mode: "A"|"B", distribution: { interval_days, min_sats, dust_sats }, payout_change_delay_blocks, template_source, template_policy: { node: "core"|"knots", options: {} }, stratum: { federation: "host:port", upstream: "host:port"|null }, upstream_pool: string|null, relays: [], seeds: [], mint_url: string|null, receipts_retention_days, alpha_fp }`                                                                                                                |
| `GET /miner/{npub}`                        | `{ npub, alias, binding: { event_id, script, addr, donation_bps, effective_block, pending: {…}|null }, ledgers: { federation: { stored_score, real_score, share_of_hub, snapshot_seq, scale_gen }, upstream: {…}|null }, workers: [ { name, path, online, last_share_ms, hashrate_5m, hashrate_1h, hashrate_24h, accepted, stale, rejected, best_share_diff } ], balance: { pending_sats, by_block: [ { block_hash, path, sats, matured } ] }, payouts: [ { txid, vout, sats, confirmed_height } ], receipts_recent: [ Receipt ], audit: { last_run_ms, rules: { "1": "pass"|"fail"|"n/a", … } } }` |
| `GET /ledger/{seq}?path=`                  | `{ header: SnapshotHeader, header_hex, hub_ledger_root, referenced_by: share_hash|null, donation_bps_committed }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `GET /proof/{seq}/{npub}?path=`            | `{ snapshot_seq, leaf: { npub, payout_script, stored_score }, leaf_hex, path: [ { h, side: "L"|"R" } ], tree_root, header_hex }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `GET /receipts/{npub}?path=&since=&limit=` | `{ receipts: [ { share_hash, path, snapshot_seq, scale_gen, stored_score_after, total_stored_after, unix_ms, sig, hex } ], next }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `GET /rescales?path=`                      | `{ rescales: [ { scale_gen_old, scale_gen_new, factor_fp, at_snapshot_seq, sig, hex } ] }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `GET /window/{block_hash}`                 | `{ block_hash, height, total_sats, donation_sats, shares: [ { share_hash, snapshot_seq, sats } ] }` — what the hub was paid, per hub-share                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `GET /health`                              | `{ ok, bitcoind: { synced, height, pruned }, sidecar: { connected, peers, tip }, last_snapshot_ms, last_hub_share_ms, path_status: {…} }` (unsigned; for monitoring)                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `POST /ehash/blind`                        | Request `{ keyset_id, blinded_messages: [ hex ] }` (max 1000). Body `{ accepted, keyset_id, open_until_share: null|share_hash }`. Mode B only                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `GET /ehash/{npub}?keyset=`                | `{ keyset_id, status: "open"|"closed"|"paid", sats_per_unit_fp, signatures: [ { share_hash, blinded_sig } ], liabilities_units }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `POST /binding`                            | Optional convenience: the hub accepts a signed 38380 event directly and relays it; same validation as from relays                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

**Canonical structs on the wire.** Wherever a `_hex` field appears it is the canonical serialization from Section 6 of the spec, and the JSON fields beside it are a convenience; verifiers hash the hex. u128 values are decimal strings. Hashes and keys are lowercase hex; scripts are hex `scriptPubKey`.

**Versioning.** `api_version` is a major number; a hub serves one version. Clients send `Accept: application/vnd.hashbridge.v1+json`; a mismatch returns `bad_request` with the versions the hub speaks. The OpenAPI document generated in Phase 1.4 is the normative source once it exists; this table is its seed.
