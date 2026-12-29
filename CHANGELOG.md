# Changelog

Versions follow [RELEASING.md](RELEASING.md). Nothing has been released yet: there are
no published binaries or images, and no version here has been reviewed for real funds.

## Unreleased

### Added

- **A restored database cannot pay twice (B9, amendment 62):** every distribution spends one small coin of the
  wallet's, the payment anchor, and makes it again, so of two payments from two copies of the database only
  one can confirm. The hub reads its wallet's spends before it pays, and freezes payments, snapshots and
  jobs over one it has no record of; the new `hb-hub reconcile` accounts for it. A new hub needs 11,000 sats in its
  wallet, and 6 blocks, before its first distribution. `[wallet] witness_file` keeps a copy of the payment
  journal elsewhere. No work is given out until the wallet has been read, nor while the ledger is frozen, on any
  path. A second chain of anchors in the wallet is refused by `reconcile` until it is accounted for. **A database that has paid already freezes once at the upgrade**, until `reconcile
  --adopt` (`docs/operator.md`).
- **Rule 5 catches an obligation paid twice (amendment 62),** and the audit's notes say when a miner was paid
  more than is due. `GET /miner/:miner` lists what each payout settled.
- **Limits on what the hub may owe for upstream work (B11, amendment 62):** `[upstream] max_unsettled_sats` and its
  companions stop that work before the hub owes more than its wallet can pay, while its pools pay short or
  refuse its shares, and refuse miners who withhold blocks; `hub-up.sh --max-unsettled-sats`, `hb-hub
  upstream-reset`, and wallet metrics for Bitcoin Core's wallet too.
- **A node that cannot follow the share chain is left at once (B6, amendment 61):** when the node says
  `unresolvable_heavier_fork`, in its `/health` or over the hub link, the hub serves standalone jobs,
  declares them in `/federation/fallbacks`, and keeps an alert first in `/health` until the node is well.
  `docs/operator.md` has the runbook, which syncs a second node beside the first (`HB_NODEDATA`).
- **A node built with other rules is not mined on (amendment 61):** the hub checks the ruleset the node's
  `/health` names against its parameter file (`node_rules` in the hub's `/health`,
  `hb_node_other_rules`; `docs/operator.md`). The auditor refuses a `network_file` for another chain, and
  asks for one when the hub's federation keeps another ruleset than the build's.
- **Window metrics (B1):** `hb_window_folded_*` and `hb_window_dropped_*`, the scripts and weight a
  window's payout folded into hubs' outputs or could not pay at all.

- **A node can refuse a payout list and keep the link (amendment 64):** the hub says why in `/health`
  (`node_root_refused`, `hb_node_root_refused`), freezes no snapshots for it, and mines standalone after three
  refusals in a row. A node whose `Welcome` names another ruleset is refused before it is sent anything.

### Changed

- **A hub-share is not lost with the node link (amendment 64, schema 19):** one the node did not answer for is
  sent again on the next link, and after a restart, for 10 minutes; a block is on disk before its miner is
  answered and goes to the node at once. One the node cannot decide yet is undecided (`accepted` null in
  `/hubshare`), not rejected, until the share chain shows it. A block-level share for an SV1 pool, the
  hub's own or a miner's account there, is no longer dropped by a full queue. A node that leaves a hub-share
  unanswered for 90 s is linked again.
- **Found blocks are on disk before they are sent (Invariant 3, ADR-0010, amendment 62):** a restart submits the
  ones a stopped hub left, none is dropped when many wait, and the sidecar and pool wait at most 500 ms from
  `submitblock`. `[storage] min_free_mib` (256) stops new jobs on a nearly full disk.
- **The hub's own pool account is off on mainnet (B11, amendment 62)** unless `[upstream] allow_operator_fpps = true`
  and `max_unsettled_sats` are set.
- **A cold sweep's fee comes out of what is swept (amendment 62),** not out of `cold_keep_sats`.
- **One distribution at a time (amendment 62):** more payouts than `max_outputs_per_tx` go out a transaction a
  block. A `bumpfee` or double-spend from outside the hub freezes payments instead of being settled by itself.
- **Schema 16:** an older database is upgraded in place, and older builds refuse it. A newer one is refused
  before anything is written to it.
- **Rulesets, and 16 payees a share (W6, ADR-0007, amendment 61):** `networks/<chain>.toml` names a
  `ruleset_version` and `max_uncles`, which `federation_id` commits. Live public Testnet4 runs
  ruleset 2 in `networks/testnet4.toml`, which `hub-up.sh --chain testnet4` and `join.sh` take by
  default; the retired ruleset-1 chain is preserved in `networks/legacy/testnet4-v1.toml` for
  historical verification and audits. A hub installed by `hub-up.sh` keeps its own copy of its
  network parameter file.
- **The hub's and auditor's share index is bounded:** shares and scripts no window needs any more are let
  go, where a long-running process kept every script it had seen.
- **Attribution on interned scripts (W6):** a full window of 120,960 shares with 7.74 million payee
  entries is attributed in under a second on four cores.
- **Bitcoin Core 31.2 (E6, amendment 60):** the `bitcoind` image, `docker-compose.yml`, the lab, CI
  and the real-node scripts use Bitcoin Core 31.2 in place of 28.1. An existing install moves to it the
  next time `scripts/hub-up.sh` runs: back up the hub's wallet first (`docs/operator.md`).

### Changed & Fixed (Round 7–8 `v0.2.0-rc5` hardening)

- **Off-lock `ChainBackend` (B13) & persistent block retry (B7, ADR-0010):** Moved all runtime
  `ChainBackend` RPCs off `Arc<Mutex<Engine>>` (`core_wallet.rs`, `stratum::run_driver`,
  `stratum::run_upstream_driver`, `stratum::run_block_submitter`, `sv2_upstream.rs`), bounded
  `pending_blocks` (32 entries, per-`prev_hash` dedup, max 4 concurrent submit tasks), re-checked
  live node/SV2 work after off-lock `template()` returns (Q3), flushed pre-declare SV2 outbox
  before new-tip declarations (Q1), deferred block-level account SV2 dispatches until Attempt 1
  finishes, and stopped exempting unconfirmed async blocks from stale-share rejection (Q7). Note:
  off-lock block retries are in-memory only and defer `HubShareFound`/`PushSolution`/pool share
  after local share accounting (Invariant 3 trade-off documented in ADR-0010 pending owner decision).
- **Replacement-safe Core & BDK wallet recovery (B10 / Q2):** Before re-crediting a conflicted
  distribution, both Core and BDK wallets inspect confirmed conflicting transactions: paying
  replacements (such as operator `bitcoin-cli bumpfee`) are recorded via `record_bump` without
  double-payment, and non-paying conflicts wait `PAYMENT_FINALITY` (6 confirmations) before
  atomic re-credit. Added `scripts/regtest-faults.sh` (5 real Bitcoin Core 28.1 fault scenarios).

## 0.2.0-rc5 - 2026-12-08

### Fixed

- **Auditor state and webhook against a hostile `alpha_fp` (review of rc4):** a hub serving an
  `alpha_fp` of 2^64 or more in `/hub` had it pinned, after which `[rules] state_file` could no
  longer be written (nothing the auditor saw from then on was kept, and with a new state file
  every run was a first run, holding the hub to nothing it had published) and a failing report
  panicked before it reached `[alerts] webhook`. A served `alpha_fp` outside `(0, 2^64)` now
  fails Rule 7 and is not kept, the state file writes it as a decimal string, and the webhook
  body is written without a JSON tree. The bare number rc4 wrote still reads; rc4 itself does not
  read the string, so going back to it means taking `alpha_fp` out of the file.
- **`/health` alerts for faults that persist:** an alert the hub raises every cycle
  (`alert_once`) now expires a day after it was last raised rather than first raised, and a store
  failure's alert stays for as long as the hub is stopped. rc4's 24 h expiry removed both while
  their cause was still there.
- **Auditor exit code `3` and Rule 7 decoy-fallback bound:** `auditor run` and `evidence` now
  exit `3` when nothing failed but a rule is `not_judged` (keeping `2` strictly for rule
  failures and `hub_fault`), `auditor watch` treats `n/a` as `ok`, and Rule 7 fails on excessive
  decoy-fallback exclusion (`total_intervals >= 4` with `0` judged spans or excluded credited
  work `> 10x` judged work) as well as excessive rescale factors across fallback stretches.
- **Rule 1 future receipt clock bound & config validation:** Bounded federation receipt future
  clock skew to 5 minutes (`MAX_FRESHNESS_FUTURE_SLACK_MS`) for snapshot freshness, capped
  `bitcoind.template_refresh_secs` at `1..=300` s and `ledger.rescale_log2_threshold` at `<= 32`
  in `hub-api`, and rejected malformed/`> 32` `rescale_log2_threshold` in `auditor`.
- **Node API auth upgrade notice & docs:** Added existing-install Basic auth upgrade instructions
  in `scripts/hub-up.sh`, documented `p2pool_user`/`p2pool_password` in `examples/auditor.toml`,
  updated `scripts/test-hub-up.sh`, moved `docs/operator.md` wallet backup target to
  `/backup/hub-wallet-<date>.bak`, fixed `RELEASING.md` tag checkout commands, and restored the
  `genesis_time` catch-up note in `networks/README.md`.

## 0.2.0-rc4 - 2026-12-07

### Changed

- **Auditor Rule 7 (`Status::NotJudged`, rescale & decay pinning):** Replaced the `rc3`
  stretch-count failure (which could falsely fail honest hubs on real node outages) with
  `Status::NotJudged` (`not_judged`) whenever declared fallbacks exclude credited work (counted
  by credited work, not stretch count; neither `ok` nor a false failure). Pinned `alpha_fp` and
  `rescale_log2_threshold` on first sight from `/hub`, enforced `rescale_log2_threshold <= 32`
  and `factor_fp < 2^32` across rescale crossings, and updated `auditor watch` to print
  `not judged` instead of `ok` when Rule 7 did not pass.
- **Auditor Rule 1 (time-anchored freshness):** Anchored snapshot freshness in time
  (`MAX_FRESHNESS_TIME_LAG_MS = 10 min`) in addition to sequence lag so a hub that stops
  freezing snapshots altogether fails Rule 1.
- **Operator & Compose hardening:** Passed `HB_ALLOW_MAINNET` through `docker-compose.yml` and
  `.env` (when `--chain mainnet`), set `HB_RELAY_BIND=0.0.0.0` in `.env` for `--own-relay`
  without `--tls`, generated authenticated Node REST API credentials (`hb` + `salt$hmac`) in
  `scripts/hub-up.sh`, fixed `scripts/join.sh` auditor instructions, stamped and expired `/health`
  alerts after 24 h, added `docker cp` off-volume wallet backup steps in `docs/operator.md`,
  and expanded `RELEASING.md` upgrade instructions (`blockmaxweight=3900000` + node checkout).

## 0.2.0-rc3 - 2026-12-07

### Security & Fixed

- **Auditor Rules 1 & 7:** Added `d_at_snapshot` cross-checking against receipts, cross-rescale
  work lifting, and hub-share snapshot freshness checks (`crates/auditor`).
- **Coinbase weight headroom:** Added `blockmaxweight=3900000` to generated `config/bitcoin.conf`.
- **Distribution TOCTOU guard:** Re-verified `storage_error`, Mode B eHash holds, total live
  balance, and per-path balances under the engine lock in `record_distribution` before SQLite
  commit or broadcast.
- **Operational hardening:** Blocked public `/metrics` (`403`) via `docker/Caddyfile`, published
  public `--own-relay` URLs, fixed `/health` `sidecar.configured`, enforced strict
  `HB_ALLOW_MAINNET=1` in scripts and `hb-hub run`, capped worker names at 64 bytes, documented
  Bitcoin Core `hub` wallet backup, and added `SECURITY.md`.

## 0.2.0-rc2 - 2026-12-06

### Added

- **Public Testnet4 seeds (`networks/testnet4.toml`).** Added live public Testnet4 federation
  seeds (`hub1.testnet4.hashbridge.io:6884`, `hub2.testnet4.hashbridge.io:6884`) and DNS seed
  (`seed.testnet4.hashbridge.io:6884`) for zero-flag `scripts/join.sh --chain testnet4`.
- **Public `GET /stats` endpoint and branded Hub UI (`web/`).** Added cached in-memory hub
  hashrate/miner/worker/block stats and single-flight short-timeout sharechain federation stats
  (CORS `*`), rendered on `/ui/#/federation` with the `hashbridge.io` dark/light design system.
- **Operator hardware & VPS sizing table (`docs/operator.md`).** Added quick-reference CPU,
  RAM, SSD/NVMe, transfer, and `--prune` guidance for Testnet4 and Mainnet tiers.

### Fixed

- **Hub <-> Node IPC bidirectional TCP write deadlock (`crates/hub-api/src/node_link.rs`).**
  Moved outbound `SetRoot` and `Submit` writes onto a dedicated writer task with a bounded
  `256`-frame queue and `10s` per-frame write timeout so TCP write backpressure can never stall
  incoming `Work` reads or the silence watchdog.

## 0.2.0-rc1 - 2026-12-04

### Added

- **Share-header finder's-cut prohibition and tightened Rule 7** (amendment 55). `fed-sidecar::p2pool::attribute`
  verifies that the full block coinbase pays no unaccounted share-header `donation*`/`fee*` scripts (`0` bps),
  `auditor` Rule 6 fails proof-only `own` malformed blocks while isolating third-party sharechain blocks as
  `unexplained`, and Rule 7 tightens its multi-hub window reconciliation to pairwise `lo` with a `U512`
  `2% + 5.5σ` compound-Poisson weight-space bound and bracketed off-chain weights.
- **Experimental Cashu / eHash Mode B** (amendment 54). Opt-in `[ehash]` behind `HB_EXPERIMENTAL_EHASH=1`
  (`scripts/hub-up.sh --mint` with digest-pinned `cashubtc/mintd:0.18.4`, mainnet gated off unless
  `HB_ALLOW_MAINNET_EHASH=1`), NUT-00..03/06/07/09/12 + DLEQ proofs in `hubledger::cashu`, `hb-miner` eHash
  wallet commands (`ehash-mint`, `ehash-balance`, `ehash-redeem`, `ehash-send`, `ehash-receive`, `ehash-restore`),
  `hold_days` Mode A fallback, `ehash_wire` fuzz target, and Auditor Rule 12(a)–(d). Database schema 15.
- **Arrangement 2 per-miner upstream accounts** (amendment 53). `[upstream] allow_miner_accounts` lets miners
  route `upstream=<pool_user>` over isolated per-account upstream links with zero hub custody and two-sided
  Auditor Rule 11 verification. Database schema 14.
- **Native downstream Stratum V2 Noise ingress** (amendment 52). `[[stratum]] protocol = "sv2"` (`hb-hub sv2-key`)
  accepts Standard and Extended SV2 mining channels over Noise NX (`sv2_ingress` fuzz target).
- **Pre-warmed make-before-break forward failover** (amendment 51). Upstream switches `primary -> backup`
  activate a committed job on the backup before cutting over, eliminating gap outages on forward failover.
- **Upstream Stratum V1 client (`crates/sv1-link`) and `scripts/join.sh`** (amendments 49–50). Supports
  `btcpool`/`btcagent` `0x7F` multiplexing and standard SV1 (`extranonce2 >= 8`), plus one-command Testnet4/Signet
  federation onboarding (`scripts/join.sh`) and whitepaper (`docs/whitepaper.md`, `docs/whitepaper.pdf`, CC BY 4.0).

- **Fee bumps, many miners, and wallet custody** (amendment 47). Every payment signals BIP-125, and
  one no block has after `[wallet] rbf_after_blocks` is replaced by one paying the same outputs at a
  higher fee (`rbf_step_bps`, `max_feerate_sat_vb`), from the hub's coins, recorded before it is
  sent; whichever a block has is the payment. More payouts than `max_outputs_per_tx` go in several
  transactions. `descriptor_file` may be encrypted (`hb-hub encrypt-wallet`, `descriptor_key_file`,
  `descriptor_passphrase_env`), and with `psbt_dir` the BDK wallet is watch-only and an external signer
  signs (`hb-hub sign-psbt`), each answer checked against what the hub recorded. Metric
  `hb_rbf_bumps_total`. Database schema 13.

- **Backup upstream pools** (TDR 06b). `[[upstream.backup]]`, `[upstream] name`, `failover_secs` and
  `failback_secs`: the hub moves to the next pool when one stops taking jobs, and back to its primary
  once probes pass. `GET /upstream/pools`, per-pool statements, `hb_upstream_active_pool`,
  `hb_upstream_failovers_total`, `hb_upstream_failbacks_total`, alert `UpstreamOnBackup`. Database
  schema 11.
- **A vetted pool list.** `pools/<chain>.toml` (all empty for now), compiled in: pools are labelled
  vetted or custom in the log, `hb-hub config-check`, the API, the dashboard and the auditor's report.
  `scripts/hub-up.sh` offers them (`--pool NAME=ACCOUNT`, `--split-default`), and
  `scripts/test-hub-up.sh` tests the installer.
- For the auditor: `[rules] max_outage_secs_per_day` (21,600 s), the most of a day's listed upstream
  outage rule 10 leaves out.

- `[api] trusted_proxies`: proxies whose `X-Forwarded-For` names the client the rate limit counts;
  `scripts/hub-up.sh --tls` sets it to its Caddy. `GET /hubshares` returns `next` and takes `after`,
  which pages without walking an offset.
- For the auditor: `[rules] max_unpaid_sats` (10,000,000 sats), `max_interval_days` and
  `max_settle_days` (7 and 7), and `[sources.esplora] anchor_height`/`anchor_hash` (see Fixed);
  `auditor forget` clears what the state file holds of the hub, and `forget --scan` its chain scan,
  keeping the other.
- **Launch parameters.** `networks/<chain>.toml`, `[network] params_file`, `GET /network`, a federation
  id, and `scripts/new-network.sh` to start a chain at a time of its own. A hub refuses a node on
  another share chain, and an auditor a hub on another federation.
- **A BDK wallet.** `[wallet] descriptor_file` and `hb-hub new-wallet`: the hub's funds in a wallet of
  its own, paid out one transaction at a time, recorded before it is sent, with a sweep of what is not
  owed to a cold address.
- **Cheaper audits.** `POST /hubshares/proofs`, and `[rules] state_file` so that a run reads only new
  blocks and proofs.
- **Nostr relays.** A hub publishes its announcement, snapshot headers, rescales, terms and
  key rotations to `[identity] relays`, and takes payout bindings from them. The auditor compares
  headers against `[sources] relays` (rule 3) and publishes evidence there. `hb-miner init`
  publishes bindings to the hub's relays and `--relay`.
- **Hub key rotation (kind 1382).** `hb-hub rotate-key`, `GET /key/rotations`, audits that follow
  the chain from any key they know, and a stop when relays hold a rotation the hub hides. Database
  schema 8.
- **Esplora for auditors.** `[sources.esplora]`, for a miner who runs no node, with each block
  checked against its hash, proof of work and merkle root.
- **Running a hub.** `scripts/hub-up.sh`, Compose profiles `hub`, `federation`, `relay` and `tls`,
  Prometheus rules and a Grafana board. Operator and miner guides, a NIP draft and an OpenAPI
  reference.
- `hb_share_rejections_total{reason}`: rejected shares by why, where only a total was counted before,
  and an invalid share is logged with what was wrong.
- `scripts/hub-up.sh` asks for each choice when run with no arguments on a terminal (or `--wizard`),
  and prints the command that makes the same hub. New options: `--share-interval`, `--receipt-days`,
  `--private-farm` (60 s shares and 3 days of receipts, for a hub whose miners are all its
  operator's) and `--prune`. A share interval of 0 is refused by the hub's config check.
- `GET /federation/fallbacks`: each stretch a federated hub mined standalone, and the snapshots its
  standalone jobs paid. Database schema 10.
- `lab/two-hubs`: two hubs on two Bitcoin nodes and two HashBridge nodes, for testing the federation
  itself. The node takes `HASHBRIDGE_SHARE_FLOOR_BITS` at build time for such test networks.

### Changed

- **Job-declaring primary probes, make-before-break failback, and `split=auto` midnight carry**
  (amendment 48). Primary probes while on a backup now run a full non-committing `DeclareMiningJob`
  + `SetCustomMiningJob` round trip off the engine lock. Primary failback connects and activates its
  first committed custom job in standby before cutting over atomically with zero `upstream_outages`
  gap (backing off failed standby attempts while keeping the backup uninterrupted, and rejecting
  post-cutover non-block shares on old backup jobs as stale). `split=auto` now carries the prior
  day's `1 - f_{t-1}` across 00:00 UTC while day `t` awaits sharechain finality, falling back to the
  floor only before any day has been computed.
- In an upstream outage past `outage_solo_secs`, upstream-only ports move to the federation too, as
  split ports did: the hub no longer owes FPPS on solo work for as long as an outage lasts.
- Rule 10 leaves out at most 6 h of a day's listed outage time (was all of it): a hub can no longer
  move work off a miner's split by declaring outages. The hub's own routing balance does the same.
- Rule 10 judges a UTC day once the auditor's clock has passed its end. The day in progress is
  reported, but not judged. An honest hub could fail that day for a while after an outage, until its
  routing made the day up.

- Release builds check integer overflow, as the tests always have: an arithmetic bug on a money or
  audit path stops the process instead of paying or signing a wrapped number.
- `hb-miner init` prints an `auditor.toml` that reads the miner's own node, with Esplora commented in,
  `p2pool_api` to fill in for a federated hub, `grace_blocks` from the hub's interval, `from_height` at
  the chain's tip and `publish = false` until a clean run; the one it printed before trusted a network
  API for the chain, judged no federated block and published false failures.
- `GET /upstream/days/:miner` takes a NIP-98 token, as `/miner/:miner` does, and `/miner` gives payout
  txids as explorers show them, with their confirmation height.
- Hub-shares live in the database, not in memory, and are pruned after `[storage] hub_share_days`.
  An auditor starts there.
- A window payout writes one ledger entry per account per block, not one per snapshot, and a hub splits
  a block a little at a time without holding the engine's lock. In the two-hub lab a hub's memory went
  from 800 MB to under 60 MB and its database from 868 MB to 80 MB over a comparable run.

### Fixed

- A distribution that needed more of the wallet's coins than one transaction can spend was never paid.
  Bitcoin Core refused it as too heavy, and the hub asked again at every block. In the miner lab a
  62,051 BTC FPPS distribution sat unpaid behind 16,369 small coins, and rule 5 failed. The hub now
  merges the wallet's largest coins first, at most 500 to a transaction, into new change addresses,
  never the payout address. It records the merges before sending them and pays once a block has them,
  so the distribution is still one transaction with one record. The BDK wallet tries its largest coins,
  then merges the same way. Core's wallet now funds and signs raw transactions instead of PSBTs: a PSBT
  carries each input's whole previous transaction, and in the regtest one grew to 41 MB, past what a
  node takes in one request. A held distribution shows in `/health` (`distribution`) and the metrics
  `hb_distribution_failing` and `hb_consolidations_total`. The alert `DistributionHeld` fires after an
  hour, and the hub's own alert goes out once per reason rather than at every block (amendment 45).
- A split port sent a miner a job it had already mined: when balancing moved a session back to a path
  whose newest job had not changed, it sent that job again, and an S21 started it over and sent every
  share it had found on it a second time. In the lab 5 to 7% of its shares were refused as duplicates,
  the hashing behind them wasted. A session is now never sent the same job twice on a path: the move
  back waits for that path's next job. Duplicates, and shares on a job not found, are logged with what
  they repeat and what the miner was sent, twenty a minute.

The entries down to the pruned node come from a review of the whole MVP (amendments 37 to 42).

- A miner's shares could be credited at a difficulty it chose: the hub took a share at the session's
  current or previous difficulty and credited the higher one it met, about 1.75 times the work at
  vardiff's fourfold step, and a session could repeat it. A session now credits every share in one
  header space (what fixes the header but for what the miner rolls) at one difficulty, whichever job id
  it names. That difficulty can fall, at once, with the job sent again under a new id, but never rises:
  a higher difficulty comes with the next job, so shares held back for it gain nothing. Vardiff
  measures the work credited.
- One client could take a hub's Stratum port down or exhaust its memory: a line with no newline was
  buffered without limit, the port closed for good on its first failed accept (out of file descriptors)
  while the process stayed up, and nothing limited connections, workers per connection, or connections
  that never authorized or went quiet. Lines are cut off at 16 KiB, a failed accept is logged and the
  port keeps listening, and new `[[stratum]]` keys cap connections (`max_sessions`, 50,000, held under
  the open-file limit, which the hub raises at start), connections per address (`max_sessions_per_ip`,
  off by default: behind NAT, rootless Docker or a proxy every miner has one address) and workers per
  connection (`max_workers_per_session`, 4,096 for pass-through proxies; past each connection's first
  they come from a pool of four per `max_sessions`). Connections that authorize no worker within
  `authorize_timeout_secs` (60), or have no share accepted for `idle_timeout_secs` (600), are closed:
  any other line no longer keeps one open. A full port closes the connection longest without an
  accepted share to take a new one, rather than refusing the newcomer.
- A miner on an upstream custom job could earn receipts and FPPS credit for shares the SV2 pool refuses:
  the hub took an ntime up to two hours past now, the pool only two hours past the job set's
  `min_ntime`. The hub now uses the pool's range, and refuses as stale a share on a custom job a later
  job set on the same tip staled by moving `min_ntime`. On the node's work the floor is the work's own
  ntime, not an hour before it.
- A share replayed onto a later upstream custom job with the same coinbase, after its own job was gone,
  hit the store's unique key and stopped the hub until a restart. It is found in the store first and
  refused as a duplicate.
- `mining.authorize` with a new address wrote a permanent binding and miner row and read the node's tip
  under the engine lock; a connection could authorize any number of workers, each authorize reporting
  all of them again; and a rejected share created a worker row. An address is now bound by its first
  accepted share, a rejected share counts only against a worker that has a row, and new worker rows are
  written in one transaction.
- Every share copied its job, with the template's transactions (megabytes on mainnet), under the engine
  lock; jobs are shared now. A share naming a job its connection was never sent, such as the other
  path's on a single-path port, was credited to that path; it is refused. Invalid shares are logged at
  `info` at most once a minute.

- A Bitcoin reorganisation that put a block paying the hub at a height its block watcher had already
  read left that block unpaid, and an honest hub failing rule 5; after a restart the watcher resumed
  above it for good. The watcher now keeps the hashes of the heights it read, as deep as coinbase
  maturity, and reads again from the fork, whether running or after a restart.
- With `synchronous = normal`, a power cut could take back a distribution or cold sweep the hub had
  already sent, so that its balances were owed again and paid a second time. Those two commits are now
  synced to disk before the transaction leaves.
- With Bitcoin Core's wallet, a node restarted after losing a distribution forgot the locks on its
  coins, and a new distribution signed before the next block could spend them: only one could confirm,
  and the other's miners were debited and never paid. The hub now sends again every distribution no
  block has before it signs another.
- A federated hub stopped paying federated blocks once any peer mined a share to a legacy (P2PKH or
  P2SH) address, or to an address on another network: its read of the node's share chain failed on
  it, and its payout rule had no name for legacy scripts, so no hub or auditor could rebuild a window
  holding one, for about two weeks of blocks. The hub now reads any address the node prints and names
  legacy scripts in base58, as the node does. A share it still cannot read refuses only the windows
  holding it, with an alert.
- A miner could stop its hub's payouts with its binding: a script no wallet can pay (`ff`, a witness
  v2 program, a 1 MB script) failed every distribution, and one the node does not list got every
  payee list refused, leaving the hub standalone. A binding's script must now be P2PKH, P2SH, P2WPKH,
  P2WSH or P2TR; the hub lists only those, and a stored script no wallet can pay is left out of
  distributions, its balance kept, with an alert.
- Payout bindings had no bounds: anyone could send events of megabytes, with any content or date, from
  any number of keys, over `POST /binding` or a relay, and every rebinding added a row the hub kept,
  until the disk or memory filled and the hub stopped. A binding is now at most 4 KB with an empty
  content, dated at most 10 minutes ahead, six an hour per key; the hub keeps only a miner's active and
  pending binding; and keys that have not mined hold at most 5,000 bindings, dropped 30 days after
  their last unless the key mines; with 5,000 held, a new one takes the place of the one the hub bound
  longest ago. A change of payout script waits until the hub has read a tip.
- One binding dated years ahead moved the hub's relay cursor past every honest binding, so relays never
  sent it another. Bindings dated ahead are refused, and each relay has its own cursor, never past the
  hub's clock.
- An auditor took the hub's own `/hub` figures for what rule 5 checks: a distribution minimum of any
  size excused any underpayment, a coinbase maturity of a billion blocks left every block unjudged, a
  `hub_share_days` of 1 left the scan nothing to read, a hub that left `upstream` out of `paths` took
  its upstream dues out of rule 5 and the split out of rule 10, and a fee raised today re-priced every
  block. Rule 5 now waits no longer than Bitcoin's 100 blocks, lets a hub hold back no more than
  `[rules] max_unpaid_sats` (10,000,000 sats by default), counts a `hub_share_days` under 30 as 30,
  and holds the fee, default donation rate and payout minimum to what it first saw (kept in `[rules]
  state_file`): a fee raised since fails rule 5, one lowered is noted. A hub that once served an
  upstream path, lists one, or publishes upstream terms can no longer answer its upstream receipts or
  terms away with a 404, and a declared split on a hub with no upstream path fails rule 10.
- Rule 5's upstream dues were still the hub's to scope: a ten-year distribution interval or settle
  delay kept every due out of reach, and a day's due went with its receipts when the hub pruned them.
  Both delays now count for no more than the miner's `[rules] max_interval_days` and
  `max_settle_days` (7 each), and each day's due is kept in the state file, floored by the hub's own
  figure.
- A hub could crash the auditor with numbers no hub could mean (two obligations of 2^63 sats on a
  day, a receipt dated past `u64`, a terms version dated near 2^63): exit 101, no webhook, and `watch`
  gone. They saturate now, such receipts and terms fail rules 2 and 8, and a panic in a run is
  reported as the hub stopping the audit. A 401 (the miner's key, clock or `api_base`) or a hub
  restarting (5xx) is exit 1 with what to fix, not the hub's fault. One failed read of an upstream
  header no longer makes a genuine upstream block a federation one. Two runs sharing a state file take
  turns under a lock, and a file that does not read stops the run instead of silently starting over.
- A snapshot one scale generation ahead of its published rescales could carry a leaf of 1, since rule
  1 passed over receipts it could not lift. Such a snapshot now fails rule 1.
- A hub could take any block out of the federation audit by saying it was found on an upstream job.
  The auditor accepts that only if the block commits that upstream snapshot's root.
- A hub could serve another miner's leaf as the audited miner's; that fails rule 4 now. Upstream dues
  took the closing leaf's donation rate, so a leaf at 10,000 bps zeroed them; they use the miner's
  rate, and such a leaf fails rule 5. Rule 8 accepted a terms version backdated to yesterday; one
  absent from the auditor's last read and dated before it fails.
- The Esplora source checked less than its docs said: any bits passed, headers were not linked, a
  duplicated transaction counted a payment twice, and times and rewards came from unverified JSON.
  Headers are now rebuilt, linked and held to the chain's proof-of-work limit and retarget rules from an
  anchor, mutated blocks are refused, and the reward is proven to the block's merkle root. Rule 9
  through Esplora also failed on every real chain, since a coinbase with its witness did not parse.
  Off mainnet, where proof of work is cheap and signet's signatures are not checked, the report says
  the explorer is trusted, and the miner guide says what an explorer can still do.
- An honest hub failed its audits once its own retention deleted receipts: rule 2 read the first
  receipt left as "a receipt is missing", and rule 8 failed every pruned day. After a key rotation, the
  federation audit also dropped the upstream receipts signed by the old key, and failed rule 10. Both
  are read as they should be now.
- A hub could make an audit run forever (a page cursor that never moved, an endless body, any
  `Retry-After`), and a bad signature made the auditor exit 1 with no alert. Paging and bodies are
  bounded, and the auditor reports a hub that stops the audit with exit 2 and its webhook.
- Behind the shipped Caddy every client shared one rate limit, so one client, or the web UI's own audit
  page, could lock everyone out, and `--tls` also published the plain API on 0.0.0.0:8080. The hub now
  counts the client a trusted proxy names, an IPv6 client by its /64, and keeps the plain API on
  127.0.0.1; the web UI paces its requests and waits out a 429 instead of showing a failed rule 4.
- Public requests and stuck nodes could stall mining for everyone: `/snapshots` signed a thousand
  events, `/hubshares` walked an offset the caller chose, `/upstream/statements` summed every pool
  share since the first day, all under the engine's lock, `/health` and bindings asked bitcoind under
  it, and Bitcoin Core's RPCs and the node's API had no timeout. Those lists are read on a second
  database connection and signed outside the lock, statements keep the sums of days that cannot
  change, the tip is the one the hub last read, and calls give up after 10 s connecting or 120 s
  waiting.
- A running hub whose node pruned blocks its block watcher had not read yet, or a block still waiting
  for maturity, failed on every pass and paid no federated block again. On a pruned node, upstream days
  could not be settled at all, since settlement asked the node about blocks it had dropped. The watcher
  now checks maturity by header and skips what was pruned with an alert, and the payment scan records
  each block's subsidy and fees as it reads it for settlement to use.
- Retention could delete a hub-share's snapshot after a crash or a lost link before the node answered,
  and a block paying that share then left its part unpaid. The snapshot is kept from the moment the
  hub-share is sent. A BDK cold sweep took what the pool had paid for days not yet settled, and the
  day's distribution then found the money gone; that is now held back.
- `GET /upstream/statements` with a window ending near `u64::MAX` while an upstream outage was open
  overflowed with the engine's lock held: the lock was poisoned, every later request and share failed,
  and the process stayed up, so compose never restarted it. Windows are held to a day past the hub's
  clock, day arithmetic saturates, and a panic with the engine's lock held now ends `hb-hub` (exit 70)
  for its restart policy to bring it back.
- A miner's own auditor or browser reaching a hub at another address than its `public_base_url` (an
  IP, or the default left unchanged) got 401 on private pages. The auditor and web UI now name the
  hub's key in the signed query (`hub=`), which the hub accepts whatever origin it was reached at and
  refuses when it names another hub. `/hub` announces `public_base_url`, a 401 says which origin is
  expected, and the hub warns at start when `public_base_url` is a loopback address on a public
  listener.
- Under rootless Docker the installer ran the hub as a user that could not read its own 0600 files.
  `scripts/hub-up.sh` detects rootless Docker and Podman (or `HB_ROOTLESS=1`) and runs the hub as root
  in its container, which is the operator.
- `scripts/hub-up.sh` left the hub key, the BDK wallet's descriptors and the configs holding the RPC
  password and node token readable by every user on the host, passed the RPC password on
  `bitcoin-cli`'s command line, let `config/` and `.env` into image build layers, and evaluated a
  parameter file's `genesis_time` in shell arithmetic, so a crafted file ran commands. The hub's
  container now runs as the operator, those files are the operator's alone, the password goes in on
  stdin, `.dockerignore` keeps secrets out, and every value the installer writes is checked. Running it
  again tightens an older install.
- The hub's SV2 client copied every transaction a JDS named before checking the total size, and took
  the same position twice: one 131 KB request could make it copy gigabytes. It refuses both now.
- Smaller fixes: a NIP-98 token signed for one hub opened the same page on another within its minute;
  a freed alias could be taken by anyone at once; `hb-hub config-check` printed passwords; the web UI
  copied the hub's relay and chain names into the auditor config unescaped and could be framed; a
  relay message could be 64 MiB; a panic ended the block watcher, `split=auto` or upstream accounting
  silently, and the block watcher, restarted, panicked again at every poll (it now backs off from 30 s
  to 10 minutes); Python named version 0 witness programs of any length; `from_compact` disagreed between
  Rust and Python past exponent 34; a parameter file in capital hex named another federation; a Core
  distribution that could not be funded was retried and alerted at every tick; a BDK sweep that could
  not be recorded was sent anyway. Rebuilding a block's window no longer copies every share's payee
  list twice (4.3 s instead of 9.4 s on 10,000 shares of full lists, with no extra memory).
- A hub restarted on a pruned node stopped paying federated blocks: its block watcher read every
  block from the first hub-share, which the node no longer held. It now resumes where it had
  settled every block, and skips what the node has pruned with an alert. The upstream payment scan
  does the same, and the BDK wallet says when the node has pruned blocks it still needs.
- The disk the docs gave for a hub, 60 GB, covers a pruned node and a hub of a few hundred workers;
  the database grows with the share rate, about 1.4 TB for 25,000 workers at the defaults. The
  operator guide's Sizing now works that case through.
- An honest hub whose node was gone long enough failed rule 7: the work it credited while mining
  standalone had no share chain to show hub-shares on. Rule 7 now leaves out the snapshots the hub says
  its standalone jobs paid, and fails a hub whose hub-shares on the share chain commit one of them.
- An upstream audit that read while the hub's retention ran failed rule 3 on snapshots the hub had
  listed and then deleted, as its retention may. Those are now left out and counted.
- A block decided at maturity on a share chain branch that later lost kept what it was paid by that
  branch, so an auditor reading the chain that won could find a miner short (rule 5). The hub now
  decides paid blocks again when the chain changes under them, and corrects what they credited.
- A distribution through Bitcoin Core's wallet that the node lost, killed before relaying it, stayed
  unpaid until Core resent it by itself 12 to 36 hours later, while the ledger counted it paid and rule 5
  failed. The hub now sends each one again at every block until a block has it, and alerts one still
  unconfirmed after an hour or replaced.
- A hub on Bitcoin Core's wallet that died after `sendmany` and before writing the distribution, or
  lost `sendmany`'s reply, would have paid those balances a second time. Core now signs a distribution
  without sending it, and the hub records it with its ledger entries before it sends it. Database
  schema 9.
- With the BDK wallet, a distribution's transaction and its ledger entries were two writes: a crash
  between them would have sent the transaction with the balances still owed, and paid them again. A
  distribution the hub could not write was sent anyway. They are now one write, and what is not
  written is not sent. A hub whose database has failed pays no distribution.
- A block that paid the hub with no share on the chain and no tip explaining it, one built on a
  branch that lost, was credited to nobody. It now goes to the hub's latest share before it, and
  rule 5 covers it.
- A block whose share later left the chain was paid from what the hub saw when it was found, which an
  auditor reading the chain later could not reproduce. The hub now decides at maturity.
- A standalone block that lost a race after its node accepted it was paid for at maturity all the same,
  out of what the hub owed others. It now pays nothing, and the hub says so.
- Retention no longer stalls a busy hub. The hourly job scanned all of `shares` under the engine's lock,
  which held every miner up for 22 s at 10 million rows, and a prune would have held it for seconds
  per batch. Under the load test's 110 shares/s, deleting 363,837 shares and 112 snapshots now leaves
  the worst submit at 136 ms.
- A hub joining a federation left its miners on a stale job, earning receipts for work that could
  never be a block, until its node finished syncing. It now mines standalone until the node has work.
- `GET /hub` said `"mode": "standalone"` for a hub mining through a HashBridge node.
- A hash meeting the Bitcoin target but not the share chain's was dropped on node jobs, losing the
  block on chains whose difficulty trails the share floor. It now goes to the node, which submits it.
- `lab/fed-up.sh` wrote a node config the current node refuses.
- A block that was no share, found by this hub or another, failed rule 3 on every hub it paid, and
  those hubs could not credit it. Hub and auditor now find the tip its coinbase paid, and a coinbase
  no window explains still fails.
- A hub whose TCP link to its node died silently kept sending shares into it, with its miners earning
  receipts, for up to half an hour. A node that says nothing for three refreshes is now treated as gone.
- A share chain reorganisation deeper than 10 shares left holes in a running hub's index, and it
  stopped crediting federated blocks until restarted. A sync now reaches down until the chain joins.
- A frame split across packets lost the hub its place in its node's stream, so the link dropped and
  reconnected under any real latency. Frames are now read on their own task.
- Rule 7 skipped refused hub-shares on snapshots with nothing on the chain, and read only the first
  page of `/hubshares`, and so failed an honest hub whose hashrate far outran the share chain.
- `hb_path_blocks_total{path="federation"}` was always 0, and `hb_blocks_found_total` missed blocks found
  through a node.
- A miner on its address could not open its page in the web UI, whose form took only an npub. It takes
  either now, with a `#/miner/<address>` link, and the Audit page's `auditor.toml` is a working one.

## 0.1, 2026-10 to 2026-11

The work before this changelog: the hub, auditor rules 1 to 10, the HashBridge node link, the
upstream path over Stratum V2 Job Declaration, `split=` and `split=auto`, FPPS, the miner web UI and
the lab. See `docs/implementation-status.md`.
