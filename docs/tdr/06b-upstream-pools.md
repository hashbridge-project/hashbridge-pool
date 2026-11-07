# TDR 06b: Backup pools, the vetted pool list, and moving every miner off a dead pool

Date: 2026-11-06. Status: **built** (amendment 43 in
`docs/implementation-status.md`); the design was approved by the project lead
on 2026-11-06, and §4.9's cap revised while planning the build. Builds on TDR 06 (the upstream path) §5.2 (outage),
§5.6 (terms) and §5.10 (config), which sketched backup pools and left them
unbuilt. Where this document and TDR 06 differ, this one is newer.

## 1. Why

A hub with `[upstream]` mines custom jobs for one SV2 pool and owes its
miners FPPS for their upstream work, whatever the pool pays (arrangement 1,
`hb-fpps-1`). Today, when that pool stops taking custom jobs:

- upstream jobs become solo jobs paying the hub for `outage_solo_secs`
  (600 s), and the hub owes FPPS on them;
- after that, `split` ports route all work to the federation, but
  `path = "upstream"` ports stay on solo jobs indefinitely. The hub keeps
  owing FPPS on that work with no pool income behind it, for as long as the
  outage lasts. A weekend outage on a small hub is a real loss to its
  operator;
- there is only one pool, so any outage is a full outage.

The fix, as decided:

1. **Every hub picks its own pools**, from a list the project vets or as a
   custom entry. The project never holds a pool account or any money: whoever
   carries the FPPS counterparty risk picks the counterparty, and hubs on
   different pools fail one at a time rather than all at once.
2. **Backup pools.** A hub lists a primary and backups, in order. When the
   active pool stops taking jobs, the hub moves to the next one.
3. **When no pool takes jobs** for `outage_solo_secs`, every port moves its
   miners to the federation path, upstream-only ports included, and moves
   them back when a pool takes jobs again.

## 2. Goals, non-goals, anti-goals

**Goals**
- A hub keeps earning FPPS through the failure of one pool, by moving to a
  backup within about a minute.
- The hub goes back to its primary on its own once the primary is healthy.
- During a full outage no port keeps accruing an FPPS obligation past
  `outage_solo_secs`.
- Operators pick known-good pools without copying authority keys by hand, and
  anyone (miners, auditors) can see whether a hub's pools are on the
  project's list.
- Existing configs, databases and audit formats keep working. An upgraded hub
  with no backups publishes no new terms version just because it was
  upgraded.

**Non-goals**
- The project running a pool account, receiving pool payments, or
  forwarding earnings to hubs.
- Pools that pay other than FPPS (PPLNS pass-through, TDR 06 step 8), and
  miners' own pool accounts (arrangement 2).
- Splitting hashrate across several pools at once.
- Switching pools without a gap ("make before break", two live sessions).
- Manual pool switching commands or API.
- A vetted list fetched or updated at run time, or signed apart from the
  release. It ships in the release.
- Verifying real mainnet pools. That is phase plan 4.2; this build ships the
  list's format and an empty mainnet list.

**Anti-goals** (would make this a failure even if it works)
- What a miner is owed depending on which pool the hub happened to be on. Only
  the hub knows that, so it could choose the answer that pays least.
- An upgrade silently changing a hub's pools, keys or fees.
- Moving miners in a way the auditor cannot account for.
- A "custom" pool working any differently from a vetted one. The label
  informs; it never gates.

## 3. Constraints

- Rust 1.88, the repo's conventions (see docs/implementation-status.md): integers on audit paths,
  `deny_unknown_fields`, anything remote bounded, nothing under the engine
  lock that waits on the network.
- The audit formats stay as they are: the kind-1383 terms already carry
  `pools: Vec<PoolTerms>`, primary first, and the obligation (Rust
  `hubledger::fpps` and `tools/pyledger`) reads only `pools[0].pool_fee_bps`.
  No fixture changes are expected; if the builder finds one is needed, all
  three implementations change together (see docs/implementation-status.md).
- Store schema 10 → 11, with a migration from 10.
- The miner lab's config (`[upstream]` with one pool) must keep working
  unchanged.

## 4. Design

### 4.1 Config

The primary stays where it is; backups are the `[[upstream.backup]]` tables
TDR 06 §5.10 sketched:

```toml
[upstream]
name = "examplepool"            # new, optional. Default: the host of `pool` (what
                                # the terms carry today, so no new version on upgrade)
pool = "pool.example:3333"
jds = "pool.example:3334"
authority_pubkey = "9auq..."
user_identity = "hub1"
scheme = "fpps"
pool_fee_bps = 250
failover_secs = 60              # new: how long the active pool has to take a job
                                # after trouble begins before the hub moves on
failback_secs = 300             # new: how long the primary must stay healthy before
                                # the hub goes back to it; 0 never goes back on its own
# every other key as today, applying to every pool: mode, nominal_hashrate,
# outage_solo_secs, token_pool, commit_root, the timeouts, retry_secs,
# payout_address, settle_days, allow_miner_accounts

[[upstream.backup]]             # zero or more, tried in this order
name = "otherpool"
pool = "other.example:3333"
jds = "other.example:3334"
authority_pubkey = "9bvr..."
user_identity = "hub1"
scheme = "fpps"                 # only fpps is built
pool_fee_bps = 300
```

- A backup takes exactly those seven keys and is validated as the primary is.
  Names are unique among the hub's pools, and no `pool` endpoint appears
  twice.
- At start the hub warns, without refusing, when
  `failover_secs × number of pools > outage_solo_secs`: then not every pool is
  tried before miners move to the federation.
- **One payout address.** Every pool pays the one `payout_address`; the
  operator sets it in each pool account. The statements count payments to it
  as today, and cannot tell which pool paid. *(My call: a per-pool address
  would change the terms format for information only.)*
- `failover_secs` and `failback_secs` are operational, not terms: changing
  them publishes nothing.

### 4.2 The vetted pool list

**Files.** `pools/<chain>.toml`, one per chain that `networks/` has, plus
`pools/README.md`:

```toml
# Pools the HashBridge project has run a hub against. pools/README.md says
# what that means and how to propose one.
[[pool]]
name = "examplepool"            # unique in the file
mining_url = "pool.example:3333"
jds_url = "pool.example:3334"
authority_pubkey = "9auq..."    # base58check, as [upstream] takes it
scheme = "fpps"
pool_fee_bps = 250              # the fee the pool published when verified
verified = "2026-12-01"         # the last day the project's hub ran against it
verified_with = "0.2.0"         # the HashBridge version that did
signup = "https://pool.example/signup"
notes = "KYC above 1 BTC a day; payout minimum 0.001 BTC"
```

- **Mainnet ships empty.** No FPPS pool with Job Declaration has been verified
  (TDR 06 §8 risk 1, phase plan 4.2). The other chains ship empty too: the
  lab's pools are private. *(My call.)*
- **Built in.** The lists are compiled into `hb-hub` and `auditor`
  (`include_str!`), so a release's list is exactly as trustworthy as its
  binaries. One module, which both use, parses them (`deny_unknown_fields`),
  next to where `networks/<chain>.toml` is parsed or wherever the builder
  finds cleaner. A test checks that every shipped list parses and that its
  names are unique.
- **Tests and regtest.** The module parses list text it is given; the
  built-in list for a chain is just one input. Tests pass their own lists.
  `hb-hub` and `auditor` use only the built-in lists and have no override.
  There is no `pools/regtest.toml`, since `networks/` has no regtest file:
  on regtest every pool is custom.
- **The installer reads the repo's files.** It runs from the checkout that
  builds the images, so it reads `pools/<chain>.toml` from the repo, the same
  files the binaries compile in. For its own test only, `HB_POOLS_DIR`
  points it at another directory. The test checks the fields the installer
  wrote, not the label, which comes from the binary's compiled list.
- **Vetted or custom.** A configured pool is *vetted* when its `pool`, `jds`
  and `authority_pubkey` equal one entry's `mining_url`, `jds_url` and
  `authority_pubkey` in the hub's chain's list; otherwise it is *custom*. The
  account and fee are the hub's own and do not affect the label.
- **What the hub does with it.**
  - It logs each pool's label at start.
  - It warns when a pool shares an endpoint with an entry but not its key.
    That catches a typo, or a pool whose key rotated after the list was
    updated.
  - It shows the labels in `/upstream/pools` and on the dashboard.
  - It never refuses a pool for being custom.
- **The installer copies, the binary labels.** The installer copies an
  entry's fields into `hub.toml`. A later release with a changed entry
  changes only the label, and the warning above, never the hub's
  connections.
- **What "vetted" means** (`pools/README.md`), all of:
  1. The pool pays FPPS on an account the hub mines into (arrangement 1).
  2. Its JDS takes full-template declarations: the hub's own template and
     coinbase.
  3. Its authority key came from the pool over an authenticated channel and
     was confirmed from a second source.
  4. A HashBridge hub of the stated version ran against it for at least 7
     days. Every share verdict was accounted for. The pool's payments to the
     hub's address came to `hb-fpps-1`'s obligation for that work, net of the
     published fee, give or take the pool's rounding.
  5. The entry is dated. An entry not re-verified for a year is dropped.

  The README also says how to propose an entry (an issue with that
  evidence).

### 4.3 Terms

- The terms' `pools` are the configured pools in order: primary, then the
  backups. Each carries its name, endpoints, key, `user_identity`, scheme and
  fee, as `PoolTerms` already does.
- Any change to that list (a pool added, removed or reordered, a key or fee
  changed) publishes a new version, effective 24 h later, as any terms change
  does today. Moving between listed pools publishes nothing (TDR 06 §5.6).
- **The hub mines with its configured pools at once**, including a pool whose
  terms version is not yet in effect. *(My call. In the chat I said a new
  backup would wait the 24 h. It does not need to:)*
  - What miners are owed never depends on the pool (§4.7).
  - The new list is public, signed, the moment the hub starts with it.
  - Making an emergency replacement wait a day would keep miners off
    upstream for that day.
- Rule 8 is unchanged. A non-FPPS backup is refused by config, not by the
  audit. *(My call: the audit formats stay as they are.)*

### 4.4 Failover

- The run loop in `sv2_upstream::run` connects to the **active pool**,
  `pools[active]`, where index 0 is the primary. On start that is the
  primary.
- Trouble on the active pool is what opens an outage today:
  - the link is lost or will not come up;
  - a job set is refused or times out, after the `stale-chain-tip` retries.

  If the active pool has no active custom job `failover_secs` after its
  trouble began (or after the hub moved to it), the hub moves to the next
  pool, `active = (active + 1) % n`, wrapping back to the primary after the
  last backup. Each move resets the reconnect backoff. With one pool nothing
  moves: today's behaviour.
- The engine says when a move is due (a hook the session loop polls, like
  the others), and the session ends with that reason. The run loop picks the
  next pool.
- **Outage records.** One outage runs from the first trouble until any pool
  takes a custom job. Its reason is the first trouble. It is the existing
  `upstream_outages` row. The pools tried during it are not separate rows;
  §4.8's periods show where the hub ended up.
- `outage_solo_secs` counts from the outage's start, whatever pools were
  tried. Through it, upstream jobs are solo jobs paying the hub, owed FPPS,
  as today.
- Moving to a pool with a different channel difficulty is like any new job:
  the session difficulty follows the new jobs' ceiling.

### 4.5 Failback

- While the active pool is a backup and `failback_secs > 0`, a probe checks
  the primary every 60 s without leaving the backup. The probe makes a full
  `sv2_link::connect` (both Noise handshakes, `SetupConnection`, the channel
  and a first token), then closes. The pool sees a short-lived second
  channel under the hub's account. *(My call; a lighter check is fine if
  `sv2-link` offers one that still proves the JDS will allocate tokens.)*
- Once the probes have passed, with none failing, for `failback_secs`, the
  hub fails back at the **next new Bitcoin tip**, when every miner's job is
  restarted anyway.
- **The switch is break-before-make.**
  - The backup session ends, and its pool shares awaiting a verdict end as
    they do on a lost link.
  - The primary session starts.
  - The gap until the primary takes its first custom job is an outage row,
    reason `failing back to <name>`. It normally lasts seconds.
  - If the primary fails at once, failover resumes from it, as in §4.4.
- The hub fails back only to the primary, not to a higher-ranked backup.
  *(My call.)*
- **Backing off a primary that keeps failing.** The probe cannot see a
  primary that takes connections but refuses or times out job sets, so
  without a limit the hub would fail back, fail over, and fail back again
  every `failback_secs + failover_secs`. Each failback that ends in a
  failover within an hour doubles the wait before the next one, up to 6 h.
  The wait returns to `failback_secs` once the primary has kept its jobs for
  24 h. The switch gaps count toward rule 10's cap (§4.9), but with this
  backoff they come to minutes a day. *(My call: a probe that declares a real job
  set would need the engine's template and snapshot.)*

### 4.6 When no pool takes jobs: every port to the federation

- `path = "upstream"` ports get the federation feed too, as `split` ports
  have. Their sessions mine upstream jobs as now, except while
  `Engine::upstream_routes_federation()` holds. Then their split counts as 0,
  exactly as a split port's does (`Session::route`), and they mine federation
  jobs.
- When the outage ends they route back, as split ports do. The
  `clean_jobs = false` and new-tip rules of TDR 06 §5.3 are unchanged.
- **What has to change in the code.** Today an upstream-only port gets no
  federation feed (`Feeds::for_listener`), skips `Session::route`, and
  `Router::allowed` refuses federation jobs for it. All three change.
  `harness/tests/sv2.rs`'s
  `an_outage_falls_back_to_solo_then_to_the_federation` asserts the old
  behaviour (the upstream port stays on solo jobs), so it and its module doc
  change. So does every comment and alert that says only split ports move:
  `engine.rs` (the outage alerts), `config.rs` (`outage_solo_secs`),
  `sv2_upstream.rs`'s module doc and `state.rs` (`OutageRow`).
- **Passwords don't change.** An upstream-only port still refuses
  `path=federation` and `split` values below 100. The move is the hub's,
  during an outage only.
- The federation feed must exist even on a hub whose only ports are
  upstream-only. If the federation job pipeline runs only for ports that
  serve it, it must also run for these.
- On a hub with no node, the federation path is the hub's own standalone
  ledger, as today. A miner moved there earns standalone credit: a share of
  the hub's own blocks.
- Without `[upstream]` nothing changes: upstream-only ports mine solo jobs
  and nothing is owed under U2.
- The routed alert says "every port" instead of "split ports".

### 4.7 What miners are owed

Unchanged:
- `hb-fpps-1`, net of `pools[0].pool_fee_bps` of the terms version in effect
  at each receipt's time.
- The pool the hub was on changes nothing. If a backup charges more than the
  primary, the hub absorbs the difference; if less, it keeps it.
- Upstream work on solo jobs during the solo window is owed, as today.
- After the window no session mines upstream jobs, so nothing more accrues.

### 4.8 Records, API, metrics

- **Schema 11.**
  - `pool_shares` gains `pool` (the pool's name), NULL on older rows.
  - New table `upstream_pool_periods (id, pool, start_ms, end_ms,
    end_reason)`. A period opens when a pool takes its first custom job after
    a start or a move, and closes when the hub leaves that pool or an outage
    begins. With `upstream_outages`, the periods tile the hub's upstream
    time. Bounded and pruned like the outage rows.
- **`GET /upstream/pools`** (signed, paged like its neighbours) returns:
  - the configured pools in order, each with its label and, if vetted, the
    entry's `verified` date;
  - the active pool;
  - the periods in `[from, to)`.
- **`/upstream/statements`** adds per day the pool share counts per pool and
  the day's periods, beside the outages it already lists.
- **Metrics:** `hb_upstream_active_pool{pool}` (1 for the active pool),
  `hb_upstream_failovers_total`, `hb_upstream_failbacks_total`.
- **Alerts:**
  - `UpstreamOnBackup`, a warning, while mining for a backup.
  - `UpstreamLinkDown` (existing) while no pool takes jobs.
- **Dashboard:** the upstream panel names the active pool and each pool's
  label.
- `docs/openapi.yaml` follows.

### 4.9 Audit

- **Rules 5, 8 and 9:** unchanged.
- **Rule 10: a cap on the outage it leaves out.** This adds the auditor key
  `[rules] max_outage_secs_per_day`, default 21,600 (6 h).
  - The cap counts **all** the outage time the hub lists, solo and routed
    alike, each UTC day's merged outage intervals, earliest first. Receipts
    in outage time past the cap count as ordinary work. *(My call, revised
    while planning the build: an earlier draft counted routed time only, but
    `routed_ms` is the hub's own word, so a hub could list outages it never
    marked routed, or many short ones, and leave out as much work as it
    liked. Counting all of it costs an honest hub at most its solo windows
    and switch gaps, minutes a day.)*
  - **The engine matches it.** Its routing balance (`engine.rs`, the day work
    that leaves outage work out) leaves out outage work only up to the same
    6 h per day, by the same function (`hubledger::outage`). After a longer
    outage, split sessions rebalance for the rest of the day, and the day can
    still pass where time allows. *(My call.)*
  - **History.** The cap applies to every day the auditor reads, since it
    cannot tell which days came before the upgrade. Only days with more than
    6 h of outage are affected. The miner lab's whole history has at most 38
    minutes of routed outage on any day (read from its `/upstream/outages`
    on 2026-11-06), and its outages are short.
  - *Why:* once upstream-only ports also move during outages, declaring an
    outage is a way for a hub to stop owing FPPS, and only the hub says when
    one happened. With the cap, a hub that invents outages fails rule 10
    once they pass the miner's limit.
  - A real outage longer than the cap fails too. The failure names the
    outage time the hub listed, so the miner can judge it and raise the
    limit.
  - This follows amendment 39: the auditor caps the hub's own figures. It is
    a rule parameter, not a format change.
  - **On by default, at 6 h** (the user's decision, 2026-11-06). A miner
    raises it in their auditor config; there is no way to turn it off short
    of a large value.
- **Upstream-only miners** get rule 10 by auditing with `split = 100`
  (`AuditConfig.split`). The miner guide says so.
- **A new cheat flag,** `fake_outage`: the hub declares an outage while its
  pool takes jobs, and routes every port to the federation. It is caught by
  rule 10 once past the cap. The test lowers the cap, per the docs/implementation-status.md
  convention that every cheat has a named catching rule.
- **The auditor's report** lists each of the terms' pools with its label from
  the auditor's own copy of the list. This is information only, never a
  failure.

### 4.10 Installer (`scripts/hub-up.sh`)

- **Wizard.** After the mode question it asks "Mine for an FPPS pool
  upstream?"
  - It lists the chain's vetted entries, numbered, with fee, `verified` date
    and `signup`. `c` enters a custom pool (name, mining URL, JDS URL,
    authority key, fee), and Enter means none.
  - For each pool it asks the account (`user_identity`), then offers "Add a
    backup pool?" again until the operator declines.
  - On a chain whose list is empty it says no pool has been vetted for that
    chain yet, and offers custom or none.
- **Flags.**
  - `--pool <name>=<account>`, repeatable: the first is the primary, and
    only vetted names are accepted.
  - `--split-default <auto|0..100>`.
  - Custom pools go through the wizard or into `hub.toml` by hand.
- **The config it writes** with a pool:
  - Port 3333 becomes `path = "split"`.
  - `[split] default` is `auto` on a federated hub, which already gets
    `[sidecar] api_url`, and `100` on a standalone hub, where `split=auto`
    is not offered. *(My call.)*
  - It writes `[upstream]` and its backups, copied from the entries, and
    leaves `payout_address` unset (the hub's own address).
- The repo has no installer test yet. Add a script that runs the wizard
  (answers piped in) and the flags in a scratch directory, then checks each
  written `hub.toml` with `hb-hub config-check`. The installer asks
  bitcoind for an address before it writes `hub.toml`, so the test puts a
  stub `docker` first on `PATH` that answers those calls. No Docker stack
  and no change to the installer's flow are needed. It covers:
  - a vetted pick;
  - a custom pool;
  - a backup;
  - an empty list.

  `config-check` also prints each pool's label.

### 4.11 Docs

- **TDR 06:** §5.2 and §5.10 point here.
- **`docs/implementation-status.md`:** amendment 43 (this design as built),
  and the "Built and tested" and "Not started" entries.
- **`docs/operator.md`:** pools, backups, failover and failback, the vetted
  list, choosing `failover_secs` against `outage_solo_secs`.
- **`docs/miner-guide.md`:** what an outage does to an upstream-only miner;
  auditing with `split = 100`; `max_outage_secs_per_day`.
- **`examples/hub.toml` and the auditor's example config:** the new keys.
- **Elsewhere:**
  - `CHANGELOG.md`.
  - The `sv2_upstream` line in docs/implementation-status.md's architecture section.
  - `pools/README.md`.

## 5. Tests

- **Unit tests.**
  - Config: backups parse, a duplicate name or endpoint is refused, a
    non-FPPS backup is refused, and an old config parses unchanged and
    yields the same terms.
  - The list: every shipped list parses; vetted and custom labels; the
    near-miss warning.
  - Terms: a backup added publishes a version effective 24 h later; an
    upgrade with no backups publishes none.
  - The router: an upstream-only session routes to the federation during a
    routed outage and back after it.
- **Harness, against two or three mock pools** (`sv2_sim` started more than
  once):
  1. The primary stops: the hub is on backup 1 within `failover_secs` plus a
     connect, shares go to the backup, `pool_shares.pool` names it, and one
     outage row covers the gap.
  2. Backup 1 also stops: the hub moves to backup 2.
  3. The primary returns: after `failback_secs` (short in the test) and the
     next tip, the hub is on the primary, with a short outage row for the
     switch.
  4. Every pool stops past `outage_solo_secs`: a miner on an upstream-only
     port gets federation jobs, credited on the federation path. Pools back:
     upstream jobs again.
  5. FPPS (`tests/fpps.rs`, moved clock): rule 9 passes over a day that
     spans a failover.
  6. Rule 8 passes with a backup added mid-run.
  7. `fake_outage` is caught by rule 10, and rule 10 passes on a real outage
     under the cap.
- **Auditor mock** (`auditor::mock`): rule 10's cap, both sides.
- **Web:** `node web/hb.test.js` covers the upstream panel's pool and label.
- **Lab, part of done.** On the miner lab, run a second `pool_sv2` as the
  backup, with the S21 mining (woken and put back to sleep per the lab
  rules):
  - stop the primary and see the failover;
  - restart it and see the failback;
  - stop both and see every port routed.

  Then the S21's federation audit (rules 1–7 and 10) and upstream audit
  (rules 1–5, 8 and 9) both pass.
- **Everything else:** the full suite, fmt, clippy, pyledger over
  `fixtures/v1` (expected unchanged).

## 6. Left to the builder

- Where the list parser lives, and the exact types (`PoolCfg` shared by the
  primary and backups, or a view over `UpstreamCfg`).
- How the session loop learns a move is due, and how the probe task is
  scheduled, within the "nothing waits on the network under the engine
  lock" rule.
- Paging, bounds and pruning of `upstream_pool_periods`, in line with
  `upstream_outages`.
- Dashboard layout.
- Whether the installer's custom-pool prompts validate the authority key on
  the spot (via the hub binary) or leave that to the hub's start.
