# Backup Pools, Vetted List and Every Port to the Federation: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build TDR 06b. A hub mines for a primary SV2 pool with ordered backups, fails over and back on its own, and labels each pool vetted or custom from a list compiled into the release. When no pool takes jobs past `outage_solo_secs`, it routes every port to the federation. Rule 10 caps the outage time it leaves out at 6 h a UTC day.

**Architecture:**
- A pure function in `hubledger::outage` decides which listed outage time is left out. Both the auditor's rule 10 and the engine's routing balance use it.
- The engine owns the pool choice: the active index, when trouble began, the probe state and the failback backoff. It exposes polling hooks the way the other `upstream_*` hooks work.
- `sv2_upstream::run` asks the engine which pool to connect to before each session. A separate probe task connects to the primary while the hub is on a backup.
- Upstream-only ports get the federation feed, and their router may move to it only while the hub routes outage work to the federation.

**Tech Stack:** Rust 1.88 (workspace crates `hubledger`, `hub-api`, `auditor`, `harness`), SQLite (rusqlite), tokio, sv2-link's mock pool (`sv2_sim`), bash (installer), vanilla JS (web UI).

**Spec:** `docs/tdr/06b-upstream-pools.md` (approved 2026-11-06; §4.9 revised while planning: the cap counts all listed outage time, not routed time only).

## Global Constraints

- Everything builds and tests in Docker: `scripts/cargo.sh …` (Rust 1.88). Builds share the `hb-target` volume, so run one cargo command at a time.
- No floats on audit or consensus paths: times in u64 ms, work in u128.
- Config structs are `#[serde(deny_unknown_fields)]`.
- Anything remote is bounded before it is held.
- Nothing under the engine lock waits on the network.
- The audit formats do not change: no fixture, pyledger or terms-format change. `pyledger` over `fixtures/v1` must pass unchanged.
- Store schema 10 → 11, migrated in place, in one transaction.
- The lab's current single-pool `[upstream]` config must parse and publish the same terms (name = the host of `pool`).
- Rule 10 cap: auditor key `[rules] max_outage_secs_per_day`, default 21,600, on by default. The engine uses the same default.
- Failover defaults: `failover_secs = 60`, `failback_secs = 300` (0 = never fail back). Probe every 60 s. Failback backoff: it doubles when a failback ends in a failover within 1 h, up to 6 h, and resets after the primary has kept its jobs for 24 h.
- At most 8 backups (my call: it bounds the terms size).
- Explicit pool names match `[A-Za-z0-9._-]{1,64}`.
- Every shipped `pools/<chain>.toml` is empty: `mainnet`, `signet`, `testnet4`. There is no regtest file.
- **No commits** until the user approves one through AskUserQuestion (standing rule). The plan ends with one commit, asked for.

## Review Focus

1. **A hub restarted while on a backup** starts on the primary, and the open period row is closed at start (`end_reason = "hub stopped"`), as open outages are. Test: in Task 4's store test, an open period is closed by `Store::open`.
2. **A hub with one pool** never fails over and never probes; today's behaviour. Test: in Task 5's engine unit test, with one pool `upstream_switch_due` and `upstream_next_pool` stay at 0 after `failover_secs`, and `upstream_probe_due` is `None`.
3. **Every pool down:** the hub cycles through the pools, but there is one outage row for the whole outage, not one per pool. Test: Task 7's harness scenario asserts `outages(0, MAX).len() == 1` across a full cycle.
4. **A hostile hub listing many short outages, or ones never marked routed:** only 6 h a day is left out. Test: Task 1's unit test with 100 ten-minute outages in one day.
5. **An outage across UTC midnight, or still open at audit time,** counts on each day separately, and an open one runs to the audit's now. Test: in Task 1.

---

### Task 1: The outage cap, `hubledger::outage`

**Files:**
- Create: `crates/hubledger/src/outage.rs`
- Modify: `crates/hubledger/src/lib.rs` (add `pub mod outage;`)

**Interfaces:**
- Produces:
  - `pub const MAX_OUTAGE_SECS_PER_DAY: u64 = 21_600;`
  - `pub const DAY_MS: u64 = 86_400_000;`
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct OutageSpan { pub start_ms: u64, pub end_ms: Option<u64> }`
  - `pub fn left_out(outages: &[OutageSpan], cap_ms_per_day: u64, until_ms: u64) -> Vec<(u64, u64)>`: half-open `[from, to)` intervals, sorted and disjoint. An open outage ends at `until_ms`, and one whose end is not after its start is empty. The intervals are merged, cut at UTC midnights, and kept earliest first up to `cap_ms_per_day` per day.
  - `pub fn per_day(outages: &[OutageSpan], until_ms: u64) -> BTreeMap<u64, u64>`: merged outage ms per UTC day (days since the epoch).
  - `pub fn is_left_out(intervals: &[(u64, u64)], t_ms: u64) -> bool` (binary search).

- [ ] **Step 1: Write the failing tests** in `outage.rs`'s `mod tests`:

```rust
const H: u64 = 3_600_000;
fn o(s: u64, e: Option<u64>) -> OutageSpan { OutageSpan { start_ms: s, end_ms: e } }

#[test]
fn a_short_outage_is_left_out_whole() {
    let d = 20_000 * DAY_MS;
    assert_eq!(left_out(&[o(d + H, Some(d + 2 * H))], 6 * H, d + DAY_MS), vec![(d + H, d + 2 * H)]);
}
#[test]
fn the_cap_keeps_the_earliest_six_hours_of_a_day() {
    let d = 20_000 * DAY_MS;
    let l = left_out(&[o(d + H, Some(d + 5 * H)), o(d + 6 * H, Some(d + 10 * H))], 6 * H, d + DAY_MS);
    assert_eq!(l, vec![(d + H, d + 5 * H), (d + 6 * H, d + 8 * H)]);
}
#[test]
fn many_short_outages_share_one_cap() {
    let d = 20_000 * DAY_MS;
    let os: Vec<_> = (0..100).map(|i| o(d + i * 12 * 60_000, Some(d + i * 12 * 60_000 + 600_000))).collect();
    let total: u64 = left_out(&os, 6 * H, d + DAY_MS).iter().map(|(a, b)| b - a).sum();
    assert_eq!(total, 6 * H);
}
#[test]
fn an_outage_across_midnight_counts_on_each_day() {
    let d = 20_000 * DAY_MS;
    let l = left_out(&[o(d + 20 * H, Some(d + DAY_MS + 8 * H))], 6 * H, d + 2 * DAY_MS);
    assert_eq!(l, vec![(d + 20 * H, d + DAY_MS), (d + DAY_MS, d + DAY_MS + 6 * H)]);
    assert_eq!(per_day(&[o(d + 20 * H, Some(d + DAY_MS + 8 * H))], u64::MAX), BTreeMap::from([(20_000, 4 * H), (20_001, 8 * H)]));
}
#[test]
fn an_open_outage_runs_to_now_and_overlaps_merge() {
    let d = 20_000 * DAY_MS;
    let l = left_out(&[o(d + H, None), o(d + 2 * H, Some(d + 3 * H)), o(d + 9 * H, Some(d + 8 * H))], 6 * H, d + 4 * H);
    assert_eq!(l, vec![(d + H, d + 4 * H)]);
    assert!(is_left_out(&l, d + H) && is_left_out(&l, d + 4 * H - 1) && !is_left_out(&l, d + 4 * H));
}
```

- [ ] **Step 2: Run to verify they fail.** `scripts/cargo.sh test -p hubledger outage`. Expected: compile errors (the module does not exist).
- [ ] **Step 3: Implement the four items.** Sort by start, merge overlapping or touching spans, then walk the days with a per-day remaining budget. Use saturating arithmetic everywhere: `until_ms` may be `u64::MAX`.
- [ ] **Step 4: Run to verify they pass.** Same command; expect 5 passed.

---

### Task 2: The vetted pool list

**Files:**
- Create: `pools/mainnet.toml`, `pools/signet.toml`, `pools/testnet4.toml` (a comment header pointing at `pools/README.md`, no entries)
- Create: `pools/README.md` (what each field means; the five vetting criteria, verbatim from TDR 06b §4.2; how to propose an entry: an issue with that evidence; that a release's list is compiled into its binaries)
- Create: `crates/hub-api/src/pools.rs`
- Modify: `crates/hub-api/src/lib.rs` (`pub mod pools;`)

**Interfaces:**
- Produces (`hub_api::pools`):
  - `#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)] #[serde(deny_unknown_fields)] pub struct PoolEntry { pub name: String, pub mining_url: String, pub jds_url: String, pub authority_pubkey: String, pub scheme: String, pub pool_fee_bps: u16, pub verified: String, pub verified_with: String, #[serde(default)] pub signup: String, #[serde(default)] pub notes: String }`
  - `#[derive(Debug, Clone, Default)] pub struct PoolList { pub entries: Vec<PoolEntry> }`
  - `impl PoolList { pub fn parse(text: &str) -> Result<PoolList, String>; pub fn builtin(chain: &str) -> PoolList; pub fn label(&self, pool: &str, jds: &str, authority_pubkey: &str) -> PoolLabel }`
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum PoolLabel { Vetted { entry: String, verified: String }, Custom { near_miss: Option<String> } }`, with `pub fn as_str(&self) -> &'static str` returning `"vetted"` or `"custom"`.
- `parse` refuses:
  - duplicate names;
  - a scheme other than `fpps`;
  - a fee above 10000;
  - a `verified` that is not `YYYY-MM-DD`;
  - an `authority_pubkey` that `sv2_link::parse_authority_pubkey` refuses;
  - a `mining_url` or `jds_url` that is not `host:port`.
- `builtin` uses `include_str!("../../../pools/<chain>.toml")` for the three chains, and an empty list for any other.
- `label`:
  - *vetted* when all three of pool, jds and key equal an entry's;
  - *custom* with `near_miss = Some(entry name)` when `pool` or `jds` equals an entry's but the key differs;
  - *custom* with no near miss otherwise.

- [ ] **Step 1: Write the failing tests** in `pools.rs`:
  - `every_shipped_list_parses`: `PoolList::parse(include_str!(…))` is ok, with 0 entries, for all three chains.
  - `labels_vetted_custom_and_near_miss`: a two-entry test list (keys from `sv2_link::encode_authority_pubkey` of two fixed keys):
    - the exact triple → `Vetted { entry: "a", verified: "2026-12-01" }`;
    - the same endpoints with the other key → `Custom { near_miss: Some("a") }`;
    - other endpoints → `Custom { near_miss: None }`.
  - `parse_refuses_bad_lists`: one test case for each refusal above, and an unknown key.
- [ ] **Step 2: Run to verify they fail.** `scripts/cargo.sh test -p hub-api pools::`. Expected: compile error.
- [ ] **Step 3: Implement** `pools.rs` and the three files.
- [ ] **Step 4: Run to verify they pass.** Same command.

---

### Task 3: Config for backups, failover and failback, and terms listing every pool

**Files:**
- Modify: `crates/hub-api/src/config.rs`:
  - `UpstreamCfg`: add fields, defaults and validation;
  - a new `PoolCfg`;
  - update the doc comment: backups are now built.
- Modify: `crates/hub-api/src/engine/fpps.rs` (`config_terms`: one `PoolTerms` per `u.pools()`).
- Modify: `crates/hub-api/src/sv2_upstream.rs` (`client_config` takes the pool).
- Modify: `crates/hub-api/src/main.rs` (`config-check` prints each pool's label).
- Modify: `examples/hub.toml` (the new keys, and one commented `[[upstream.backup]]`).

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct PoolCfg { pub name: String, pub pool: String, pub jds: String, pub authority_pubkey: String, pub user_identity: String, #[serde(default = "fpps")] pub scheme: String, #[serde(default)] pub pool_fee_bps: u16 }`
  - `impl PoolCfg { pub fn validate(&self, key: &str) -> Result<()> }`: the per-pool checks moved out of `UpstreamCfg::validate` (endpoints, key, identity and the `sri/` rule, scheme, fee). Error messages keep their `upstream.<field>` wording for the primary and use `upstream.backup[<i>].<field>` for backups.
  - `UpstreamCfg` new fields:
    - `pub name: Option<String>` (default `None`);
    - `pub failover_secs: u64` (60);
    - `pub failback_secs: u64` (300);
    - `pub backup: Vec<PoolCfg>` (empty).
  - `UpstreamCfg::pools(&self) -> Vec<PoolCfg>`: the primary first, named `name` or else the host of `pool`, which is exactly what `config_terms` derives today; then the backups in order.
  - `UpstreamCfg::failover_warning(&self) -> Option<String>`: `Some` when `failover_secs × pools().len() > outage_solo_secs`.
  - `UpstreamCfg::validate` also checks:
    - `failover_secs ≥ 1`;
    - at most 8 backups;
    - explicit names match `[A-Za-z0-9._-]{1,64}`;
    - names unique across `pools()`;
    - `pool` endpoints unique across `pools()`.
  - `pub fn client_config(cfg: &UpstreamCfg, pool: &PoolCfg, max_target: Hash32) -> Result<ClientConfig>`

- [ ] **Step 1: Write the failing tests** in `config.rs`'s tests:
  - `upstream_backups_parse_and_validate`: a TOML with a primary and two `[[upstream.backup]]`:
    - `pools()` names `[host, "b1", "b2"]`;
    - a duplicate name is refused;
    - a duplicate `pool` endpoint is refused;
    - `scheme = "pplns"` on a backup is refused;
    - an unknown key in a backup is refused;
    - nine backups are refused;
    - `failover_secs = 0` is refused.
  - `an_old_upstream_config_is_unchanged`: the lab's shape (one pool, no new keys) parses, `pools()` has one entry named the pool's host, and `failover_warning()` is `None` (60 × 1 ≤ 600).
  - `failover_warning_when_pools_outlast_the_solo_window`: 3 pools × 300 s > 600 s gives `Some`.
- [ ] **Step 2: Write the failing terms tests** in `engine/fpps.rs`'s tests, next to its existing terms tests:
  - `config_terms_list_every_pool_in_order`: with one backup, `config_terms()`'s `pools` has 2 entries, the primary first, `pools[0]` unchanged from today.
  - `adding_a_backup_publishes_a_version_a_day_later`: on an engine with terms v1 in force, pushing a backup into `cfg.upstream` and calling `sync_terms()` publishes v2 with `effective_from = published + 86_400`.
  - `an_upgrade_with_no_backups_publishes_nothing`: the same engine with no config change: `sync_terms()` publishes nothing.
- [ ] **Step 3: Run to verify they fail.** `scripts/cargo.sh test -p hub-api config:: engine::fpps`.
- [ ] **Step 4: Implement.** Fix every `client_config(` caller (`sv2_upstream::run`, its tests). `config-check` prints, per pool:

```
# upstream pool 0 <name>: vetted (<entry>, verified <date>)
# upstream pool 1 <name>: custom
# upstream pool 2 <name>: custom (near miss: same endpoint as vetted <entry>, different key)
```

  using `PoolList::builtin(&cfg.network.chain)`, and then `# warning: <failover_warning>` when there is one.
- [ ] **Step 5: Run to verify they pass.** Same command, then `scripts/cargo.sh test -p hub-api` (nothing else broke).

---

### Task 4: Store schema 11

**Files:**
- Modify: `crates/hub-api/src/store.rs`:
  - `SCHEMA_VERSION = 11`;
  - `SCHEMA` gains the new table;
  - the migration list gains `"10"` and adds `pool_shares.pool` when missing;
  - the migration comment gains version 11;
  - put, list and count rows carry `pool`;
  - the new period functions;
  - open periods are closed in `Store::open`'s caller alongside outages.
- Modify: `crates/hub-api/src/state.rs` (`PoolShareRow.pool`, `PoolPeriodRow`).
- Modify: `crates/hub-api/src/engine.rs` (the restart path at ~line 786 also closes open periods with `"hub stopped"`).

**Interfaces:**
- Produces:
  - `pool_shares.pool TEXT` (NULL on older rows);
  - `PoolShareRow.pool: Option<String>`;
  - `PoolShareCount.pool: Option<String>` (`pool_share_counts` groups by `pool` too);
  - `CREATE TABLE IF NOT EXISTS upstream_pool_periods (id INTEGER PRIMARY KEY, pool TEXT NOT NULL, start_ms INTEGER NOT NULL, end_ms INTEGER, end_reason TEXT)`;
  - `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct PoolPeriodRow { pub id: i64, pub pool: String, pub start_ms: u64, pub end_ms: Option<u64>, pub end_reason: Option<String> }`;
  - `Store::open_pool_period(&mut self, pool: &str, start_ms: u64) -> Result<i64>`;
  - `Store::close_pool_period(&mut self, id: Option<i64>, end_ms: u64, reason: &str) -> Result<usize>` (`None` closes every open one);
  - `Store::pool_periods(&self, from_ms: u64, to_ms: u64) -> Result<Vec<PoolPeriodRow>>` (overlap, oldest first, same predicate as `outages`).

- [ ] **Step 1: Write the failing tests** in `store.rs`'s tests:
  - `pool_periods_round_trip`:
    - open, then close, then list in a window;
    - the overlap rule: a period ending before `from` is not listed;
    - `close_pool_period(None, …)` closes only open ones.
  - `a_pool_share_names_its_pool`: `put_pool_share` with `pool: Some("b1")`; `pool_shares` and `pool_share_counts` return it.
  - `version_10_migrates_to_11`: the existing migration-test pattern (the test near line 4557 that rebuilds an old schema): drop `upstream_pool_periods` and the `pool` column (recreate `pool_shares` without it), set the version to 10, reopen. The version reads 11 and the column and table exist.
- [ ] **Step 2: Run to verify they fail.** `scripts/cargo.sh test -p hub-api store::`.
- [ ] **Step 3: Implement.** Existing callers that build `PoolShareRow` set `pool: None` for now; Task 5 fills it.
- [ ] **Step 4: Run to verify they pass.** Same command.

---

### Task 5: Failover

**Files:**
- Modify: `crates/hub-api/src/sv2_upstream.rs`:
  - `LinkState` gains its fields;
  - `run` chooses the pool before each connect;
  - `session` polls `upstream_switch_due`;
  - the module doc describes the pools and failover.
- Modify: `crates/hub-api/src/engine.rs`:
  - the hooks below;
  - trouble tracking in `upstream_link_down` and `upstream_set_failed` (the Outage arm);
  - `upstream_job_active` opens a period and clears trouble;
  - `upstream_outage_begin` closes the open period;
  - `PoolShareRow` creation sets `pool`;
  - metrics.
- Modify: `crates/harness/tests/sv2.rs`:
  - generalise `start` to `start_with(scfgs: Vec<SimConfig>, bits, node, tweak: impl FnOnce(&mut HubConfig))`, keeping `start(scfg, bits, node)` as a wrapper;
  - `Hub.sims: Vec<Arc<Sim>>`, with `hub.sim` kept as the first.
- Modify: `crates/harness/src/sv2_sim.rs`: `pub fn backup_cfg(sim: &Sim, name: &str, user_identity: &str) -> PoolCfg`.

**Interfaces:**
- Consumes:
  - `UpstreamCfg::pools()` and `client_config(cfg, pool, max_target)` (Task 3);
  - `Store::{open_pool_period, close_pool_period}` (Task 4).
- Produces (engine, all `pub`):
  - `fn upstream_active_pool(&self) -> (usize, PoolCfg)`;
  - `fn upstream_switch_due(&mut self) -> Option<String>`: polled by `session` each declare tick.
    - It returns `Some("failing over to <next>")` when there is more than one pool and the active pool's trouble began at least `failover_secs` ago.
    - It records the target index and sets `sv2.switching` to that reason.
  - `fn upstream_next_pool(&mut self) -> usize`: called by `run` before each connect.
    - It applies a recorded switch.
    - With no session up (link down), it also fails over when the trouble is `failover_secs` old.
    - On a move it:
      - closes the open period with the reason;
      - counts `upstream_failovers`;
      - sets `trouble_ms = Some(now)` for the new pool;
      - logs the pool and its label;
      - raises `self.alert("upstream on backup <name> …")` when the new index is not 0.
    - It returns the active index.
  - `upstream_link_down(why)`: when `sv2.switching` is set, the outage reason is that string, verbatim; otherwise as today.
- `LinkState` fields (in `sv2_upstream.rs`):
  - `pub active: usize`;
  - `pub next_active: Option<usize>`;
  - `pub trouble_ms: Option<u64>`;
  - `pub period: Option<i64>`;
  - `pub switching: Option<String>`.
- Metrics:
  - `hb_upstream_active_pool{pool="<name>",index="<i>"} 1` for the active pool and 0 for the others;
  - `# TYPE hb_upstream_failovers_total counter`;
  - `# TYPE hb_upstream_failbacks_total counter` (counted in Task 6).
- `run`: when the index differs from the last session's, reset `backoff = 1`. It logs each pool's `PoolList::builtin` label once at start and warns on a near miss and on `failover_warning()`.

- [ ] **Step 1: Write the failing engine unit tests** in `engine.rs`'s tests. Build the engine with `Engine::with_clock` and a movable clock; the test module already builds engines (see the test near line 5442).
  - `one_pool_never_moves`: with no backups, after `upstream_link_down("x")` and the clock moved past `failover_secs`, `upstream_switch_due()` is `None` and `upstream_next_pool()` is 0.
  - `trouble_past_failover_secs_moves_to_the_next_pool_and_wraps`, with 3 pools:
    - link down;
    - clock +59 s: `upstream_next_pool() == 0`;
    - clock +2 s: `== 1`;
    - clock +60 s: `== 2`;
    - clock +60 s: `== 0`;
    - `metrics.upstream_failovers == 3`;
    - exactly one outage row.
  - `a_failing_job_set_in_a_session_asks_to_switch`: link up (a `ChannelInfo` as the existing tests build one), a failed set (`upstream_set_failed(…, "invalid-job")`), clock +60 s: `upstream_switch_due() == Some("failing over to b1")`, then `upstream_next_pool() == 1`.
- [ ] **Step 2: Run to verify they fail.** `scripts/cargo.sh test -p hub-api engine::tests`.
- [ ] **Step 3: Implement** the hooks, the state and `run`'s pool choice.
- [ ] **Step 4: Run to verify they pass.** Same command.
- [ ] **Step 5: Write the failing harness test** `a_dead_primary_fails_over_to_each_backup` in `sv2.rs`:
  - three sims;
  - `failover_secs = 2`, `outage_solo_secs = 30`;
  - one miner on the upstream port.
  - Stop the primary with `faults.refuse_setup = Some((Conn::Pool, "down"))` and `sim.disconnect(Conn::Pool)`. Within 15 s:
    - the active pool is 1;
    - the newest upstream job is a custom job;
    - new `pool_shares` rows have `pool == Some("b1")`;
    - `sims[1].accepted_shares() > 0`.
  - Stop `sims[1]` the same way: within 15 s the active pool is 2.
  - The `outages` rows: one per stop, each closed. Periods: `[primary, b1, b2]` in order, the first two closed with `"failing over to …"` or `"outage: …"`.
- [ ] **Step 6: Run it.** `scripts/cargo.sh test -p harness --test sv2 -- a_dead_primary`; expect PASS after the step 3 code. Fix until it does.

---

### Task 6: Failback

**Files:**
- Modify: `crates/hub-api/src/sv2_upstream.rs` (`probe_loop`, the constants, `LinkState.probe`).
- Modify: `crates/hub-api/src/engine.rs` (the probe hooks, failback in `upstream_switch_due` and `upstream_next_pool`, the backoff).
- Test: `crates/hub-api/src/engine.rs` tests; `crates/harness/tests/sv2.rs`.

**Interfaces:**
- Produces (in `sv2_upstream`):
  - `pub const PROBE_INTERVAL_MS: u64 = 60_000;`
  - `pub const FAILBACK_FLAP_MS: u64 = 3_600_000;`
  - `pub const FAILBACK_MAX_WAIT_MS: u64 = 21_600_000;`
  - `pub const FAILBACK_RESET_MS: u64 = 86_400_000;`
  - `#[derive(Debug, Default)] pub struct Probe { pub next_ms: u64, pub ok_since: Option<u64>, pub wait_ms: u64, pub ready_tip: Option<Hash32>, pub failed_back_ms: Option<u64>, pub primary_since: Option<u64> }`
  - `async fn probe_loop(engine: SharedEngine)`, spawned by `run`. Every second it asks `upstream_probe_due()`. On `Some(pool)` it runs `tokio::time::timeout(connect + reply timeouts, sv2_link::connect(client_config(...)))`, drops the handle, and reports `upstream_probe_result(ok)`. Nothing runs under the engine lock.
- Engine:
  - `fn upstream_probe_due(&mut self) -> Option<PoolCfg>`: `Some(primary)` when `active != 0`, `failback_secs > 0` and `now ≥ probe.next_ms`. It then sets `next_ms = now + PROBE_INTERVAL_MS`.
  - `fn upstream_probe_result(&mut self, ok: bool)`: a failure clears `ok_since`; a success sets `ok_since` if unset.
  - Failback in `upstream_switch_due`:
    - When `ok_since + wait_ms ≤ now`, record `ready_tip` (the tip then).
    - When the tip differs from `ready_tip`, return `Some("failing back to <primary>")` with target 0.
    - `wait_ms` starts at `failback_secs × 1000`.
  - On applying a failback, `upstream_next_pool`:
    - counts `upstream_failbacks`;
    - sets `failed_back_ms = now`;
    - clears `ok_since`.
  - On a failover off pool 0 within `FAILBACK_FLAP_MS` of `failed_back_ms`, `wait_ms = min(2 × wait_ms, FAILBACK_MAX_WAIT_MS)`.
  - In `upstream_job_active` on pool 0:
    - set `primary_since` if unset;
    - when `now − primary_since ≥ FAILBACK_RESET_MS`, reset `wait_ms`.
  - Trouble on pool 0 clears `primary_since`.

- [ ] **Step 1: Write the failing engine unit tests:**
  - `no_probe_on_the_primary_or_with_failback_off`: on pool 0, `upstream_probe_due()` is `None`; on pool 1 with `failback_secs = 0`, it is `None` too.
  - `passing_probes_fail_back_at_the_next_tip`:
    - on pool 1;
    - the probe is due, then `upstream_probe_result(true)`;
    - clock +299 s: no switch;
    - +2 s: still none (the same tip);
    - the chain moves to a new tip: `Some("failing back to <primary>")`;
    - `upstream_next_pool() == 0`;
    - `metrics.upstream_failbacks == 1`.
  - `a_failed_probe_restarts_the_wait`: ok, then +200 s, a failure, then ok, then +200 s: no switch; +101 s and a new tip: a switch.
  - `a_primary_that_fails_after_failback_doubles_the_wait`:
    - after a failback, trouble on pool 0 and +60 s: failover to 1, and `probe.wait_ms == 600_000`;
    - repeat until it caps at `21_600_000`;
    - then 24 h of jobs on pool 0 resets it to `300_000`.
- [ ] **Step 2: Run to verify they fail.** `scripts/cargo.sh test -p hub-api engine::tests`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Write the harness test** `the_hub_fails_back_to_its_primary` in `sv2.rs`:
  - two sims;
  - `failover_secs = 2`, `failback_secs = 3`;
  - a shorter probe interval: `LinkState.probe_interval_ms` (not a config key) defaults to `PROBE_INTERVAL_MS`, and the test sets it to 1000 through the engine lock before stopping the primary.
  - Stop the primary: the hub is on b1.
  - Restore it (clear the faults), then mine a block on the `SimChain` after 5 s. Within 20 s:
    - the hub is on pool 0;
    - one outage row has reason `"failing back to <primary name>"` and lasts under 10 s;
    - `hb_upstream_failbacks_total 1` is in `/metrics`.
- [ ] **Step 6: Run it.** `scripts/cargo.sh test -p harness --test sv2 -- fails_back`.

---

### Task 7: Every port to the federation

**Files:**
- Modify: `crates/hub-api/src/split.rs`:
  - `Router::allowed`: a `Serves::One(Path::Upstream)` router may mine `Path::Federation` when `bps == 0`;
  - doc comments.
- Modify: `crates/hub-api/src/stratum.rs`:
  - `Feeds::for_listener` gives an upstream-only port the federation feed;
  - `Session::route` for `One(Upstream)` returns `(0, [0, 0])` while `upstream_routes_federation()`, else `(self.bps, [0, 0])`;
  - `Session::reroute` runs for `One(Upstream)` too.
- Modify: the outage alert strings in `crates/hub-api/src/engine.rs` (`"… then every port mines the federation"` and `"… every port routes all work to the federation until a pool takes jobs again"`), and the docs that say only split ports move: `config.rs` `outage_solo_secs`, the `sv2_upstream.rs` module doc, `state.rs` `OutageRow`, `docker/monitoring/alerts.yml` `UpstreamLinkDown`.
- Modify: `crates/harness/tests/sv2.rs` (`an_outage_falls_back_to_solo_then_to_the_federation` and the module doc: the upstream-port miner moves to the federation and back).

**Interfaces:**
- Consumes: `Engine::upstream_routes_federation()` (unchanged).
- Passwords are unchanged: `parse_password` on an upstream-only port still refuses `path=federation` and splits below 100.

- [ ] **Step 1: Write the failing router test.** In `split.rs`, replace the tail of `router_reroutes_when_the_upstream_path_closes_and_reopens` ("an upstream port has nowhere to go") with:

```rust
let mut r = Router::new(Serves::One(U));
r.record(F, job(1, 1, true));
r.record(U, job(2, 1, true));
assert_eq!(r.start(ALL_BPS, [0, 0]).unwrap().path, U);
let s = r.reroute(0).unwrap();
assert_eq!((s.path, s.clean, s.switched), (F, false, true));
let s = r.on_job(U, job(3, 2, true), ALL_BPS, [0, 0]).unwrap();
assert_eq!((s.path, s.clean), (U, true));
// Outside an outage it never mines the federation.
let s = r.on_job(F, job(4, 2, false), ALL_BPS, [0, 0]);
assert!(s.is_none());
```

  Add `an_upstream_port_still_refuses_federation_passwords` next to the existing port-password tests (around line 529): `path=federation` and `split=50` on `Serves::One(Path::Upstream)` are still `Err`.
- [ ] **Step 2: Run to verify it fails.** `scripts/cargo.sh test -p hub-api split::`.
- [ ] **Step 3: Implement** the split.rs and stratum.rs changes and the strings.
- [ ] **Step 4: Run to verify it passes.** Same command.
- [ ] **Step 5: Update the harness test.** In `an_outage_falls_back_to_solo_then_to_the_federation`:
  - past routing, `hub.receipts_after(&solo.id, settled)` is `(>0, 0)`;
  - after the outage ends, the upstream-port miner's receipts after `back + 1_000` are upstream only;
  - the module doc says every port moves.
- [ ] **Step 6: Write the harness test** `every_pool_down_routes_every_port`:
  - three sims, `failover_secs = 1`, `outage_solo_secs = 6`;
  - stop all three;
  - after routing: the upstream-port miner earns federation receipts, the hub has cycled at least once through the pools (`metrics.upstream_failovers ≥ 3`), and there is exactly one outage row;
  - restore `sims[0]`: the outage ends, and the upstream-port miner mines upstream again.
- [ ] **Step 7: Run.** `scripts/cargo.sh test -p harness --test sv2`; the whole file passes.

---

### Task 8: The engine's routing balance matches the cap

**Files:**
- Modify: `crates/hub-api/src/sv2_upstream.rs` (`LinkState.day_outages: Vec<hubledger::outage::OutageSpan>`).
- Modify: `crates/hub-api/src/engine.rs`:
  - the work-crediting site (~line 2546): `if self.sv2.outage.is_none()` becomes `if !self.outage_left_out(now)`;
  - `upstream_outage_begin` and `upstream_outage_end` keep `day_outages`;
  - `Engine::new` loads today's outages from the store.

**Interfaces:**
- Consumes: `hubledger::outage::{left_out, is_left_out, MAX_OUTAGE_SECS_PER_DAY, OutageSpan}`.
- Produces: `fn outage_left_out(&mut self, now: u64) -> bool`. It drops spans that ended before today's 00:00 UTC, then evaluates `is_left_out(&left_out(&day_outages, MAX_OUTAGE_SECS_PER_DAY * 1000, now + 1), now)`.

- [ ] **Step 1: Write the failing test** `outage_work_counts_again_past_six_hours_a_day` in `engine.rs`'s tests:
  - moved clock at 01:00 UTC;
  - `upstream_outage_begin("test")`;
  - credit a share: the worker's `today` work is unchanged;
  - clock +6 h + 1 s: credit a share; `today` grows by its weight.
  - Use the existing test helpers for crediting a share, as the stratum and engine tests do (`submit` with a ground nonce, or the existing direct-credit helper if one exists; follow the nearest test that reads `w.today`).
- [ ] **Step 2: Run to verify it fails.** `scripts/cargo.sh test -p hub-api engine::tests::outage_work`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify it passes.**

---

### Task 9: Rule 10's cap and the pool labels in the auditor

**Files:**
- Modify: `crates/auditor/src/split.rs`:
  - `tally` takes left-out intervals;
  - `check` builds them with `hubledger::outage::left_out(spans, cap_ms, until)`, where `until = max(clock now, newest receipt) + 1`;
  - `SplitDay` gains `outage_secs: u64` and `left_out_secs: u64`;
  - the failure text names them when `outage_secs > cap`;
  - the module doc describes the cap.
- Modify: `crates/auditor/src/lib.rs`:
  - `AuditConfig.max_outage_secs_per_day: Option<u64>`;
  - the module doc's list of capped figures;
  - `AuditReport.upstream_pools: Vec<PoolSeen>`.
- Modify: `crates/auditor/src/main.rs` (`RulesCfg.max_outage_secs_per_day`; the pools printed in the report).
- Modify: `crates/auditor/src/upstream.rs` (where rule 8 reads the terms, fill `upstream_pools` from the newest version in force, labelled by `hub_api::pools::PoolList::builtin(&cfg.chain)`).
- Modify: every `AuditConfig { … }` literal (add `max_outage_secs_per_day: None`):
  - `crates/auditor/src/mock.rs`;
  - `crates/harness/src/devnet.rs`;
  - `crates/harness/tests/{fpps,node,node_link,relay,rotation,split_auto,sv2,two_hubs}.rs`.
- Modify: `examples/auditor.toml` (the key, commented, with its default).

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, Serialize, Deserialize)] pub struct PoolSeen { pub name: String, pub mining_url: String, pub label: String, pub verified: Option<String> }`;
  - `pub fn tally(federation: &[(u64, u32)], upstream: &[(u64, u32)], left_out: &[(u64, u64)]) -> BTreeMap<u64, Tally>`.
- Failure text, appended when the day's listed outage passes the cap:
  `"; the hub listed {outage_secs} s of outage that day, {left_out_secs} s left out (max_outage_secs_per_day {cap})"`

- [ ] **Step 1: Write the failing mock tests** in `auditor::mock`, following the existing rule-10 mock tests' setup. Mock a hub listing a 10-hour outage on one day, during which a `split = 100` miner's receipts are all federation, outside upstream.
  - `rule_10_leaves_out_at_most_the_cap`: with the default, the day fails, and the failure text contains `36000 s of outage` and `21600 s left out`.
  - `rule_10_passes_an_outage_under_the_cap`: a 2-hour outage on the same shape passes.
  - `rule_10_cap_is_the_miners`: the 10-hour day with `max_outage_secs_per_day = Some(43_200)` passes.
  - Each mock day must hold at least `DAY_MIN_RECEIPTS` (500) counted receipts.
- [ ] **Step 2: Write the failing unit test** in `split.rs`: `tally` with intervals `[(10, 20)]` leaves out a receipt at 10 and counts the ones at 9 and 20.
- [ ] **Step 3: Run to verify they fail.** `scripts/cargo.sh test -p auditor`.
- [ ] **Step 4: Implement**, including the report labels and the config key.
- [ ] **Step 5: Run to verify they pass.** `scripts/cargo.sh test -p auditor`, then `scripts/cargo.sh build --workspace --tests` (every literal updated).

---

### Task 10: The `fake_outage` cheat

**Files:**
- Modify: `crates/hub-api/src/config.rs` (`CheatFlags.fake_outage`, and in `any()`).
- Modify: `crates/hub-api/src/engine.rs`. With the cheat:
  - the first custom job the pool takes opens an outage with reason `"link lost: fake"`;
  - it is routed at once (`routed_ms = start_ms`);
  - later custom jobs never end it.
- Modify: `crates/harness/tests/sv2.rs`.
- Modify: the repository invariants's cheat list (`fake_outage` (rule 10) in `tests/sv2.rs`).

- [ ] **Step 1: Write the failing harness test** `fake_outage_is_caught_by_rule_10_and_a_real_outage_passes`. It uses the `audit` helper `sv2.rs` already has (the federation audit around line 300), with `split = Some(Split::Fixed(10_000))` and `max_outage_secs_per_day = Some(5)`.
  - **The cheating hub.** One upstream-port miner mines until it has at least 600 receipts. Audit it: rule 10 fails, naming the listed outage.
  - **An honest hub,** with no cheat. One upstream-port miner; a real outage (refused declarations) for 8 s with `outage_solo_secs = 3`; then at least 600 more receipts. Audit with the default cap: rule 10 passes.
- [ ] **Step 2: Run to verify it fails.** `scripts/cargo.sh test -p harness --test sv2 -- fake_outage` (compile error: no such flag).
- [ ] **Step 3: Implement the cheat.**
- [ ] **Step 4: Run to verify it passes.**

---

### Task 11: FPPS across a failover, and rule 8 with a backup added

**Files:**
- Modify: `crates/harness/tests/fpps.rs`:
  - `start` takes a backup count;
  - a second sim as a backup;
  - the module doc.

- [ ] **Step 1: Write the test** `a_failover_mid_day_passes_rules_8_and_9`:
  - The `two_days` flow, with a backup sim.
  - Partway through day 1, stop the primary: the hub fails over (`failover_secs = 2`) and the miners keep mining upstream on b1.
  - Mid-run, push a second backup into `engine.cfg.upstream.backup` and call `sync_terms()`. A version 2 is published, effective 24 h later.
  - Move the day on and settle, as the honest test does, then pay.
  - The upstream audits pass rules 1–5, 8 and 9 for both miners.
- [ ] **Step 2: Run.** `scripts/cargo.sh test -p harness --test fpps`; the whole file passes.

---

### Task 12: API, statements, `/hub`, alerts and the web UI

**Files:**
- Modify: `crates/hub-api/src/engine.rs`:
  - `upstream_body`: `"active_pool"`, and `"pools": [{name, label}]` (the existing primary fields unchanged);
  - `upstream_pools_body`;
  - `upstream_statements_body`: per day `"pools"` and `"periods"`.
- Modify: `crates/hub-api/src/api.rs` (`.route("/upstream/pools", get(upstream_pools))`, with the same window parsing and signing as `/upstream/outages`).
- Modify: `docs/openapi.yaml` (`/upstream/pools`; the new fields).
- Modify: `docker/monitoring/alerts.yml`: `UpstreamOnBackup`, `expr: max(hb_upstream_active_pool{index!="0"}) == 1`, `for: 5m`, warning; its summary: "The hub mines for a backup pool".
- Modify: `web/hb.js` (`HB.upstreamPool`), `web/app.js` (a hub-strip item), `web/hb.test.js`.
- Modify: `docs/operator.md`'s alert table (`UpstreamOnBackup`).

**Interfaces:**
- `pub fn upstream_pools_body(&self, from_ms: u64, to_ms: u64) -> Result<Value, ApiError>` returns:

```json
{ "from_ms": 0, "to_ms": 0, "active": "b1",
  "pools": [{ "name": "", "pool": "", "jds": "", "authority_pubkey": "", "user_identity": "",
              "scheme": "fpps", "pool_fee_bps": 0, "label": "vetted|custom",
              "verified": "YYYY-MM-DD|null", "near_miss": "entry|null" }],
  "periods": [{ "pool": "", "start_ms": 0, "end_ms": null, "end_reason": null }] }
```

- Statements, per day:
  - `"pools": { "<name or \"unknown\">": { "<verdict>": count, … } }` from `PoolShareCount.pool`;
  - `"periods"`, overlapping that day, as in `/upstream/pools`.
- `HB.upstreamPool(u)`:
  - `null` without `u.pools` or with it empty;
  - else `"<active> (<label>)"`;
  - plus `", backup <i> of <n−1>"` when the active pool's index is above 0.
- `app.js` adds `['upstream pool', esc(HB.upstreamPool(hub.upstream))]` to the hub strip when it is not null.

- [ ] **Step 1: Write the failing tests:**
  - in `web/hb.test.js`:
    - `HB.upstreamPool({active_pool: 'a', pools: [{name: 'a', label: 'vetted'}, {name: 'b', label: 'custom'}]}) === 'a (vetted)'`;
    - with `active_pool: 'b'`: `'b (custom), backup 1 of 1'`;
    - `null` for `{pool: null}`.
  - in `engine.rs`'s tests: `upstream_pools_serves_labels_and_periods`. One backup; an opened and closed period; the body's `pools[1].label == "custom"`, `active` and `periods.len() == 1`.
- [ ] **Step 2: Run to verify they fail.** `node web/hb.test.js`; `scripts/cargo.sh test -p hub-api upstream_pools`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify they pass.** Same commands, then extend the failover harness test (Task 5): `/upstream/pools` verifies its signature, lists 3 pools and names `active`.

---

### Task 13: The installer

**Files:**
- Modify: `scripts/hub-up.sh`:
  - the usage text;
  - the flags `--pool NAME=ACCOUNT` (repeatable) and `--split-default auto|0..100`;
  - the wizard's pool questions after the mode question;
  - the `[upstream]` and `[[upstream.backup]]` it writes;
  - port 3333 becomes `path = "split"` when a pool is set;
  - `[split] default`;
  - the same-command echo includes the new flags.
- Create: `scripts/test-hub-up.sh`.

**Interfaces:**
- The pools file: `${HB_POOLS_DIR:-pools}/$CHAIN.toml`, parsed with `sed`/`awk` into the entries' fields (TOML strings and integers only, one key per line, as the shipped files are written).
- `--pool NAME=ACCOUNT`: the name must be an entry's (`die "no vetted pool NAME in pools/CHAIN.toml"`), and the account must be 1–255 bytes, `plain`.
- Custom pools are wizard-only. The wizard asks:
  - name;
  - mining URL;
  - JDS URL;
  - authority key;
  - fee in bps;
  - account.

  Each answer is checked with the same regexes as other values: `host:port`, a base58 key of 40–60 characters, a fee of 0–10000. The authority key is only shape-checked; the hub validates it at start (my call, §6).
- Written config:
  - the first pool as `[upstream]`, with `name`, `pool`, `jds`, `authority_pubkey`, `user_identity`, `scheme = "fpps"` and `pool_fee_bps`;
  - each further pool as `[[upstream.backup]]`;
  - no `payout_address`;
  - `[split] default = "auto"` when federated, `"100"` when standalone, unless `--split-default` says otherwise;
  - the `[[stratum]]` path `"split"`.
- With no pool, the config is what it writes today, byte for byte.

- [ ] **Step 1: Write `scripts/test-hub-up.sh`.**
  - It runs in the dev container after `scripts/cargo.sh build -p hub-api`.
  - It makes a scratch copy of the repo's `scripts/` and `networks/`, and a test `pools/signet.toml` with two entries. The keys come from `hb-hub`, or are fixed valid base58check keys written in the script.
  - It puts a stub `docker` first on `PATH`. The stub:
    - answers `info` with nothing;
    - answers `compose … exec … bitcoin-cli … getblockcount` with `1`;
    - answers `getnewaddress` with a fixed signet bech32 address;
    - succeeds on everything else.
  - It runs four cases, each in its own scratch dir, with `--no-start`:
    - (a) `--chain signet --host h --standalone --pool vetA=acct1`;
    - (b) the wizard (`--wizard`) with piped answers choosing a custom pool;
    - (c) `--pool vetA=acct1 --pool vetB=acct2` (a backup);
    - (d) an empty pools list: the wizard says none is vetted, and the choice is none.
  - For each case, it rewrites `/etc/hashbridge/` to the scratch `config/` in `hub.toml`, then runs `/target/debug/hb-hub --config config/hub.toml config-check`. It asserts with `grep`:
    - (a): `pool = "<A's mining_url>"`, `user_identity = "acct1"`, `path = "split"`, `default = "100"`, and `upstream pool 0 vetA: vetted`;
    - (b): `custom`;
    - (c): `[[upstream.backup]]` and `upstream pool 1 vetB: vetted`;
    - (d): no `[upstream]`, and `path = "federation"`.
  - It prints `ok` per case and exits non-zero on the first failure.
- [ ] **Step 2: Run it to verify it fails.** `docker run … bash scripts/test-hub-up.sh` (the same container `scripts/cargo.sh` uses). Expected: case (a) fails on an unknown option `--pool`.
- [ ] **Step 3: Implement** the flags, the wizard and the writing.
- [ ] **Step 4: Run it to verify it passes.** All four print `ok`.

---

### Task 14: Docs

**Files:**
- `docs/tdr/06-*.md`: §5.2 and §5.10 point to TDR 06b.
- `docs/implementation-status.md`:
  - amendment 43, this design as built, with the §4.9 revision (the cap counts all listed outage time);
  - the "Built and tested" entries;
  - the "Not started" entries: verified mainnet pools (phase plan 4.2) and make-before-break.
- `docs/operator.md`:
  - pools and backups;
  - failover and failback;
  - the vetted list and labels;
  - choosing `failover_secs` against `outage_solo_secs`;
  - `/upstream/pools`.
- `docs/miner-guide.md`:
  - what an outage does to an upstream-only miner;
  - auditing with `split = 100`;
  - `max_outage_secs_per_day`.
- `CHANGELOG.md`.
- the repository invariants: the `sv2_upstream` line in Architecture (backups, failover and failback, `hubledger::outage`, `hub_api::pools`), and the new test names in Commands.

- [ ] **Step 1: Write them.**
- [ ] **Step 2: Check the links resolve.** `grep -o '\](\([^)]*\))' docs/operator.md docs/miner-guide.md`; every file named exists.

---

### Task 15: Verify, lab run, commit

- [ ] **Step 1: Lint and format.** `scripts/cargo.sh fmt --all -- --check` and `scripts/cargo.sh clippy --workspace --all-targets -- -D warnings`. Both clean.
- [ ] **Step 2: The whole suite.** `scripts/cargo.sh test --workspace` (in the background; about 10 min). All pass.
- [ ] **Step 3: The other implementations.** `python -I tools/pyledger/pyledger.py fixtures/v1` passes unchanged, and `node web/hb.test.js` passes.
- [ ] **Step 4: The lab: build and start the backup.** Sync to the server and build the hub image as `hashbridge:0.1-pools`, keeping `hashbridge:0.1-dupes5` as the rollback.
  - Add a second pool, `sv2-pool-b`, to `lab/docker-compose.yml` (profile `sv2`): its own `sv2/pool-b.toml`, written by `lab/sv2-up.sh` with its own authority key from `sv2-key.py sv2 authority-b`, on the same `pool-bitcoind` IPC.
  - Add it as `[[upstream.backup]]` in the lab hub's config, with `failover_secs = 60` and `failback_secs = 300`.
  - Copy the database first: `hub-auto2.sqlite.pre-pools`.
- [ ] **Step 5: The lab: run the switches.** Wake the S21 (Low Power, per the lab rules), then:
  - stop `sv2-pool`: the hub fails over within about 70 s, and the S21's shares go to `sv2-pool-b`;
  - start it again: the hub fails back within about 6 min, at a tip;
  - stop both: after 600 s every port routes to the federation;
  - start both: the hub is back upstream.
  - Check `/upstream/pools`, `/upstream/outages` and the metrics.
- [ ] **Step 6: The lab: audit.**
  - The S21's federation audit (rules 1–7 and 10, `FROM_HEIGHT=30051`) and upstream audit (rules 1–5, 8 and 9) both pass.
  - Put the S21 back to Sleep.
  - Record the image and the database copy in the `lab-hub-state` memory.
- [ ] **Step 7: Commit, asked first.** Ask the user (AskUserQuestion) to commit the design, plan and build as one commit. On a yes:

```bash
git add -A docs/tdr/06b-upstream-pools.md docs/superpowers/plans/2026-11-06-upstream-pools.md pools crates scripts web docs docker examples CHANGELOG.md the repository invariants lab
git commit -m "Backup upstream pools, a vetted pool list, and every port to the federation in an outage

```
