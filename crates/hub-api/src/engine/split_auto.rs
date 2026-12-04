//! `split=auto` (TDR 06 §5.4, build step 6): the federation fraction `f_t`
//! from the share chain (`hubledger::split_auto`, method `hb-auto-1`).
//!
//! - **Which hubs.** `split=auto` is offered on a split port when the hub has
//!   `[upstream]`, whose terms (kind 1383) publish the parameters
//!   (`share_interval_s`, `target_blocks_per_month`, `floor_bps`), and the
//!   node's read API (`[sidecar] api_url`), where it reads the share chain.
//!   Without them a split port's default cannot be auto and `split=auto` is
//!   refused at authorize ([`crate::config::HubConfig::auto_offered`]).
//! - **One value a day.** UTC day `t` routes auto workers to `s = 1 − f_t`,
//!   `f_t` from day `t − 1`'s main-chain shares, once that day is final (the
//!   share chain's median time past has passed its end, with ten shares on
//!   top), under the split parameters of the terms in force at day `t`'s
//!   start. The hub computes it once, stores it (`split_auto`, schema 7) and
//!   serves it at `GET /split/auto`. Until it has today's value (just after
//!   00:00 UTC, or while the share chain stalls) auto carries the prior day's
//!   fraction `f_{t-1}` clamped to the floor (or routes at the floor,
//!   `s = 1 − floor`, before any day has been computed); the routing balances
//!   the day's work, so the day still ends near `1 − f_t` once the value
//!   arrives.
//! - **Off the engine lock.** The share chain reads run in a loop ([`run`])
//!   that plans under the lock, reads the node's API without it and applies
//!   the result under it, dropping it if the day moved meanwhile, as the FPPS
//!   accounting loop does.

use super::*;
use crate::p2pool_api::NodeApi;
use crate::SharedEngine;
use hubledger::split_auto::{self as sa, AutoDay, AutoParams, ALL_BPS};

/// How long before a day that is not final is tried again.
const NOT_FINAL_RETRY_MS: u64 = 10_000;
const ERROR_RETRY_MS: u64 = 30_000;

/// The newest value and the retry state; the store has the durable copy.
#[derive(Debug, Default)]
pub(super) struct AutoState {
    pub latest: Option<AutoDayRow>,
    pub next_try_ms: u64,
    pub last_error: Option<String>,
}

/// What the loop reads next ([`Engine::auto_plan`]).
#[derive(Debug, Clone)]
pub struct AutoPlan {
    /// The day whose value is due (today).
    pub day: u64,
    pub params: AutoParams,
    pub terms_seq: u32,
}

/// Today's auto routing, as `/hub` and `/split/auto` show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoToday {
    /// The day's value is computed: `f_bps`, the upstream fraction `1 − f`.
    Computed { f_bps: u16, upstream_bps: u16 },
    /// Not yet (the day before is not final, or the read failed): auto
    /// carries the prior day's fraction (or routes at the floor when none
    /// exists) meanwhile.
    Pending { upstream_bps: u16 },
    /// No terms in force publish split parameters (a version from before
    /// step 6): auto routes at the configured floor.
    NoTerms { upstream_bps: u16 },
}

impl AutoToday {
    pub fn upstream_bps(self) -> u16 {
        match self {
            AutoToday::Computed { upstream_bps, .. }
            | AutoToday::Pending { upstream_bps }
            | AutoToday::NoTerms { upstream_bps } => upstream_bps,
        }
    }
}

impl Engine {
    /// Whether this hub offers `split=auto` on its split ports, computing
    /// `f_t` from the share chain (TDR 06 §5.4).
    pub fn auto_available(&self) -> bool {
        self.cfg.auto_offered()
            && self
                .cfg
                .stratum
                .iter()
                .any(|s| HubConfig::serves(s) == crate::split::Serves::Both)
    }

    /// The split of a worker whose password names none (`[split] default`).
    pub fn default_split(&self) -> Split {
        self.cfg.default_split().unwrap_or(Split::FEDERATION)
    }

    /// The split parameters day `day` uses and the terms version they come
    /// from: the version in force at the day's start, or version 1 on its
    /// first day.
    pub fn auto_params_for(&self, day: u64) -> Option<(u32, AutoParams)> {
        sa::params_for_day(&self.terms, day)
    }

    /// Today's auto routing.
    pub fn auto_today(&self) -> AutoToday {
        let day = self.now() / DAY_MS;
        match &self.auto.latest {
            Some(r) if r.auto.day == day => AutoToday::Computed {
                f_bps: r.auto.f_bps,
                upstream_bps: r.auto.upstream_bps,
            },
            prior => match self.auto_params_for(day) {
                Some((_, p)) => {
                    let floor = p.floor_bps.min(ALL_BPS);
                    let f_carried = match prior {
                        Some(r) if r.auto.day < day => r.auto.f_bps.max(floor).min(ALL_BPS),
                        _ => floor,
                    };
                    AutoToday::Pending {
                        upstream_bps: ALL_BPS - f_carried,
                    }
                }
                None => AutoToday::NoTerms {
                    upstream_bps: ALL_BPS - self.cfg.split.auto_floor_bps.min(ALL_BPS),
                },
            },
        }
    }

    /// The upstream fraction a split routes to now, in basis points:
    /// `split=<n>`'s own, or `split=auto`'s for today ([`Self::auto_today`]).
    /// The `skew_split` cheat takes 300 bps of every split strictly between
    /// 0 and 100% to the federation.
    pub fn split_bps(&self, split: Split) -> u16 {
        let bps = match split {
            Split::Fixed(b) => b.min(ALL_BPS),
            Split::Auto => self.auto_today().upstream_bps(),
        };
        if self.cfg.cheats.skew_split && bps > 0 && bps < ALL_BPS {
            bps.saturating_sub(300)
        } else {
            bps
        }
    }

    /// Step 1 of the loop, under the engine lock: today's value, when it is
    /// due and not yet computed.
    pub fn auto_plan(&self) -> Option<AutoPlan> {
        if !self.auto_available() || self.storage_error.is_some() {
            return None;
        }
        let now = self.now();
        if now < self.auto.next_try_ms {
            return None;
        }
        let day = now / DAY_MS;
        if self.auto.latest.as_ref().is_some_and(|r| r.auto.day >= day) {
            return None;
        }
        let (terms_seq, params) = self.auto_params_for(day)?;
        Some(AutoPlan {
            day,
            params,
            terms_seq,
        })
    }

    /// Step 3, under the lock: store the value read for `plan`, unless the
    /// day moved meanwhile.
    pub fn apply_auto(&mut self, plan: &AutoPlan, read: Result<Option<AutoDay>, String>) {
        if self.storage_error.is_some() {
            return;
        }
        let now = self.now();
        if now / DAY_MS != plan.day
            || self
                .auto
                .latest
                .as_ref()
                .is_some_and(|r| r.auto.day >= plan.day)
        {
            tracing::debug!(day = plan.day, "the auto day moved while reading: dropped");
            return;
        }
        let auto = match read {
            Ok(Some(a)) => a,
            Ok(None) => {
                self.auto.next_try_ms = now + NOT_FINAL_RETRY_MS;
                return;
            }
            Err(e) => {
                let fallback = if self
                    .auto
                    .latest
                    .as_ref()
                    .is_some_and(|r| r.auto.day < plan.day)
                {
                    "carrying the prior day's fraction"
                } else {
                    "routing at the floor"
                };
                let msg = format!(
                    "split=auto for {}: reading the share chain: {e}; auto is {fallback} meanwhile",
                    sv2_upstream::day_label(plan.day)
                );
                if self.auto.last_error.as_ref() != Some(&msg) {
                    self.auto.last_error = Some(msg.clone());
                    self.alert(msg);
                }
                self.auto.next_try_ms = now + ERROR_RETRY_MS;
                return;
            }
        };
        let row = AutoDayRow {
            auto,
            terms_seq: plan.terms_seq,
            computed_ms: now,
        };
        if let Err(e) = self.store.put_split_auto(&row) {
            self.storage_failed("split auto", e);
            return;
        }
        tracing::info!(
            day = %sv2_upstream::day_label(plan.day),
            f_bps = row.auto.f_bps,
            upstream_bps = row.auto.upstream_bps,
            shares = row.auto.shares,
            "split=auto: today's federation fraction"
        );
        self.auto.last_error = None;
        self.auto.latest = Some(row);
    }

    /// `/hub`'s `split`: the default, and auto's parameters and today's value.
    pub(super) fn split_hub_body(&self) -> Value {
        let p = self.cfg.split.auto_params();
        let auto = if self.auto_available() {
            let day = self.now() / DAY_MS;
            json!({
                "available": true,
                "method": sa::METHOD,
                "share_interval_s": p.share_interval_s,
                "target_blocks_per_month": p.target_blocks_per_month,
                "floor_bps": p.floor_bps,
                "terms_seq": self.auto_params_for(day).map(|v| v.0),
                "today": self.auto_today_json(day),
            })
        } else {
            json!({
                "available": false,
                "why": if self.cfg.upstream.is_none() {
                    "no [upstream] terms publish its parameters"
                } else {
                    "no node read API ([sidecar] api_url) to read the share chain from"
                },
            })
        };
        json!({ "default": self.default_split().label(), "auto": auto })
    }

    fn auto_today_json(&self, day: u64) -> Value {
        let (status, f, up) = match self.auto_today() {
            AutoToday::Computed {
                f_bps,
                upstream_bps,
            } => ("computed", Some(f_bps), upstream_bps),
            AutoToday::Pending { upstream_bps } => ("pending", None, upstream_bps),
            AutoToday::NoTerms { upstream_bps } => ("no_terms", None, upstream_bps),
        };
        json!({
            "day": sv2_upstream::day_label(day),
            "status": status,
            "f_bps": f,
            "upstream_bps": up,
        })
    }

    /// `GET /split/auto?from=&to=`: each computed UTC day in `[from_ms,
    /// to_ms)` with its value and inputs, and today's routing.
    pub fn split_auto_body(&self, from_ms: u64, to_ms: u64) -> Result<Value, ApiError> {
        if !self.auto_available() {
            return Err(ApiError::NotFound(
                "this hub does not offer split=auto (it needs [upstream] and [sidecar] api_url, and a split port)"
                    .into(),
            ));
        }
        let (from_day, to_day) = (from_ms / DAY_MS, to_ms.saturating_sub(1) / DAY_MS);
        let rows = self
            .store
            .split_auto_days(from_day, to_day)
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
        let day = self.now() / DAY_MS;
        Ok(json!({
            "method": sa::METHOD,
            "params": self.cfg.split.auto_params(),
            "today": self.auto_today_json(day),
            "from_ms": from_ms,
            "to_ms": to_ms,
            "days": rows.iter().map(auto_row_json).collect::<Vec<_>>(),
        }))
    }

    /// The split=auto metrics.
    pub(super) fn auto_metrics(&self) -> String {
        if !self.auto_available() {
            return String::new();
        }
        let today = self.auto_today();
        let pending = !matches!(today, AutoToday::Computed { .. });
        format!(
            "# TYPE hb_split_auto_upstream_bps gauge\nhb_split_auto_upstream_bps {}\n\
             # TYPE hb_split_auto_pending gauge\nhb_split_auto_pending {}\n",
            today.upstream_bps(),
            pending as u8
        )
    }
}

/// A stored day as `/split/auto` serves it.
pub fn auto_row_json(r: &AutoDayRow) -> Value {
    let a = &r.auto;
    json!({
        "day": a.day,
        "label": sv2_upstream::day_label(a.day),
        "from_day": a.from_day,
        "terms_seq": r.terms_seq,
        "params": a.params,
        "range": { "lo": a.lo, "hi": a.hi },
        "shares": a.shares,
        "left_out": a.left_out,
        "first": a.first,
        "last": a.last,
        "mean_q64": a.mean_q64,
        "expected_milli": a.expected_milli,
        "f_bps": a.f_bps,
        "upstream_bps": a.upstream_bps,
        "computed_ms": r.computed_ms,
    })
}

/// Step 2 of the loop, outside the engine lock: day `plan.day − 1`'s shares
/// from the node's read API and the value they give; `Ok(None)` while that
/// day is not final.
pub fn read_auto(plan: &AutoPlan, api: &mut NodeApi) -> Result<Option<AutoDay>, String> {
    sa::compute(api, plan.day, &plan.params)
}

/// The split=auto loop, beside the drivers on a hub that offers it: each
/// round plans under the engine lock ([`Engine::auto_plan`]), reads the
/// node's share chain outside it ([`read_auto`], on a blocking thread) and
/// applies the result under it ([`Engine::apply_auto`]).
pub async fn run(engine: SharedEngine, poll_ms: u64) {
    let (url, user, password, chain) = {
        let e = engine.lock().unwrap();
        (
            e.cfg.sidecar.api_url.clone().unwrap_or_default(),
            e.cfg.sidecar.api_user.clone(),
            e.cfg.sidecar.api_password.clone(),
            e.cfg.network.chain.clone(),
        )
    };
    let poll = std::time::Duration::from_millis(poll_ms.max(50));
    let new_api = || NodeApi::new(&url, user.as_deref(), password.as_deref(), &chain);
    let mut api = Some(new_api());
    loop {
        let plan = engine.lock().unwrap().auto_plan();
        if let Some(plan) = plan {
            let mut a = api.take().unwrap_or_else(new_api);
            let read = tokio::task::spawn_blocking(move || {
                let r = read_auto(&plan, &mut a);
                (plan, a, r)
            })
            .await;
            match read {
                Ok((plan, a, read)) => {
                    api = Some(a);
                    engine.lock().unwrap().apply_auto(&plan, read);
                }
                // A bug in one read must not end the loop, unseen, for good: the
                // next round plans again.
                Err(err) => tracing::error!("the split=auto read panicked: {err}"),
            }
        }
        tokio::time::sleep(poll).await;
    }
}

/// A hub that offers `split=auto` (a split port, `[upstream]` and a node
/// read API it never reads), on a chain of one block, for unit tests.
#[cfg(test)]
pub(crate) fn test_engine(clock: Clock, cheats: crate::config::CheatFlags) -> Engine {
    test_engine_on(clock, cheats, None)
}

/// [`test_engine`] on `chain`, or on a chain of one block.
#[cfg(test)]
pub(crate) fn test_engine_on(
    clock: Clock,
    cheats: crate::config::CheatFlags,
    chain: Option<Arc<dyn ChainBackend>>,
) -> Engine {
    struct OneBlock;
    impl ChainBackend for OneBlock {
        fn template(&self) -> anyhow::Result<Template> {
            Ok(Template {
                height: 1,
                prev_hash: [1; 32],
                version: 0x2000_0000,
                bits: 0x207f_ffff,
                curtime: 1,
                mintime: 0,
                coinbase_value: 1,
                txids: vec![],
                wtxids: vec![],
                txs: vec![],
                witness_commitment: None,
            })
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            Ok((0, [1; 32]))
        }
        fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
            Ok(Some("no".into()))
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
            anyhow::bail!("no wallet")
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
    }
    let mut cfg = HubConfig::from_toml(
        "[identity]\n\
         hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
         payout_script = \"51\"\n\
         [[stratum]]\npath = \"split\"\n\
         [split]\nauto_target_blocks_per_month = 81000\nauto_floor_bps = 1000\n\
         [sidecar]\napi_url = \"127.0.0.1:1\"\n\
         [upstream]\n\
         pool = \"pool.example:33333\"\n\
         jds = \"pool.example:33334\"\n\
         authority_pubkey = \"9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72\"\n\
         user_identity = \"hub1\"\n",
    )
    .unwrap();
    cfg.cheats = cheats;
    Engine::with_clock(
        cfg,
        SigningKey::from_seed("split-auto-engine"),
        chain.unwrap_or_else(|| Arc::new(OneBlock)),
        None,
        None,
        clock,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheatFlags;
    use hubledger::split_auto::MemShares;

    const D: u64 = 20_400;

    /// A share every 10 s from 06:00 on day `D − 1` to 01:00 on day `D`, its
    /// target eight times its Bitcoin header's (T_b / T_s = 1/8).
    fn shares() -> MemShares {
        let mut list = Vec::new();
        let mut t = (D - 1) * 86_400 + 21_600;
        while t < D * 86_400 + 3_600 {
            list.push((t as u32, 0x1f00_ffff, 0x1e1f_ffe0));
            t += 10;
        }
        MemShares::from_list(&list)
    }

    /// TDR 06 §5.4: auto routes at the floor until the day's value is read,
    /// then at `1 − f_t`; the value is stored once, dropped when the day
    /// moved while it was read, retried when not final; a new day starts
    /// at the floor again; `/hub` and `/split/auto` show it.
    #[test]
    fn auto_routes_by_the_days_fraction() {
        let clock = Clock::starting_at(D * DAY_MS + 3_600_000);
        let mut e = test_engine(clock.clone(), CheatFlags::default());
        assert!(e.auto_available());
        assert_eq!(e.default_split(), Split::Auto);
        let v1 = &e.terms_chain()[0].terms;
        assert_eq!(
            v1.split.as_ref().map(|s| (s.default.as_str(), s.params())),
            Some(("auto", e.cfg.split.auto_params()))
        );
        // Not computed yet: the floor, 10%; fixed splits are their own.
        assert_eq!(
            e.auto_today(),
            AutoToday::Pending {
                upstream_bps: 9_000
            }
        );
        assert_eq!(e.split_bps(Split::Auto), 9_000);
        assert_eq!(e.split_bps(Split::Fixed(5_000)), 5_000);
        let plan = e.auto_plan().unwrap();
        assert_eq!((plan.day, plan.terms_seq), (D, 1));
        // Not final yet: retried later, not at once.
        e.apply_auto(&plan, Ok(None));
        assert!(e.auto_plan().is_none());
        clock.advance_ms(NOT_FINAL_RETRY_MS as i64);
        let plan = e.auto_plan().unwrap();
        // A ratio of 1/8 at 10 s shares is 32,400 blocks a month: a target
        // of 81,000 gives f = 40%.
        let value = sa::compute(&mut shares(), D, &plan.params)
            .unwrap()
            .unwrap();
        assert_eq!((value.f_bps, value.upstream_bps), (4_000, 6_000));
        assert_eq!(value.shares as u64, (86_400 - 21_600) / 10);
        e.apply_auto(&plan, Ok(Some(value.clone())));
        assert_eq!(
            e.auto_today(),
            AutoToday::Computed {
                f_bps: 4_000,
                upstream_bps: 6_000
            }
        );
        assert_eq!(e.split_bps(Split::Auto), 6_000);
        assert!(e.auto_plan().is_none(), "computed once a day");
        // A second result for the same day is dropped, not stored twice.
        e.apply_auto(&plan, Ok(Some(value.clone())));
        assert!(e.storage_error.is_none());
        assert_eq!(e.store.split_auto_days(0, D + 5).unwrap().len(), 1);
        // The API: today's value, and the day with its inputs.
        let hub = e.hub_body();
        assert_eq!(hub["split"]["default"], "auto");
        assert_eq!(hub["split"]["auto"]["today"]["status"], "computed");
        assert_eq!(hub["split"]["auto"]["today"]["f_bps"], 4_000);
        assert_eq!(hub["split"]["auto"]["target_blocks_per_month"], 81_000);
        let body = e.split_auto_body(0, u64::MAX / 2).unwrap();
        let day = &body["days"][0];
        assert_eq!(
            (
                day["day"].as_u64(),
                day["from_day"].as_u64(),
                day["terms_seq"].as_u64()
            ),
            (Some(D), Some(D - 1), Some(1))
        );
        assert_eq!(day["shares"], value.shares);
        assert_eq!(day["mean_q64"], json!((1u128 << 61).to_string()));
        assert!(e.metrics_text().contains("hb_split_auto_upstream_bps 6000"));
        // The next day: carries yesterday's 1 - f_{t-1} (60%) while Pending;
        // a read that finishes after the day ended is dropped.
        clock.advance_ms(DAY_MS as i64);
        assert_eq!(
            e.auto_today(),
            AutoToday::Pending {
                upstream_bps: 6_000
            }
        );
        assert_eq!(e.split_bps(Split::Auto), 6_000);
        let hub = e.hub_body();
        assert_eq!(hub["split"]["auto"]["today"]["status"], "pending");
        assert_eq!(hub["split"]["auto"]["today"]["f_bps"], Value::Null);
        assert_eq!(hub["split"]["auto"]["today"]["upstream_bps"], 6_000);
        let plan = e.auto_plan().unwrap();
        assert_eq!(plan.day, D + 1);
        clock.advance_ms(DAY_MS as i64);
        e.apply_auto(
            &plan,
            Ok(Some(AutoDay {
                day: D + 1,
                ..value
            })),
        );
        assert_eq!(e.store.split_auto_days(0, D + 5).unwrap().len(), 1);
        // A read that fails alerts once (noting it carries the prior day's
        // fraction) and is retried later.
        let plan = e.auto_plan().unwrap();
        let alerts = e.alerts.len();
        e.apply_auto(&plan, Err("the node is down".into()));
        assert!(e.auto_plan().is_none());
        e.auto.next_try_ms = 0;
        e.apply_auto(&plan, Err("the node is down".into()));
        assert_eq!(e.alerts.len(), alerts + 1);
        assert!(e
            .alerts
            .last()
            .unwrap()
            .contains("carrying the prior day's fraction"));
    }

    /// Startup loads `auto.latest` from `split_auto`, carries `f_{t-1}`
    /// across midnight while Pending, clamps to `floor_bps` if the prior
    /// day's `f` was lower than the floor, and switches to `1 - f_t` once
    /// finalized.
    #[test]
    fn midnight_carry_persists_across_restart_and_clamps_to_floor() {
        let p = std::env::temp_dir().join(format!(
            "hb-split-auto-carry-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let clock = Clock::starting_at(D * DAY_MS + 3_600_000);
        let mut cfg = test_engine(clock.clone(), CheatFlags::default()).cfg;
        cfg.storage.db_path = Some(path.clone());
        let dummy_chain = test_engine(clock.clone(), CheatFlags::default()).chain;
        let open = |c: &Clock| {
            Engine::with_clock(
                cfg.clone(),
                SigningKey::from_seed("split-auto-carry"),
                dummy_chain.clone(),
                None,
                None,
                c.clone(),
            )
            .unwrap()
        };

        {
            let mut e = open(&clock);
            // Day 1 before any day exists: falls back to floor (10% -> 90% upstream).
            assert_eq!(
                e.auto_today(),
                AutoToday::Pending {
                    upstream_bps: 9_000
                }
            );
            let plan = e.auto_plan().unwrap();
            let value = sa::compute(&mut shares(), D, &plan.params)
                .unwrap()
                .unwrap();
            assert_eq!(value.f_bps, 4_000);
            e.apply_auto(&plan, Ok(Some(value)));
        }

        // Advance past midnight and restart from SQLite: carries f_{t-1} = 4,000.
        clock.advance_ms(DAY_MS as i64);
        {
            let mut e = open(&clock);
            assert_eq!(
                e.auto_today(),
                AutoToday::Pending {
                    upstream_bps: 6_000
                }
            );
            // If a prior day somehow stored f_bps below the floor, carrying clamps to floor.
            e.auto.latest.as_mut().unwrap().auto.f_bps = 500;
            assert_eq!(
                e.auto_today(),
                AutoToday::Pending {
                    upstream_bps: 9_000
                }
            );
            // Finalizing day D + 1 replaces the carried fraction with the new day's 1 - f_t.
            let plan = e.auto_plan().unwrap();
            let day2 = AutoDay {
                day: D + 1,
                from_day: D,
                params: plan.params,
                lo: 0,
                hi: 0,
                shares: 1,
                left_out: 0,
                first: None,
                last: None,
                mean_q64: None,
                expected_milli: None,
                f_bps: 2_500,
                upstream_bps: 7_500,
            };
            e.apply_auto(&plan, Ok(Some(day2)));
            assert_eq!(
                e.auto_today(),
                AutoToday::Computed {
                    f_bps: 2_500,
                    upstream_bps: 7_500
                }
            );
        }

        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// The `skew_split` cheat routes 300 bps more of every split strictly
    /// between 0 and 100% to the federation; single-path splits stay.
    #[test]
    fn skew_split_routes_three_points_more_federation() {
        let clock = Clock::starting_at(D * DAY_MS + 3_600_000);
        let cheats = CheatFlags {
            skew_split: true,
            ..Default::default()
        };
        let e = test_engine(clock, cheats);
        assert_eq!(e.split_bps(Split::Fixed(5_000)), 4_700);
        assert_eq!(e.split_bps(Split::Fixed(200)), 0);
        assert_eq!(e.split_bps(Split::FEDERATION), 0);
        assert_eq!(e.split_bps(Split::UPSTREAM), ALL_BPS);
        assert_eq!(e.split_bps(Split::Auto), 8_700);
    }

    /// Work credited during an upstream outage does not count in the day's
    /// routing work (audit rule 10 leaves the outage out too); work after it
    /// does.
    #[test]
    fn outage_work_is_left_out_of_the_routing() {
        let clock = Clock::starting_at(D * DAY_MS + 3_600_000);
        let mut e = test_engine(clock, CheatFlags::default());
        let miner = (Key32([0x11; 32]), "w".to_string());
        let template = e.chain.template().unwrap();
        let job = Job {
            job_id: 1,
            path: Path::Federation,
            account: None,
            template_id: 1,
            template,
            snapshot_seq: 0,
            coinb1: vec![],
            coinb2: vec![],
            branch: vec![],
            fed_bits: 0x207f_ffff,
            federated: false,
            clean: true,
            node: None,
            sv2: None,
            sv1: None,
        };
        let p = SubmitParams {
            extranonce1: vec![0; 4],
            extranonce2: vec![0; 4],
            job_id: 1,
            ntime: 1,
            nonce: 0,
            version: 0x2000_0000,
            target: U256::MAX,
        };
        let credit = |e: &mut Engine, i: u8| {
            let p = SubmitParams {
                nonce: i as u32,
                ..p.clone()
            };
            e.account(
                miner.0,
                &miner.1,
                &job,
                &p,
                Key32([i; 32]),
                0x1d00_ffff,
                false,
                false,
                format!("{i}"),
            )
            .unwrap();
        };
        credit(&mut e, 1);
        let one = share_weight(0x1d00_ffff) as u128;
        assert_eq!(e.route_work([&miner]), [one, 0]);
        e.upstream_outage_begin("test");
        credit(&mut e, 2);
        assert_eq!(
            e.route_work([&miner]),
            [one, 0],
            "the outage's work is left out"
        );
        e.upstream_outage_end();
        credit(&mut e, 3);
        assert_eq!(e.route_work([&miner]), [2 * one, 0]);
        assert_eq!(e.metrics.path_today[0].today(e.now()), 3 * one);
    }
}
