//! Per-share payee lists, the dust fold and the output cap (TDR 05; ADR-006
//! consensus changes 4.2 and 4.3).
//!
//! A share keeps its fallback script (the hub's payout address) and carries a
//! list of `(script, part)` payees, `part` in units of 2^-32 of the share. In the
//! window ([`crate::payout::window_weights`]) each share's weight is split by its
//! list and the fallback takes the rest. [`compute`] then pays the window as
//! ADR-004 does, iteratively folds payee-only scripts below `dust_sats` and
//! beyond `max_outputs` back into the fallbacks they came through until none
//! remain to fold, and caps any remaining post-fold fallback outputs to
//! `max_outputs` (TDR 05 §3 / ADR-0007).
//! [`derive_list`] is how a hub turns the snapshot a share commits into its
//! list: audit check F1.
//!
//! Every product is computed in 256 bits.

use crate::fold::{self, Weighed};
use crate::intern::{Interner, ScriptId};
use crate::payout::{
    self, address_case_script, case_script, standard_case_script, CaseOutcome, Cut, PayoutError,
    PayoutResult, Uncle, WindowShare, XorShift, CHAINS,
};
use hubledger::btc::is_standard_payout_script;
use hubledger::ser::write_compact_size;
use hubledger::Hash32;
use primitive_types::U256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The whole share in payee parts.
pub const PART_ONE: u64 = 1 << 32;
/// The longest standard output script a list may name (P2WSH, P2TR).
pub const MAX_SCRIPT_LEN: usize = 34;

const BPS: u128 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Payee {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    pub part: u32,
}

/// The rules a share chain keeps. 1 is what chains started before 2026-12-20 keep: lists of
/// up to 256 payees, and three uncles a share. 2 is what new ones keep (ADR-0007).
pub const LEGACY_RULESET: u32 = 1;
pub const RULESET: u32 = 2;
/// The most uncles a share names under any ruleset.
pub const MAX_UNCLES: usize = 3;

/// The consensus limits on lists, outputs and uncles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_payees: usize,
    pub max_outputs: usize,
    pub dust_sats: u64,
    /// Written only from ruleset 2 on, as in a network's file.
    #[serde(default = "legacy_ruleset", skip_serializing_if = "is_legacy")]
    pub ruleset_version: u32,
    /// How many uncles a share may name: 3, or fewer on a chain started so. Written only
    /// when it is not 3.
    #[serde(default = "three", skip_serializing_if = "is_three")]
    pub max_uncles: usize,
}

fn legacy_ruleset() -> u32 {
    LEGACY_RULESET
}
fn is_legacy(v: &u32) -> bool {
    *v == LEGACY_RULESET
}
fn three() -> usize {
    MAX_UNCLES
}
fn is_three(n: &usize) -> bool {
    *n == MAX_UNCLES
}

impl Limits {
    /// Ruleset 2's values: mainnet, then the test networks.
    pub const MAINNET: Limits = Limits {
        max_payees: 16,
        max_outputs: 500,
        dust_sats: 10_000,
        ruleset_version: RULESET,
        max_uncles: MAX_UNCLES,
    };
    pub const TEST: Limits = Limits {
        dust_sats: 546,
        ..Limits::MAINNET
    };

    /// What this build starts a chain with.
    pub fn for_chain(chain: &str) -> Limits {
        if chain == "mainnet" {
            Limits::MAINNET
        } else {
            Limits::TEST
        }
    }

    /// What a chain of ruleset 1 keeps.
    pub fn legacy(chain: &str) -> Limits {
        Limits {
            max_payees: 256,
            ruleset_version: LEGACY_RULESET,
            ..Limits::for_chain(chain)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("{0} payees, more than {1}")]
    TooMany(usize, usize),
    #[error("payee scripts are not sorted and unique")]
    NotSorted,
    #[error("payee script {0} is not P2PKH, P2SH, P2WPKH, P2WSH or P2TR")]
    BadScript(String),
    #[error("a payee with no part")]
    ZeroPart,
    #[error("parts sum to more than the share")]
    Overfull,
}

/// The rules a list must meet before its share is valid: exactly those of the
/// node's `check_payees`, which refuses every share, and every `SetRoot`, whose
/// list breaks one. Each script must be a standard one
/// ([`is_standard_payout_script`]).
pub fn check_list(list: &[Payee], limits: &Limits) -> Result<(), ListError> {
    if list.len() > limits.max_payees {
        return Err(ListError::TooMany(list.len(), limits.max_payees));
    }
    let mut sum = 0u64;
    for (i, p) in list.iter().enumerate() {
        if !is_standard_payout_script(&p.script) {
            return Err(ListError::BadScript(hex::encode(&p.script)));
        }
        if p.part == 0 {
            return Err(ListError::ZeroPart);
        }
        if i > 0 && list[i - 1].script >= p.script {
            return Err(ListError::NotSorted);
        }
        sum += p.part as u64;
    }
    if sum > PART_ONE {
        return Err(ListError::Overfull);
    }
    Ok(())
}

/// `SHA256d(CompactSize(n) || for each: CompactSize(len) || script || part_le32)`,
/// committed where the share transaction layer's witness root was.
pub fn payee_root(list: &[Payee]) -> Hash32 {
    let mut b = Vec::new();
    write_compact_size(list.len() as u64, &mut b);
    for p in list {
        write_compact_size(p.script.len() as u64, &mut b);
        b.extend_from_slice(&p.script);
        b.extend_from_slice(&p.part.to_le_bytes());
    }
    hubledger::sha256d(&b)
}

/// `floor(w · part / 2^32)`.
pub fn part_of(w: u128, part: u32) -> u128 {
    if w >> 96 == 0 {
        return (w * u128::from(part)) >> 32;
    }
    ((U256::from(w) * U256::from(part)) >> 32).low_u128()
}

/// A window's weights by script, how much of each came through which fallback,
/// and which scripts are some share's fallback.
#[derive(Debug, Default, Clone)]
pub struct Weights {
    pub total: BTreeMap<Vec<u8>, u128>,
    pub via: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, u128>>,
    pub fallbacks: BTreeSet<Vec<u8>>,
    /// The weight of each fallback the output cap dropped.
    pub dropped: BTreeMap<Vec<u8>, u128>,
}

impl Weights {
    /// Credit `w` of a share with this fallback and list. A list that keeps the
    /// rules ([`check_list`]) never gives away more than `w`; one that breaks
    /// them leaves the fallback nothing rather than wrapping.
    pub fn split(&mut self, w: u128, fallback: &[u8], list: &[Payee]) {
        let mut rest = w;
        for p in list {
            let x = part_of(w, p.part);
            rest = rest.saturating_sub(x);
            self.add(&p.script, fallback, x);
        }
        self.add(fallback, fallback, rest);
        if !self.fallbacks.contains(fallback) {
            self.fallbacks.insert(fallback.to_vec());
        }
    }

    /// A script is credited once for each share that pays it, so its key is
    /// copied only the first time: over a full window of full lists, copying
    /// it every time was most of the work.
    fn add(&mut self, script: &[u8], fallback: &[u8], x: u128) {
        match self.total.get_mut(script) {
            Some(t) => *t = t.saturating_add(x),
            None => {
                self.total.insert(script.to_vec(), x);
            }
        }
        if !self.via.contains_key(script) {
            self.via.insert(script.to_vec(), BTreeMap::new());
        }
        let via = self.via.get_mut(script).expect("inserted above");
        match via.get_mut(fallback) {
            Some(v) => *v = v.saturating_add(x),
            None => {
                via.insert(fallback.to_vec(), x);
            }
        }
    }

    /// Move a payee-only script's weight to the fallbacks it came through.
    fn fold(&mut self, script: &[u8]) {
        self.total.remove(script);
        for (f, x) in self.via.remove(script).unwrap_or_default() {
            let t = self.total.entry(f).or_default();
            *t = t.saturating_add(x);
        }
    }
}

/// The coinbase outputs for `total_sats` over a window whose shares carry
/// payee lists, with the dust fold and output cap (TDR 05 §3).
pub fn compute(
    window: &[WindowShare],
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
    limits: &Limits,
) -> Result<PayoutResult, PayoutError> {
    pay_window(window, |w| {
        w.pay(total_sats, donation, fee, chain, limits)
            .map(|p| p.result)
    })
}

/// What the coinbase paying a window gives one hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Through {
    /// The output to the hub's own script.
    pub hub_sats: u64,
    /// What the hub's shares brought ([`crate::fold::Paid::through`]): its own output, and
    /// its part of those of the payees it listed. What it owes its miners by. Nothing for
    /// a hub whose own output the cap dropped (B1).
    pub through_hub: u64,
    pub folded_scripts: u64,
    #[serde(with = "hubledger::util::u128_str")]
    pub folded_weight: u128,
    pub dropped_scripts: u64,
    #[serde(with = "hubledger::util::u128_str")]
    pub dropped_weight: u128,
}

/// [`compute`], for the hub whose shares name `hub` as their fallback.
pub fn through_hub(
    window: &[WindowShare],
    total_sats: u64,
    chain: &str,
    limits: &Limits,
    hub: &[u8],
) -> Result<Through, PayoutError> {
    pay_window(window, |w| {
        let id = w.scripts().get(hub);
        let paid = w.pay(total_sats, None, None, chain, limits)?;
        let own = paid.result.outputs.iter().find(|o| o.script == hub);
        Ok(Through {
            hub_sats: own.map_or(0, |o| o.value),
            through_hub: id.map_or(0, |id| paid.through(id)),
            folded_scripts: paid.stats.folded_scripts,
            folded_weight: paid.stats.folded_weight,
            dropped_scripts: paid.stats.dropped_scripts,
            dropped_weight: paid.stats.dropped_weight,
        })
    })
}

/// Hand `then` a window's weights, its scripts interned for the purpose.
fn pay_window<T>(window: &[WindowShare], then: impl FnOnce(Weighed<'_>) -> T) -> T {
    type Named = (ScriptId, Vec<(ScriptId, u32)>);
    let mut scripts = Interner::default();
    let mut name = |script: &[u8], list: &[Payee]| -> Named {
        let list = list.iter().map(|p| (scripts.intern(&p.script), p.part));
        let list = list.collect();
        (scripts.intern(script), list)
    };
    let named: Vec<(Named, Vec<Named>)> = window
        .iter()
        .map(|s| {
            let uncles = s.uncles.iter().map(|u| name(&u.script, &u.payees));
            let uncles = uncles.collect();
            (name(&s.script, &s.payees), uncles)
        })
        .collect();
    let mut credits = Vec::with_capacity(window.len());
    for (s, (share, uncles)) in window.iter().zip(&named) {
        fold::credit(
            &mut credits,
            (s.difficulty, share.0, &share.1),
            s.uncles
                .iter()
                .zip(uncles)
                .map(|(u, n)| (u.difficulty, n.0, &n.1[..])),
        );
    }
    then(Weighed::new(&scripts, &credits))
}

/// [`compute`] by the rule written out plainly, with the window's weights after the fold.
/// Slow on a large window: it is what [`crate::fold`] is held to.
pub fn compute_with_weights(
    window: &[WindowShare],
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
    limits: &Limits,
) -> Result<(PayoutResult, Weights), PayoutError> {
    let weights = payout::window_weights_by_list(window);
    fold_exactly(weights, total_sats, donation, fee, chain, limits)
}

/// The fold and the output cap as TDR 05 §3 states them: pay, fold every payee-only
/// script under `dust_sats` or past `max_outputs`, and pay again, until none folds; then
/// drop the smallest outputs past `max_outputs`.
pub fn fold_exactly(
    mut w: Weights,
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
    limits: &Limits,
) -> Result<(PayoutResult, Weights), PayoutError> {
    let ranked = |res: &PayoutResult| -> Vec<(u64, Vec<u8>)> {
        let mut outputs: Vec<(u64, Vec<u8>)> = res.outputs[res.cut_outputs..]
            .iter()
            .map(|o| (o.value, o.script.clone()))
            .collect();
        outputs.sort();
        outputs
    };
    let mut res = payout::pay(&w.total, total_sats, donation, fee, chain)?;
    loop {
        let outputs = ranked(&res);
        let mut remaining = outputs.len();
        let mut folded = false;
        for (value, script) in outputs {
            if w.fallbacks.contains(&script) {
                continue;
            }
            if value < limits.dust_sats || remaining > limits.max_outputs {
                w.fold(&script);
                remaining -= 1;
                folded = true;
            }
        }
        if !folded {
            break;
        }
        res = payout::pay(&w.total, total_sats, donation, fee, chain)?;
    }
    // B1: only fallbacks can be left past the cap, and no fallback folds into another.
    let outputs = ranked(&res);
    let excess = outputs.len().saturating_sub(limits.max_outputs);
    if excess > 0 {
        for (_, s) in outputs.into_iter().take(excess) {
            w.via.remove(&s);
            w.fallbacks.remove(&s);
            let weight = w.total.remove(&s).unwrap_or(0);
            w.dropped.insert(s, weight);
        }
        res = payout::pay(&w.total, total_sats, donation, fee, chain)?;
    }
    Ok((res, w))
}

/// One snapshot leaf as the hub's derivation sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    #[serde(with = "hubledger::util::u128_str")]
    pub score: u128,
    pub donation_bps: u16,
}

/// The list a hub commits for a share paying the snapshot with these leaves and
/// `total` (TDR 05 §4): each miner's net part after its donation and the hub
/// fee, the project's donations as one payee, scripts merged, the largest
/// `max_payees` kept, sorted by script. The rest stays with the fallback, and so
/// do the donations when there is no project script.
pub fn derive_list(
    leaves: &[Leaf],
    total: u128,
    fee_bps: u16,
    project_script: Option<&[u8]>,
    max_payees: usize,
) -> Result<Vec<Payee>, ListError> {
    if total == 0 {
        return Ok(vec![]);
    }
    let one = U256::from(PART_ONE);
    let t = U256::from(total);
    let fee = BPS - (fee_bps as u128).min(BPS);
    let mut parts: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut donated = U256::zero();
    for l in leaves {
        let b = (l.donation_bps as u128).min(BPS);
        let net = one * U256::from(l.score) * U256::from(BPS - b) * U256::from(fee)
            / (t * U256::from(BPS * BPS));
        *parts.entry(l.script.clone()).or_default() += net.low_u64();
        donated += U256::from(l.score) * U256::from(b);
    }
    if let Some(p) = project_script {
        let project = (one * donated / (t * U256::from(BPS))).low_u64();
        *parts.entry(p.to_vec()).or_default() += project;
    }

    let mut ranked: Vec<(u64, Vec<u8>)> = parts
        .into_iter()
        .filter(|(_, p)| *p > 0)
        .map(|(s, p)| (p, s))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(max_payees);
    let mut list: Vec<Payee> = ranked
        .into_iter()
        .map(|(part, script)| {
            u32::try_from(part)
                .map(|part| Payee { script, part })
                .map_err(|_| ListError::Overfull)
        })
        .collect::<Result<_, _>>()?;
    list.sort();
    let sum: u64 = list.iter().map(|p| p.part as u64).sum();
    if sum > PART_ONE {
        return Err(ListError::Overfull);
    }
    Ok(list)
}

/// A window case of `fixtures/v1/payout-lists.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCase {
    pub chain: String,
    pub total_sats: u64,
    pub limits: Limits,
    pub window: Vec<WindowShare>,
}

impl ListCase {
    pub fn run(&self) -> CaseOutcome {
        match compute(
            &self.window,
            self.total_sats,
            None,
            None,
            &self.chain,
            &self.limits,
        ) {
            Ok(r) => CaseOutcome::Ok(r),
            Err(e) => CaseOutcome::Err {
                error: e.to_string(),
            },
        }
    }
}

/// What a window pays through one hub, of `fixtures/v1/payout-lists.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionCase {
    pub case: String,
    pub chain: String,
    pub total_sats: u64,
    pub limits: Limits,
    pub window: Vec<WindowShare>,
    /// The hub's payout script.
    #[serde(with = "hubledger::util::hex_vec")]
    pub hub: Vec<u8>,
}

impl AttributionCase {
    pub fn run(&self) -> Result<Through, PayoutError> {
        let (total, limits) = (self.total_sats, &self.limits);
        through_hub(&self.window, total, &self.chain, limits, &self.hub)
    }
}

/// A derivation case: a snapshot's leaves to a hub's list (F1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeriveCase {
    pub leaves: Vec<Leaf>,
    #[serde(with = "hubledger::util::u128_str")]
    pub total: u128,
    pub fee_bps: u16,
    #[serde(with = "hubledger::util::hex_vec")]
    pub project_script: Vec<u8>,
    pub max_payees: usize,
}

/// A random list over `scripts`: up to `max` distinct entries, sorted, with
/// parts summing to at most the share.
fn random_list(rng: &mut XorShift, scripts: &[Vec<u8>], max: u64) -> Vec<Payee> {
    let k = rng.below(max.min(scripts.len() as u64) + 1);
    let mut picked: BTreeSet<Vec<u8>> = BTreeSet::new();
    for _ in 0..k {
        picked.insert(scripts[rng.below(scripts.len() as u64) as usize].clone());
    }
    let n = picked.len() as u64;
    picked
        .into_iter()
        .map(|script| Payee {
            script,
            part: (1 + rng.below(PART_ONE / (n + 1))) as u32,
        })
        .collect()
}

/// The window cases of `fixtures/v1/payout-lists.json`: hubs as fallbacks, miners
/// as payees, uncles with lists of their own, and limits small enough that the
/// dust fold and the cap both fire.
pub fn list_cases(seed: u64, n: usize) -> Vec<ListCase> {
    list_cases_with(seed, n, case_script, case_script)
}

/// More window cases for `fixtures/v1/payout-lists.json`: hubs at any address a
/// share can name, miners at any script a list can, legacy ones among both.
pub fn address_list_cases(seed: u64, n: usize) -> Vec<ListCase> {
    list_cases_with(seed, n, address_case_script, standard_case_script)
}

/// B1 / ADR-0007 window cases where distinct fallback scripts alone exceed
/// `max_outputs` (both directly and after folded payees activate zero-prefold
/// fallbacks), pinned across Rust, `hashbridge-node`, and `tools/pyledger`.
pub fn fallback_cap_cases() -> Vec<ListCase> {
    let sc = |b: u8| {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[b; 20]);
        v
    };
    let half = (PART_ONE / 2) as u32;
    vec![
        ListCase {
            chain: "regtest".into(),
            total_sats: 600_000,
            limits: Limits {
                max_outputs: 2,
                dust_sats: 0,
                ..Limits::legacy("regtest")
            },
            window: [(1u8, 100u128), (2, 200), (3, 300)]
                .into_iter()
                .map(|(b, d)| WindowShare {
                    script: sc(b),
                    difficulty: d,
                    uncles: vec![],
                    payees: vec![],
                })
                .collect(),
        },
        ListCase {
            chain: "regtest".into(),
            total_sats: 1_000_000,
            limits: Limits {
                max_outputs: 3,
                dust_sats: 0,
                ..Limits::legacy("regtest")
            },
            window: (0..5u8)
                .map(|i| WindowShare {
                    script: sc(10 + i),
                    difficulty: 100,
                    uncles: vec![],
                    payees: vec![
                        Payee {
                            script: sc(40 + i),
                            part: half,
                        },
                        Payee {
                            script: sc(70 + i),
                            part: half,
                        },
                    ],
                })
                .collect(),
        },
        // V1: 501-output adversarial fold chain (40 hubs + G + 230 pairs -> 230
        // iterative folds before final split, mainnet limits; checksum 7804605452).
        {
            let v1_sc = |kind: u8, idx: u16| -> Vec<u8> {
                let mut b = vec![0x00u8, 0x14, kind];
                b.extend_from_slice(&idx.to_be_bytes());
                b.extend_from_slice(&[0u8; 17]);
                b
            };
            let mut window: Vec<WindowShare> = (0..40u16)
                .map(|h| WindowShare {
                    script: v1_sc(1, h),
                    difficulty: 28_800_000,
                    uncles: vec![],
                    payees: vec![],
                })
                .collect();
            window.push(WindowShare {
                script: v1_sc(5, 0),
                difficulty: 1_000_000,
                uncles: vec![],
                payees: vec![],
            });
            for j in 0..230u16 {
                window.push(WindowShare {
                    script: v1_sc(2, j),
                    difficulty: 80_000 + 2 * j as u128,
                    uncles: vec![],
                    payees: vec![
                        Payee {
                            script: v1_sc(3, j),
                            part: half,
                        },
                        Payee {
                            script: v1_sc(4, j),
                            part: half,
                        },
                    ],
                });
            }
            for t in 0..115u16 {
                window.push(WindowShare {
                    script: v1_sc(5, 0),
                    difficulty: 4_000,
                    uncles: vec![],
                    payees: vec![
                        Payee {
                            script: v1_sc(4, 2 * t),
                            part: half,
                        },
                        Payee {
                            script: v1_sc(4, 2 * t + 1),
                            part: half,
                        },
                    ],
                });
            }
            ListCase {
                chain: "regtest".into(),
                total_sats: 312_500_000,
                limits: Limits {
                    max_outputs: 500,
                    dust_sats: 10_000,
                    ..Limits::legacy("regtest")
                },
                window,
            }
        },
    ]
}

/// Windows under ruleset 2 for `fixtures/v1/payout-lists.json`: lists of up to sixteen
/// payees, legacy scripts among them, and 501 hubs where 500 outputs fit.
pub fn ruleset_2_cases(seed: u64, n: usize) -> Vec<ListCase> {
    let mut rng = XorShift(seed);
    let mut cases: Vec<ListCase> = (0..n)
        .map(|i| {
            let chain = CHAINS[i % 4].to_string();
            let hubs: Vec<Vec<u8>> = (0..1 + rng.below(6))
                .map(|j| address_case_script(&mut rng, i, 1000 + j))
                .collect();
            let miners: Vec<Vec<u8>> = (0..16 + rng.below(60))
                .map(|j| standard_case_script(&mut rng, i, j))
                .collect();
            let max = Limits::for_chain(&chain).max_payees as u64;
            let hub = |rng: &mut XorShift| hubs[rng.below(hubs.len() as u64) as usize].clone();
            let window = (0..1 + rng.below(30))
                .map(|_| WindowShare {
                    script: hub(&mut rng),
                    difficulty: 1_000_000 + rng.below(1 << 30) as u128,
                    uncles: (0..rng.below(4))
                        .map(|_| Uncle {
                            script: hub(&mut rng),
                            difficulty: 1_000_000 + rng.below(1 << 30) as u128,
                            payees: random_list(&mut rng, &miners, max),
                        })
                        .collect(),
                    payees: random_list(&mut rng, &miners, max),
                })
                .collect();
            ListCase {
                total_sats: match rng.below(3) {
                    0 => rng.below(1_000_000),
                    _ => 312_500_000 + rng.below(50_000_000),
                },
                limits: Limits {
                    max_outputs: match rng.below(2) {
                        0 => 3 + rng.below(20) as usize,
                        _ => 500,
                    },
                    ..Limits::for_chain(&chain)
                },
                chain,
                window,
            }
        })
        .collect();
    let AttributionCase {
        chain,
        total_sats,
        limits,
        window,
        ..
    } = attribution_cases().remove(0);
    cases.push(ListCase {
        chain,
        total_sats,
        limits,
        window,
    });
    cases
}

/// 501 hubs with a share each (ten in the sixth), ruleset 2's limits, and what the coinbase
/// gives one of them (B1). `HUB` is that one and `OTHER` has the most work of the rest. In
/// the last two `HUB` is alone and its list gives its share's whole weight away, so that it
/// has no output of its own, or only what folds back into it: neither is a dropped one.
pub fn attribution_cases() -> Vec<AttributionCase> {
    const HUB: u32 = 0;
    const OTHER: u32 = 500;
    let sc = |kind: u8, n: u32| {
        let mut s = vec![0x00, 0x14, kind];
        s.extend_from_slice(&n.to_be_bytes());
        s.resize(22, 0);
        s
    };
    let case = |case: &str, hub_difficulty: u128, listed: &[(Vec<u8>, u32)]| {
        // Room for a miner's own output only where the hubs do not take it all.
        let hubs = if case.ends_with("paid directly") {
            10
        } else {
            OTHER + 1
        };
        let mut payees: Vec<Payee> = listed
            .iter()
            .map(|(script, part)| Payee {
                script: script.clone(),
                part: *part,
            })
            .collect();
        payees.sort();
        let window = (0..hubs)
            .map(|n| WindowShare {
                script: sc(1, n),
                difficulty: match n {
                    HUB => hub_difficulty,
                    _ => 1_000_000 + u128::from(n),
                },
                uncles: vec![],
                payees: if n == HUB { payees.clone() } else { vec![] },
            })
            .collect();
        AttributionCase {
            case: case.into(),
            chain: "regtest".into(),
            total_sats: 312_500_000,
            limits: Limits::for_chain("regtest"),
            window,
            hub: sc(1, HUB),
        }
    };
    let quarter = (PART_ONE / 4) as u32;
    let miners = |n: u32| -> Vec<(Vec<u8>, u32)> { (0..n).map(|m| (sc(2, m), 1 << 26)).collect() };
    let alone = |case: &str, difficulty: u128, parts: [u32; 2]| AttributionCase {
        case: case.into(),
        chain: "regtest".into(),
        total_sats: 100_000,
        limits: Limits::for_chain("regtest"),
        window: vec![WindowShare {
            script: sc(1, HUB),
            difficulty,
            uncles: vec![],
            payees: (0..)
                .zip(parts)
                .map(|(m, part)| Payee {
                    script: sc(2, m),
                    part,
                })
                .collect(),
        }],
        hub: sc(1, HUB),
    };
    let half = (PART_ONE / 2) as u32;
    let mut with_other = miners(15);
    with_other.push((sc(1, OTHER), quarter));
    vec![
        case("the 501st fallback", 500_000, &[]),
        case(
            "the 501st fallback, sixteen miners listed",
            500_000,
            &miners(16),
        ),
        // The coinbase pays `OTHER`, whose weight is in part this hub's shares', and the
        // hub is still owed and owes nothing.
        case(
            "the 501st fallback, a kept fallback listed",
            500_000,
            &with_other,
        ),
        case("a kept fallback", 90_000_000, &[]),
        case("a kept fallback, another listed", 90_000_000, &with_other),
        case("a miner paid directly", 90_000_000, &[(sc(2, 0), quarter)]),
        alone("no fallback output, two halves listed", 10, [half, half]),
        // The second is owed under the dust limit.
        alone(
            "no fallback output but for a fold",
            2_560,
            [half + (half - (1 << 24)), 1 << 24],
        ),
    ]
}

type CaseScript = fn(&mut XorShift, usize, u64) -> Vec<u8>;

fn list_cases_with(seed: u64, n: usize, hub: CaseScript, miner: CaseScript) -> Vec<ListCase> {
    let mut rng = XorShift(seed);
    (0..n)
        .map(|i| {
            let chain = CHAINS[rng.below(4) as usize].to_string();
            let hubs: Vec<Vec<u8>> = (0..1 + rng.below(5))
                .map(|j| hub(&mut rng, i, 1000 + j))
                .collect();
            let miners: Vec<Vec<u8>> = (0..1 + rng.below(if i % 10 == 0 { 400 } else { 30 }))
                .map(|j| miner(&mut rng, i, j))
                .collect();
            let difficulty = |rng: &mut XorShift| -> u128 {
                match rng.below(5) {
                    0 => rng.below(10) as u128,
                    1 => (rng.next_u64() as u128) << 8,
                    _ => 1_000_000 + rng.below(1 << 30) as u128,
                }
            };
            let max_list = if i % 10 == 0 { 300 } else { 12 };
            let window = (0..1 + rng.below(if i % 10 == 0 { 8 } else { 40 }))
                .map(|_| {
                    let n_uncles = if rng.below(6) == 0 {
                        1 + rng.below(3)
                    } else {
                        0
                    };
                    WindowShare {
                        script: hubs[rng.below(hubs.len() as u64) as usize].clone(),
                        difficulty: difficulty(&mut rng),
                        uncles: (0..n_uncles)
                            .map(|_| Uncle {
                                script: hubs[rng.below(hubs.len() as u64) as usize].clone(),
                                difficulty: difficulty(&mut rng),
                                payees: random_list(&mut rng, &miners, max_list),
                            })
                            .collect(),
                        payees: random_list(&mut rng, &miners, max_list),
                    }
                })
                .collect();
            let limits = Limits {
                max_outputs: match rng.below(3) {
                    0 => 3 + rng.below(20) as usize,
                    _ => 500,
                },
                dust_sats: match rng.below(4) {
                    0 => 0,
                    1 => 546,
                    2 => 10_000,
                    _ => rng.below(5_000_000),
                },
                ..Limits::legacy(&chain)
            };
            let total_sats = match rng.below(5) {
                0 => rng.below(100_000),
                _ => 312_500_000 + rng.below(50_000_000),
            };
            ListCase {
                chain,
                total_sats,
                limits,
                window,
            }
        })
        .collect()
}

/// The derivation cases of `fixtures/v1/payout-lists.json`: duplicate scripts,
/// the project script among the leaves, fees and donations at their bounds,
/// truncation.
pub fn derive_cases(seed: u64, n: usize) -> Vec<DeriveCase> {
    let mut rng = XorShift(seed);
    (0..n)
        .map(|i| {
            let scripts: Vec<Vec<u8>> = (0..1 + rng.below(if i % 4 == 0 { 400 } else { 30 }))
                .map(|j| case_script(&mut rng, i, j))
                .collect();
            let n_leaves = if i % 10 == 9 { 0 } else { 1 + rng.below(300) };
            let leaves: Vec<Leaf> = (0..n_leaves)
                .map(|_| Leaf {
                    script: scripts[rng.below(scripts.len() as u64) as usize].clone(),
                    score: match rng.below(4) {
                        0 => rng.below(1000) as u128,
                        1 => (rng.next_u64() as u128) << 40,
                        _ => (rng.next_u64() as u128) << 20,
                    },
                    donation_bps: match rng.below(5) {
                        0 => 0,
                        1 => 10_000,
                        2 => rng.below(10_001) as u16,
                        _ => 100,
                    },
                })
                .collect();
            let total = leaves.iter().map(|l| l.score).sum::<u128>();
            let project_script = if rng.below(4) == 0 && !scripts.is_empty() {
                scripts[0].clone()
            } else {
                [&[0x00, 0x14][..], &[0xAB; 20][..]].concat()
            };
            DeriveCase {
                leaves,
                total,
                fee_bps: match rng.below(4) {
                    0 => 0,
                    1 => 10_000,
                    _ => rng.below(301) as u16,
                },
                project_script,
                max_payees: if rng.below(3) == 0 {
                    1 + rng.below(20) as usize
                } else {
                    256
                },
            }
        })
        .collect()
}

/// A list check of `fixtures/v1/payout-lists.json`: a list, which [`check_list`]
/// takes or refuses as the node's `check_payees` does.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckCase {
    pub list: Vec<Payee>,
    pub max_payees: usize,
}

impl CheckCase {
    pub fn run(&self) -> Result<(), ListError> {
        check_list(
            &self.list,
            &Limits {
                max_payees: self.max_payees,
                ..Limits::TEST
            },
        )
    }
}

/// The list checks of `fixtures/v1/payout-lists.json`: every script kind a list
/// may name, scripts the node refuses in one (other witness versions and
/// lengths, P2PK, bare multisig, OP_RETURN, near misses of P2PKH and P2SH), and
/// each other rule at its bound.
pub fn check_cases() -> Vec<CheckCase> {
    let h = |tag: u8| [tag; 32];
    let standard = vec![
        [&[0x00, 0x14][..], &h(1)[..20]].concat(),
        [&[0x00, 0x20][..], &h(2)[..]].concat(),
        [&[0x51, 0x20][..], &h(3)[..]].concat(),
        [&[0x76, 0xa9, 0x14][..], &h(4)[..20], &[0x88, 0xac]].concat(),
        [&[0xa9, 0x14][..], &h(5)[..20], &[0x87]].concat(),
    ];
    let refused = vec![
        vec![],
        [&[0x51, 0x14][..], &h(6)[..20]].concat(),
        [&[0x52, 0x20][..], &h(6)[..]].concat(),
        [&[0x60, 0x02][..], &h(6)[..2]].concat(),
        [&[0x00, 0x19][..], &h(6)[..25]].concat(),
        [&[0x00, 0x20][..], &h(6)[..], &[0x00]].concat(),
        [&[0x21, 0x02][..], &h(6)[..], &[0xac][..]].concat(),
        [&[0x51, 0x21, 0x02][..], &h(6)[..], &[0x51, 0xae][..]].concat(),
        vec![0x6a, 0x04, 1, 2, 3, 4],
        [&[0x76, 0xa9, 0x14][..], &h(6)[..20], &[0x88, 0xad]].concat(),
        [&[0xa9, 0x14][..], &h(6)[..20], &[0x88]].concat(),
    ];
    let entries = |scripts: &[Vec<u8>], part: u32| -> Vec<Payee> {
        let mut list: Vec<Payee> = scripts
            .iter()
            .map(|script| Payee {
                script: script.clone(),
                part,
            })
            .collect();
        list.sort();
        list
    };
    let case = |list: Vec<Payee>| CheckCase {
        list,
        max_payees: 256,
    };
    let mut cases = vec![case(vec![])];
    // Every kind, the parts a whole share between them, then one part over.
    let mut whole = entries(&standard, (PART_ONE / 5) as u32);
    whole[0].part += (PART_ONE % 5) as u32;
    cases.push(case(whole.clone()));
    whole[1].part += 1;
    cases.push(case(whole));
    for s in &refused {
        cases.push(case(entries(&[standard[0].clone(), s.clone()], 1)));
    }
    let many: Vec<Vec<u8>> = (0..257u32)
        .map(|i| {
            [
                &[0x00, 0x14][..],
                &hubledger::sha256(&i.to_le_bytes())[..20],
            ]
            .concat()
        })
        .collect();
    cases.push(case(entries(&many[..256], 1)));
    cases.push(case(entries(&many, 1)));
    let mut unsorted = entries(&standard, 1);
    unsorted.swap(0, 1);
    cases.push(case(unsorted));
    let mut repeated = entries(&standard, 1);
    repeated[1].script = repeated[0].script.clone();
    cases.push(case(repeated));
    let mut zero = entries(&standard, 1);
    zero[2].part = 0;
    cases.push(case(zero));
    cases
}

/// List checks and derivations at ruleset 2's sixteen payees.
pub fn ruleset_2_checks() -> Vec<CheckCase> {
    let list = |n: u32| -> Vec<Payee> {
        let mut list: Vec<Payee> = (0..n)
            .map(|i| Payee {
                script: [
                    &[0x00, 0x14][..],
                    &hubledger::sha256(&i.to_le_bytes())[..20],
                ]
                .concat(),
                part: 1 << 28,
            })
            .collect();
        list.sort();
        list
    };
    let max_payees = Limits::TEST.max_payees;
    [0, 1, 16, 17]
        .into_iter()
        .map(|n| CheckCase {
            list: list(n),
            max_payees,
        })
        .collect()
}

pub fn ruleset_2_derive_cases(seed: u64, n: usize) -> Vec<DeriveCase> {
    let mut cases = derive_cases(seed, n);
    for c in &mut cases {
        c.max_payees = Limits::TEST.max_payees;
    }
    cases
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B1: a hub whose fallback is the 501st output is paid nothing and owes nothing,
    /// whatever its list names. Its miners' weight went to the outputs that are left.
    #[test]
    fn a_hub_whose_output_is_dropped_has_nothing_to_owe() {
        let run: Vec<Through> = attribution_cases()
            .iter()
            .map(|c| c.run().unwrap())
            .collect();
        for t in &run[..3] {
            assert_eq!((t.hub_sats, t.through_hub), (0, 0));
            assert_eq!(t.dropped_scripts, 1);
        }
        assert_eq!(run[1].folded_scripts, 16);
        // The window that would mislead: the coinbase does pay a script this hub lists.
        let c = &attribution_cases()[2];
        let listed = &c.window[500].script;
        assert!(c.window[0].payees.iter().any(|p| &p.script == listed));
        let r = compute(&c.window, c.total_sats, None, None, &c.chain, &c.limits).unwrap();
        assert!(r.outputs.iter().any(|o| &o.script == listed && o.value > 0));
        assert!(r.outputs.iter().all(|o| o.script != c.hub));
        assert_eq!(r.outputs.len(), 500);
        for t in &run[3..6] {
            assert!(t.hub_sats > 0);
        }
        // Absent is not dropped: the coinbase paid the whole share through the hub.
        assert_eq!((run[6].hub_sats, run[6].through_hub), (0, 100_000));
        assert_eq!(run[7].folded_scripts, 1);
        assert!(
            (390..=391).contains(&run[7].hub_sats),
            "{}",
            run[7].hub_sats
        );
        assert_eq!(run[7].through_hub, 100_000);
        let dropped: Vec<u64> = run.iter().map(|t| t.dropped_scripts).collect();
        assert_eq!(dropped, [1, 1, 1, 1, 1, 0, 0, 0]);
        assert_eq!(run[5].folded_scripts, 0);
        assert_eq!(run[3].through_hub, run[3].hub_sats);
        assert!(run[4].through_hub > run[4].hub_sats);
        assert!(run[5].through_hub > run[5].hub_sats);
    }

    #[test]
    fn ruleset_2_takes_sixteen_payees() {
        let taken: Vec<bool> = ruleset_2_checks().iter().map(|c| c.run().is_ok()).collect();
        assert_eq!(taken, [true, true, true, false]);
        assert_eq!(Limits::MAINNET.max_payees, 16);
        assert_eq!(Limits::legacy("mainnet").max_payees, 256);
        // What a legacy chain's limits are written as has not changed.
        assert_eq!(
            serde_json::to_string(&Limits::legacy("regtest")).unwrap(),
            r#"{"max_payees":256,"max_outputs":500,"dust_sats":546}"#
        );
    }

    fn script(tag: u8) -> Vec<u8> {
        [&[0x00, 0x14][..], &[tag; 20][..]].concat()
    }

    fn payee(tag: u8, part: u32) -> Payee {
        Payee {
            script: script(tag),
            part,
        }
    }

    #[test]
    fn an_empty_list_pays_like_adr_004() {
        let window = vec![
            WindowShare {
                script: script(1),
                difficulty: 100,
                uncles: vec![Uncle {
                    script: script(2),
                    difficulty: 50,
                    payees: vec![],
                }],
                payees: vec![],
            },
            WindowShare {
                script: script(2),
                difficulty: 300,
                uncles: vec![],
                payees: vec![],
            },
        ];
        let old = payout::compute(&window, 312_500_000, None, None, "regtest").unwrap();
        let new = compute(&window, 312_500_000, None, None, "regtest", &Limits::TEST).unwrap();
        assert_eq!(old, new);
    }

    #[test]
    fn a_list_splits_the_share_and_the_fallback_keeps_the_rest() {
        let half = (PART_ONE / 2) as u32;
        let quarter = (PART_ONE / 4) as u32;
        let window = vec![WindowShare {
            script: script(9),
            difficulty: 1000,
            uncles: vec![],
            payees: vec![payee(1, half), payee(2, quarter)],
        }];
        let r = compute(&window, 1_000_000, None, None, "regtest", &Limits::TEST).unwrap();
        let by: BTreeMap<Vec<u8>, u64> = r
            .outputs
            .iter()
            .map(|o| (o.script.clone(), o.value))
            .collect();
        assert_eq!(by[&script(1)], 500_000);
        assert_eq!(by[&script(2)], 250_000);
        assert_eq!(by[&script(9)], 250_000);
    }

    #[test]
    fn dust_folds_to_the_fallback_it_came_through() {
        // Two hubs; a tiny payee in each, and one big payee.
        let tiny = 100u32; // 100 / 2^32 of a share
        let window = vec![
            WindowShare {
                script: script(8),
                difficulty: 1000,
                uncles: vec![],
                payees: vec![payee(1, tiny), payee(3, (PART_ONE / 2) as u32)],
            },
            WindowShare {
                script: script(9),
                difficulty: 1000,
                uncles: vec![],
                payees: vec![payee(2, tiny)],
            },
        ];
        let r = compute(&window, 1_000_000, None, None, "regtest", &Limits::TEST).unwrap();
        let scripts: Vec<&Vec<u8>> = r.outputs.iter().map(|o| &o.script).collect();
        assert!(!scripts.contains(&&script(1)) && !scripts.contains(&&script(2)));
        assert_eq!(r.outputs.iter().map(|o| o.value).sum::<u64>(), 1_000_000);
        let by: BTreeMap<Vec<u8>, u64> = r
            .outputs
            .iter()
            .map(|o| (o.script.clone(), o.value))
            .collect();
        assert_eq!(by[&script(3)], 250_000);
        assert_eq!(by[&script(8)] + by[&script(9)], 750_000);
    }

    #[test]
    fn the_cap_folds_the_smallest_payees() {
        let limits = Limits {
            max_outputs: 3,
            dust_sats: 0,
            ..Limits::legacy("regtest")
        };
        let list: Vec<Payee> = (1..=5u8).map(|t| payee(t, t as u32 * 1_000_000)).collect();
        let window = vec![WindowShare {
            script: script(9),
            difficulty: 1000,
            uncles: vec![],
            payees: list,
        }];
        let r = compute(&window, 100_000_000, None, None, "regtest", &limits).unwrap();
        let mut scripts: Vec<Vec<u8>> = r.outputs.iter().map(|o| o.script.clone()).collect();
        scripts.sort();
        assert_eq!(scripts, vec![script(4), script(5), script(9)]);
    }

    #[test]
    fn lists_are_checked() {
        let l = Limits::TEST;
        assert!(check_list(&[payee(1, 1), payee(2, 1)], &l).is_ok());
        assert_eq!(
            check_list(&[payee(2, 1), payee(1, 1)], &l),
            Err(ListError::NotSorted)
        );
        assert_eq!(
            check_list(&[payee(1, 1), payee(1, 1)], &l),
            Err(ListError::NotSorted)
        );
        assert_eq!(check_list(&[payee(1, 0)], &l), Err(ListError::ZeroPart));
        assert_eq!(
            check_list(&[payee(1, u32::MAX), payee(2, 2)], &l),
            Err(ListError::Overfull)
        );
        assert_eq!(
            check_list(
                &[Payee {
                    script: vec![0; 35],
                    part: 1
                }],
                &l
            ),
            Err(ListError::BadScript("00".repeat(35)))
        );
        assert_ne!(payee_root(&[]), payee_root(&[payee(1, 1)]));
    }

    /// The node's `check_payees` takes only standard scripts: a witness program of
    /// another version or length would have every share and `SetRoot` refused.
    #[test]
    fn a_list_names_only_scripts_the_node_takes() {
        let verdicts: Vec<bool> = check_cases().iter().map(|c| c.run().is_ok()).collect();
        // The empty list, a whole share over every kind, then refused: one part over,
        // the eleven scripts the node refuses, ...
        assert_eq!(&verdicts[..3], &[true, true, false]);
        assert!(verdicts[3..14].iter().all(|ok| !ok), "{verdicts:?}");
        // ... 256 entries but not 257, unsorted, repeated, a zero part.
        assert_eq!(&verdicts[14..], &[true, false, false, false, false]);
        for c in &check_cases()[3..14] {
            assert!(matches!(c.run(), Err(ListError::BadScript(_))), "{c:?}");
        }
        assert_eq!(payee_root(&[]), hubledger::sha256d(&[0]));
    }

    #[test]
    fn a_hub_derives_net_parts_and_the_project_donation() {
        let leaves = vec![
            Leaf {
                script: script(1),
                score: 3,
                donation_bps: 100,
            },
            Leaf {
                script: script(2),
                score: 1,
                donation_bps: 0,
            },
        ];
        let list = derive_list(&leaves, 4, 200, Some(&script(0xAA)), 256).unwrap();
        let by: BTreeMap<Vec<u8>, u32> = list.iter().map(|p| (p.script.clone(), p.part)).collect();
        // 3/4 · 0.99 · 0.98 and 1/4 · 0.98 of 2^32; the project 3/4 · 0.01.
        assert_eq!(
            by[&script(1)] as u64,
            PART_ONE * 3 * 9900 * 9800 / (4 * 100_000_000)
        );
        assert_eq!(by[&script(2)] as u64, PART_ONE * 9800 / (4 * 10_000));
        assert_eq!(by[&script(0xAA)] as u64, PART_ONE * 3 * 100 / (4 * 10_000));
        check_list(&list, &Limits::TEST).unwrap();

        // Truncation keeps the largest.
        let list = derive_list(&leaves, 4, 200, Some(&script(0xAA)), 1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].script, script(1));
    }

    #[test]
    fn b1_cap_holds_when_folded_payees_bring_in_their_fallbacks() {
        let limits = Limits {
            max_outputs: 3,
            dust_sats: 0,
            ..Limits::legacy("regtest")
        };
        let half = (PART_ONE / 2) as u32;
        let window: Vec<WindowShare> = (0..5u8)
            .map(|i| WindowShare {
                script: script(10 + i),
                difficulty: 100,
                uncles: vec![],
                payees: vec![payee(40 + i, half), payee(70 + i, half)],
            })
            .collect();
        let r = compute(&window, 1_000_000, None, None, "regtest", &limits).unwrap();
        assert!(
            r.outputs.len() <= limits.max_outputs,
            "{} outputs exceeds max_outputs {}",
            r.outputs.len(),
            limits.max_outputs
        );
        let total: u64 = r.outputs.iter().map(|o| o.value).sum();
        assert_eq!(total, 1_000_000);
    }

    #[test]
    fn b1_direct_fallbacks_above_cap_drop_smallest_deterministically() {
        let limits = Limits {
            max_outputs: 2,
            dust_sats: 0,
            ..Limits::legacy("regtest")
        };
        let window: Vec<WindowShare> = [(1u8, 100), (2, 200), (3, 300)]
            .into_iter()
            .map(|(t, d)| WindowShare {
                script: script(t),
                difficulty: d,
                uncles: vec![],
                payees: vec![],
            })
            .collect();
        let r = compute(&window, 600_000, None, None, "regtest", &limits).unwrap();
        let got: Vec<(u8, u64)> = r.outputs.iter().map(|o| (o.script[2], o.value)).collect();
        assert_eq!(got, vec![(2, 240_000), (3, 360_000)]);
    }

    #[test]
    fn b1_adversarial_501_output_fold_matches_shared_checksum() {
        let cases = fallback_cap_cases();
        let c = cases.last().unwrap();
        let r = compute(&c.window, c.total_sats, None, None, &c.chain, &c.limits).unwrap();
        assert_eq!(r.outputs.len(), 500);
        let mut by_script: Vec<(Vec<u8>, u64)> = r
            .outputs
            .iter()
            .map(|o| (o.script.clone(), o.value))
            .collect();
        by_script.sort();
        let checksum = by_script
            .iter()
            .enumerate()
            .fold(0u64, |sum, (rank, (_, value))| {
                sum.wrapping_add(value.wrapping_mul(rank as u64 + 1))
            });
        assert_eq!(checksum, 7_804_605_452);
    }
}
