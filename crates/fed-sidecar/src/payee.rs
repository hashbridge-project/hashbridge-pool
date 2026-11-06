//! Per-share payee lists, the dust fold and the output cap (TDR 05; ADR-006
//! consensus changes 4.2 and 4.3).
//!
//! A share keeps its fallback script (the hub's payout address) and carries a
//! list of `(script, part)` payees, `part` in units of 2^-32 of the share. In the
//! window ([`crate::payout::window_weights`]) each share's weight is split by its
//! list and the fallback takes the rest. [`compute`] then pays the window as
//! ADR-004 does, folds payee-only scripts below `dust_sats` and beyond
//! `max_outputs` back into the fallbacks they came through, and pays again.
//! [`derive_list`] is how a hub turns the snapshot a share commits into its
//! list: audit check F1.
//!
//! Every product is computed in 256 bits.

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

/// The consensus limits on lists and outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_payees: usize,
    pub max_outputs: usize,
    pub dust_sats: u64,
}

impl Limits {
    /// The values TDR 05 starts from: mainnet, then the test networks.
    pub const MAINNET: Limits = Limits {
        max_payees: 256,
        max_outputs: 500,
        dust_sats: 10_000,
    };
    pub const TEST: Limits = Limits {
        max_payees: 256,
        max_outputs: 500,
        dust_sats: 546,
    };

    pub fn for_chain(chain: &str) -> Limits {
        if chain == "mainnet" {
            Limits::MAINNET
        } else {
            Limits::TEST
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
    ((U256::from(w) * U256::from(part)) >> 32).low_u128()
}

/// A window's weights by script, how much of each came through which fallback,
/// and which scripts are some share's fallback.
#[derive(Debug, Default, Clone)]
pub struct Weights {
    pub total: BTreeMap<Vec<u8>, u128>,
    pub via: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, u128>>,
    pub fallbacks: BTreeSet<Vec<u8>>,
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
    compute_with_weights(window, total_sats, donation, fee, chain, limits).map(|r| r.0)
}

/// [`compute`], with the window's weights after the fold.
pub fn compute_with_weights(
    window: &[WindowShare],
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
    limits: &Limits,
) -> Result<(PayoutResult, Weights), PayoutError> {
    pay_with_fold(
        payout::window_weights_by_list(window),
        total_sats,
        donation,
        fee,
        chain,
        limits,
    )
}

/// [`compute_with_weights`] over a window's weights, summed already.
pub fn pay_with_fold(
    mut w: Weights,
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
    limits: &Limits,
) -> Result<(PayoutResult, Weights), PayoutError> {
    let first = payout::pay(&w.total, total_sats, donation, fee, chain)?;
    let cuts = first.cut_outputs;
    let amounts: BTreeMap<&[u8], u64> = first.outputs[cuts..]
        .iter()
        .map(|o| (o.script.as_slice(), o.value))
        .collect();
    let mut payee_only: Vec<(u64, Vec<u8>)> = amounts
        .iter()
        .filter(|(s, _)| !w.fallbacks.contains(**s))
        .map(|(s, v)| (*v, s.to_vec()))
        .collect();
    payee_only.sort();
    let mut fold: Vec<Vec<u8>> = Vec::new();
    let mut remaining = amounts.len();
    for (value, script) in payee_only {
        if value < limits.dust_sats || remaining > limits.max_outputs {
            fold.push(script);
            remaining -= 1;
        }
    }
    if fold.is_empty() {
        return Ok((first, w));
    }
    for s in &fold {
        w.fold(s);
    }
    Ok((payout::pay(&w.total, total_sats, donation, fee, chain)?, w))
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
                max_payees: 256,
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

#[cfg(test)]
mod tests {
    use super::*;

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
            max_payees: 256,
            max_outputs: 3,
            dust_sats: 0,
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
}
