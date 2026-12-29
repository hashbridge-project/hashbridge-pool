//! Consensus-critical payout rule (ADR-004, superseding ADR-003): P2Poolv2's rule,
//! ported exactly so a HashBridge sidecar builds the coinbase every P2Poolv2 peer
//! rebuilds. Sources (v0.16.2, TDR 01 §4): `include_address_and_cut` and
//! `append_proportional_distribution` in `accounting/payout/payout_distribution.rs`,
//! `add_entry_difficulty` in `sharechain_pplns/pplns_window.rs`, and the validator's
//! `build_expected_outputs`. Confirmed against live coinbases in lab 0.2.
//!
//! 1. **Weights.** Each window share credits its payee `10·d`, plus `1·d_u` for
//!    every uncle it includes; each uncle credits its own payee `9·d_u`. `d` is
//!    `Target::difficulty(network)` of the share target ([`p2pool_difficulty`]).
//!    Sums saturate at `u128::MAX`. Zero-weight payees are dropped.
//! 2. **Cuts.** The paying share's donation, then its fee, each
//!    `floor(remaining · bps / 10000)` and only when its bps is non-zero, taken
//!    off the top in that order. A cut whose `remaining · bps` overflows u64 is
//!    skipped, as upstream's `checked_mul` does.
//! 3. **Split.** What remains goes to the payees sorted by address string, each
//!    script named on the federation's chain as rust-bitcoin prints it (base58
//!    for P2PKH and P2SH, bech32 or bech32m for a witness program; a peer's
//!    own network prefix plays no part): every payee but the last gets
//!    `floor(remaining · w / W)`, the last gets the rest. Every payee gets an
//!    output, even of 0 sats.
//! 4. **Outputs:** `[donation] [fee] [payees in address order]`.
//!
//! Upstream's producer emits no payee outputs when the cuts leave nothing; its
//! validator emits zero-value ones. This follows the validator, which is what
//! decides whether a share is accepted.
//!
//! [`p2pool_difficulty`]: hubledger::target::p2pool_difficulty

use crate::payee::{Payee, Weights};
use hubledger::btc::{script_to_address, TxOut};
use primitive_types::U256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const BPS: u64 = 10_000;
const DIFFICULTY_SCALE: u128 = 10;
const UNCLE_SCALED_WEIGHT: u128 = 9;
const NEPHEW_SCALED_BONUS: u128 = 1;

/// One share of the PPLNS window as the payout rule sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowShare {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    #[serde(with = "hubledger::util::u128_str")]
    pub difficulty: u128,
    #[serde(default)]
    pub uncles: Vec<Uncle>,
    /// The share's payee list (TDR 05); `script` is its fallback. Empty, the
    /// whole share pays `script`, as ADR-004 does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payees: Vec<Payee>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uncle {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    #[serde(with = "hubledger::util::u128_str")]
    pub difficulty: u128,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payees: Vec<Payee>,
}

/// A donation or fee cut from the paying share's header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cut {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    pub bps: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutResult {
    pub outputs: Vec<TxOut>,
    pub donation_sats: u64,
    pub fee_sats: u64,
    /// How many of `outputs` are cuts, before the payees.
    #[serde(skip)]
    pub cut_outputs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayoutError {
    #[error("the window has no payee with weight")]
    EmptyWindow,
    #[error("payout script {0} has no address form")]
    NoAddress(String),
    #[error("cut of {0} bps exceeds 10000")]
    CutTooLarge(u16),
}

/// Per-payee weights of a window (step 1), keyed by payout script.
pub fn window_weights(window: &[WindowShare]) -> BTreeMap<Vec<u8>, u128> {
    window_weights_by_list(window).total
}

/// Step 1 with payee lists (TDR 05 §2): each share's and each uncle's weight is
/// split by its own list, its fallback `script` taking the rest.
pub fn window_weights_by_list(window: &[WindowShare]) -> Weights {
    let mut w = Weights::default();
    for s in window {
        credit_share(
            &mut w,
            ShareWeight {
                script: &s.script,
                difficulty: s.difficulty,
                payees: &s.payees,
            },
            s.uncles.iter().map(|u| ShareWeight {
                script: &u.script,
                difficulty: u.difficulty,
                payees: &u.payees,
            }),
        );
    }
    w
}

/// A share or uncle as step 1 reads it, borrowed from wherever it is held.
#[derive(Debug, Clone, Copy)]
pub struct ShareWeight<'a> {
    pub script: &'a [u8],
    pub difficulty: u128,
    pub payees: &'a [Payee],
}

/// Step 1 for one window share and the uncles it includes.
pub fn credit_share<'a>(
    w: &mut Weights,
    share: ShareWeight<'_>,
    uncles: impl IntoIterator<Item = ShareWeight<'a>>,
) {
    let mut included = Vec::new();
    for u in uncles {
        w.split(uncle_weight(u.difficulty), u.script, u.payees);
        included.push(u.difficulty);
    }
    let own = share_weight(share.difficulty, included);
    w.split(own, share.script, share.payees);
}

/// What an uncle of this difficulty weighs.
pub fn uncle_weight(difficulty: u128) -> u128 {
    difficulty.saturating_mul(UNCLE_SCALED_WEIGHT)
}

/// What a share weighs, with the bonus for each uncle it includes.
pub fn share_weight(difficulty: u128, uncles: impl IntoIterator<Item = u128>) -> u128 {
    let bonus = uncles.into_iter().fold(0u128, |a, d| {
        a.saturating_add(d.saturating_mul(NEPHEW_SCALED_BONUS))
    });
    difficulty
        .saturating_mul(DIFFICULTY_SCALE)
        .saturating_add(bonus)
}

/// Step 2 for one cut: returns the cut amount, or `None` when no output is made.
fn cut(remaining: u64, c: Option<&Cut>) -> Option<u64> {
    let c = c.filter(|c| c.bps > 0)?;
    remaining.checked_mul(c.bps as u64).map(|a| a / BPS)
}

fn check_cuts(donation: Option<&Cut>, fee: Option<&Cut>) -> Result<(), PayoutError> {
    match [donation, fee]
        .into_iter()
        .flatten()
        .find(|c| c.bps as u64 > BPS)
    {
        Some(c) => Err(PayoutError::CutTooLarge(c.bps)),
        None => Ok(()),
    }
}

/// What step 2 leaves for the payees.
pub fn after_cuts(
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
) -> Result<u64, PayoutError> {
    check_cuts(donation, fee)?;
    Ok([donation, fee]
        .into_iter()
        .fold(total_sats, |left, c| left - cut(left, c).unwrap_or(0)))
}

/// The coinbase outputs for `total_sats` paid over `window` (steps 1-4).
pub fn compute(
    window: &[WindowShare],
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
) -> Result<PayoutResult, PayoutError> {
    pay(&window_weights(window), total_sats, donation, fee, chain)
}

/// Steps 2-4 over weights by script.
pub fn pay(
    weights: &BTreeMap<Vec<u8>, u128>,
    total_sats: u64,
    donation: Option<&Cut>,
    fee: Option<&Cut>,
    chain: &str,
) -> Result<PayoutResult, PayoutError> {
    check_cuts(donation, fee)?;
    let mut payees: Vec<(String, Vec<u8>, u128)> = Vec::new();
    for (script, &w) in weights {
        if w == 0 {
            continue;
        }
        let addr = script_to_address(script, chain)
            .map_err(|_| PayoutError::NoAddress(hex::encode(script)))?;
        payees.push((addr, script.clone(), w));
    }
    if payees.is_empty() {
        return Err(PayoutError::EmptyWindow);
    }
    payees.sort_by(|a, b| a.0.cmp(&b.0));

    let mut outputs = Vec::with_capacity(payees.len() + 2);
    let mut remaining = total_sats;
    let mut take = |c: Option<&Cut>, remaining: &mut u64| -> u64 {
        match cut(*remaining, c) {
            Some(a) => {
                outputs.push(TxOut {
                    value: a,
                    script: c.unwrap().script.clone(),
                });
                *remaining -= a;
                a
            }
            None => 0,
        }
    };
    let donation_sats = take(donation, &mut remaining);
    let fee_sats = take(fee, &mut remaining);
    let cut_outputs = outputs.len();

    let total_w = payees.iter().fold(U256::zero(), |a, p| a + U256::from(p.2));
    let last = payees.len() - 1;
    let mut paid = 0u64;
    for (i, (_, script, w)) in payees.into_iter().enumerate() {
        let value = if i == last {
            remaining - paid
        } else {
            (U256::from(remaining) * U256::from(w) / total_w).low_u64()
        };
        paid += value;
        outputs.push(TxOut { value, script });
    }
    Ok(PayoutResult {
        outputs,
        donation_sats,
        fee_sats,
        cut_outputs,
    })
}

/// Deterministic xorshift64* used to generate payout fixtures in both implementations.
pub struct XorShift(pub u64);

impl XorShift {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayoutCase {
    pub chain: String,
    pub total_sats: u64,
    pub donation: Option<Cut>,
    pub fee: Option<Cut>,
    pub window: Vec<WindowShare>,
}

/// Outcome of a fixture case: the outputs, or the error a node would refuse with.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CaseOutcome {
    Ok(PayoutResult),
    Err { error: String },
}

pub(crate) const CHAINS: [&str; 4] = ["mainnet", "testnet4", "signet", "regtest"];

/// A segwit script from the case and payee number: P2WPKH, P2WSH or P2TR.
pub(crate) fn case_script(rng: &mut XorShift, case: usize, payee: u64) -> Vec<u8> {
    let h =
        hubledger::sha256(&[(case as u32).to_le_bytes(), (payee as u32).to_le_bytes()].concat());
    match rng.below(3) {
        0 => [&[0x00, 0x14][..], &h[..20]].concat(),
        1 => [&[0x00, 0x20][..], &h[..]].concat(),
        _ => [&[0x51, 0x20][..], &h[..]].concat(),
    }
}

/// A standard script from the case and payee number, any of the five kinds a
/// payee list can name: P2PKH, P2SH, P2WPKH, P2WSH or P2TR.
pub(crate) fn standard_case_script(rng: &mut XorShift, case: usize, payee: u64) -> Vec<u8> {
    let h =
        hubledger::sha256(&[(case as u32).to_le_bytes(), (payee as u32).to_le_bytes()].concat());
    match rng.below(5) {
        0 => [&[0x76, 0xa9, 0x14][..], &h[..20], &[0x88, 0xac]].concat(),
        1 => [&[0xa9, 0x14][..], &h[..20], &[0x87]].concat(),
        2 => [&[0x00, 0x14][..], &h[..20]].concat(),
        3 => [&[0x00, 0x20][..], &h[..]].concat(),
        _ => [&[0x51, 0x20][..], &h[..]].concat(),
    }
}

/// Any script a share's miner address can be (the node's
/// `Address::from_script`): a standard one, or a witness program of another
/// version or length (2 to 40 bytes; version 0 only 20 or 32).
pub(crate) fn address_case_script(rng: &mut XorShift, case: usize, payee: u64) -> Vec<u8> {
    if rng.below(4) != 0 {
        return standard_case_script(rng, case, payee);
    }
    let h =
        hubledger::sha256(&[(case as u32).to_le_bytes(), (payee as u32).to_le_bytes()].concat());
    let program = [&h[..], &hubledger::sha256(&h)[..]].concat();
    let version = 1 + rng.below(16) as u8;
    let len = 2 + rng.below(39) as usize;
    [&[0x50 + version, len as u8][..], &program[..len]].concat()
}

/// The synthetic windows of `fixtures/v1/payout.json`: segwit payees, cuts to P2WPKH.
pub fn fixture_cases(seed: u64, n: usize) -> Vec<PayoutCase> {
    cases_with(seed, n, case_script, |tag| {
        [&[0x00, 0x14][..], &[tag; 20][..]].concat()
    })
}

/// More windows of `fixtures/v1/payout.json`, over every script a share's miner
/// address can be, legacy ones among them, and cuts to legacy scripts: the
/// payees' order is their address strings', base58 and bech32 together.
pub fn address_cases(seed: u64, n: usize) -> Vec<PayoutCase> {
    cases_with(seed, n, address_case_script, |tag| match tag {
        0xAB => [&[0x76, 0xa9, 0x14][..], &[tag; 20][..], &[0x88, 0xac]].concat(),
        _ => [&[0xa9, 0x14][..], &[tag; 20][..], &[0x87]].concat(),
    })
}

/// Windows both implementations refuse, and with the same words: a script with
/// no address form among the payees (the first in byte order is named), a
/// version 0 program that is neither P2WPKH's nor P2WSH's.
pub fn refusal_cases() -> Vec<PayoutCase> {
    let share = |script: Vec<u8>| WindowShare {
        script,
        difficulty: 1000,
        uncles: vec![],
        payees: vec![],
    };
    let wpkh = [&[0x00, 0x14][..], &[7; 20][..]].concat();
    let p2pk = [&[0x21][..], &[2; 33][..], &[0xac]].concat();
    let v0_25 = [&[0x00, 0x19][..], &[7; 25][..]].concat();
    [
        vec![share(wpkh.clone()), share(vec![0x6a, 0x01, 0x07])],
        vec![share(vec![0x51]), share(wpkh.clone()), share(p2pk)],
        vec![share(v0_25), share(wpkh)],
    ]
    .into_iter()
    .map(|window| PayoutCase {
        chain: "signet".into(),
        total_sats: 312_500_000,
        donation: None,
        fee: None,
        window,
    })
    .collect()
}

fn cases_with(
    seed: u64,
    n: usize,
    script: fn(&mut XorShift, usize, u64) -> Vec<u8>,
    cut_script: fn(u8) -> Vec<u8>,
) -> Vec<PayoutCase> {
    let mut rng = XorShift(seed);
    (0..n)
        .map(|i| {
            let chain = CHAINS[rng.below(4) as usize].to_string();
            let n_payees = 1 + rng.below(if i % 10 == 0 { 300 } else { 30 });
            let scripts: Vec<Vec<u8>> = (0..n_payees).map(|j| script(&mut rng, i, j)).collect();
            let pick = |rng: &mut XorShift| scripts[rng.below(n_payees) as usize].clone();
            let difficulty = |rng: &mut XorShift| -> u128 {
                match rng.below(5) {
                    0 => 0,
                    1 => rng.below(10) as u128,
                    2 => (rng.next_u64() as u128) << 8, // large, still well inside u128 arithmetic
                    _ => 1_000_000 + rng.below(1 << 30) as u128,
                }
            };
            let n_shares = if i % 25 == 3 { 0 } else { 1 + rng.below(200) };
            let window = (0..n_shares)
                .map(|_| {
                    let n_uncles = match rng.below(6) {
                        0 => 1 + rng.below(3),
                        _ => 0,
                    };
                    WindowShare {
                        payees: vec![],
                        script: pick(&mut rng),
                        difficulty: difficulty(&mut rng),
                        uncles: (0..n_uncles)
                            .map(|_| Uncle {
                                payees: vec![],
                                script: pick(&mut rng),
                                difficulty: difficulty(&mut rng),
                            })
                            .collect(),
                    }
                })
                .collect();
            let cut_of = |rng: &mut XorShift, tag: u8| -> Option<Cut> {
                let bps = match rng.below(6) {
                    0 => return None,
                    1 => 0,
                    2 => 10_000,
                    3 => rng.below(10_001) as u16,
                    _ => 100,
                };
                Some(Cut {
                    script: cut_script(tag),
                    bps,
                })
            };
            let donation = cut_of(&mut rng, 0xAB);
            let fee = cut_of(&mut rng, 0xFE);
            let total_sats = match rng.below(4) {
                0 => rng.below(100_000),
                1 => 0,
                _ => 312_500_000 + rng.below(50_000_000),
            };
            PayoutCase {
                chain,
                total_sats,
                donation,
                fee,
                window,
            }
        })
        .collect()
}

impl PayoutCase {
    pub fn run(&self) -> CaseOutcome {
        match compute(
            &self.window,
            self.total_sats,
            self.donation.as_ref(),
            self.fee.as_ref(),
            &self.chain,
        ) {
            Ok(r) => CaseOutcome::Ok(r),
            Err(e) => CaseOutcome::Err {
                error: e.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    fn wpkh(n: u8) -> Vec<u8> {
        [&[0x00, 0x14][..], &[n; 20][..]].concat()
    }

    fn share(script: Vec<u8>, difficulty: u128) -> WindowShare {
        WindowShare {
            payees: vec![],
            script,
            difficulty,
            uncles: vec![],
        }
    }

    fn addr(s: &[u8]) -> String {
        script_to_address(s, "signet").unwrap()
    }

    #[test]
    fn proportional_split_with_remainder_to_last_address() {
        let (a, b) = (wpkh(1), wpkh(2));
        let window = vec![share(a.clone(), 1), share(b.clone(), 2)];
        let r = compute(&window, 100, None, None, "signet").unwrap();
        let mut sorted = [a, b];
        sorted.sort_by_key(|s| addr(s));
        // Weights 10 and 20 of 30: the first in address order gets its floor, the
        // last the remainder.
        let w = |s: &[u8]| if s == wpkh(1).as_slice() { 10u64 } else { 20 };
        assert_eq!(r.outputs[0].script, sorted[0]);
        assert_eq!(r.outputs[0].value, 100 * w(&sorted[0]) / 30);
        assert_eq!(r.outputs[1].value, 100 - r.outputs[0].value);
    }

    #[test]
    fn uncle_and_nephew_weights() {
        let (nephew, uncle) = (wpkh(1), wpkh(2));
        let window = vec![WindowShare {
            payees: vec![],
            script: nephew.clone(),
            difficulty: 100,
            uncles: vec![Uncle {
                payees: vec![],
                script: uncle.clone(),
                difficulty: 50,
            }],
        }];
        let w = window_weights(&window);
        assert_eq!(w[&nephew], 100 * 10 + 50);
        assert_eq!(w[&uncle], 50 * 9);
    }

    #[test]
    fn cuts_come_off_the_top_in_order() {
        let window = vec![share(wpkh(1), 7)];
        let donation = Cut {
            script: wpkh(9),
            bps: 100,
        };
        let fee = Cut {
            script: wpkh(8),
            bps: 200,
        };
        let r = compute(&window, 1_000_000, Some(&donation), Some(&fee), "signet").unwrap();
        assert_eq!(r.donation_sats, 10_000);
        assert_eq!(r.fee_sats, 19_800); // 2% of what the donation left
        assert_eq!(r.outputs[0].script, wpkh(9));
        assert_eq!(r.outputs[1].script, wpkh(8));
        assert_eq!(r.outputs[2].value, 1_000_000 - 10_000 - 19_800);
    }

    #[test]
    fn zero_bps_makes_no_output_and_full_cut_leaves_zero_payees() {
        let window = vec![share(wpkh(1), 7), share(wpkh(2), 7)];
        let zero = Cut {
            script: wpkh(9),
            bps: 0,
        };
        let r = compute(&window, 1000, Some(&zero), None, "signet").unwrap();
        assert_eq!(r.outputs.len(), 2);
        let all = Cut {
            script: wpkh(9),
            bps: 10_000,
        };
        let r = compute(&window, 1000, Some(&all), None, "signet").unwrap();
        assert_eq!(r.outputs.len(), 3);
        assert_eq!(r.outputs[1].value + r.outputs[2].value, 0);
    }

    #[test]
    fn refusals() {
        assert_eq!(
            compute(&[], 1, None, None, "signet"),
            Err(PayoutError::EmptyWindow)
        );
        assert_eq!(
            compute(&[share(wpkh(1), 0)], 1, None, None, "signet"),
            Err(PayoutError::EmptyWindow)
        );
        let cut_short = vec![0x76, 0xa9, 0x14];
        assert!(matches!(
            compute(&[share(cut_short, 1)], 1, None, None, "signet"),
            Err(PayoutError::NoAddress(_))
        ));
        let big = Cut {
            script: wpkh(9),
            bps: 10_001,
        };
        assert_eq!(
            compute(&[share(wpkh(1), 1)], 1, Some(&big), None, "signet"),
            Err(PayoutError::CutTooLarge(10_001))
        );
    }

    /// A share's miner address can be legacy (the node pays any address): it is
    /// named in base58, with its network's prefix, and sorted among the bech32
    /// ones by that string, so on mainnet before them and on regtest after.
    #[test]
    fn legacy_payees_sort_by_their_base58_address() {
        let p2pkh = [&[0x76, 0xa9, 0x14][..], &[9; 20][..], &[0x88, 0xac]].concat();
        let p2sh = [&[0xa9, 0x14][..], &[9; 20][..], &[0x87]].concat();
        let window = vec![
            share(wpkh(1), 1),
            share(p2pkh.clone(), 1),
            share(p2sh.clone(), 1),
        ];
        let order = |chain: &str| -> Vec<Vec<u8>> {
            compute(&window, 3_000, None, None, chain)
                .unwrap()
                .outputs
                .into_iter()
                .map(|o| o.script)
                .collect()
        };
        // "1…" < "3…" < "bc1…"
        assert_eq!(order("mainnet"), vec![p2pkh.clone(), p2sh.clone(), wpkh(1)]);
        // "2…" < "bcrt1…" < "m…" or "n…"
        assert_eq!(order("regtest"), vec![p2sh.clone(), wpkh(1), p2pkh.clone()]);
        // "2…" < "m…" or "n…" < "tb1…"
        assert_eq!(order("signet"), vec![p2sh, p2pkh, wpkh(1)]);
    }

    #[test]
    fn properties_hold_on_random_windows() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for _ in 0..500 {
            let n: u8 = rng.gen_range(1..60);
            let window: Vec<WindowShare> = (0..rng.gen_range(1..100))
                .map(|_| share(wpkh(rng.gen_range(0..n)), rng.gen_range(1..1_000_000)))
                .collect();
            let total = rng.gen_range(0..400_000_000u64);
            let donation = Cut {
                script: wpkh(250),
                bps: rng.gen_range(0..300),
            };
            let r = compute(&window, total, Some(&donation), None, "signet").unwrap();
            let sum: u64 = r.outputs.iter().map(|o| o.value).sum();
            assert_eq!(sum, total, "outputs must sum to total");
            // Independent of window order.
            let mut reversed = window.clone();
            reversed.reverse();
            assert_eq!(
                compute(&reversed, total, Some(&donation), None, "signet")
                    .unwrap()
                    .outputs,
                r.outputs
            );
        }
    }

    #[test]
    fn monotone_in_weight() {
        let base = vec![share(wpkh(1), 100), share(wpkh(2), 100)];
        let a = compute(&base, 10_000_000, None, None, "signet").unwrap();
        let mut more = base.clone();
        more.push(share(wpkh(1), 50));
        let b = compute(&more, 10_000_000, None, None, "signet").unwrap();
        let amt = |r: &PayoutResult| {
            r.outputs
                .iter()
                .find(|o| o.script == wpkh(1))
                .unwrap()
                .value
        };
        assert!(amt(&b) > amt(&a));
    }

    #[test]
    fn three_maximal_weights_preserve_the_remainder() {
        let mut weights = BTreeMap::new();
        weights.insert(wpkh(1), u128::MAX);
        weights.insert(wpkh(2), u128::MAX);
        weights.insert(wpkh(3), u128::MAX);
        let r = pay(&weights, 100, None, None, "signet").unwrap();
        assert_eq!(r.outputs.len(), 3);
        assert_eq!(r.outputs[0].value, 33);
        assert_eq!(r.outputs[1].value, 33);
        assert_eq!(r.outputs[2].value, 34);
    }
}
