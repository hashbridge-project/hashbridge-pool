//! Consensus-critical payout rule (ADR-003, Phase plan 2.2). Every node must
//! compute byte-identical coinbase outputs from the same inputs; the Python
//! implementation in `tools/pyledger` reproduces `fixtures/v1/payout.json`.
//!
//! 1. `W = sum(window_weight)`. Donation `= floor(total * sum(w_i * bps_i) / (W * 10000))`,
//!    zeroed if below the dust floor. `pool = total - donation`.
//! 2. Effective weight `e_i = window_weight_i + unpaid_weight_i`; candidates with
//!    `e_i > 0` ranked by `e_i` descending, ties by payout script bytes ascending;
//!    keep the top `max_outputs`.
//! 3. Repeat: `amount_i = floor(pool * e_i / sum(e))` over the kept set; drop every
//!    candidate whose amount is below the dust floor; until nothing is dropped.
//!    If everyone was dropped, the top-ranked candidate alone receives the pool.
//! 4. The rounding remainder goes to the first output.
//! 5. Outputs: hubs in rank order, then the donation output if non-zero.
//! 6. New unpaid weight: 0 for paid hubs, `e_i` for every other candidate.
//!
//! When `W = 0` and no hub carries unpaid weight, the whole value goes to `finder_script`.

use hubledger::btc::TxOut;
use primitive_types::U256;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubWeight {
    #[serde(with = "hubledger::util::hex_vec")]
    pub script: Vec<u8>,
    #[serde(with = "hubledger::util::u128_str")]
    pub window_weight: u128,
    #[serde(with = "hubledger::util::u128_str")]
    pub unpaid_weight: u128,
    pub donation_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutParams {
    pub max_outputs: usize,
    pub dust_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutResult {
    pub outputs: Vec<TxOut>,
    pub donation_sats: u64,
    /// `(script, new unpaid weight)` for every hub that had effective weight.
    pub unpaid: Vec<(String, String)>,
}

fn mul_div(a: u64, b: u128, c: u128) -> u64 {
    let q = U256::from(a) * U256::from(b) / U256::from(c);
    if q > U256::from(u64::MAX) {
        u64::MAX
    } else {
        q.low_u64()
    }
}

pub fn compute(
    hubs: &[HubWeight],
    total_sats: u64,
    params: PayoutParams,
    project_script: &[u8],
    finder_script: &[u8],
) -> PayoutResult {
    let w_total: u128 = hubs.iter().map(|h| h.window_weight).sum();

    let mut donation = 0u64;
    if w_total > 0 {
        let num: U256 = hubs
            .iter()
            .map(|h| U256::from(h.window_weight) * U256::from(h.donation_bps.min(10_000)))
            .fold(U256::zero(), |a, b| a + b);
        let d = U256::from(total_sats) * num / (U256::from(w_total) * U256::from(10_000u64));
        donation = d.low_u64();
        if donation < params.dust_sats {
            donation = 0;
        }
    }
    let pool = total_sats - donation;

    let mut ranked: Vec<(u128, &HubWeight)> = hubs
        .iter()
        .map(|h| (h.window_weight + h.unpaid_weight, h))
        .filter(|(e, _)| *e > 0)
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.script.cmp(&b.1.script)));

    if ranked.is_empty() {
        let mut outputs = vec![TxOut {
            value: total_sats,
            script: finder_script.to_vec(),
        }];
        if donation > 0 {
            // Unreachable: donation needs window weight. Kept for clarity.
            outputs[0].value = pool;
            outputs.push(TxOut {
                value: donation,
                script: project_script.to_vec(),
            });
        }
        return PayoutResult {
            outputs,
            donation_sats: donation,
            unpaid: vec![],
        };
    }

    let mut kept: Vec<(u128, &HubWeight)> = ranked
        .iter()
        .take(params.max_outputs.max(1))
        .cloned()
        .collect();
    let mut amounts: Vec<u64>;
    loop {
        let w_paid: u128 = kept.iter().map(|k| k.0).sum();
        amounts = kept.iter().map(|k| mul_div(pool, k.0, w_paid)).collect();
        let before = kept.len();
        let next: Vec<(u128, &HubWeight)> = kept
            .iter()
            .zip(&amounts)
            .filter(|(_, a)| **a >= params.dust_sats)
            .map(|(k, _)| *k)
            .collect();
        if next.is_empty() {
            kept = vec![ranked[0]];
            amounts = vec![pool];
            break;
        }
        if next.len() == before {
            break;
        }
        kept = next;
    }
    let paid_sum: u64 = amounts.iter().sum();
    amounts[0] += pool - paid_sum;

    let mut outputs: Vec<TxOut> = kept
        .iter()
        .zip(&amounts)
        .map(|((_, h), a)| TxOut {
            value: *a,
            script: h.script.clone(),
        })
        .collect();
    if donation > 0 {
        outputs.push(TxOut {
            value: donation,
            script: project_script.to_vec(),
        });
    }

    let paid_scripts: std::collections::HashSet<&[u8]> =
        kept.iter().map(|k| k.1.script.as_slice()).collect();
    let unpaid = ranked
        .iter()
        .map(|(e, h)| {
            let u = if paid_scripts.contains(h.script.as_slice()) {
                0
            } else {
                *e
            };
            (hex::encode(&h.script), u.to_string())
        })
        .collect();

    PayoutResult {
        outputs,
        donation_sats: donation,
        unpaid,
    }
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
    pub hubs: Vec<HubWeight>,
    pub total_sats: u64,
    pub params: PayoutParams,
    #[serde(with = "hubledger::util::hex_vec")]
    pub project_script: Vec<u8>,
    #[serde(with = "hubledger::util::hex_vec")]
    pub finder_script: Vec<u8>,
}

/// The 100 synthetic windows of `fixtures/v1/payout.json`.
pub fn fixture_cases(seed: u64, n: usize) -> Vec<PayoutCase> {
    let mut rng = XorShift(seed);
    (0..n)
        .map(|i| {
            let n_hubs = 1 + rng.below(if i % 10 == 0 { 400 } else { 40 }) as usize;
            let hubs = (0..n_hubs)
                .map(|j| {
                    let mut script = vec![0x00, 0x14];
                    script.extend_from_slice(
                        &hubledger::sha256(
                            &[(i as u32).to_le_bytes(), (j as u32).to_le_bytes()].concat(),
                        )[..20],
                    );
                    let window_weight = match rng.below(4) {
                        0 => 0,
                        1 => rng.below(10) as u128,
                        _ => rng.below(1 << 40) as u128,
                    };
                    let unpaid_weight = if rng.below(3) == 0 {
                        rng.below(1 << 30) as u128
                    } else {
                        0
                    };
                    let donation_bps = match rng.below(5) {
                        0 => 0,
                        1 => rng.below(10_001) as u16,
                        _ => 100,
                    };
                    HubWeight {
                        script,
                        window_weight,
                        unpaid_weight,
                        donation_bps,
                    }
                })
                .collect();
            let total_sats = match rng.below(3) {
                0 => rng.below(100_000),
                _ => 312_500_000 + rng.below(50_000_000),
            };
            let params = PayoutParams {
                max_outputs: 1 + rng.below(300) as usize,
                dust_sats: 1000,
            };
            let project_script = {
                let mut s = vec![0x00, 0x14];
                s.extend_from_slice(&[0xAB; 20]);
                s
            };
            let finder_script = {
                let mut s = vec![0x00, 0x14];
                s.extend_from_slice(&[0xCD; 20]);
                s
            };
            PayoutCase {
                hubs,
                total_sats,
                params,
                project_script,
                finder_script,
            }
        })
        .collect()
}

impl PayoutCase {
    pub fn run(&self) -> PayoutResult {
        compute(
            &self.hubs,
            self.total_sats,
            self.params,
            &self.project_script,
            &self.finder_script,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    fn script(n: u8) -> Vec<u8> {
        vec![
            0x00, 0x14, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n, n,
        ]
    }

    #[test]
    fn simple_split_and_donation() {
        let hubs = vec![
            HubWeight {
                script: script(1),
                window_weight: 3,
                unpaid_weight: 0,
                donation_bps: 100,
            },
            HubWeight {
                script: script(2),
                window_weight: 1,
                unpaid_weight: 0,
                donation_bps: 100,
            },
        ];
        let r = compute(
            &hubs,
            100_000_000,
            PayoutParams {
                max_outputs: 256,
                dust_sats: 1000,
            },
            &script(9),
            &script(8),
        );
        assert_eq!(r.donation_sats, 1_000_000);
        assert_eq!(
            r.outputs[0],
            TxOut {
                value: 74_250_000,
                script: script(1)
            }
        );
        assert_eq!(
            r.outputs[1],
            TxOut {
                value: 24_750_000,
                script: script(2)
            }
        );
        assert_eq!(
            r.outputs[2],
            TxOut {
                value: 1_000_000,
                script: script(9)
            }
        );
    }

    #[test]
    fn properties_hold_on_random_windows() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for _ in 0..500 {
            let n = rng.gen_range(1..60);
            let hubs: Vec<HubWeight> = (0..n)
                .map(|i| HubWeight {
                    script: script(i as u8),
                    window_weight: rng.gen_range(0..1_000_000),
                    unpaid_weight: if rng.gen_bool(0.3) {
                        rng.gen_range(0..1_000_000)
                    } else {
                        0
                    },
                    donation_bps: rng.gen_range(0..300),
                })
                .collect();
            let total = rng.gen_range(0..400_000_000u64);
            let params = PayoutParams {
                max_outputs: rng.gen_range(1..80),
                dust_sats: 1000,
            };
            let r = compute(&hubs, total, params, &script(250), &script(251));
            let sum: u64 = r.outputs.iter().map(|o| o.value).sum();
            assert_eq!(sum, total, "outputs must sum to total");
            assert!(r.outputs.len() <= params.max_outputs + 1);
            // Determinism, independent of input order.
            let mut shuffled = hubs.clone();
            shuffled.reverse();
            assert_eq!(
                compute(&shuffled, total, params, &script(250), &script(251)).outputs,
                r.outputs
            );
        }
    }

    #[test]
    fn monotone_in_weight() {
        let base = vec![
            HubWeight {
                script: script(1),
                window_weight: 100,
                unpaid_weight: 0,
                donation_bps: 0,
            },
            HubWeight {
                script: script(2),
                window_weight: 100,
                unpaid_weight: 0,
                donation_bps: 0,
            },
        ];
        let p = PayoutParams {
            max_outputs: 10,
            dust_sats: 1000,
        };
        let a = compute(&base, 10_000_000, p, &script(9), &script(8));
        let mut more = base.clone();
        more[0].window_weight = 150;
        let b = compute(&more, 10_000_000, p, &script(9), &script(8));
        let amt = |r: &PayoutResult| {
            r.outputs
                .iter()
                .find(|o| o.script == script(1))
                .unwrap()
                .value
        };
        assert!(amt(&b) > amt(&a));
    }

    #[test]
    fn dust_rolls_into_unpaid() {
        let hubs = vec![
            HubWeight {
                script: script(1),
                window_weight: 1_000_000,
                unpaid_weight: 0,
                donation_bps: 0,
            },
            HubWeight {
                script: script(2),
                window_weight: 1,
                unpaid_weight: 0,
                donation_bps: 0,
            },
        ];
        let r = compute(
            &hubs,
            100_000_000,
            PayoutParams {
                max_outputs: 10,
                dust_sats: 1000,
            },
            &script(9),
            &script(8),
        );
        assert_eq!(r.outputs.len(), 1);
        assert_eq!(r.outputs[0].value, 100_000_000);
        assert!(r
            .unpaid
            .contains(&(hex::encode(script(2)), "1".to_string())));
    }
}
