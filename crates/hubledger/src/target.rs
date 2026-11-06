//! Difficulty targets: compact `nBits` encoding, difficulty conversion and the
//! integer share weight `w = floor(2^16 * T_diff1 / target)` (Phase plan 1.2).

pub use primitive_types::U256;
use primitive_types::U512;

/// Bitcoin's difficulty-1 target, 0x00000000FFFF0000...0.
pub fn diff1_target() -> U256 {
    U256::from(0xFFFFu64) << 208
}

/// The target `bits` encodes, `mantissa · 256^(exponent − 3)`. A negative one is
/// 0 (unreachable) and one past 256 bits saturates at `U256::MAX`; a zero
/// mantissa is 0 at any exponent, as Bitcoin Core's `SetCompact` gives it.
/// `fixtures/v1/scoring.json` pins it at the edges for every implementation.
pub fn from_compact(bits: u32) -> U256 {
    let exp = bits >> 24;
    let mant = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 || mant == 0 {
        return U256::zero(); // negative targets are invalid; treat as unreachable
    }
    if exp <= 3 {
        U256::from(mant >> (8 * (3 - exp)))
    } else if exp > 34 {
        U256::MAX
    } else {
        let m = U256::from(mant);
        let shift = 8 * (exp - 3) as usize;
        if m.bits() + shift > 256 {
            U256::MAX
        } else {
            m << shift
        }
    }
}

/// [`from_compact`] as Bitcoin Core's `SetCompact` reads `nBits` for proof of work:
/// `None` for a negative target or one past 256 bits, where `from_compact`
/// answers zero or `U256::MAX`. A zero target is `Some(0)`, which no hash meets.
pub fn from_compact_checked(bits: u32) -> Option<U256> {
    let size = bits >> 24;
    let word = bits & 0x007f_ffff;
    let (word, shift) = if size <= 3 {
        (word >> (8 * (3 - size)), 0)
    } else {
        (word, 8 * (size as usize - 3))
    };
    if word == 0 {
        return Some(U256::zero());
    }
    if bits & 0x0080_0000 != 0 {
        return None;
    }
    (U256::from(word).bits() + shift <= 256).then(|| U256::from(word) << shift)
}

/// The target a block header's `nBits` sets, if it is one `chain` allows: neither
/// negative nor overflowing, not zero, and no easier than the chain's
/// proof-of-work limit (`CheckProofOfWork`).
pub fn pow_target(bits: u32, chain: &str) -> Option<U256> {
    from_compact_checked(bits).filter(|t| !t.is_zero() && *t <= from_compact(pow_limit_bits(chain)))
}

pub fn to_compact(t: U256) -> u32 {
    let mut size = t.bits().div_ceil(8) as u32;
    let mut compact: u32 = if size <= 3 {
        (t.low_u64() << (8 * (3 - size))) as u32
    } else {
        (t >> (8 * (size - 3) as usize)).low_u64() as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

/// Round a target through compact encoding so every party computes the same weight.
pub fn normalize(t: U256) -> U256 {
    from_compact(to_compact(t))
}

/// Interpret a block/header hash (internal byte order) as a little-endian number.
pub fn hash_value(h: &[u8; 32]) -> U256 {
    U256::from_little_endian(h)
}

pub fn meets(h: &[u8; 32], target: U256) -> bool {
    hash_value(h) <= target
}

/// Target for a (possibly fractional) pool difficulty: `T_diff1 / diff`.
pub fn target_from_difficulty(diff: f64) -> U256 {
    assert!(
        diff > 0.0 && diff.is_finite(),
        "difficulty must be positive"
    );
    let scaled = (diff * 4_294_967_296.0).round().max(1.0) as u128;
    let num = U512::from(diff1_target()) << 32;
    let q = num / U512::from(scaled);
    U256::try_from(q).unwrap_or(U256::MAX)
}

pub fn difficulty_from_target(t: U256) -> f64 {
    if t.is_zero() {
        return f64::INFINITY;
    }
    u256_to_f64(diff1_target()) / u256_to_f64(t)
}

fn u256_to_f64(v: U256) -> f64 {
    let mut out = 0.0f64;
    for (i, limb) in v.0.iter().enumerate() {
        out += (*limb as f64) * 2f64.powi(64 * i as i32);
    }
    out
}

/// Share weight for a local target given in compact form. Saturates at u64::MAX.
pub fn share_weight(compact: u32) -> u64 {
    let t = from_compact(compact);
    if t.is_zero() {
        return u64::MAX;
    }
    let w = (diff1_target() << 16) / t;
    if w > U256::from(u64::MAX) {
        u64::MAX
    } else {
        w.low_u64()
    }
}

/// rust-bitcoin's `max_attainable_target` (the proof-of-work limit) per chain, compact.
pub fn pow_limit_bits(chain: &str) -> u32 {
    match chain {
        "signet" => 0x1e03_77ae,
        "regtest" => 0x207f_ffff,
        _ => 0x1d00_ffff, // mainnet, testnet3, testnet4
    }
}

/// P2Poolv2's share weight: `Target::from_compact(bits).difficulty(network)`,
/// i.e. `floor(max_attainable_target / target)` saturated to u128 (TDR 01 §4).
pub fn p2pool_difficulty(bits: u32, chain: &str) -> u128 {
    let t = from_compact(bits);
    if t.is_zero() {
        return u128::MAX;
    }
    let d = from_compact(pow_limit_bits(chain)) / t;
    if d > U256::from(u128::MAX) {
        u128::MAX
    } else {
        d.low_u128()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_round_trips_known_values() {
        assert_eq!(to_compact(diff1_target()), 0x1d00ffff);
        assert_eq!(from_compact(0x1d00ffff), diff1_target());
        for bits in [0x207fffffu32, 0x1d00ffff, 0x1b0404cb, 0x170331db] {
            assert_eq!(to_compact(from_compact(bits)), bits);
        }
    }

    #[test]
    fn compact_edges() {
        // A zero mantissa is 0 past 34 bytes as below them; anything else that
        // long saturates, and so does a mantissa pushed past 256 bits.
        assert_eq!(from_compact(0x2300_0000), U256::zero());
        assert_eq!(from_compact(0xff00_0000), U256::zero());
        assert_eq!(from_compact(0x2200_0000), U256::zero());
        assert_eq!(from_compact(0x2300_0001), U256::MAX);
        assert_eq!(from_compact(0x2200_ffff), U256::MAX);
        assert_eq!(from_compact(0x2200_0001), U256::one() << 248);
        assert_eq!(from_compact(0x2100_ffff), U256::from(0xffffu64) << 240);
        // Negative, and below three bytes.
        assert_eq!(from_compact(0x0480_0001), U256::zero());
        assert_eq!(from_compact(0x0212_3456), U256::from(0x1234u64));
        assert_eq!(share_weight(0x2300_0000), u64::MAX);
        assert_eq!(share_weight(0x2300_0001), 0);
    }

    #[test]
    fn proof_of_work_targets_are_checked() {
        for bits in [
            0x1d00ffffu32,
            0x1703_4219,
            0x207f_ffff,
            0x0300_8000,
            0x0101_0000,
        ] {
            assert_eq!(
                from_compact_checked(bits),
                Some(from_compact(bits)),
                "{bits:x}"
            );
        }
        // Negative, and past 256 bits, where `from_compact` gives 0 and U256::MAX.
        assert_eq!(from_compact_checked(0x0480_0001), None);
        assert_eq!(from_compact_checked(0x2301_0000), None);
        assert_eq!(from_compact_checked(0x2200_0100), None);
        assert_eq!(from_compact(0x2301_0000), U256::MAX);
        // A zero mantissa is zero whatever the exponent or sign, as in Core.
        assert_eq!(from_compact_checked(0x2300_0000), Some(U256::zero()));
        assert_eq!(from_compact_checked(0x0480_0000), Some(U256::zero()));
        // Only what the chain's limit allows: regtest's bits are no block on mainnet.
        assert!(pow_target(0x1d00_ffff, "mainnet").is_some());
        assert!(pow_target(0x207f_ffff, "regtest").is_some());
        assert!(pow_target(0x207f_ffff, "mainnet").is_none());
        assert!(pow_target(0x1e03_77ae, "signet").is_some());
        assert!(pow_target(0x1e03_77af, "signet").is_none());
        assert!(pow_target(0x2300_0000, "regtest").is_none());
        assert!(pow_target(0x2301_0000, "regtest").is_none());
    }

    #[test]
    fn p2pool_difficulty_matches_the_lab() {
        // lab-0.2: shares at MAX_POOL_TARGET on signet, genesis share at 0x1b4188f5.
        assert_eq!(
            p2pool_difficulty(0x1b38_4bd7, "signet"),
            (0x0377aeu128 << 24) / 0x384bd7
        );
        assert_eq!(p2pool_difficulty(0x1e03_77ae, "signet"), 1);
        assert_eq!(p2pool_difficulty(0x1d00_ffff, "mainnet"), 1);
    }

    #[test]
    fn weight_at_difficulty() {
        assert_eq!(share_weight(to_compact(diff1_target())), 65536);
        let t = normalize(target_from_difficulty(1.0 / 65536.0));
        assert_eq!(share_weight(to_compact(t)), 1);
        let t = normalize(target_from_difficulty(4.0));
        assert_eq!(share_weight(to_compact(t)), 262144);
    }

    #[test]
    fn difficulty_inverse() {
        let d = difficulty_from_target(target_from_difficulty(1024.0));
        assert!((d - 1024.0).abs() < 1e-6);
    }
}
