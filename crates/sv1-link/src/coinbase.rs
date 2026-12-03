//! Stratum V1 coinbase slicing, extranonce encoding, short job-id parsing, and
//! Bitcoin header/PoW helpers.

use crate::error::{Error, Result};
use primitive_types::{U256, U512};
use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];

/// Minimum upstream `extranonce2_size` required so the hub can hand 4-byte
/// `miner_en1` and 4-byte `miner_en2` to downstream ASICs.
pub const MIN_EXTRANONCE2_SIZE: usize = 8;
/// Maximum accepted upstream `extranonce2_size`.
pub const MAX_EXTRANONCE2_SIZE: usize = 32;
/// Maximum accepted upstream `extranonce1` length.
pub const MAX_EXTRANONCE1_SIZE: usize = 32;
/// Maximum total coinbase byte length (`coinb1 + en1 + en2_size + coinb2`).
pub const MAX_COINBASE_BYTES: usize = 100_000;

/// Slice a pool's Stratum V1 coinbase (`pool_coinb1`, `pool_en1`,
/// `pool_en2_size`, `pool_coinb2`) into hub-facing `(hub_coinb1, hub_coinb2,
/// pad_len)` so downstream miners hash:
/// `hub_coinb1 || miner_en1 (4B) || miner_en2 (4B) || hub_coinb2`
/// which equals:
/// `pool_coinb1 || pool_en1 || miner_en1 || miner_en2 || [0u8; pad_len] || pool_coinb2`.
pub fn sv1_parts(
    pool_coinb1: &[u8],
    pool_en1: &[u8],
    pool_en2_size: usize,
    pool_coinb2: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, usize)> {
    if pool_en1.len() > MAX_EXTRANONCE1_SIZE {
        return Err(Error::Coinbase(format!(
            "pool extranonce1 length {} exceeds max {MAX_EXTRANONCE1_SIZE}",
            pool_en1.len()
        )));
    }
    if !(MIN_EXTRANONCE2_SIZE..=MAX_EXTRANONCE2_SIZE).contains(&pool_en2_size) {
        return Err(Error::Coinbase(format!(
            "pool extranonce2_size {pool_en2_size} outside {MIN_EXTRANONCE2_SIZE}..={MAX_EXTRANONCE2_SIZE}"
        )));
    }
    let total = pool_coinb1
        .len()
        .saturating_add(pool_en1.len())
        .saturating_add(pool_en2_size)
        .saturating_add(pool_coinb2.len());
    if total > MAX_COINBASE_BYTES {
        return Err(Error::Coinbase(format!(
            "coinbase total size {total} exceeds max {MAX_COINBASE_BYTES}"
        )));
    }
    let pad_len = pool_en2_size - MIN_EXTRANONCE2_SIZE;
    let mut hub_coinb1 = Vec::with_capacity(pool_coinb1.len() + pool_en1.len());
    hub_coinb1.extend_from_slice(pool_coinb1);
    hub_coinb1.extend_from_slice(pool_en1);

    let mut hub_coinb2 = Vec::with_capacity(pad_len + pool_coinb2.len());
    hub_coinb2.resize(pad_len, 0u8);
    hub_coinb2.extend_from_slice(pool_coinb2);

    Ok((hub_coinb1, hub_coinb2, pad_len))
}

/// Lowercase hex encoding of `miner_en1 || miner_en2 || [0u8; pad_len]` for
/// standard Stratum V1 `mining.submit`.
pub fn encode_sv1_en2(miner_en1: &[u8; 4], miner_en2: &[u8; 4], pad_len: usize) -> String {
    let mut buf = Vec::with_capacity(8 + pad_len);
    buf.extend_from_slice(miner_en1);
    buf.extend_from_slice(miner_en2);
    buf.resize(8 + pad_len, 0u8);
    hex::encode(buf)
}

/// Extract `btcpool`'s 1-byte `short_job_id` from a `mining.notify` `job_id`.
///
/// `btcpool` (`StratumSessionBitcoin.cc:118`) emits decimal `"%u"` for
/// `0..=255`, so decimal parsing is attempted first; hex parsing is used only
/// as a fallback when decimal fails and `pool_job_id.len() <= 2`.
pub fn short_job_id(pool_job_id: &str) -> Option<u8> {
    if pool_job_id.is_empty() {
        return None;
    }
    if pool_job_id.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = pool_job_id.parse::<u8>() {
            return Some(v);
        }
    }
    if pool_job_id.len() <= 2 && pool_job_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u8::from_str_radix(pool_job_id, 16).ok();
    }
    None
}

pub fn sha256d(data: &[u8]) -> Hash32 {
    Sha256::digest(Sha256::digest(data)).into()
}

/// Stratum V1 encodes `prevhash` as the internal-order 32 bytes with each
/// 4-byte word byte-reversed.
pub fn stratum_prevhash(prev_internal: &Hash32) -> String {
    let mut out = [0u8; 32];
    for i in 0..8 {
        for j in 0..4 {
            out[i * 4 + j] = prev_internal[i * 4 + 3 - j];
        }
    }
    hex::encode(out)
}

/// Decode a 64-hex-char Stratum V1 `prevhash` into internal byte order.
pub fn prevhash_from_stratum(s: &str) -> Result<Hash32> {
    if s.len() != 64 {
        return Err(Error::Parse(format!(
            "stratum prevhash must be 64 hex chars, got {}",
            s.len()
        )));
    }
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b)
        .map_err(|e| Error::Parse(format!("invalid stratum prevhash hex: {e}")))?;
    let mut out = [0u8; 32];
    for i in 0..8 {
        for j in 0..4 {
            out[i * 4 + j] = b[i * 4 + 3 - j];
        }
    }
    Ok(out)
}

/// Fold a coinbase txid through a Stratum V1 Merkle branch.
pub fn merkle_root_from_branch(coinbase_txid: &Hash32, branch: &[Hash32]) -> Hash32 {
    branch.iter().fold(*coinbase_txid, |acc, h| {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&acc);
        buf[32..].copy_from_slice(h);
        sha256d(&buf)
    })
}

/// Serialize an 80-byte Bitcoin block header.
pub fn block_header(
    version: u32,
    prev_hash: &Hash32,
    merkle_root: &Hash32,
    ntime: u32,
    nbits: u32,
    nonce: u32,
) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(prev_hash);
    h[36..68].copy_from_slice(merkle_root);
    h[68..72].copy_from_slice(&ntime.to_le_bytes());
    h[72..76].copy_from_slice(&nbits.to_le_bytes());
    h[76..80].copy_from_slice(&nonce.to_le_bytes());
    h
}

/// Bitcoin difficulty-1 target (`0x00000000FFFF0000...0`).
pub fn diff1_target() -> U256 {
    U256::from(0xFFFFu64) << 208
}

/// Convert a positive finite pool difficulty into its 256-bit target (`T_1 / diff`).
pub fn target_from_difficulty(diff: f64) -> Option<U256> {
    if !diff.is_finite() || diff <= 0.0 {
        return None;
    }
    let scaled_f = (diff * 4_294_967_296.0).round();
    if scaled_f >= (u128::MAX as f64) {
        return Some(U256::zero());
    }
    let scaled = (scaled_f.max(1.0)) as u128;
    let num = U512::from(diff1_target()) << 32;
    let q = num / U512::from(scaled);
    Some(U256::try_from(q).unwrap_or(U256::MAX))
}

/// Decode compact `nBits` into a 256-bit target (Bitcoin Core `SetCompact`).
pub fn target_from_bits(bits: u32) -> U256 {
    let exp = bits >> 24;
    let mant = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 || mant == 0 {
        return U256::zero();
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

/// Check whether an internal-order double-SHA256 header hash meets `target`.
pub fn meets_target(hash: &Hash32, target: U256) -> bool {
    U256::from_little_endian(hash) <= target
}
