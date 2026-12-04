//! Mode B eHash (B#8, blueprint §1.4–§1.6, amendment 54): what the hub's mint keeps.
//!
//! The hub is the mint: its keysets are derived from `[ehash] seed_file`, one per UTC
//! day (`hubledger::ehash::derive_keyset`), today's active. A mode B miner mints sats
//! tokens against its settled balance (`POST /ehash/blind`), swaps them (`/v1/swap`)
//! and redeems them into an ordinary mode A output (`POST /ehash/redeem-onchain`). The
//! accounting is in `ledger_entries`: a mint moves the miner's balance to
//! [`hubledger::ehash::ehash_account`], a redemption moves it on to the redemption's own
//! account, which the next distribution pays to the redeemer's script. So
//! `balance(EHASH_ACCOUNT) = Σ (issued − burned)` over the keysets, checked at start.
//!
//! Everything a request needs is computed off the engine's lock (signatures, proof
//! checks), then written in one durable transaction before any answer leaves
//! ([`crate::store::Store`]'s `ehash_*` methods).

use hubledger::ehash::{self as cashu, BlindSignature, DleqProof, Keyset, KeysetIdStr, Point};
use hubledger::Key32;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The most a request body to the mint may be: 256 proofs with their secrets and DLEQ
/// proofs are some 100 KiB.
pub const MAX_MINT_BODY: usize = 128 * 1024;
/// Keysets held derived at once.
const KEYSET_CACHE: usize = 64;
/// Proof checks and signing run at most this many at once, off the async runtime.
pub const CRYPTO_PERMITS: usize = 2;
/// Cashu error codes (NUT-00 error responses).
pub mod nut {
    /// A blinded message already signed.
    pub const OUTPUT_SIGNED: u32 = 10002;
    /// A proof that does not verify.
    pub const PROOF_INVALID: u32 = 10003;
    /// A proof already spent.
    pub const ALREADY_SPENT: u32 = 11001;
    /// Inputs and outputs of a swap that do not balance.
    pub const UNBALANCED: u32 = 11002;
    /// An amount out of bounds.
    pub const AMOUNT: u32 = 11006;
    /// A keyset unknown or not active.
    pub const KEYSET: u32 = 12001;
    /// A transaction limit exceeded.
    pub const LIMIT: u32 = 11005;
}

/// The mint's keys: the seed and the keysets derived from it, shared by the engine and
/// the API so that signing never takes the engine's lock.
pub struct Mint {
    seed: zeroize::Zeroizing<[u8; 32]>,
    chain: String,
    cache: Mutex<HashMap<u32, Arc<Keyset>>>,
    /// Proof checks and signatures, two at a time (blueprint §1.6 rule 6).
    pub permits: tokio::sync::Semaphore,
}

impl std::fmt::Debug for Mint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mint")
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}

impl Mint {
    pub fn new(seed: zeroize::Zeroizing<[u8; 32]>, chain: &str) -> Self {
        Self {
            seed,
            chain: chain.to_string(),
            cache: Mutex::new(HashMap::new()),
            permits: tokio::sync::Semaphore::new(CRYPTO_PERMITS),
        }
    }

    /// Day `day`'s keyset.
    pub fn keyset(&self, day: u32) -> Arc<Keyset> {
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(k) = c.get(&day) {
            return k.clone();
        }
        let k = Arc::new(cashu::derive_keyset(&self.seed, &self.chain, day));
        if c.len() >= KEYSET_CACHE {
            if let Some(oldest) = c.keys().min().copied() {
                c.remove(&oldest);
            }
        }
        c.insert(day, k.clone());
        k
    }

    /// Whether `seed` is this mint's (the hub's nsec must not be).
    pub fn seed_is(&self, other: &[u8; 32]) -> bool {
        *self.seed == *other
    }
}

/// One blind signature the hub made, as `ehash_blinded` keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindRow {
    pub seq: i64,
    pub b: [u8; 33],
    pub keyset_day: u32,
    pub amount: u64,
    pub c: [u8; 33],
    pub dleq_e: [u8; 32],
    pub dleq_s: [u8; 32],
    /// The issuance or swap (or nothing) it was made for.
    pub origin: Key32,
    pub output_idx: u32,
    pub unix_ms: u64,
    /// In `/ehash/keysets/:id/issued` and `issued_sats` (always, but for the
    /// `ehash_hide_issuance` cheat).
    pub listed: bool,
}

impl BlindRow {
    /// As NUT-00 serves it, on keyset `id`.
    pub fn signature(&self, id: &str) -> Option<BlindSignature> {
        Some(BlindSignature {
            amount: self.amount,
            id: KeysetIdStr::parse(id).ok()?,
            c: Point(cashu::parse_point(&self.c).ok()?),
            dleq: Some(DleqProof {
                e: self.dleq_e,
                s: self.dleq_s,
            }),
        })
    }
}

/// One mint (`POST /ehash/blind`), as `ehash_issuances` keeps it.
#[derive(Debug, Clone)]
pub struct IssuanceRow {
    pub seq: i64,
    pub id: Key32,
    pub npub: Key32,
    pub keyset_day: u32,
    pub sats: u64,
    pub ledger_entry_ids: Vec<i64>,
    /// The miner's NIP-98 event (kind 27235) and the body its `payload` tag hashes.
    pub auth_event: serde_json::Value,
    pub unix_ms: u64,
}

/// One burned proof.
#[derive(Debug, Clone)]
pub struct SpentRow {
    pub seq: i64,
    pub y: [u8; 33],
    pub keyset_day: u32,
    pub amount: u64,
    pub origin: Key32,
    pub unix_ms: u64,
}

/// One redemption.
#[derive(Debug, Clone)]
pub struct RedemptionRow {
    pub id: Key32,
    pub script: Vec<u8>,
    /// What the receipt says it pays: the proofs' sum.
    pub sats: u64,
    pub unix_ms: u64,
    /// What was queued for the distribution (`sats`, but for `ehash_short_redeem`).
    pub queued_sats: u64,
}

/// One day's keyset, and what was signed and burned on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysetRow {
    pub day: u32,
    pub id: String,
    pub issued_sats: u64,
    pub burned_sats: u64,
}

/// A burn of `amount` from keyset `day`, for the counters.
#[derive(Debug, Clone, Copy)]
pub struct Burn {
    pub y: [u8; 33],
    pub keyset_day: u32,
    pub amount: u64,
}

/// Why a mint, swap or redemption was refused by the store's checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conflict {
    /// A blinded message already signed under another origin (NUT 10002).
    OutputSigned,
    /// A proof already spent under another origin (NUT 11001).
    Spent,
    /// Proofs worth more than their keyset has outstanding: refused, whatever their
    /// signatures (a leaked seed is bounded by the tokens outstanding).
    Uncovered,
}

/// One keyset day's rows summed, against its counters at start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaySums {
    /// Signed and listed (`issued_sats` counts these).
    pub listed: u64,
    /// Signed and not listed: only the `ehash_hide_issuance` cheat writes these.
    pub unlisted: u64,
    pub burned: u64,
}

/// `/ehash/liabilities`' figures, read in one transaction: the eHash account's balance,
/// and each keyset with the last `seq` of its `issued` and `spent` lists.
#[derive(Debug, Clone)]
pub struct LiabilitiesSnapshot {
    pub balance: i64,
    pub keysets: Vec<(KeysetRow, i64, i64)>,
}

/// A swap's origin ([`hubledger::ehash::swap_origin`]), by content, so the same swap
/// sent again finds the first.
pub fn swap_origin(ys: &[[u8; 33]], outputs: &[(u64, [u8; 33])]) -> Key32 {
    cashu::swap_origin(ys, outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_swap_origin_is_by_content_whatever_the_order() {
        let ys = [[2u8; 33], [3u8; 33]];
        let outs = [(1u64, [5u8; 33]), (2u64, [4u8; 33])];
        let a = swap_origin(&ys, &outs);
        let b = swap_origin(&[ys[1], ys[0]], &[outs[1], outs[0]]);
        assert_eq!(a, b);
        assert_ne!(a, swap_origin(&ys[..1], &outs));
        assert_ne!(a, swap_origin(&ys, &[(1, [5; 33]), (4, [4; 33])]));
    }

    #[test]
    fn the_mint_derives_and_caches_keysets() {
        let m = Mint::new(zeroize::Zeroizing::new([7; 32]), "regtest");
        let a = m.keyset(20_000);
        assert_eq!(a.id, cashu::derive_keyset(&[7; 32], "regtest", 20_000).id);
        assert!(Arc::ptr_eq(&a, &m.keyset(20_000)));
        for d in 0..100 {
            m.keyset(d);
        }
        assert!(m.cache.lock().unwrap().len() <= KEYSET_CACHE);
        assert!(m.seed_is(&[7; 32]) && !m.seed_is(&[8; 32]));
    }
}
