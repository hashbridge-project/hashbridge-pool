//! Receipt, LedgerLeaf, SnapshotHeader and Rescale with their canonical byte layout.
//!
//! Layout v1 (amends spec §6 as Phase plan 1.2 directs: scores widen to u128, and
//! two fields are added so audits need no hub cooperation):
//! - every struct carries `path` (0 = federation, 1 = upstream) after `hub_npub`;
//! - `Receipt` carries `d_fp_after`, the multiplier the credit was divided by,
//!   so audit rule 2 is an exact integer check;
//! - `SnapshotHeader` carries `donation_bps_committed`, so audit rule 5 can
//!   reproduce the per-miner donation adjustment from committed data.

use crate::hash::{tagged_hash, tags, Hash32};
use crate::keys::{verify_digest, SigningKey};
use crate::ser::{DecodeError, Reader, Writer};
use crate::util::{hex_array, hex_vec, u128_str, Key32};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Path {
    Federation,
    Upstream,
}

impl Path {
    pub fn byte(self) -> u8 {
        match self {
            Path::Federation => 0,
            Path::Upstream => 1,
        }
    }
    pub fn from_byte(b: u8) -> Result<Self, DecodeError> {
        match b {
            0 => Ok(Path::Federation),
            1 => Ok(Path::Upstream),
            _ => Err(DecodeError::Invalid("path")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Path::Federation => "federation",
            Path::Upstream => "upstream",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "federation" => Some(Path::Federation),
            "upstream" => Some(Path::Upstream),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub hub_npub: Key32,
    pub path: Path,
    pub miner_npub: Key32,
    pub share_hash: Key32,
    pub local_target: u32,
    pub snapshot_seq: u32,
    pub scale_gen: u16,
    #[serde(with = "u128_str")]
    pub d_fp_after: u128,
    #[serde(with = "u128_str")]
    pub stored_score_after: u128,
    #[serde(with = "u128_str")]
    pub total_stored_after: u128,
    pub unix_ms: u64,
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

impl Receipt {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.hub_npub.0)
            .u8(self.path.byte())
            .raw(&self.miner_npub.0)
            .raw(&self.share_hash.0)
            .u32(self.local_target)
            .u32(self.snapshot_seq)
            .u16(self.scale_gen)
            .u128(self.d_fp_after)
            .u128(self.stored_score_after)
            .u128(self.total_stored_after)
            .u64(self.unix_ms);
        w.into_inner()
    }

    pub fn digest(&self) -> Hash32 {
        tagged_hash(tags::RECEIPT, &self.body_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        self.sig = key.sign_digest(&self.digest());
    }

    pub fn verify(&self) -> bool {
        verify_digest(&self.hub_npub, &self.digest(), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.body_bytes();
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let out = Receipt {
            hub_npub: Key32(r.array()?),
            path: Path::from_byte(r.u8()?)?,
            miner_npub: Key32(r.array()?),
            share_hash: Key32(r.array()?),
            local_target: r.u32()?,
            snapshot_seq: r.u32()?,
            scale_gen: r.u16()?,
            d_fp_after: r.u128()?,
            stored_score_after: r.u128()?,
            total_stored_after: r.u128()?,
            unix_ms: r.u64()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerLeaf {
    pub miner_npub: Key32,
    #[serde(with = "hex_vec")]
    pub payout_script: Vec<u8>,
    #[serde(with = "u128_str")]
    pub stored_score: u128,
}

impl LedgerLeaf {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.miner_npub.0)
            .var_bytes(&self.payout_script)
            .u128(self.stored_score);
        w.into_inner()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let out = Self::read(&mut r)?;
        r.finish()?;
        Ok(out)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(LedgerLeaf {
            miner_npub: Key32(r.array()?),
            payout_script: r.var_bytes()?,
            stored_score: r.u128()?,
        })
    }

    pub fn hash(&self) -> Hash32 {
        tagged_hash(tags::LEAF, &self.to_bytes())
    }
}

/// Serialize a sorted leaf list as stored in the `snapshots.leaves` column.
pub fn leaves_to_bytes(leaves: &[LedgerLeaf]) -> Vec<u8> {
    let mut w = Writer::new();
    w.compact_size(leaves.len() as u64);
    for l in leaves {
        w.raw(&l.to_bytes());
    }
    w.into_inner()
}

pub fn leaves_from_bytes(b: &[u8]) -> Result<Vec<LedgerLeaf>, DecodeError> {
    let mut r = Reader::new(b);
    let n = r.compact_size()?;
    let mut out = Vec::with_capacity(n.min(100_000) as usize);
    for _ in 0..n {
        out.push(LedgerLeaf::read(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeader {
    pub hub_npub: Key32,
    pub path: Path,
    pub snapshot_seq: u32,
    pub scale_gen: u16,
    #[serde(with = "u128_str")]
    pub d_at_snapshot: u128,
    #[serde(with = "u128_str")]
    pub total_stored: u128,
    pub leaf_count: u32,
    pub tree_root: Key32,
    pub donation_bps_committed: u16,
    pub taken_at_ms: u64,
}

impl SnapshotHeader {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.hub_npub.0)
            .u8(self.path.byte())
            .u32(self.snapshot_seq)
            .u16(self.scale_gen)
            .u128(self.d_at_snapshot)
            .u128(self.total_stored)
            .u32(self.leaf_count)
            .raw(&self.tree_root.0)
            .u16(self.donation_bps_committed)
            .u64(self.taken_at_ms);
        w.into_inner()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let out = SnapshotHeader {
            hub_npub: Key32(r.array()?),
            path: Path::from_byte(r.u8()?)?,
            snapshot_seq: r.u32()?,
            scale_gen: r.u16()?,
            d_at_snapshot: r.u128()?,
            total_stored: r.u128()?,
            leaf_count: r.u32()?,
            tree_root: Key32(r.array()?),
            donation_bps_committed: r.u16()?,
            taken_at_ms: r.u64()?,
        };
        r.finish()?;
        Ok(out)
    }

    /// `hub_ledger_root`, the value committed in the job set's coinbase.
    pub fn hub_ledger_root(&self) -> Hash32 {
        tagged_hash(tags::ROOT, &self.to_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rescale {
    pub hub_npub: Key32,
    pub path: Path,
    pub scale_gen_old: u16,
    pub scale_gen_new: u16,
    #[serde(with = "u128_str")]
    pub factor_fp: u128,
    pub at_snapshot_seq: u32,
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

impl Rescale {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.hub_npub.0)
            .u8(self.path.byte())
            .u16(self.scale_gen_old)
            .u16(self.scale_gen_new)
            .u128(self.factor_fp)
            .u32(self.at_snapshot_seq);
        w.into_inner()
    }

    pub fn digest(&self) -> Hash32 {
        tagged_hash(tags::RESCALE, &self.body_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        self.sig = key.sign_digest(&self.digest());
    }

    pub fn verify(&self) -> bool {
        verify_digest(&self.hub_npub, &self.digest(), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.body_bytes();
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let out = Rescale {
            hub_npub: Key32(r.array()?),
            path: Path::from_byte(r.u8()?)?,
            scale_gen_old: r.u16()?,
            scale_gen_new: r.u16()?,
            factor_fp: r.u128()?,
            at_snapshot_seq: r.u32()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(key: &SigningKey) -> Receipt {
        let mut r = Receipt {
            hub_npub: key.pubkey(),
            path: Path::Federation,
            miner_npub: Key32([7; 32]),
            share_hash: Key32([9; 32]),
            local_target: 0x1f00ffff,
            snapshot_seq: 42,
            scale_gen: 1,
            d_fp_after: 1 << 60,
            stored_score_after: 123_456_789_012_345_678_901_234,
            total_stored_after: u128::MAX / 3,
            unix_ms: 1_761_600_000_000,
            sig: [0; 64],
        };
        r.sign(key);
        r
    }

    #[test]
    fn receipt_round_trip_and_verify() {
        let key = SigningKey::from_seed("hub");
        let r = receipt(&key);
        assert!(r.verify());
        let b = r.to_bytes();
        assert_eq!(b.len(), 32 + 1 + 32 + 32 + 4 + 4 + 2 + 16 * 3 + 8 + 64);
        assert_eq!(Receipt::from_bytes(&b).unwrap(), r);
        let mut tampered = r.clone();
        tampered.stored_score_after += 1;
        assert!(!tampered.verify());
    }

    #[test]
    fn header_and_leaf_round_trip() {
        let h = SnapshotHeader {
            hub_npub: Key32([1; 32]),
            path: Path::Upstream,
            snapshot_seq: 5,
            scale_gen: 0,
            d_at_snapshot: 1 << 64,
            total_stored: 10,
            leaf_count: 2,
            tree_root: Key32([3; 32]),
            donation_bps_committed: 100,
            taken_at_ms: 99,
        };
        assert_eq!(SnapshotHeader::from_bytes(&h.to_bytes()).unwrap(), h);
        let leaves = vec![
            LedgerLeaf {
                miner_npub: Key32([1; 32]),
                payout_script: vec![0, 20, 1, 2],
                stored_score: 5,
            },
            LedgerLeaf {
                miner_npub: Key32([2; 32]),
                payout_script: vec![],
                stored_score: 5,
            },
        ];
        assert_eq!(
            leaves_from_bytes(&leaves_to_bytes(&leaves)).unwrap(),
            leaves
        );
    }
}
