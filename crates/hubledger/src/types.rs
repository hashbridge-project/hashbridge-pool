//! Receipt, LedgerLeaf, SnapshotHeader and Rescale with their canonical byte layout.
//!
//! Layout v1 (amends spec §6 as Phase plan 1.2 directs: scores widen to u128, and
//! two fields are added so audits need no hub cooperation):
//! - every struct carries `path` (0 = federation, 1 = upstream) after `hub_npub`;
//! - `Receipt` carries `d_fp_after`, the multiplier the credit was divided by,
//!   so audit rule 2 is an exact integer check;
//! - `SnapshotHeader` carries `donation_bps_committed`, so audit rule 5 can
//!   reproduce the per-miner donation adjustment from committed data.
//!
//! Snapshots are versioned (amendment 15). Version 1 is the layout above, and
//! its bytes never change: roots already committed on chain keep verifying.
//! Version 2 commits each miner's donation rate in its leaf, as a trailing
//! `u16` after `stored_score`, and marks the header with a trailing version
//! byte after `taken_at_ms`. A version-1 header has no such byte, so the two
//! are told apart by length (117 bytes against 118). The header's version
//! fixes its leaves' layout.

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

    /// Whether `share_hash` (little-endian) meets `local_target`. `None` when
    /// `local_target` is negative, overflows 256 bits, or decodes to zero.
    pub fn meets_local_target(&self) -> Option<bool> {
        crate::target::from_compact_checked(self.local_target)
            .filter(|t| !t.is_zero())
            .map(|t| crate::target::meets(&self.share_hash.0, t))
    }

    /// Share weight of `local_target`, or `None` when `local_target` is invalid or zero.
    pub fn share_weight(&self) -> Option<u64> {
        crate::target::from_compact_checked(self.local_target)
            .filter(|t| !t.is_zero())
            .map(|_| crate::target::share_weight(self.local_target))
    }
}

/// Snapshot format version 1: leaves `(miner_npub, payout_script, stored_score)`,
/// headers with no version byte.
pub const SNAPSHOT_V1: u8 = 1;
/// Snapshot format version 2 (amendment 15): each leaf also commits the
/// miner's donation rate, and the header ends with this version byte.
pub const SNAPSHOT_V2: u8 = 2;

fn snapshot_v1() -> u8 {
    SNAPSHOT_V1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerLeaf {
    pub miner_npub: Key32,
    #[serde(with = "hex_vec")]
    pub payout_script: Vec<u8>,
    #[serde(with = "u128_str")]
    pub stored_score: u128,
    /// The miner's donation rate `b_i` at the snapshot (version 2); `None` in
    /// a version-1 snapshot, whose leaves do not commit one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub donation_bps: Option<u16>,
}

impl LedgerLeaf {
    /// The leaf's canonical bytes: version 1's layout, then the donation rate
    /// as a `u16` when the leaf commits one (version 2).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.miner_npub.0)
            .var_bytes(&self.payout_script)
            .u128(self.stored_score);
        if let Some(b) = self.donation_bps {
            w.u16(b);
        }
        w.into_inner()
    }

    /// Decode one leaf of a snapshot of format `version`.
    pub fn from_bytes(b: &[u8], version: u8) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let out = Self::read(&mut r, version)?;
        r.finish()?;
        Ok(out)
    }

    pub fn read(r: &mut Reader<'_>, version: u8) -> Result<Self, DecodeError> {
        let miner_npub = Key32(r.array()?);
        let payout_script = r.var_bytes()?;
        let stored_score = r.u128()?;
        let donation_bps = match version {
            SNAPSHOT_V1 => None,
            SNAPSHOT_V2 => Some(r.u16()?),
            _ => return Err(DecodeError::Invalid("snapshot version")),
        };
        Ok(LedgerLeaf {
            miner_npub,
            payout_script,
            stored_score,
            donation_bps,
        })
    }

    pub fn hash(&self) -> Hash32 {
        tagged_hash(tags::LEAF, &self.to_bytes())
    }

    /// Whether the leaf has the layout of a snapshot of format `version`.
    pub fn fits(&self, version: u8) -> bool {
        match version {
            SNAPSHOT_V1 => self.donation_bps.is_none(),
            SNAPSHOT_V2 => self.donation_bps.is_some(),
            _ => false,
        }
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

/// Decode a leaf list stored by [`leaves_to_bytes`] for a snapshot of format
/// `version`.
pub fn leaves_from_bytes(b: &[u8], version: u8) -> Result<Vec<LedgerLeaf>, DecodeError> {
    let mut r = Reader::new(b);
    let n = r.compact_size()?;
    let mut out = Vec::with_capacity(n.min(100_000) as usize);
    for _ in 0..n {
        out.push(LedgerLeaf::read(&mut r, version)?);
    }
    r.finish()?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeader {
    /// Scoring v2 extension, absent on both historical snapshot formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<crate::scoring::WorkClock>,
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
    /// Score-weighted average of the miners' donation rates, rounded down. In
    /// a version-2 snapshot, the average of the rates its leaves commit.
    pub donation_bps_committed: u16,
    pub taken_at_ms: u64,
    /// Format version: [`SNAPSHOT_V1`] or [`SNAPSHOT_V2`]. It fixes the
    /// layout of the snapshot's leaves.
    #[serde(default = "snapshot_v1")]
    pub version: u8,
}

impl SnapshotHeader {
    /// Version 1's 117 bytes, then the version byte for any other version.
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
        if self.version != SNAPSHOT_V1 {
            w.u8(self.version);
            if let Some(c) = self.clock {
                w.u8(2)
                    .u128(c.q_work)
                    .u128(c.alpha_fp)
                    .u128(c.work_carry)
                    .u128(c.cum_work_quanta);
            }
        }
        w.into_inner()
    }

    /// A header with nothing after `taken_at_ms` is version 1; otherwise the
    /// next byte is the version, which must be one this build knows other
    /// than 1 (version 1 has exactly one encoding).
    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let mut out = SnapshotHeader {
            clock: None,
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
            version: SNAPSHOT_V1,
        };
        if r.remaining() > 0 {
            out.version = r.u8()?;
            if out.version != SNAPSHOT_V2 {
                return Err(DecodeError::Invalid("snapshot version"));
            }
            if r.remaining() > 0 {
                if r.u8()? != 2 {
                    return Err(DecodeError::Invalid("scoring version"));
                }
                let c = crate::scoring::WorkClock {
                    q_work: r.u128()?,
                    alpha_fp: r.u128()?,
                    work_carry: r.u128()?,
                    cum_work_quanta: r.u128()?,
                };
                if !c.valid() {
                    return Err(DecodeError::Invalid("work clock"));
                }
                out.clock = Some(c);
            }
        }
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

    fn header(version: u8) -> SnapshotHeader {
        SnapshotHeader {
            clock: None,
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
            version,
        }
    }

    fn leaves(rates: [Option<u16>; 3]) -> Vec<LedgerLeaf> {
        rates
            .iter()
            .enumerate()
            .map(|(i, b)| LedgerLeaf {
                miner_npub: Key32([i as u8 + 1; 32]),
                payout_script: if i == 1 { vec![] } else { vec![0, 20, 1, 2] },
                stored_score: 5 + i as u128,
                donation_bps: *b,
            })
            .collect()
    }

    #[test]
    fn header_and_leaf_round_trip() {
        for v in [SNAPSHOT_V1, SNAPSHOT_V2] {
            let h = header(v);
            assert_eq!(SnapshotHeader::from_bytes(&h.to_bytes()).unwrap(), h);
        }
        let v1 = leaves([None; 3]);
        let v2 = leaves([Some(100), Some(0), Some(10_000)]);
        for (ls, v) in [(&v1, SNAPSHOT_V1), (&v2, SNAPSHOT_V2)] {
            assert_eq!(&leaves_from_bytes(&leaves_to_bytes(ls), v).unwrap(), ls);
            for l in ls {
                assert!(l.fits(v));
                assert_eq!(&LedgerLeaf::from_bytes(&l.to_bytes(), v).unwrap(), l);
            }
        }
        // A list decodes only under its own version.
        assert!(leaves_from_bytes(&leaves_to_bytes(&v1), SNAPSHOT_V2).is_err());
        assert!(leaves_from_bytes(&leaves_to_bytes(&v2), SNAPSHOT_V1).is_err());
        assert!(LedgerLeaf::from_bytes(&v2[0].to_bytes(), SNAPSHOT_V1).is_err());
        assert!(LedgerLeaf::from_bytes(&v1[0].to_bytes(), SNAPSHOT_V2).is_err());
        assert!(LedgerLeaf::from_bytes(&v1[0].to_bytes(), 3).is_err());
        // An empty list is the same bytes either way.
        assert!(leaves_from_bytes(&[0], SNAPSHOT_V2).unwrap().is_empty());
    }

    /// Version 2 appends to version 1's bytes and leaves them alone, so roots
    /// committed before it keep verifying; the versions are told apart by length.
    #[test]
    fn version_1_bytes_unchanged_and_versions_distinct() {
        let (h1, h2) = (header(SNAPSHOT_V1), header(SNAPSHOT_V2));
        let (b1, b2) = (h1.to_bytes(), h2.to_bytes());
        assert_eq!(b1.len(), 32 + 1 + 4 + 2 + 16 + 16 + 4 + 32 + 2 + 8);
        assert_eq!(b2, [&b1[..], &[SNAPSHOT_V2]].concat());
        assert_ne!(h1.hub_ledger_root(), h2.hub_ledger_root());
        // Version 1 has one encoding; unknown versions and extra bytes are refused.
        for bad in [
            [&b1[..], &[SNAPSHOT_V1]].concat(),
            [&b1[..], &[0]].concat(),
            [&b1[..], &[3]].concat(),
            [&b2[..], &[0]].concat(),
        ] {
            assert!(SnapshotHeader::from_bytes(&bad).is_err());
        }
        // A version-1 header serialized before `version` existed still loads.
        let mut json = serde_json::to_value(&h1).unwrap();
        json.as_object_mut().unwrap().remove("version");
        assert_eq!(serde_json::from_value::<SnapshotHeader>(json).unwrap(), h1);

        let l1 = leaves([None; 3]);
        let mut l2 = l1.clone();
        for l in &mut l2 {
            l.donation_bps = Some(250);
        }
        for (a, b) in l1.iter().zip(&l2) {
            assert_eq!(
                b.to_bytes(),
                [&a.to_bytes()[..], &250u16.to_le_bytes()].concat()
            );
            assert_ne!(a.hash(), b.hash());
        }
        // A version-1 leaf's JSON has no rate, and loads back without one.
        let j = serde_json::to_value(&l1[0]).unwrap();
        assert!(j.get("donation_bps").is_none());
        assert_eq!(serde_json::from_value::<LedgerLeaf>(j).unwrap(), l1[0]);
        assert_eq!(serde_json::to_value(&l2[0]).unwrap()["donation_bps"], 250);
    }

    /// Both versions' trees prove every leaf, and a leaf proves only in the
    /// tree of its own version.
    #[test]
    fn both_versions_build_and_prove() {
        let mut v1 = leaves([None; 3]);
        let mut v2 = leaves([Some(100), Some(0), Some(250)]);
        let (h1, r1) = crate::merkle::build(&mut v1);
        let (h2, r2) = crate::merkle::build(&mut v2);
        assert_ne!(r1, r2);
        for (hashes, root) in [(&h1, &r1), (&h2, &r2)] {
            for (i, h) in hashes.iter().enumerate() {
                let p = crate::merkle::proof(hashes, i);
                assert!(crate::merkle::verify(h, &p, root));
            }
        }
        let p = crate::merkle::proof(&h2, 0);
        assert!(!crate::merkle::verify(&v1[0].hash(), &p, &r2));
        // A different committed rate is a different leaf.
        let mut other = v2[0].clone();
        other.donation_bps = Some(101);
        assert!(!crate::merkle::verify(&other.hash(), &p, &r2));
    }

    #[test]
    fn receipt_target_and_pow_checks() {
        let key = SigningKey::from_seed("receipt-pow");
        let mut r = receipt(&key);
        r.local_target = 0x1d00_ffff;
        // Little-endian 1 meets difficulty-1 target.
        let mut good = [0u8; 32];
        good[0] = 1;
        r.share_hash = Key32(good);
        assert_eq!(r.meets_local_target(), Some(true));
        assert_eq!(r.share_weight(), Some(65_536));

        // High MSB fails difficulty-1 target.
        r.share_hash = Key32([0xff; 32]);
        assert_eq!(r.meets_local_target(), Some(false));
        assert_eq!(r.share_weight(), Some(65_536));

        // Zero, negative, and overflowing compact targets return None.
        for bad_bits in [0x0000_0000u32, 0x0480_0001, 0x2300_0000, 0x2301_0000] {
            r.local_target = bad_bits;
            assert_eq!(r.meets_local_target(), None, "{bad_bits:08x}");
            assert_eq!(r.share_weight(), None, "{bad_bits:08x}");
        }
    }

    #[test]
    fn receipts_pow_fixture_matches_rust() {
        let raw = include_str!("../../../fixtures/v1/receipts-pow.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let rows = v["receipts"].as_array().unwrap();
        assert!(!rows.is_empty());
        for (i, row) in rows.iter().enumerate() {
            let body = hex::decode(row["body_hex"].as_str().unwrap()).unwrap();
            let sig = hex::decode(row["sig"].as_str().unwrap()).unwrap();
            let wire = [body.as_slice(), sig.as_slice()].concat();
            let rc = Receipt::from_bytes(&wire).unwrap();
            assert_eq!(rc.body_bytes(), body, "row {i}");
            assert_eq!(
                hex::encode(rc.digest()),
                row["digest"].as_str().unwrap(),
                "row {i}"
            );
            assert!(rc.verify(), "row {i} signature");
            let from_json: Receipt = serde_json::from_value(row["fields"].clone()).unwrap();
            assert_eq!(rc, from_json, "row {i} fields");
            let want_meets = row["meets_local_target"].as_bool();
            assert_eq!(
                rc.meets_local_target(),
                want_meets,
                "row {i} meets_local_target"
            );
            let want_sw = row["share_weight"]
                .as_str()
                .map(|s| s.parse::<u64>().unwrap());
            assert_eq!(rc.share_weight(), want_sw, "row {i} share_weight");
        }
    }
}
