//! The SV2 coinbase (TDR 06a §6).
//!
//! An SV2 pool rebuilds a custom job's scriptSig as
//! `coinbase_prefix || extranonce_prefix || extranonce`, adding no opcode of
//! its own, so the full extranonce `E = P || X` must END the scriptSig and
//! `coinbase_prefix` must end with its push opcode:
//!
//! ```text
//! coinbase_prefix (SetCustomMiningJob) = BIP34(height) || [tag push] || PUSH(N)     N = |P| + |X|
//! scriptSig                            = coinbase_prefix || E                         S ≤ 100
//! legacy (txid):   version | 01 | 00×32 ffffffff | S | coinbase_prefix | E | nSequence | outputs | locktime
//! SegWit (JDS):    version | 00 01 | 01 | 00×32 ffffffff | S | coinbase_prefix   ← coinbase_tx_prefix
//!                  E (not sent; the JDS fills N zero bytes)
//!                  nSequence | outputs | 01 20 00×32 | locktime                     ← coinbase_tx_suffix
//! ```
//!
//! The JDS reads the scriptSig length at the fixed offset 43 of
//! `coinbase_tx_prefix` (version 4 + marker/flag 2 + input count 1 + outpoint
//! 36), so the declared coinbase must be SegWit-serialized, which means every
//! block carries a coinbase witness and so a witness commitment output.
//!
//! All hashes are in internal byte order; targets are 32-byte little-endian
//! integers, as SV2's `U256`.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];

/// Bitcoin's consensus cap on the coinbase scriptSig.
pub const MAX_SCRIPT_SIG: usize = 100;
/// SV2's cap on a full extranonce (`B0_32`).
pub const MAX_EXTRANONCE: usize = 32;
/// The BIP-141 witness reserved value: 32 zero bytes, as GBT's
/// `default_witness_commitment`, SRI's JDS and SRI's pool all assume.
pub const WITNESS_RESERVED_VALUE: Hash32 = [0; 32];
/// Marker before the 32-byte root in the hub's OP_RETURN commitment.
pub const HBR1_MAGIC: &[u8; 4] = b"HBR1";
/// Offset of the scriptSig length in a SegWit coinbase (TDR 06a §6.3).
pub const SEGWIT_SCRIPT_SIG_LEN_OFFSET: usize = 43;

pub fn sha256d(data: &[u8]) -> Hash32 {
    Sha256::digest(Sha256::digest(data)).into()
}

pub fn write_compact_size(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// A forward-only reader over consensus bytes.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() - self.pos < n {
            return Err(Error::Coinbase(format!(
                "truncated: need {n} bytes at offset {}",
                self.pos
            )));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn compact(&mut self) -> Result<u64> {
        let n = match self.u8()? {
            0xfd => u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
            0xfe => self.u32()? as u64,
            0xff => self.u64()?,
            x => x as u64,
        };
        Ok(n)
    }
    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script: Vec<u8>,
}

/// `CompactSize(k) || k × (value u64 LE || CompactSize(len) || script)`: the
/// format of `SetCustomMiningJob.coinbase_tx_outputs` and
/// `AllocateMiningJobToken.Success.coinbase_outputs`.
pub fn serialize_outputs(outputs: &[TxOut]) -> Vec<u8> {
    let mut v = Vec::new();
    write_compact_size(outputs.len() as u64, &mut v);
    for o in outputs {
        v.extend_from_slice(&o.value.to_le_bytes());
        write_compact_size(o.script.len() as u64, &mut v);
        v.extend_from_slice(&o.script);
    }
    v
}

/// Inverse of [`serialize_outputs`]; the bytes must hold exactly the list.
pub fn parse_outputs(bytes: &[u8]) -> Result<Vec<TxOut>> {
    let mut r = Reader::new(bytes);
    let n = r.compact()?;
    if n > 10_000 {
        return Err(Error::Coinbase(format!("{n} outputs")));
    }
    let mut outs = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let value = r.u64()?;
        let len = r.compact()? as usize;
        let script = r.take(len)?.to_vec();
        outs.push(TxOut { value, script });
    }
    if !r.done() {
        return Err(Error::Coinbase("trailing bytes after outputs".into()));
    }
    Ok(outs)
}

/// Minimal push of up to 75 bytes (`OP_PUSHBYTES_n`).
pub fn push_bytes(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > 75 {
        return Err(Error::Coinbase(format!(
            "push of {} bytes (want 1..=75)",
            data.len()
        )));
    }
    let mut v = vec![data.len() as u8];
    v.extend_from_slice(data);
    Ok(v)
}

/// BIP-34 height push as Bitcoin Core writes and checks it (`CScript() <<
/// nHeight`): `OP_0`, `OP_1`..`OP_16`, else a minimal CScriptNum push.
pub fn bip34_height(height: u32) -> Vec<u8> {
    if height == 0 {
        return vec![0x00];
    }
    if height <= 16 {
        return vec![0x50 + height as u8];
    }
    let mut n = height;
    let mut bytes = Vec::new();
    while n > 0 {
        bytes.push((n & 0xff) as u8);
        n >>= 8;
    }
    if bytes.last().unwrap() & 0x80 != 0 {
        bytes.push(0);
    }
    let mut v = vec![bytes.len() as u8];
    v.extend_from_slice(&bytes);
    v
}

/// `OP_RETURN PUSH36 "HBR1" || root`: the hub's commitment output (0 sats).
pub fn hbr1_commitment_script(root: &Hash32) -> Vec<u8> {
    let mut s = vec![0x6a, 36];
    s.extend_from_slice(HBR1_MAGIC);
    s.extend_from_slice(root);
    s
}

/// `OP_RETURN PUSH36 aa21a9ed || commitment`: the BIP-141 witness commitment
/// output script (GBT's `default_witness_commitment` is this script).
pub fn witness_commitment_script(commitment: &Hash32) -> Vec<u8> {
    let mut s = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    s.extend_from_slice(commitment);
    s
}

/// The witness commitment for a block whose non-coinbase transactions have
/// these wtxids, with the 32-zero-byte reserved value.
pub fn witness_commitment(wtxids: &[Hash32]) -> Hash32 {
    let mut leaves = vec![[0u8; 32]];
    leaves.extend_from_slice(wtxids);
    let root = merkle_root_of(&leaves);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&root);
    buf[32..].copy_from_slice(&WITNESS_RESERVED_VALUE);
    sha256d(&buf)
}

fn pair(a: &Hash32, b: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(a);
    buf[32..].copy_from_slice(b);
    sha256d(&buf)
}

/// Merkle root of a full leaf list (odd node duplicated).
pub fn merkle_root_of(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0; 32];
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| pair(&c[0], c.get(1).unwrap_or(&c[0])))
            .collect();
    }
    level[0]
}

/// The coinbase's Merkle branch (`SetCustomMiningJob.merkle_path`, deepest
/// first) from the other transactions' txids in block order. The same
/// algorithm as the JDS's `get_merkle_path` and the hub's `btc::merkle_branch`.
pub fn merkle_branch(other_txids: &[Hash32]) -> Vec<Hash32> {
    let mut branch = Vec::new();
    let mut level: Vec<Hash32> = other_txids.to_vec();
    while !level.is_empty() {
        branch.push(level[0]);
        level = level[1..]
            .chunks(2)
            .map(|c| pair(&c[0], c.get(1).unwrap_or(&c[0])))
            .collect();
    }
    branch
}

pub fn merkle_root(coinbase_txid: &Hash32, branch: &[Hash32]) -> Hash32 {
    branch.iter().fold(*coinbase_txid, |acc, h| pair(&acc, h))
}

pub fn header_bytes(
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

/// `hash ≤ target`, both read as 256-bit little-endian integers.
pub fn meets_target(hash: &Hash32, target: &Hash32) -> bool {
    for i in (0..32).rev() {
        if hash[i] != target[i] {
            return hash[i] < target[i];
        }
    }
    true
}

/// The network target `nbits` encodes, as a LE 256-bit integer (0 when the
/// compact form is negative or overflows).
pub fn nbits_to_target(nbits: u32) -> Hash32 {
    let exp = (nbits >> 24) as usize;
    let mant = nbits & 0x007f_ffff;
    let mut t = [0u8; 32];
    if nbits & 0x0080_0000 != 0 || mant == 0 {
        return t;
    }
    let m = mant.to_le_bytes(); // m[0..3] significant
    if exp <= 3 {
        let v = mant >> (8 * (3 - exp));
        t[..4].copy_from_slice(&v.to_le_bytes());
        return t;
    }
    for (i, b) in m.iter().take(3).enumerate() {
        let pos = exp - 3 + i;
        if pos >= 32 {
            if *b != 0 {
                return [0; 32];
            }
            continue;
        }
        t[pos] = *b;
    }
    t
}

/// Difficulty relative to the difficulty-1 target (display only, never on an
/// accounting path).
pub fn target_to_difficulty(target: &Hash32) -> f64 {
    fn to_f64(t: &Hash32) -> f64 {
        t.iter().rev().fold(0.0, |acc, b| acc * 256.0 + *b as f64)
    }
    let diff1 = nbits_to_target(0x1d00_ffff);
    let t = to_f64(target);
    if t == 0.0 {
        return f64::INFINITY;
    }
    to_f64(&diff1) / t
}

/// An SV2 coinbase: everything but the full extranonce `E`, which ends the
/// scriptSig. Build both `DeclareMiningJob` and `SetCustomMiningJob` from one
/// value so their outputs are byte-identical (TDR 06a §9 item 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sv2Coinbase {
    pub version: u32,
    /// scriptSig bytes before the extranonce push: BIP-34 height and any
    /// further pushes. [`Sv2Coinbase::coinbase_prefix`] appends `PUSH(N)`.
    pub script_prefix: Vec<u8>,
    /// `N = |extranonce_prefix| + extranonce_size` of the channel.
    pub full_extranonce_len: usize,
    pub sequence: u32,
    /// In the order they appear in the transaction. Spec 6.4.3: the pool's
    /// payout output carries the value; other outputs are zero-valued.
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

impl Sv2Coinbase {
    /// Version 1, nSequence `0xffffffff`, locktime 0, scriptSig
    /// `BIP34(height) || [PUSH(tag)] || PUSH(N) || E`.
    pub fn new(
        height: u32,
        tag: Option<&[u8]>,
        full_extranonce_len: usize,
        outputs: Vec<TxOut>,
    ) -> Result<Self> {
        let mut script_prefix = bip34_height(height);
        if let Some(tag) = tag {
            script_prefix.extend_from_slice(&push_bytes(tag)?);
        }
        let cb = Sv2Coinbase {
            version: 1,
            script_prefix,
            full_extranonce_len,
            sequence: 0xffff_ffff,
            outputs,
            locktime: 0,
        };
        cb.check()?;
        Ok(cb)
    }

    pub fn check(&self) -> Result<()> {
        let n = self.full_extranonce_len;
        if n == 0 || n > MAX_EXTRANONCE {
            return Err(Error::Coinbase(format!(
                "full extranonce of {n} bytes (want 1..={MAX_EXTRANONCE})"
            )));
        }
        let s = self.script_sig_len();
        if !(2..=MAX_SCRIPT_SIG).contains(&s) {
            return Err(Error::Coinbase(format!(
                "scriptSig of {s} bytes (want 2..={MAX_SCRIPT_SIG})"
            )));
        }
        if self.outputs.is_empty() {
            return Err(Error::Coinbase("no outputs".into()));
        }
        if serialize_outputs(&self.outputs).len() > u16::MAX as usize {
            return Err(Error::Coinbase("outputs exceed B0_64K".into()));
        }
        Ok(())
    }

    /// `SetCustomMiningJob.coinbase_prefix`: the scriptSig before `E`, ending
    /// with `OP_PUSHBYTES_N`.
    pub fn coinbase_prefix(&self) -> Vec<u8> {
        let mut v = self.script_prefix.clone();
        v.push(self.full_extranonce_len as u8);
        v
    }

    pub fn script_sig_len(&self) -> usize {
        self.script_prefix.len() + 1 + self.full_extranonce_len
    }

    /// `SetCustomMiningJob.coinbase_tx_outputs`.
    pub fn outputs_bytes(&self) -> Vec<u8> {
        serialize_outputs(&self.outputs)
    }

    fn head(&self, segwit: bool) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + self.script_prefix.len());
        v.extend_from_slice(&self.version.to_le_bytes());
        if segwit {
            v.extend_from_slice(&[0x00, 0x01]);
        }
        v.push(1); // one input
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        write_compact_size(self.script_sig_len() as u64, &mut v);
        v.extend_from_slice(&self.coinbase_prefix());
        v
    }

    fn tail(&self, segwit: bool) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.sequence.to_le_bytes());
        v.extend_from_slice(&self.outputs_bytes());
        if segwit {
            v.push(1); // one witness item
            v.push(32);
            v.extend_from_slice(&WITNESS_RESERVED_VALUE);
        }
        v.extend_from_slice(&self.locktime.to_le_bytes());
        v
    }

    /// Legacy (txid) serialization split around `E`.
    pub fn legacy_parts(&self) -> (Vec<u8>, Vec<u8>) {
        (self.head(false), self.tail(false))
    }

    /// SegWit serialization split around `E`: `DeclareMiningJob.coinbase_tx_prefix`
    /// and `.coinbase_tx_suffix` (BIP-141 fields not stripped).
    pub fn segwit_parts(&self) -> (Vec<u8>, Vec<u8>) {
        (self.head(true), self.tail(true))
    }

    /// Stratum V1 `coinb1`/`coinb2` for the hub's own miners: `coinb1` ends
    /// with `P || fixed`, and the miner fills the remaining
    /// `N − |P| − |fixed|` bytes (extranonce1 || extranonce2).
    pub fn sv1_parts(&self, extranonce_prefix: &[u8], fixed: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if extranonce_prefix.len() + fixed.len() > self.full_extranonce_len {
            return Err(Error::Coinbase(
                "prefix and fixed bytes exceed the full extranonce".into(),
            ));
        }
        let (mut c1, c2) = self.legacy_parts();
        c1.extend_from_slice(extranonce_prefix);
        c1.extend_from_slice(fixed);
        Ok((c1, c2))
    }

    fn check_extranonce(&self, full_extranonce: &[u8]) -> Result<()> {
        if full_extranonce.len() != self.full_extranonce_len {
            return Err(Error::Coinbase(format!(
                "full extranonce of {} bytes, coinbase built for {}",
                full_extranonce.len(),
                self.full_extranonce_len
            )));
        }
        Ok(())
    }

    pub fn legacy_tx(&self, full_extranonce: &[u8]) -> Result<Vec<u8>> {
        self.check_extranonce(full_extranonce)?;
        let (mut v, t) = self.legacy_parts();
        v.extend_from_slice(full_extranonce);
        v.extend_from_slice(&t);
        Ok(v)
    }

    /// The coinbase as it goes into a block (with its witness).
    pub fn segwit_tx(&self, full_extranonce: &[u8]) -> Result<Vec<u8>> {
        self.check_extranonce(full_extranonce)?;
        let (mut v, t) = self.segwit_parts();
        v.extend_from_slice(full_extranonce);
        v.extend_from_slice(&t);
        Ok(v)
    }

    pub fn txid(&self, full_extranonce: &[u8]) -> Result<Hash32> {
        Ok(sha256d(&self.legacy_tx(full_extranonce)?))
    }
}

/// The coinbase the pool rebuilds for a share on a custom job, from the
/// `SetCustomMiningJob` fields it was given, the extranonce prefix the job
/// captured and the share's extranonce (TDR 06a §6.4): legacy serialization of
/// `version | 1 input (null outpoint, coinbase_prefix || P || X, sequence) |
/// coinbase_tx_outputs | locktime`.
pub fn pool_rebuild_coinbase(
    version: u32,
    coinbase_prefix: &[u8],
    sequence: u32,
    outputs_bytes: &[u8],
    locktime: u32,
    extranonce_prefix: &[u8],
    extranonce: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&version.to_le_bytes());
    v.push(1);
    v.extend_from_slice(&[0u8; 32]);
    v.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    let s = coinbase_prefix.len() + extranonce_prefix.len() + extranonce.len();
    write_compact_size(s as u64, &mut v);
    v.extend_from_slice(coinbase_prefix);
    v.extend_from_slice(extranonce_prefix);
    v.extend_from_slice(extranonce);
    v.extend_from_slice(&sequence.to_le_bytes());
    v.extend_from_slice(outputs_bytes);
    v.extend_from_slice(&locktime.to_le_bytes());
    v
}

/// The declared coinbase as SRI's JDS rebuilds it: read the scriptSig length
/// at offset 43 of `coinbase_tx_prefix`, take the extranonce length as what
/// the prefix lacks of it, and fill that many zero bytes. Returns the SegWit
/// transaction and the extranonce length.
pub fn jds_rebuild_coinbase(prefix: &[u8], suffix: &[u8]) -> Result<(Vec<u8>, usize)> {
    let off = SEGWIT_SCRIPT_SIG_LEN_OFFSET;
    if prefix.len() <= off {
        return Err(Error::Coinbase(format!(
            "coinbase_tx_prefix of {} bytes",
            prefix.len()
        )));
    }
    let mut r = Reader::new(&prefix[off..]);
    let s = r.compact()? as usize;
    let script_off = off + r.pos;
    let in_prefix = prefix.len() - script_off;
    let n = s.checked_sub(in_prefix).ok_or_else(|| {
        Error::Coinbase("coinbase_tx_prefix holds more than the scriptSig".into())
    })?;
    let mut tx = prefix.to_vec();
    tx.extend(std::iter::repeat_n(0u8, n));
    tx.extend_from_slice(suffix);
    Ok((tx, n))
}

/// A parsed transaction, enough to re-serialize it without its witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTx {
    pub version: u32,
    /// (outpoint 36 bytes, scriptSig, sequence)
    pub inputs: Vec<(Vec<u8>, Vec<u8>, u32)>,
    pub outputs: Vec<TxOut>,
    pub witnesses: Vec<Vec<Vec<u8>>>,
    pub locktime: u32,
}

impl ParsedTx {
    /// Parses a transaction in network serialization (with or without
    /// witness); the bytes must hold exactly one transaction.
    pub fn parse(tx: &[u8]) -> Result<Self> {
        let mut r = Reader::new(tx);
        let version = r.u32()?;
        let mut n_in = r.compact()?;
        let segwit = n_in == 0;
        if segwit {
            if r.u8()? != 1 {
                return Err(Error::Coinbase("bad segwit flag".into()));
            }
            n_in = r.compact()?;
        }
        let mut inputs = Vec::new();
        for _ in 0..n_in {
            let outpoint = r.take(36)?.to_vec();
            let len = r.compact()? as usize;
            let script = r.take(len)?.to_vec();
            let seq = r.u32()?;
            inputs.push((outpoint, script, seq));
        }
        let n_out = r.compact()?;
        let mut outputs = Vec::new();
        for _ in 0..n_out {
            let value = r.u64()?;
            let len = r.compact()? as usize;
            outputs.push(TxOut {
                value,
                script: r.take(len)?.to_vec(),
            });
        }
        let mut witnesses = Vec::new();
        if segwit {
            for _ in 0..n_in {
                let items = r.compact()?;
                let mut w = Vec::new();
                for _ in 0..items {
                    let len = r.compact()? as usize;
                    w.push(r.take(len)?.to_vec());
                }
                witnesses.push(w);
            }
        }
        let locktime = r.u32()?;
        if !r.done() {
            return Err(Error::Coinbase("trailing bytes after transaction".into()));
        }
        Ok(ParsedTx {
            version,
            inputs,
            outputs,
            witnesses,
            locktime,
        })
    }

    /// Serialization without witness (what the txid hashes).
    pub fn legacy_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(self.inputs.len() as u64, &mut v);
        for (outpoint, script, seq) in &self.inputs {
            v.extend_from_slice(outpoint);
            write_compact_size(script.len() as u64, &mut v);
            v.extend_from_slice(script);
            v.extend_from_slice(&seq.to_le_bytes());
        }
        v.extend_from_slice(&serialize_outputs(&self.outputs));
        v.extend_from_slice(&self.locktime.to_le_bytes());
        v
    }

    pub fn txid(&self) -> Hash32 {
        sha256d(&self.legacy_bytes())
    }
}

/// The header hash of a share on an SV2 custom job, the way the pool
/// validates it.
#[allow(clippy::too_many_arguments)]
pub fn share_hash(
    coinbase: &Sv2Coinbase,
    full_extranonce: &[u8],
    merkle_path: &[Hash32],
    version: u32,
    prev_hash: &Hash32,
    ntime: u32,
    nbits: u32,
    nonce: u32,
) -> Result<Hash32> {
    let txid = coinbase.txid(full_extranonce)?;
    let root = merkle_root(&txid, merkle_path);
    Ok(sha256d(&header_bytes(
        version, prev_hash, &root, ntime, nbits, nonce,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn outs() -> Vec<TxOut> {
        vec![
            TxOut {
                value: 312_500_000,
                script: [vec![0x00, 0x14], vec![0x11; 20]].concat(),
            },
            TxOut {
                value: 0,
                script: hbr1_commitment_script(&[0x22; 32]),
            },
            TxOut {
                value: 0,
                script: witness_commitment_script(&[0x33; 32]),
            },
        ]
    }

    #[test]
    fn bip34_matches_core() {
        assert_eq!(bip34_height(0), vec![0x00]);
        assert_eq!(bip34_height(1), vec![0x51]);
        assert_eq!(bip34_height(16), vec![0x60]);
        assert_eq!(bip34_height(17), vec![0x01, 0x11]);
        assert_eq!(bip34_height(127), vec![0x01, 0x7f]);
        assert_eq!(bip34_height(128), vec![0x02, 0x80, 0x00]);
        assert_eq!(bip34_height(255), vec![0x02, 0xff, 0x00]);
        assert_eq!(bip34_height(256), vec![0x02, 0x00, 0x01]);
        assert_eq!(bip34_height(920_000), vec![0x03, 0xc0, 0x09, 0x0e]);
    }

    #[test]
    fn worked_sizes_from_tdr_06a() {
        // height 920,000, no tag, N = 20
        let cb = Sv2Coinbase::new(920_000, None, 20, outs()).unwrap();
        assert_eq!(hex(&cb.coinbase_prefix()), "03c0090e14");
        assert_eq!(cb.script_sig_len(), 25);
        let (p, _) = cb.segwit_parts();
        assert_eq!(p.len(), 49);
        assert!(hex(&p).ends_with("ffffffff1903c0090e14"));
        assert_eq!(p[SEGWIT_SCRIPT_SIG_LEN_OFFSET], 25);
        let (l, _) = cb.legacy_parts();
        assert_eq!(l.len(), 47);
    }

    #[test]
    fn legacy_and_segwit_agree() {
        let cb = Sv2Coinbase::new(14_763, Some(b"/hb/"), 20, outs()).unwrap();
        let e: Vec<u8> = (0..20).collect();
        let segwit = cb.segwit_tx(&e).unwrap();
        let parsed = ParsedTx::parse(&segwit).unwrap();
        assert_eq!(parsed.legacy_bytes(), cb.legacy_tx(&e).unwrap());
        assert_eq!(parsed.txid(), cb.txid(&e).unwrap());
        assert_eq!(parsed.witnesses, vec![vec![vec![0u8; 32]]]);
        assert_eq!(
            parsed.inputs[0].1,
            [cb.coinbase_prefix(), e.clone()].concat()
        );
        assert!(
            parsed.inputs[0].1.ends_with(&e),
            "extranonce ends the scriptSig"
        );
        assert_eq!(parse_outputs(&cb.outputs_bytes()).unwrap(), outs());
    }

    #[test]
    fn jds_rebuild_reads_offset_43() {
        let cb = Sv2Coinbase::new(14_763, Some(b"/hb/"), 20, outs()).unwrap();
        let (p, s) = cb.segwit_parts();
        let (tx, n) = jds_rebuild_coinbase(&p, &s).unwrap();
        assert_eq!(n, 20);
        assert_eq!(tx, cb.segwit_tx(&[0; 20]).unwrap());
        let parsed = ParsedTx::parse(&tx).unwrap();
        assert!(parsed.inputs[0].1.starts_with(&cb.coinbase_prefix()));
        assert_eq!(parsed.outputs, cb.outputs);
    }

    #[test]
    fn pool_rebuild_matches_our_assembly() {
        let cb = Sv2Coinbase::new(14_763, None, 20, outs()).unwrap();
        let p = [1u8, 0, 0, 7];
        let x: Vec<u8> = (100..116).collect();
        let theirs = pool_rebuild_coinbase(
            cb.version,
            &cb.coinbase_prefix(),
            cb.sequence,
            &cb.outputs_bytes(),
            cb.locktime,
            &p,
            &x,
        );
        let ours = cb.legacy_tx(&[&p[..], &x].concat()).unwrap();
        assert_eq!(sha256d(&theirs), sha256d(&ours));
        let (c1, c2) = cb.sv1_parts(&p, &[0; 8]).unwrap();
        let sv1 = [c1, x[8..].to_vec(), c2].concat();
        let mut want = p.to_vec();
        want.extend_from_slice(&[0; 8]);
        want.extend_from_slice(&x[8..]);
        assert_eq!(sv1, cb.legacy_tx(&want).unwrap());
    }

    #[test]
    fn limits() {
        assert!(Sv2Coinbase::new(1, None, 33, outs()).is_err());
        assert!(Sv2Coinbase::new(1, None, 0, outs()).is_err());
        assert!(Sv2Coinbase::new(1, Some(&[0; 70]), 32, outs()).is_err()); // S > 100
        assert!(Sv2Coinbase::new(1, Some(&[0; 37]), 20, outs()).is_ok()); // tag in scriptSig, S = 60
        assert!(Sv2Coinbase::new(1, None, 20, vec![]).is_err());
    }

    #[test]
    fn merkle_branch_folds_to_root() {
        for n in 0..10usize {
            let txids: Vec<Hash32> = (0..n).map(|i| sha256d(&[i as u8])).collect();
            let cb = sha256d(b"coinbase");
            let mut all = vec![cb];
            all.extend_from_slice(&txids);
            assert_eq!(
                merkle_root(&cb, &merkle_branch(&txids)),
                merkle_root_of(&all),
                "n = {n}"
            );
        }
    }

    #[test]
    fn targets() {
        let t = nbits_to_target(0x1d00_ffff);
        assert_eq!(t[26], 0xff);
        assert_eq!(t[27], 0xff);
        assert!(t[28..].iter().all(|b| *b == 0));
        assert!(t[..26].iter().all(|b| *b == 0));
        assert!((target_to_difficulty(&t) - 1.0).abs() < 1e-12);
        let lab = nbits_to_target(0x1c37_7ac0);
        assert!((target_to_difficulty(&lab) - 4.614247240851244).abs() < 1e-9);
        let regtest = nbits_to_target(0x207f_ffff);
        assert_eq!(regtest[31], 0x7f);
        assert!(meets_target(&[0; 32], &t));
        let mut h = [0u8; 32];
        h[28] = 1;
        assert!(!meets_target(&h, &t));
        assert!(meets_target(&t, &t));
    }
}
