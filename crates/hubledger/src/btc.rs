//! The slice of Bitcoin serialization a hub needs: coinbase construction split
//! around the extranonce (Stratum V1 `coinb1`/`coinb2`), the coinbase Merkle
//! branch, 80-byte headers, the sharechain commitment output, and segwit
//! address → scriptPubKey.

use crate::hash::{sha256d, Hash32};
use crate::ser::{write_compact_size, DecodeError, Reader};
use serde::{Deserialize, Serialize};

/// Bytes of extranonce1 (per session, assigned by the hub) and extranonce2 (miner-rolled).
pub const EXTRANONCE1_SIZE: usize = 4;
pub const EXTRANONCE2_SIZE: usize = 4;
pub const COINBASE_TAG: &[u8] = b"/hashbridge/";
/// Marker before the 32-byte sharechain commitment in the OP_RETURN output.
pub const COMMITMENT_MAGIC: &[u8; 4] = b"HBR1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOut {
    pub value: u64,
    #[serde(with = "crate::util::hex_vec")]
    pub script: Vec<u8>,
}

/// Minimal script push for small data (< 76 bytes).
fn push(data: &[u8], out: &mut Vec<u8>) {
    assert!(data.len() < 76);
    out.push(data.len() as u8);
    out.extend_from_slice(data);
}

/// BIP-34 height push (CScriptNum encoding).
pub fn bip34_height(height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    if height == 0 {
        out.push(0x00); // OP_0
        return out;
    }
    if (1..=16).contains(&height) {
        out.push(0x50 + height as u8); // OP_1..OP_16
        return out;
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
    push(&bytes, &mut out);
    out
}

pub fn commitment_script(commitment: &Hash32) -> Vec<u8> {
    let mut s = vec![0x6a, 36]; // OP_RETURN PUSH36
    s.extend_from_slice(COMMITMENT_MAGIC);
    s.extend_from_slice(commitment);
    s
}

/// Returns `(coinb1, coinb2)`; the full coinbase is `coinb1 || en1 || en2 || coinb2`.
pub fn coinbase_parts(height: u32, outputs: &[TxOut]) -> (Vec<u8>, Vec<u8>) {
    coinbase_parts_with(height, outputs, EXTRANONCE1_SIZE + EXTRANONCE2_SIZE)
}

/// [`coinbase_parts`] with `en_len` bytes of extranonce space (a pool upstream of
/// the hub hands out more, e.g. P2Poolv2's 4 + 8).
pub fn coinbase_parts_with(height: u32, outputs: &[TxOut], en_len: usize) -> (Vec<u8>, Vec<u8>) {
    coinbase_parts_tagged(height, outputs, en_len, COINBASE_TAG)
}

/// [`coinbase_parts_with`] with `tag` (< 76 bytes) pushed after the extranonce.
pub fn coinbase_parts_tagged(
    height: u32,
    outputs: &[TxOut],
    en_len: usize,
    tag: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let height_push = bip34_height(height);
    let script_len = height_push.len() + 1 + en_len + 1 + tag.len();

    let mut c1 = Vec::new();
    c1.extend_from_slice(&1u32.to_le_bytes()); // version
    c1.push(1); // one input
    c1.extend_from_slice(&[0u8; 32]);
    c1.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    write_compact_size(script_len as u64, &mut c1);
    c1.extend_from_slice(&height_push);
    c1.push(en_len as u8); // push of the extranonce bytes that follow

    let mut c2 = Vec::new();
    push(tag, &mut c2);
    c2.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    write_compact_size(outputs.len() as u64, &mut c2);
    for o in outputs {
        c2.extend_from_slice(&o.value.to_le_bytes());
        write_compact_size(o.script.len() as u64, &mut c2);
        c2.extend_from_slice(&o.script);
    }
    c2.extend_from_slice(&0u32.to_le_bytes()); // locktime
    (c1, c2)
}

pub fn assemble_coinbase(c1: &[u8], en1: &[u8], en2: &[u8], c2: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(c1.len() + en1.len() + en2.len() + c2.len());
    v.extend_from_slice(c1);
    v.extend_from_slice(en1);
    v.extend_from_slice(en2);
    v.extend_from_slice(c2);
    v
}

pub fn txid(tx: &[u8]) -> Hash32 {
    sha256d(tx)
}

fn pair(a: &Hash32, b: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(a);
    buf[32..].copy_from_slice(b);
    sha256d(&buf)
}

/// Merkle branch for the coinbase (index 0) given the other txids in block order.
pub fn merkle_branch(other_txids: &[Hash32]) -> Vec<Hash32> {
    let mut branch = Vec::new();
    // Level holds every node except the coinbase-side one, which is unknown here.
    let mut level: Vec<Hash32> = other_txids.to_vec();
    while !level.is_empty() {
        branch.push(level[0]);
        let rest = &level[1..];
        let mut next = Vec::new();
        for chunk in rest.chunks(2) {
            if chunk.len() == 2 {
                next.push(pair(&chunk[0], &chunk[1]));
            } else {
                next.push(pair(&chunk[0], &chunk[0]));
            }
        }
        level = next;
    }
    branch
}

pub fn merkle_root_from_branch(coinbase_txid: &Hash32, branch: &[Hash32]) -> Hash32 {
    branch.iter().fold(*coinbase_txid, |acc, h| pair(&acc, h))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    /// Internal byte order.
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; 80] {
        let mut b = [0u8; 80];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..36].copy_from_slice(&self.prev_hash);
        b[36..68].copy_from_slice(&self.merkle_root);
        b[68..72].copy_from_slice(&self.time.to_le_bytes());
        b[72..76].copy_from_slice(&self.bits.to_le_bytes());
        b[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; 80]) -> Self {
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        Header {
            version: u(0),
            prev_hash: b[4..36].try_into().unwrap(),
            merkle_root: b[36..68].try_into().unwrap(),
            time: u(68),
            bits: u(72),
            nonce: u(76),
        }
    }

    pub fn hash(&self) -> Hash32 {
        sha256d(&self.to_bytes())
    }
}

/// Display order (reversed) hex of an internal-order hash, as RPC and explorers show it.
pub fn display_hex(h: &Hash32) -> String {
    let mut r = *h;
    r.reverse();
    hex::encode(r)
}

pub fn from_display_hex(s: &str) -> Result<Hash32, hex::FromHexError> {
    let mut h = [0u8; 32];
    hex::decode_to_slice(s, &mut h)?;
    h.reverse();
    Ok(h)
}

/// Stratum V1 encodes prevhash as the internal bytes with each 4-byte word reversed.
pub fn stratum_prevhash(prev_internal: &Hash32) -> String {
    let mut out = [0u8; 32];
    for i in 0..8 {
        for j in 0..4 {
            out[i * 4 + j] = prev_internal[i * 4 + 3 - j];
        }
    }
    hex::encode(out)
}

pub fn prevhash_from_stratum(s: &str) -> Result<Hash32, hex::FromHexError> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b)?;
    let mut out = [0u8; 32];
    for i in 0..8 {
        for j in 0..4 {
            out[i * 4 + j] = b[i * 4 + 3 - j];
        }
    }
    Ok(out)
}

/// Parse a transaction's outputs, from its legacy or its segwit serialization: a
/// coinbase as a block or an explorer serves it has a witness.
pub fn parse_outputs(tx: &[u8]) -> Result<Vec<TxOut>, DecodeError> {
    Ok(parse_tx(tx)?.0.outputs)
}

/// A coinbase transaction from either serialization: its txid, computed over the
/// legacy one, and its outputs. Anything but one input spending nothing is refused.
pub fn parse_coinbase(tx: &[u8]) -> Result<BlockTx, DecodeError> {
    match parse_tx(tx)? {
        (t, true) => Ok(t),
        (_, false) => Err(DecodeError::Invalid("not a coinbase")),
    }
}

/// One whole transaction, and whether it is shaped as a coinbase.
fn parse_tx(tx: &[u8]) -> Result<(BlockTx, bool), DecodeError> {
    let mut r = Reader::new(tx);
    let read = read_tx(&mut r, tx)?;
    r.finish()?;
    Ok(read)
}

/// The transaction at `r`'s position in `buf`, in either serialization: its txid
/// over the legacy serialization and its outputs, and whether it has one input
/// spending the null outpoint, as a coinbase does.
fn read_tx(r: &mut Reader, buf: &[u8]) -> Result<(BlockTx, bool), DecodeError> {
    let start = r.position();
    r.take(4)?; // version
    let mut ins_start = r.position();
    let mut n_in = r.compact_size()?;
    let segwit = n_in == 0;
    if segwit {
        if r.u8()? != 1 {
            return Err(DecodeError::Invalid("segwit flag"));
        }
        ins_start = r.position();
        n_in = r.compact_size()?;
    }
    let mut coinbase = n_in == 1;
    for i in 0..n_in {
        let prevout = r.take(36)?;
        if i == 0 {
            coinbase &= prevout[..32] == [0; 32] && prevout[32..] == [0xff; 4];
        }
        r.var_bytes()?;
        r.take(4)?;
    }
    let n_out = r.compact_size()?;
    let mut outputs = Vec::new();
    for _ in 0..n_out {
        let value = r.u64()?;
        let script = r.var_bytes()?;
        outputs.push(TxOut { value, script });
    }
    let outs_end = r.position();
    if segwit {
        for _ in 0..n_in {
            for _ in 0..r.compact_size()? {
                r.var_bytes()?;
            }
        }
    }
    let locktime = r.take(4)?;
    let mut legacy = buf[start..start + 4].to_vec();
    legacy.extend_from_slice(&buf[ins_start..outs_end]);
    legacy.extend_from_slice(locktime);
    Ok((
        BlockTx {
            txid: txid(&legacy),
            outputs,
        },
        coinbase,
    ))
}

/// The scriptSig of a legacy-serialized coinbase (one input).
pub fn coinbase_script_sig(tx: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut r = Reader::new(tx);
    r.take(4)?; // version
    if r.compact_size()? != 1 {
        return Err(DecodeError::Invalid("a coinbase has one input"));
    }
    r.take(36)?;
    r.var_bytes()
}

/// The BIP-34 height pushed at the start of a coinbase scriptSig, read from the
/// coinbase's legacy serialization or any prefix of it that reaches the push
/// (Stratum's `coinb1`).
pub fn coinbase_height(coinbase_prefix: &[u8]) -> Option<u32> {
    let mut r = Reader::new(coinbase_prefix);
    r.take(4).ok()?; // version
    if r.compact_size().ok()? != 1 {
        return None;
    }
    r.take(36).ok()?; // null prevout
    r.compact_size().ok()?; // scriptSig length
    match r.u8().ok()? {
        0x00 => Some(0),
        op @ 0x51..=0x60 => Some((op - 0x50) as u32),
        n @ 1..=4 => {
            let b = r.take(n as usize).ok()?;
            let mut v = [0u8; 4];
            v[..b.len()].copy_from_slice(b);
            Some(u32::from_le_bytes(v))
        }
        _ => None,
    }
}

/// A transaction read out of a block: its txid and outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTx {
    pub txid: Hash32,
    pub outputs: Vec<TxOut>,
}

/// Parse a serialized block (as `getblock <hash> 0` returns it) into its header and
/// transactions, coinbase first. Handles segwit serialization; txids are computed
/// over the legacy serialization.
pub fn parse_block(block: &[u8]) -> Result<(Header, Vec<BlockTx>), DecodeError> {
    let mut r = Reader::new(block);
    let header = Header::from_bytes(&r.array::<80>()?);
    let n_tx = r.compact_size()?;
    let mut txs = Vec::new();
    for _ in 0..n_tx {
        txs.push(read_tx(&mut r, block)?.0);
    }
    r.finish()?;
    Ok((header, txs))
}

/// The 32-byte commitment in an `OP_RETURN "HBR1" || commitment` output, if `script` is one.
pub fn parse_commitment(script: &[u8]) -> Option<Hash32> {
    if script.len() != 38
        || script[0] != 0x6a
        || script[1] != 36
        || &script[2..6] != COMMITMENT_MAGIC
    {
        return None;
    }
    script[6..].try_into().ok()
}

/// Whether `script` is a BIP-141 witness commitment output
/// (`OP_RETURN PUSH36 aa21a9ed || commitment`, possibly followed by more bytes).
pub fn is_witness_commitment(script: &[u8]) -> bool {
    script.len() >= 38 && script[..6] == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
}

/// Serialize a coinbase with the BIP-141 witness (reserved value of 32 zero bytes),
/// required in blocks whose template includes a witness commitment.
pub fn coinbase_with_witness(cb: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(cb.len() + 36);
    v.extend_from_slice(&cb[..4]);
    v.extend_from_slice(&[0x00, 0x01]);
    v.extend_from_slice(&cb[4..cb.len() - 4]);
    v.extend_from_slice(&[0x01, 0x20]);
    v.extend_from_slice(&[0u8; 32]);
    v.extend_from_slice(&cb[cb.len() - 4..]);
    v
}

/// Full block serialization for `submitblock`.
pub fn block_bytes(
    header: &Header,
    coinbase: &[u8],
    segwit: bool,
    other_txs: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = header.to_bytes().to_vec();
    write_compact_size(1 + other_txs.len() as u64, &mut v);
    if segwit {
        v.extend_from_slice(&coinbase_with_witness(coinbase));
    } else {
        v.extend_from_slice(coinbase);
    }
    for t in other_txs {
        v.extend_from_slice(t);
    }
    v
}

#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("not a segwit address: {0}")]
    Decode(String),
    #[error("not an address: {0}")]
    NotAnAddress(String),
    #[error("the script has no address form")]
    NoAddress,
    #[error("address is for {got}, expected {expected}")]
    WrongNetwork { expected: String, got: String },
}

/// Expected bech32 HRP for a chain name.
pub fn hrp_for_chain(chain: &str) -> &'static str {
    match chain {
        "mainnet" | "main" | "bitcoin" => "bc",
        "regtest" => "bcrt",
        _ => "tb", // testnet, testnet4, signet
    }
}

/// The base58 version bytes of a P2PKH and a P2SH address: mainnet's, else the
/// one pair every test network shares (rust-bitcoin's `NetworkKind`).
fn base58_versions(chain: &str) -> (u8, u8) {
    match hrp_for_chain(chain) {
        "bc" => (0x00, 0x05),
        _ => (0x6f, 0xc4),
    }
}

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 of `payload || SHA256d(payload)[..4]`, a `1` for each leading zero byte.
fn base58check(payload: &[u8]) -> String {
    let mut data = payload.to_vec();
    data.extend_from_slice(&sha256d(payload)[..4]);
    // Base 58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &data {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = data.iter().take_while(|b| **b == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(digits.iter().rev().map(|d| BASE58[*d as usize] as char))
        .collect()
}

/// The payload of a base58check string, `None` if it is not one. Longer strings
/// than any legacy address are refused before decoding, as rust-bitcoin does.
fn from_base58check(s: &str) -> Option<Vec<u8>> {
    if s.len() > 50 {
        return None;
    }
    // Base 256 digits, least significant first.
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = BASE58.iter().position(|a| *a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    let mut data = vec![0u8; zeros];
    data.extend(bytes.iter().rev());
    let at = data.len().checked_sub(4)?;
    let (payload, check) = data.split_at(at);
    (sha256d(payload)[..4] == *check).then(|| payload.to_vec())
}

/// Segwit (v0 bech32, v1+ bech32m) address → scriptPubKey.
pub fn address_to_script(addr: &str, chain: Option<&str>) -> Result<Vec<u8>, AddressError> {
    let (hrp, version, program) =
        bech32::segwit::decode(addr).map_err(|e| AddressError::Decode(e.to_string()))?;
    if let Some(chain) = chain {
        let expected = hrp_for_chain(chain);
        if hrp.to_lowercase() != expected {
            return Err(AddressError::WrongNetwork {
                expected: expected.into(),
                got: hrp.to_string(),
            });
        }
    }
    let v = version.to_u8();
    let mut s = vec![if v == 0 { 0 } else { 0x50 + v }, program.len() as u8];
    s.extend_from_slice(&program);
    Ok(s)
}

/// The scriptPubKey of an address on any network, in any form rust-bitcoin's
/// `Address` prints: segwit with HRP `bc`, `tb` or `bcrt`, or base58check P2PKH
/// and P2SH (versions 0x00/0x05 and 0x6f/0xc4). For the addresses a node prints:
/// a peer's share may name its miner on any network, and the payout rule names
/// every script on the federation's own (the node's `PplnsWindow` does too), so
/// only the script matters.
pub fn any_address_to_script(addr: &str) -> Result<Vec<u8>, AddressError> {
    // rust-bitcoin's `FromStr`: segwit first, then base58.
    if let Ok((hrp, _, _)) = bech32::segwit::decode(addr) {
        return match hrp.to_lowercase().as_str() {
            "bc" | "tb" | "bcrt" => address_to_script(addr, None),
            _ => Err(AddressError::NotAnAddress(addr.into())),
        };
    }
    legacy_address_to_script(addr)
}

/// The scriptPubKey of a base58check P2PKH or P2SH address on any network
/// (versions 0x00/0x05 and 0x6f/0xc4, 20-byte hashes), read as base58check-first
/// parsers such as Bitcoin Core's `DecodeDestination` read it, whatever a segwit
/// decoder would make of the same string.
pub fn legacy_address_to_script(addr: &str) -> Result<Vec<u8>, AddressError> {
    let data = from_base58check(addr).ok_or_else(|| AddressError::NotAnAddress(addr.into()))?;
    match data.as_slice() {
        [0x00 | 0x6f, hash @ ..] if hash.len() == 20 => {
            Ok([&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat())
        }
        [0x05 | 0xc4, hash @ ..] if hash.len() == 20 => {
            Ok([&[0xa9, 0x14][..], hash, &[0x87]].concat())
        }
        _ => Err(AddressError::NotAnAddress(addr.into())),
    }
}

/// A standard output script of at most 34 bytes, which a payee list can carry
/// (TDR 05): P2PKH, P2SH, P2WPKH, P2WSH or P2TR. Exactly the node's
/// `is_payee_script`.
pub fn is_standard_payout_script(s: &[u8]) -> bool {
    match s {
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] => s.len() == 25,
        [0xa9, 0x14, .., 0x87] => s.len() == 23,
        [0x00, 0x14, ..] => s.len() == 22,
        [0x00, 0x20, ..] | [0x51, 0x20, ..] => s.len() == 34,
        _ => false,
    }
}

/// scriptPubKey → address, as rust-bitcoin's `Address::from_script(script,
/// network).to_string()` prints it: base58check for P2PKH and P2SH, mainnet's
/// versions or the test networks', else a witness program (v0 bech32, v1+ bech32m,
/// lowercase). The federation payout rule sorts payees by this string (ADR-004).
/// Any other script has no address form.
pub fn script_to_address(script: &[u8], chain: &str) -> Result<String, AddressError> {
    let (p2pkh, p2sh) = base58_versions(chain);
    match script {
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => {
            return Ok(base58check(&[&[p2pkh][..], hash].concat()))
        }
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => {
            return Ok(base58check(&[&[p2sh][..], hash].concat()))
        }
        _ => {}
    }
    if script.len() < 4 || script.len() > 42 || script[1] as usize != script.len() - 2 {
        return Err(AddressError::NoAddress);
    }
    let v = match script[0] {
        0 => 0u8,
        0x51..=0x60 => script[0] - 0x50,
        _ => return Err(AddressError::NoAddress),
    };
    let hrp = bech32::Hrp::parse(hrp_for_chain(chain)).map_err(|_| AddressError::NoAddress)?;
    let version = bech32::Fe32::try_from(v).map_err(|_| AddressError::NoAddress)?;
    bech32::segwit::encode(hrp, version, &script[2..]).map_err(|_| AddressError::NoAddress)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_header_hash() {
        let h = Header {
            version: 1,
            prev_hash: [0; 32],
            merkle_root: from_display_hex(
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
            )
            .unwrap(),
            time: 1231006505,
            bits: 0x1d00ffff,
            nonce: 2083236893,
        };
        assert_eq!(
            display_hex(&h.hash()),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[test]
    fn coinbase_parses_and_branch_roots() {
        let outs = vec![
            TxOut {
                value: 5_000,
                script: vec![
                    0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                    20,
                ],
            },
            TxOut {
                value: 0,
                script: commitment_script(&[7; 32]),
            },
        ];
        let (c1, c2) = coinbase_parts(840_000, &outs);
        let cb = assemble_coinbase(&c1, &[1, 2, 3, 4], &[5, 6, 7, 8], &c2);
        assert_eq!(parse_outputs(&cb).unwrap(), outs);
        assert_eq!(coinbase_height(&c1), Some(840_000));
        assert_eq!(coinbase_height(&coinbase_parts(5, &outs).0), Some(5));

        let txids: Vec<Hash32> = (1u8..=5).map(|i| [i; 32]).collect();
        let cb_id = txid(&cb);
        let mut all = vec![cb_id];
        all.extend_from_slice(&txids);
        // Bitcoin's Merkle root over all txids equals the branch fold.
        let full = crate::merkle::root(&all);
        assert_eq!(
            merkle_root_from_branch(&cb_id, &merkle_branch(&txids)),
            full
        );
        assert!(merkle_branch(&[]).is_empty());
    }

    #[test]
    fn block_parses_with_segwit_coinbase() {
        let outs = vec![
            TxOut {
                value: 5_000_000_000,
                script: vec![0x51],
            },
            TxOut {
                value: 0,
                script: commitment_script(&[7; 32]),
            },
        ];
        let (c1, c2) = coinbase_parts(201, &outs);
        let cb = assemble_coinbase(&c1, &[1, 2, 3, 4], &[5, 6, 7, 8], &c2);
        // A second legacy tx: one input, one output.
        let mut other = vec![2, 0, 0, 0, 1];
        other.extend_from_slice(&[9; 36]);
        other.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
        other.extend_from_slice(&1234u64.to_le_bytes());
        other.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
        for segwit in [false, true] {
            let header = Header {
                version: 0x2000_0000,
                prev_hash: [3; 32],
                merkle_root: [4; 32],
                time: 1,
                bits: 0x207f_ffff,
                nonce: 5,
            };
            let block = block_bytes(&header, &cb, segwit, std::slice::from_ref(&other));
            let (h, txs) = parse_block(&block).unwrap();
            assert_eq!(h.hash(), header.hash());
            assert_eq!(txs.len(), 2);
            assert_eq!(txs[0].txid, txid(&cb));
            assert_eq!(txs[0].outputs, outs);
            assert_eq!(parse_commitment(&txs[0].outputs[1].script), Some([7; 32]));
            assert_eq!(parse_commitment(&txs[0].outputs[0].script), None);
            assert_eq!(txs[1].txid, txid(&other));
            assert_eq!(txs[1].outputs[0].value, 1234);
        }
    }

    /// Testnet transaction 4be105f1…4188 (rust-bitcoin's `segwit_tx_decode` vector):
    /// a real coinbase in the segwit serialization, as `/tx/{txid}/hex` serves it.
    const TESTNET_SEGWIT_COINBASE: &str = "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff3603da1b0e00045503bd5704c7dd8a0d0ced13bb5785010800000000000a636b706f6f6c122f4e696e6a61506f6f6c2f5345475749542fffffffff02b4e5a212000000001976a914876fbb82ec05caa6af7a3b5e5a983aae6c6cc6d688ac0000000000000000266a24aa21a9edf91c46b49eb8a29089980f02ee6b57e7d63d33b18b4fddac2bcd7db2a39837040120000000000000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn a_real_segwit_coinbase_parses() {
        let tx = hex::decode(TESTNET_SEGWIT_COINBASE).unwrap();
        let outs = parse_outputs(&tx).unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].value, 312_665_524);
        assert_eq!(
            hex::encode(&outs[0].script),
            "76a914876fbb82ec05caa6af7a3b5e5a983aae6c6cc6d688ac"
        );
        assert!(is_witness_commitment(&outs[1].script) && outs[1].value == 0);
        let cb = parse_coinbase(&tx).unwrap();
        assert_eq!(cb.outputs, outs);
        assert_eq!(
            display_hex(&cb.txid),
            "4be105f158ea44aec57bf12c5817d073a712ab131df6f37786872cfc70734188"
        );
        // A trailing byte, a cut one, and a transaction that spends something.
        assert!(parse_outputs(&[&tx[..], &[0]].concat()).is_err());
        assert!(parse_outputs(&tx[..tx.len() - 1]).is_err());
        let mut spends = tx.clone();
        spends[7] = 1;
        assert!(parse_outputs(&spends).is_ok() && parse_coinbase(&spends).is_err());
        // The legacy serialization still parses, to the same txid.
        let (c1, c2) = coinbase_parts(840_000, &outs);
        let legacy = assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2);
        let witness = coinbase_with_witness(&legacy);
        assert_eq!(parse_outputs(&legacy).unwrap(), outs);
        assert_eq!(parse_coinbase(&witness).unwrap().txid, txid(&legacy));
    }

    #[test]
    fn stratum_prevhash_round_trip() {
        let h: Hash32 = core::array::from_fn(|i| i as u8);
        assert_eq!(prevhash_from_stratum(&stratum_prevhash(&h)).unwrap(), h);
    }

    #[test]
    fn segwit_address() {
        let s = address_to_script(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Some("mainnet"),
        )
        .unwrap();
        assert_eq!(
            hex::encode(s),
            "0014751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        assert!(
            address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", Some("signet"))
                .is_err()
        );
    }

    /// Legacy scripts by base58check, each network's prefix, and back from any network.
    /// `hub_api::p2pool_api`'s tests hold every kind against rust-bitcoin itself.
    #[test]
    fn legacy_addresses() {
        // The genesis coinbase's key hash.
        let h = hex::decode("62e907b15cbf27d5425399ebf6f0fb50ebb88f18").unwrap();
        let p2pkh = [&[0x76, 0xa9, 0x14][..], &h, &[0x88, 0xac]].concat();
        let p2sh = [&[0xa9, 0x14][..], &h, &[0x87]].concat();
        let main = script_to_address(&p2pkh, "mainnet").unwrap();
        assert_eq!(main, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        assert!(script_to_address(&p2sh, "mainnet")
            .unwrap()
            .starts_with('3'));
        for chain in ["testnet4", "signet", "regtest"] {
            let a = script_to_address(&p2pkh, chain).unwrap();
            assert!(a.starts_with('m') || a.starts_with('n'), "{a}");
            assert!(script_to_address(&p2sh, chain).unwrap().starts_with('2'));
        }
        for chain in ["mainnet", "signet", "regtest"] {
            for s in [&p2pkh, &p2sh] {
                let a = script_to_address(s, chain).unwrap();
                assert_eq!(&any_address_to_script(&a).unwrap(), s);
                // The user-facing parser stays segwit-only.
                assert!(address_to_script(&a, None).is_err());
            }
        }
        // A changed character fails the checksum; leading zero bytes are 1s.
        assert!(any_address_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());
        assert!(any_address_to_script(&"1".repeat(60)).is_err());
        assert_eq!(
            base58check(&[0, 0, 1]).chars().take(2).collect::<String>(),
            "11"
        );
        assert_eq!(
            from_base58check(&base58check(&[0, 0, 1])).unwrap(),
            vec![0, 0, 1]
        );
        // Witness programs of any network; an unknown HRP is no address.
        let wpkh = address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", None).unwrap();
        for chain in ["mainnet", "signet", "regtest"] {
            let a = script_to_address(&wpkh, chain).unwrap();
            assert_eq!(any_address_to_script(&a).unwrap(), wpkh);
        }
        let other =
            bech32::segwit::encode_v0(bech32::Hrp::parse("ltc").unwrap(), &[7; 20]).unwrap();
        assert!(any_address_to_script(&other).is_err());
        // Neither legacy nor a witness program, or a version 0 program of 25 bytes.
        for s in [
            vec![0x6a, 0x01, 0x00],
            [&[0x00, 0x19][..], &[7; 25]].concat(),
        ] {
            assert!(
                script_to_address(&s, "mainnet").is_err(),
                "{}",
                hex::encode(&s)
            );
        }
    }

    #[test]
    fn standard_payout_scripts() {
        let h20 = [7u8; 20];
        let h32 = [7u8; 32];
        let p2pkh = [&[0x76, 0xa9, 0x14][..], &h20, &[0x88, 0xac]].concat();
        let p2sh = [&[0xa9, 0x14][..], &h20, &[0x87]].concat();
        for s in [
            p2pkh.clone(),
            p2sh,
            [&[0x00, 0x14][..], &h20].concat(),
            [&[0x00, 0x20][..], &h32].concat(),
            [&[0x51, 0x20][..], &h32].concat(),
        ] {
            assert!(is_standard_payout_script(&s), "{}", hex::encode(&s));
        }
        for s in [
            vec![],
            p2pkh[..24].to_vec(),
            [&[0x00, 0x14][..], &h32].concat(),
            [&[0x51, 0x14][..], &h20].concat(),
            [&[0x52, 0x20][..], &h32].concat(),
            [&[0x00, 0x20][..], &h32, &[0]].concat(),
        ] {
            assert!(!is_standard_payout_script(&s), "{}", hex::encode(&s));
        }
    }

    #[test]
    fn bip34_encoding() {
        assert_eq!(bip34_height(1), vec![0x51]);
        assert_eq!(bip34_height(128), vec![0x02, 0x80, 0x00]);
        assert_eq!(bip34_height(840_000), vec![0x03, 0x40, 0xd1, 0x0c]);
    }
}
