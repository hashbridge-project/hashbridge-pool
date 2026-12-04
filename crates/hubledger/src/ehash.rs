//! eHash, payout mode B (B#8): the Cashu mint's cryptography and wire formats,
//! pure and without I/O.
//!
//! The hub is the mint. It signs blinded messages on a keyset of its own per UTC
//! day (sat-denominated, amounts `2^0 ..= 2^31`), against balances the audited
//! ledger has already settled, and redeems the proofs into ordinary mode A
//! distribution outputs. What is here:
//!
//! - NUT-00 BDHKE: [`hash_to_curve`], [`blind_message`], [`sign_blinded`],
//!   [`unblind_signature`], [`verify_proof`].
//! - NUT-12 DLEQ proofs with the deterministic nonce
//!   `HMAC-SHA256(a, "Cashu_DLEQ_R_v1" || A || B_ || C_ || ctr)` (points uncompressed)
//!   and the challenge `e = SHA256(hex(R1) || hex(R2) || hex(A) || hex(C_))` over the
//!   lowercase hex of the uncompressed points: [`dleq_verify`], [`dleq_verify_proof`].
//!   HMAC is written here on `sha2` ([`hmac_sha256`]); no `hmac` crate is in the lock.
//! - NUT-01/02 keysets: [`derive_keyset`] and the keyset ids. The hub's keysets use
//!   the version-2 id ([`keyset_id_v2`]: `"01" || hex(SHA256("1:<pk>,2:<pk>,…|unit:sat"))`,
//!   66 hex characters, no fee and no final expiry in the preimage), the id current
//!   wallets compute and check. A `cashuB` token carries it as 33 bytes. Version-1 ids
//!   ([`keyset_id_v1`]) and 8-byte short ids are parsed but never issued.
//! - NUT-00 tokens: `cashuA` (V3, JSON) and `cashuB` (V4, CBOR) parsed, V4 encoded,
//!   bounded before they are decoded ([`parse_token`], [`encode_token_v4`]).
//! - The audit identifiers: [`issuance_id`], [`redeem_id`], [`redemption_account`].
//!
//! Spending conditions (NUT-10, 11, 14) are not supported: a proof whose secret is
//! a well-known secret (a JSON array) is refused ([`is_structured_secret`]), since a
//! mint that ignored its condition would let anyone spend a token its sender
//! believed locked.
//!
//! Pinned four ways: the published NUT-00, NUT-02 and NUT-12 vectors ([`vectors`]) as
//! unit tests, `fixtures/v1/ehash.json`, `tools/pyledger` and `web/hb.js`.

use crate::hash::{sha256, tagged_hash};
use crate::ser::write_compact_size;
use crate::util::{hex_array, Key32};
use base64::engine::{general_purpose, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use ciborium::Value;
pub use secp256k1::{PublicKey, SecretKey};
use secp256k1::{Scalar, SECP256K1};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// NUT-00's hash-to-curve domain separator.
pub const DOMAIN_SEPARATOR: &[u8] = b"Secp256k1_HashToCurve_Cashu_";
/// NUT-12's deterministic-nonce prefix.
pub const DLEQ_NONCE_PREFIX: &[u8] = b"Cashu_DLEQ_R_v1";
/// The unit of every hub keyset.
pub const UNIT: &str = "sat";
/// Keys per keyset: amounts `2^0 ..= 2^31` sats.
pub const KEYSET_SIZE: u8 = 32;

/// Bounds on what a remote party sends, checked before it is decoded or held.
pub const MAX_TOKEN_LEN: usize = 131_072;
pub const MAX_PROOFS: usize = 256;
pub const MAX_SECRET_LEN: usize = 512;
pub const MAX_MINT_URL_LEN: usize = 1024;
pub const MAX_UNIT_LEN: usize = 32;
pub const MAX_MEMO_LEN: usize = 4096;
pub const MAX_WITNESS_LEN: usize = 4096;
/// The deepest nesting a token may hold: CBOR arrays, maps and tags in a
/// `cashuB` token (ciborium's recursion limit), JSON arrays and objects in a
/// `cashuA` one. The token's own fields nest 6 deep; deeper data can only be in
/// fields a reader ignores.
pub const MAX_CBOR_DEPTH: usize = 64;
pub const MAX_JSON_DEPTH: usize = 64;

/// Tags of the hub's eHash tagged hashes. Changing any of these is a format break.
pub mod tags {
    /// A keyset's private keys, from the hub's eHash seed.
    pub const KEY: &str = "hashbridge/ehash-key";
    /// An issuance's id, by content: the miner, the keyset and the outputs.
    pub const ISSUANCE: &str = "hashbridge/ehash-issuance";
    /// A redemption's id: the burned proofs' `Y`s and the script paid.
    pub const REDEEM_ID: &str = "hashbridge/ehash-redeem-id";
    /// The ledger account a redemption credits, from its id.
    pub const REDEMPTION_ACCOUNT: &str = "hashbridge/ehash-redeem";
    /// The hub's eHash pseudo-account: what its outstanding tokens are worth.
    pub const EHASH_ACCOUNT: &str = "hashbridge/ehash-account";
    /// A swap's origin, by content: the burned proofs' `Y`s and the outputs signed.
    pub const SWAP: &str = "hashbridge/ehash-swap";
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EhashError {
    #[error("no curve point for this secret in 2^16 tries")]
    NoPoint,
    #[error("not a compressed secp256k1 point")]
    BadPoint,
    #[error("scalar out of range")]
    BadScalar,
    #[error("the result is the point at infinity")]
    Infinity,
    #[error("no valid DLEQ nonce in 256 tries")]
    NoNonce,
    #[error("keyset id: {0}")]
    KeysetId(String),
    #[error("proof: {0}")]
    Proof(String),
    #[error("token: {0}")]
    Token(String),
}

// ---------------------------------------------------------------- primitives

/// RFC 2104 HMAC over SHA-256 (block size 64).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad = k.map(|b| b ^ 0x36);
    let opad = k.map(|b| b ^ 0x5c);
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// The global secp256k1 context, for callers that build points themselves.
pub fn secp() -> &'static secp256k1::Secp256k1<secp256k1::All> {
    SECP256K1
}

/// A SEC1 compressed point (`02` or `03` and 32 bytes), nothing else: `PublicKey::from_slice`
/// alone would also take the uncompressed and hybrid forms.
pub fn parse_point(b: &[u8]) -> Result<PublicKey, EhashError> {
    if b.len() != 33 || !matches!(b[0], 2 | 3) {
        return Err(EhashError::BadPoint);
    }
    PublicKey::from_slice(b).map_err(|_| EhashError::BadPoint)
}

/// [`parse_point`] from 66 hex characters.
pub fn parse_point_hex(s: &str) -> Result<PublicKey, EhashError> {
    let mut b = [0u8; 33];
    hex::decode_to_slice(s, &mut b).map_err(|_| EhashError::BadPoint)?;
    parse_point(&b)
}

/// A scalar in `1..n` from 32 big-endian bytes.
pub fn parse_scalar(b: &[u8; 32]) -> Result<SecretKey, EhashError> {
    SecretKey::from_slice(b).map_err(|_| EhashError::BadScalar)
}

fn neg_mul(p: &PublicKey, k: &SecretKey) -> Result<PublicKey, EhashError> {
    Ok(p.mul_tweak(SECP256K1, &Scalar::from(*k))
        .map_err(|_| EhashError::Infinity)?
        .negate(SECP256K1))
}

/// NUT-00: `Y = PublicKey(02 || SHA256(SHA256(DOMAIN || secret) || u32le(counter)))`
/// for the first counter in `0..2^16` that gives a point on the curve.
pub fn hash_to_curve(secret: &[u8]) -> Result<PublicKey, EhashError> {
    let msg = Sha256::new()
        .chain_update(DOMAIN_SEPARATOR)
        .chain_update(secret)
        .finalize();
    let mut buf = [0u8; 36];
    buf[..32].copy_from_slice(&msg);
    let mut pt = [2u8; 33];
    for counter in 0..=u32::from(u16::MAX) {
        buf[32..].copy_from_slice(&counter.to_le_bytes());
        pt[1..].copy_from_slice(&sha256(&buf));
        if let Ok(p) = PublicKey::from_slice(&pt) {
            return Ok(p);
        }
    }
    Err(EhashError::NoPoint)
}

/// A proof's `Y`, the key it is burned under: [`hash_to_curve`] of its secret's UTF-8.
pub fn secret_y(secret: &str) -> Result<[u8; 33], EhashError> {
    Ok(hash_to_curve(secret.as_bytes())?.serialize())
}

/// NUT-00 blinding: `B_ = Y + r·G`.
pub fn blind_message(secret: &[u8], r: &SecretKey) -> Result<PublicKey, EhashError> {
    let y = hash_to_curve(secret)?;
    y.combine(&PublicKey::from_secret_key(SECP256K1, r))
        .map_err(|_| EhashError::Infinity)
}

/// NUT-00 signing, `C_ = a·B_`, with its NUT-12 DLEQ proof.
pub fn sign_blinded(
    a: &SecretKey,
    b_blind: &PublicKey,
) -> Result<(PublicKey, DleqProof), EhashError> {
    let pub_a = PublicKey::from_secret_key(SECP256K1, a);
    let c_blind = b_blind
        .mul_tweak(SECP256K1, &Scalar::from(*a))
        .map_err(|_| EhashError::Infinity)?;
    let dleq = dleq_prove(a, &pub_a, b_blind, &c_blind)?;
    Ok((c_blind, dleq))
}

/// NUT-00 unblinding: `C = C_ − r·A`.
pub fn unblind_signature(
    c_blind: &PublicKey,
    r: &SecretKey,
    pub_a: &PublicKey,
) -> Result<PublicKey, EhashError> {
    c_blind
        .combine(&neg_mul(pub_a, r)?)
        .map_err(|_| EhashError::Infinity)
}

/// The mint's check of a proof: `a·hash_to_curve(secret) == C`.
pub fn verify_proof(a: &SecretKey, secret: &[u8], c: &PublicKey) -> bool {
    hash_to_curve(secret).is_ok_and(|y| verify_y(a, &y, c))
}

/// [`verify_proof`] on a secret's `Y` already mapped to the curve: `C == a·Y`.
pub fn verify_y(a: &SecretKey, y: &PublicKey, c: &PublicKey) -> bool {
    y.mul_tweak(SECP256K1, &Scalar::from(*a))
        .is_ok_and(|ay| ay == *c)
}

// ---------------------------------------------------------------- NUT-12 DLEQ

/// A NUT-12 DLEQ proof on a blind signature: `e` and `s`, 32 bytes each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DleqProof {
    #[serde(with = "hex_array")]
    pub e: [u8; 32],
    #[serde(with = "hex_array")]
    pub s: [u8; 32],
}

/// NUT-12's `hash(R1, R2, A, C_)`: SHA-256 of the concatenated lowercase hex of
/// each point's uncompressed (65-byte) encoding.
pub fn hash_e(points: &[PublicKey]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in points {
        h.update(hex::encode(p.serialize_uncompressed()).as_bytes());
    }
    h.finalize().into()
}

/// The deterministic DLEQ proof that `log_G(A) == log_B_(C_)`: nonce
/// `r = HMAC-SHA256(a, "Cashu_DLEQ_R_v1" || A || B_ || C_ || ctr)` over the uncompressed
/// points, the first `ctr` in `0..=255` giving a scalar in `1..n`; `e = hash_e(rG, rB_, A, C_)`,
/// `s = r + e·a mod n`.
pub fn dleq_prove(
    a: &SecretKey,
    pub_a: &PublicKey,
    b_blind: &PublicKey,
    c_blind: &PublicKey,
) -> Result<DleqProof, EhashError> {
    let mut data = Vec::with_capacity(DLEQ_NONCE_PREFIX.len() + 3 * 65 + 1);
    data.extend_from_slice(DLEQ_NONCE_PREFIX);
    data.extend_from_slice(&pub_a.serialize_uncompressed());
    data.extend_from_slice(&b_blind.serialize_uncompressed());
    data.extend_from_slice(&c_blind.serialize_uncompressed());
    let key = a.secret_bytes();
    for ctr in 0..=u8::MAX {
        data.push(ctr);
        let candidate = hmac_sha256(&key, &data);
        data.pop();
        let Ok(r) = SecretKey::from_slice(&candidate) else {
            continue;
        };
        let r1 = PublicKey::from_secret_key(SECP256K1, &r);
        let r2 = b_blind
            .mul_tweak(SECP256K1, &Scalar::from(r))
            .map_err(|_| EhashError::Infinity)?;
        let e = hash_e(&[r1, r2, *pub_a, *c_blind]);
        // An e of 0 or past n, or an s of 0, has probability about 2^-127: the next
        // counter gives another nonce, as an r out of range does.
        let Ok(e_scalar) = Scalar::from_be_bytes(e) else {
            continue;
        };
        let Ok(s) = a
            .mul_tweak(&e_scalar)
            .and_then(|ea| ea.add_tweak(&Scalar::from(r)))
        else {
            continue;
        };
        return Ok(DleqProof {
            e,
            s: s.secret_bytes(),
        });
    }
    Err(EhashError::NoNonce)
}

/// Alice's check of a blind signature: `R1 = s·G − e·A`, `R2 = s·B_ − e·C_`, and
/// `e == hash_e(R1, R2, A, C_)`. `e` and `s` must be scalars in `1..n`.
pub fn dleq_verify(
    pub_a: &PublicKey,
    b_blind: &PublicKey,
    c_blind: &PublicKey,
    p: &DleqProof,
) -> bool {
    let (Ok(e), Ok(s)) = (parse_scalar(&p.e), parse_scalar(&p.s)) else {
        return false;
    };
    let r1 = neg_mul(pub_a, &e).and_then(|nea| {
        PublicKey::from_secret_key(SECP256K1, &s)
            .combine(&nea)
            .map_err(|_| EhashError::Infinity)
    });
    let r2 = neg_mul(c_blind, &e).and_then(|nec| {
        b_blind
            .mul_tweak(SECP256K1, &Scalar::from(s))
            .and_then(|sb| sb.combine(&nec))
            .map_err(|_| EhashError::Infinity)
    });
    match (r1, r2) {
        (Ok(r1), Ok(r2)) => hash_e(&[r1, r2, *pub_a, *c_blind]) == p.e,
        _ => false,
    }
}

/// Carol's check of a proof passed on with its DLEQ: `B_ = Y + r·G`, `C_ = C + r·A`, then
/// [`dleq_verify`].
pub fn dleq_verify_proof(pub_a: &PublicKey, secret: &[u8], c: &PublicKey, d: &ProofDleq) -> bool {
    let Ok(r) = parse_scalar(&d.r) else {
        return false;
    };
    let Ok(b_blind) = blind_message(secret, &r) else {
        return false;
    };
    let Ok(c_blind) = pub_a
        .mul_tweak(SECP256K1, &Scalar::from(r))
        .and_then(|ra| c.combine(&ra))
    else {
        return false;
    };
    dleq_verify(pub_a, &b_blind, &c_blind, &DleqProof { e: d.e, s: d.s })
}

// ---------------------------------------------------------------- keysets (NUT-01, NUT-02)

/// One amount's key pair.
#[derive(Clone, Copy)]
pub struct MintKey {
    pub amount: u64,
    pub secret: SecretKey,
    pub public: PublicKey,
}

/// A UTC day's keyset: 32 keys, amounts `2^0 ..= 2^31` sats, and its version-2 id.
#[derive(Clone)]
pub struct Keyset {
    pub id: String,
    pub day: u32,
    pub keys: Vec<MintKey>,
}

impl fmt::Debug for Keyset {
    /// Never prints a private key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyset")
            .field("id", &self.id)
            .field("day", &self.day)
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl Keyset {
    pub fn key(&self, amount: u64) -> Option<&MintKey> {
        self.keys.iter().find(|k| k.amount == amount)
    }

    /// `(amount, public key)`, by amount.
    pub fn public_keys(&self) -> Vec<(u64, PublicKey)> {
        self.keys.iter().map(|k| (k.amount, k.public)).collect()
    }
}

/// Key `i` (amount `2^i`) of day `utc_day`'s keyset:
/// `tagged_hash("hashbridge/ehash-key", seed || chain || 0x00 || u32le(day) || u8(i) || u8(ctr))`
/// for the first `ctr` in `0..=255` that is a scalar in `1..n`. The `0x00` ends the chain
/// name, so `chain` must not hold a NUL. The seed is its own 32-byte secret, not the
/// hub's nsec, so a key rotation (kind 1382) changes no keyset.
pub fn derive_key(seed: &[u8; 32], chain: &str, utc_day: u32, i: u8) -> SecretKey {
    let mut msg = Vec::with_capacity(32 + chain.len() + 7);
    msg.extend_from_slice(seed);
    msg.extend_from_slice(chain.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&utc_day.to_le_bytes());
    msg.push(i);
    for ctr in 0..=u8::MAX {
        msg.push(ctr);
        let k = SecretKey::from_slice(&tagged_hash(tags::KEY, &msg));
        msg.pop();
        if let Ok(k) = k {
            return k;
        }
    }
    // Each try fails with probability below 2^-127.
    unreachable!("256 tagged hashes in a row out of the scalar range")
}

/// Day `utc_day`'s keyset for `chain`, from the hub's eHash seed.
pub fn derive_keyset(seed: &[u8; 32], chain: &str, utc_day: u32) -> Keyset {
    let keys: Vec<MintKey> = (0..KEYSET_SIZE)
        .map(|i| {
            let secret = derive_key(seed, chain, utc_day, i);
            MintKey {
                amount: 1u64 << i,
                secret,
                public: PublicKey::from_secret_key(SECP256K1, &secret),
            }
        })
        .collect();
    let pubs: Vec<(u64, PublicKey)> = keys.iter().map(|k| (k.amount, k.public)).collect();
    Keyset {
        id: keyset_id_v2(&pubs, UNIT, None, None),
        day: utc_day,
        keys,
    }
}

fn sorted_keys(keys: &[(u64, PublicKey)]) -> Vec<(u64, PublicKey)> {
    let mut k = keys.to_vec();
    k.sort_by_key(|(a, _)| *a);
    k
}

/// NUT-02 version-1 id (deprecated; parsed, never issued): `"00"` and the first 14 hex
/// characters of SHA-256 over the compressed keys by amount.
pub fn keyset_id_v1(keys: &[(u64, PublicKey)]) -> String {
    let mut h = Sha256::new();
    for (_, p) in sorted_keys(keys) {
        h.update(p.serialize());
    }
    format!("00{}", &hex::encode(h.finalize())[..14])
}

/// NUT-02 version-2 id: `"01" || hex(SHA256("amount:pubkey_hex,…|unit:<unit>"))`, with
/// `|input_fee_ppk:<n>` when the fee is set and non-zero and `|final_expiry:<t>` when an
/// expiry is set and non-zero.
pub fn keyset_id_v2(
    keys: &[(u64, PublicKey)],
    unit: &str,
    input_fee_ppk: Option<u64>,
    final_expiry: Option<u64>,
) -> String {
    let mut pre = sorted_keys(keys)
        .iter()
        .map(|(a, p)| format!("{a}:{}", hex::encode(p.serialize())))
        .collect::<Vec<_>>()
        .join(",");
    pre.push_str("|unit:");
    pre.push_str(unit);
    if let Some(f) = input_fee_ppk.filter(|f| *f != 0) {
        pre.push_str(&format!("|input_fee_ppk:{f}"));
    }
    if let Some(t) = final_expiry.filter(|t| *t != 0) {
        pre.push_str(&format!("|final_expiry:{t}"));
    }
    format!("01{}", hex::encode(sha256(pre.as_bytes())))
}

/// A keyset id as a wallet may send it: lowercase hex, a version-2 id (66
/// characters, version `01`), or 16 characters: a version-1 id (`00`) or a version-2
/// id's short form (`01`, NUT-00's `s_id`).
pub fn check_keyset_id(id: &str) -> Result<(), EhashError> {
    let lower_hex = id
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if !lower_hex {
        return Err(EhashError::KeysetId("must be lowercase hex".into()));
    }
    match (id.len(), &id[..id.len().min(2)]) {
        (16, "00" | "01") | (66, "01") => Ok(()),
        _ => Err(EhashError::KeysetId(
            "must be 16 hex characters (version 00 or 01) or 66 (version 01)".into(),
        )),
    }
}

/// Cashu amounts are powers of two.
pub fn check_amount(amount: u64) -> Result<(), EhashError> {
    if amount.is_power_of_two() {
        Ok(())
    } else {
        Err(EhashError::Proof(format!(
            "amount {amount} is not a power of two"
        )))
    }
}

/// True for a NUT-10 well-known secret (a JSON array, after optional ASCII
/// whitespace): a spending condition this mint would not enforce.
pub fn is_structured_secret(secret: &str) -> bool {
    secret
        .trim_start_matches(|c: char| c.is_ascii_whitespace())
        .starts_with('[')
}

/// A proof's secret: 1 to 512 bytes, and not a spending condition.
pub fn check_secret(secret: &str) -> Result<(), EhashError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(EhashError::Proof(format!(
            "secret must be 1 to {MAX_SECRET_LEN} bytes"
        )));
    }
    if is_structured_secret(secret) {
        return Err(EhashError::Proof(
            "spending conditions (NUT-10, 11, 14) are not supported".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- NUT JSON types

/// A compressed point, as 66 hex characters in JSON: written lowercase, read in
/// either case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point(pub PublicKey);

impl Serialize for Point {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0.serialize()))
    }
}

impl<'de> Deserialize<'de> for Point {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_point_hex(&s).map(Point).map_err(D::Error::custom)
    }
}

/// NUT-00 `BlindedMessage` (an output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedMessage {
    pub amount: u64,
    pub id: KeysetIdStr,
    #[serde(rename = "B_")]
    pub b: Point,
}

/// NUT-00 `BlindSignature` (a promise), with its NUT-12 DLEQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSignature {
    pub amount: u64,
    pub id: KeysetIdStr,
    #[serde(rename = "C_")]
    pub c: Point,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dleq: Option<DleqProof>,
}

/// NUT-12's DLEQ on a `Proof`: `e`, `s` and the blinding factor `r`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofDleq {
    #[serde(with = "hex_array")]
    pub e: [u8; 32],
    #[serde(with = "hex_array")]
    pub s: [u8; 32],
    #[serde(with = "hex_array")]
    pub r: [u8; 32],
}

/// NUT-00 `Proof` (an input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub amount: u64,
    pub id: KeysetIdStr,
    pub secret: String,
    #[serde(rename = "C")]
    pub c: Point,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dleq: Option<ProofDleq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
}

impl Proof {
    /// Its amount, secret and witness within bounds (the id and `C` were checked
    /// when it was decoded).
    pub fn check(&self) -> Result<(), EhashError> {
        check_amount(self.amount)?;
        check_secret(&self.secret)?;
        if self
            .witness
            .as_ref()
            .is_some_and(|w| w.len() > MAX_WITNESS_LEN)
        {
            return Err(EhashError::Proof(format!(
                "witness longer than {MAX_WITNESS_LEN} bytes"
            )));
        }
        Ok(())
    }

    /// Its `Y`, the key it is burned under.
    pub fn y(&self) -> Result<[u8; 33], EhashError> {
        secret_y(&self.secret)
    }
}

/// A keyset id checked by [`check_keyset_id`]: at most 66 bytes, held inline.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeysetIdStr {
    len: u8,
    buf: [u8; 66],
}

impl KeysetIdStr {
    pub fn parse(s: &str) -> Result<Self, EhashError> {
        check_keyset_id(s)?;
        let mut buf = [0u8; 66];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Ok(KeysetIdStr {
            len: s.len() as u8,
            buf,
        })
    }

    fn from_bytes(b: &[u8]) -> Result<Self, EhashError> {
        if b.len() != 8 && b.len() != 33 {
            return Err(EhashError::KeysetId("must be 8 or 33 bytes".into()));
        }
        Self::parse(&hex::encode(b))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).expect("checked ASCII hex")
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        hex::decode(self.as_str()).expect("checked hex")
    }
}

impl fmt::Debug for KeysetIdStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

impl fmt::Display for KeysetIdStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for KeysetIdStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for KeysetIdStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        KeysetIdStr::parse(&s).map_err(D::Error::custom)
    }
}

// ---------------------------------------------------------------- tokens (NUT-00)

/// A token from one mint, as V3 and V4 both carry it. A V3 token without a unit
/// is in `sat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub mint: String,
    pub unit: String,
    pub memo: Option<String>,
    pub proofs: Vec<Proof>,
}

impl Token {
    /// Everything a decoder bounds: 1 to 256 proofs, each checked, their sum
    /// within a u64, and the mint, unit and memo lengths.
    pub fn check(&self) -> Result<(), EhashError> {
        let bad = |m: String| Err(EhashError::Token(m));
        if self.proofs.is_empty() || self.proofs.len() > MAX_PROOFS {
            return bad(format!("must hold 1 to {MAX_PROOFS} proofs"));
        }
        if self.mint.is_empty() || self.mint.len() > MAX_MINT_URL_LEN {
            return bad(format!("mint URL must be 1 to {MAX_MINT_URL_LEN} bytes"));
        }
        if self.unit.is_empty() || self.unit.len() > MAX_UNIT_LEN {
            return bad(format!("unit must be 1 to {MAX_UNIT_LEN} bytes"));
        }
        if self.memo.as_ref().is_some_and(|m| m.len() > MAX_MEMO_LEN) {
            return bad(format!("memo longer than {MAX_MEMO_LEN} bytes"));
        }
        self.proofs.iter().try_for_each(Proof::check)?;
        if self.amount().is_none() {
            return bad("proof amounts sum past 2^64 - 1".into());
        }
        Ok(())
    }

    /// The proofs' sum; always `Some` for a token [`Token::check`] passes.
    pub fn amount(&self) -> Option<u64> {
        self.proofs
            .iter()
            .try_fold(0u64, |s, p| s.checked_add(p.amount))
    }

    /// The token as [`encode_token_v4`] writes it and a reader gets it back: the
    /// proofs grouped by keyset id, groups in the order their ids first appear,
    /// each group in its own order.
    pub fn grouped(&self) -> Token {
        let mut ids: Vec<KeysetIdStr> = Vec::new();
        for p in &self.proofs {
            if !ids.contains(&p.id) {
                ids.push(p.id);
            }
        }
        let proofs = ids
            .iter()
            .flat_map(|id| self.proofs.iter().filter(move |p| p.id == *id).cloned())
            .collect();
        Token {
            proofs,
            ..self.clone()
        }
    }
}

const B64_ENGINE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// `base64_urlsafe` with or without its padding; the standard alphabet's `+` and `/`
/// are taken too.
fn b64_decode(s: &str) -> Result<Vec<u8>, EhashError> {
    let s = s
        .strip_suffix("==")
        .or_else(|| s.strip_suffix('='))
        .unwrap_or(s);
    let s = s.replace('+', "-").replace('/', "_");
    B64_ENGINE
        .decode(s)
        .map_err(|e| EhashError::Token(format!("base64: {e}")))
}

/// Parses a `cashuA` (V3) or `cashuB` (V4) token, bounded before it is decoded
/// and checked by [`Token::check`]. A V3 token naming more than one mint is refused.
pub fn parse_token(s: &str) -> Result<Token, EhashError> {
    if s.len() > MAX_TOKEN_LEN {
        return Err(EhashError::Token(format!(
            "longer than {MAX_TOKEN_LEN} bytes"
        )));
    }
    let t = if let Some(body) = s.strip_prefix("cashuA") {
        decode_v3(&b64_decode(body)?)?
    } else if let Some(body) = s.strip_prefix("cashuB") {
        decode_v4(&b64_decode(body)?)?
    } else {
        return Err(EhashError::Token("must start with cashuA or cashuB".into()));
    };
    t.check()?;
    Ok(t)
}

#[derive(Deserialize)]
struct V3Entry {
    mint: String,
    proofs: Vec<Proof>,
}

#[derive(Deserialize)]
struct V3Token {
    token: Vec<V3Entry>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    memo: Option<String>,
}

/// True when valid JSON nests arrays and objects more than `max` deep. serde_json
/// skips an unknown field's value without a depth limit; this bound is what
/// every implementation applies the same way.
fn json_too_deep(b: &[u8], max: usize) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &c in b {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

fn decode_v3(b: &[u8]) -> Result<Token, EhashError> {
    if json_too_deep(b, MAX_JSON_DEPTH) {
        return Err(EhashError::Token(format!(
            "V3 JSON nests deeper than {MAX_JSON_DEPTH}"
        )));
    }
    let t: V3Token =
        serde_json::from_slice(b).map_err(|e| EhashError::Token(format!("V3 JSON: {e}")))?;
    let Some(first) = t.token.first() else {
        return Err(EhashError::Token("V3 token has no entries".into()));
    };
    if t.token.iter().any(|e| e.mint != first.mint) {
        return Err(EhashError::Token(
            "V3 tokens from more than one mint are not supported".into(),
        ));
    }
    let mint = first.mint.clone();
    let mut proofs = Vec::new();
    for e in t.token {
        if proofs.len() + e.proofs.len() > MAX_PROOFS {
            return Err(EhashError::Token(format!("more than {MAX_PROOFS} proofs")));
        }
        proofs.extend(e.proofs);
    }
    Ok(Token {
        mint,
        unit: t.unit.unwrap_or_else(|| UNIT.to_string()),
        memo: t.memo,
        proofs,
    })
}

fn terr<T>(m: &str) -> Result<T, EhashError> {
    Err(EhashError::Token(format!("V4: {m}")))
}

/// The text-keyed entries of a CBOR map, each known key at most once. Other keys
/// are ignored, as NUT-00 requires.
fn fields<'a, const K: usize>(
    v: &'a Value,
    known: [&str; K],
) -> Result<[Option<&'a Value>; K], EhashError> {
    let Value::Map(entries) = v else {
        return terr("expected a map");
    };
    let mut out = [None; K];
    for (k, val) in entries {
        let Value::Text(k) = k else { continue };
        if let Some(i) = known.iter().position(|n| *n == k.as_str()) {
            if out[i].replace(val).is_some() {
                return terr(&format!("duplicate key {k}"));
            }
        }
    }
    Ok(out)
}

fn text(v: Option<&Value>, what: &str) -> Result<String, EhashError> {
    match v {
        Some(Value::Text(s)) => Ok(s.clone()),
        _ => terr(&format!("{what} must be text")),
    }
}

fn opt_text(v: Option<&Value>, what: &str) -> Result<Option<String>, EhashError> {
    v.map(|v| text(Some(v), what)).transpose()
}

fn bytes<'a>(v: Option<&'a Value>, what: &str) -> Result<&'a [u8], EhashError> {
    match v {
        Some(Value::Bytes(b)) => Ok(b),
        _ => terr(&format!("{what} must be bytes")),
    }
}

fn bytes32(v: Option<&Value>, what: &str) -> Result<[u8; 32], EhashError> {
    bytes(v, what)?
        .try_into()
        .or_else(|_| terr(&format!("{what} must be 32 bytes")))
}

fn array<'a>(v: Option<&'a Value>, what: &str) -> Result<&'a [Value], EhashError> {
    match v {
        Some(Value::Array(a)) => Ok(a),
        _ => terr(&format!("{what} must be an array")),
    }
}

fn decode_v4(b: &[u8]) -> Result<Token, EhashError> {
    let mut r = b;
    let v: Value = ciborium::de::from_reader_with_recursion_limit(&mut r, MAX_CBOR_DEPTH)
        .map_err(|e| EhashError::Token(format!("V4 CBOR: {e}")))?;
    if !r.is_empty() {
        return terr("bytes after the token");
    }
    let [t, d, m, u] = fields(&v, ["t", "d", "m", "u"])?;
    let mut proofs = Vec::new();
    for group in array(t, "t")? {
        let [i, p] = fields(group, ["i", "p"])?;
        let id = KeysetIdStr::from_bytes(bytes(i, "i")?)?;
        for proof in array(p, "p")? {
            if proofs.len() == MAX_PROOFS {
                return terr(&format!("more than {MAX_PROOFS} proofs"));
            }
            let [a, s, c, d, w] = fields(proof, ["a", "s", "c", "d", "w"])?;
            let amount = match a {
                Some(Value::Integer(a)) => u64::try_from(*a).or_else(|_| terr("a out of range"))?,
                _ => return terr("a must be an integer"),
            };
            let dleq = match d {
                None => None,
                Some(d) => {
                    let [e, s, r] = fields(d, ["e", "s", "r"])?;
                    Some(ProofDleq {
                        e: bytes32(e, "d.e")?,
                        s: bytes32(s, "d.s")?,
                        r: bytes32(r, "d.r")?,
                    })
                }
            };
            proofs.push(Proof {
                amount,
                id,
                secret: text(s, "s")?,
                c: Point(parse_point(bytes(c, "c")?)?),
                dleq,
                witness: opt_text(w, "w")?,
            });
        }
    }
    Ok(Token {
        mint: text(m, "m")?,
        unit: text(u, "u")?,
        memo: opt_text(d, "d")?,
        proofs,
    })
}

fn tv(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// Encodes a `cashuB` (V4) token: proofs grouped by keyset id in the order they
/// first appear, keys in the order `t, d, m, u` / `i, p` / `a, s, c, d, w`, CBOR
/// with definite lengths and shortest heads, and padded `base64_urlsafe`. Map key
/// order is not significant to a reader (NUT-00); this one is what pins the bytes.
/// A token longer than [`MAX_TOKEN_LEN`] is refused, as [`parse_token`] would
/// refuse it.
pub fn encode_token_v4(t: &Token) -> Result<String, EhashError> {
    t.check()?;
    let mut groups: Vec<(KeysetIdStr, Vec<Value>)> = Vec::new();
    for p in &t.proofs {
        let mut fields = vec![
            (tv("a"), Value::Integer(p.amount.into())),
            (tv("s"), tv(&p.secret)),
            (tv("c"), Value::Bytes(p.c.0.serialize().to_vec())),
        ];
        if let Some(d) = &p.dleq {
            fields.push((
                tv("d"),
                Value::Map(vec![
                    (tv("e"), Value::Bytes(d.e.to_vec())),
                    (tv("s"), Value::Bytes(d.s.to_vec())),
                    (tv("r"), Value::Bytes(d.r.to_vec())),
                ]),
            ));
        }
        if let Some(w) = &p.witness {
            fields.push((tv("w"), tv(w)));
        }
        match groups.iter_mut().find(|(id, _)| *id == p.id) {
            Some((_, ps)) => ps.push(Value::Map(fields)),
            None => groups.push((p.id, vec![Value::Map(fields)])),
        }
    }
    let t_value = groups
        .into_iter()
        .map(|(id, ps)| {
            Value::Map(vec![
                (tv("i"), Value::Bytes(id.to_bytes())),
                (tv("p"), Value::Array(ps)),
            ])
        })
        .collect();
    let mut top = vec![(tv("t"), Value::Array(t_value))];
    if let Some(memo) = &t.memo {
        top.push((tv("d"), tv(memo)));
    }
    top.push((tv("m"), tv(&t.mint)));
    top.push((tv("u"), tv(&t.unit)));
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(top), &mut out)
        .map_err(|e| EhashError::Token(format!("V4 CBOR: {e}")))?;
    let s = format!("cashuB{}", general_purpose::URL_SAFE.encode(out));
    if s.len() > MAX_TOKEN_LEN {
        return Err(EhashError::Token(format!(
            "encoded token longer than {MAX_TOKEN_LEN} bytes"
        )));
    }
    Ok(s)
}

// ---------------------------------------------------------------- audit identifiers

/// An issuance's id, by content so a retried request finds the first:
/// `tagged_hash("hashbridge/ehash-issuance", npub || CompactSize(len id) || id ||`
/// `CompactSize(n) || (u64le(amount) || B_)…)` with the outputs sorted by `B_`, then amount.
/// `id` is the keyset id's ASCII hex.
pub fn issuance_id(npub: &Key32, keyset_id: &str, outputs: &[(u64, [u8; 33])]) -> Key32 {
    let mut outs = outputs.to_vec();
    outs.sort_by(|x, y| (x.1, x.0).cmp(&(y.1, y.0)));
    let mut body = Vec::with_capacity(32 + 1 + keyset_id.len() + 3 + outs.len() * 41);
    body.extend_from_slice(&npub.0);
    write_compact_size(keyset_id.len() as u64, &mut body);
    body.extend_from_slice(keyset_id.as_bytes());
    write_compact_size(outs.len() as u64, &mut body);
    for (amount, b) in &outs {
        body.extend_from_slice(&amount.to_le_bytes());
        body.extend_from_slice(b);
    }
    Key32(tagged_hash(tags::ISSUANCE, &body))
}

/// A redemption's id: `tagged_hash("hashbridge/ehash-redeem-id", CompactSize(n) || Y… ||`
/// `CompactSize(len script) || script)`, the `Y`s (compressed) sorted here. The same inputs
/// and script again give the same id; any other reuse of a `Y` is a double spend.
pub fn redeem_id(ys: &[[u8; 33]], script: &[u8]) -> Key32 {
    let mut ys = ys.to_vec();
    ys.sort();
    let mut body = Vec::with_capacity(3 + ys.len() * 33 + 3 + script.len());
    write_compact_size(ys.len() as u64, &mut body);
    for y in &ys {
        body.extend_from_slice(y);
    }
    write_compact_size(script.len() as u64, &mut body);
    body.extend_from_slice(script);
    Key32(tagged_hash(tags::REDEEM_ID, &body))
}

/// A swap's origin, by content so the same swap sent again finds the first:
/// `tagged_hash("hashbridge/ehash-swap", CompactSize(n) || Y… || CompactSize(m) ||`
/// `(u64le(amount) || B_)…)`, the `Y`s sorted and the outputs sorted by `B_`, then amount.
pub fn swap_origin(ys: &[[u8; 33]], outputs: &[(u64, [u8; 33])]) -> Key32 {
    let mut ys = ys.to_vec();
    ys.sort();
    let mut outs = outputs.to_vec();
    outs.sort_by(|x, y| (x.1, x.0).cmp(&(y.1, y.0)));
    let mut body = Vec::with_capacity(6 + ys.len() * 33 + outs.len() * 41);
    write_compact_size(ys.len() as u64, &mut body);
    for y in &ys {
        body.extend_from_slice(y);
    }
    write_compact_size(outs.len() as u64, &mut body);
    for (amount, b) in &outs {
        body.extend_from_slice(&amount.to_le_bytes());
        body.extend_from_slice(b);
    }
    Key32(tagged_hash(tags::SWAP, &body))
}

/// The ledger account a redemption credits: `tagged_hash("hashbridge/ehash-redeem", redeem_id)`.
pub fn redemption_account(redeem_id: &Key32) -> Key32 {
    Key32(tagged_hash(tags::REDEMPTION_ACCOUNT, &redeem_id.0))
}

/// The hub's eHash pseudo-account, `tagged_hash("hashbridge/ehash-account", "v1")`: a mint
/// moves a miner's balance here and a redemption moves it out, so its balance is what
/// the outstanding tokens are worth. No distribution ever pays it.
pub fn ehash_account() -> Key32 {
    Key32(tagged_hash(tags::EHASH_ACCOUNT, b"v1"))
}

/// A keyset's published keys as `/ehash/liabilities` commits them: SHA-256 of
/// `"amount:pubkey_hex,…"` by amount (the keyset id's preimage without its unit), so an
/// auditor sees a keyset's keys never change.
pub fn keys_hash(keys: &[(u64, PublicKey)]) -> [u8; 32] {
    let pre = sorted_keys(keys)
        .iter()
        .map(|(a, p)| format!("{a}:{}", hex::encode(p.serialize())))
        .collect::<Vec<_>>()
        .join(",");
    sha256(pre.as_bytes())
}

/// The UTC day of a time in milliseconds: the day whose keyset is active then.
pub fn utc_day(ms: u64) -> u32 {
    u32::try_from(ms / 86_400_000).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------- published vectors

/// The published test vectors (`cashubtc/nuts` `tests/00-tests.md`, `02-tests.md`,
/// `12-tests.md`, read 2026-12-03), shared by the unit tests and `gen-fixtures`.
pub mod vectors {
    /// NUT-00 `hash_to_curve`: (message hex, point).
    pub const HASH_TO_CURVE: [(&str, &str); 3] = [
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "024cce997d3b518f739663b757deaec95bcd9473c30a14ac2fd04023a739d1a725",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "022e7158e11c9506f1aa4248bf531298daa7febd6194f003edcd9b93ade6253acf",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000002",
            "026cdbe15362df59cd1dd3c9c11de8aedac2106eca69236ecd9fbe117af897be4f",
        ),
    ];

    /// NUT-00 blinding: (x hex, r, B_).
    pub const BLIND: [(&str, &str, &str); 2] = [
        (
            "d341ee4871f1f889041e63cf0d3823c713eea6aff01e80f1719f08f9e5be98f6",
            "99fce58439fc37412ab3468b73db0569322588f62fb3a49182d67e23d877824a",
            "033b1a9737a40cc3fd9b6af4b723632b76a67a36782596304612a6c2bfb5197e6d",
        ),
        (
            "f1aaf16c2239746f369572c0784d9dd3d032d952c2d992175873fb58fae31a60",
            "f78476ea7cc9ade20f9e05e58a804cf19533f03ea805ece5fee88c8e2874ba50",
            "029bdf2d716ee366eddf599ba252786c1033f47e230248a4612a5670ab931f1763",
        ),
    ];

    /// NUT-00 signing: (k, B_, C_).
    pub const SIGN: [(&str, &str, &str); 2] = [
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
            "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
            "0398bc70ce8184d27ba89834d19f5199c84443c31131e48d3c1214db24247d005d",
        ),
    ];

    /// NUT-12 `hash_e`: R1, R2, K, C_ and the hash.
    pub const HASH_E: ([&str; 4], &str) = (
        [
            "020000000000000000000000000000000000000000000000000000000000000001",
            "020000000000000000000000000000000000000000000000000000000000000001",
            "020000000000000000000000000000000000000000000000000000000000000001",
            "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
        ],
        "a4dc034b74338c28c6bc3ea49731f2a24440fc7c4affc08b31a93fc9fbe6401e",
    );

    /// NUT-12 deterministic nonce: a, A, B_, C_, e, s.
    pub const DLEQ_DETERMINISTIC: [&str; 6] = [
        "0000000000000000000000000000000000000000000000000000000000000002",
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
        "0244eccfc7a348274458bb38044c7f3c389b3c2086c7ec18b5812d2877ab937787",
        "2a16ffee280aff3c429045607f9b8e0bf8b35910c44c1b20b9dfaf01b263d7b3",
        "9df27731238334718d120d4f74611a7c668233f988e687ac3fb188f0a34a2dab",
    ];

    /// NUT-12 DLEQ on a `BlindSignature`: A, B_, C_, e, s.
    pub const DLEQ_BLIND_SIGNATURE: [&str; 5] = [
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
        "02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2",
        "9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73d9",
        "9818e061ee51d5c8edc3342369a554998ff7b4381c8652d724cdf46429be73da",
    ];

    /// NUT-12 DLEQ on a `Proof`: A, secret, C, e, s, r.
    pub const DLEQ_PROOF: [&str; 6] = [
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "daf4dd00a2b68a0858a80450f52c8a7d2ccf87d375e43e216e0c571f089f63e9",
        "024369d2d22a80ecf78f3937da9d5f30c1b9f74f0c32684d583cca0fa6a61cdcfc",
        "b31e58ac6527f34975ffab13e70a48b6d2b0d35abc4b03f0151f09ee1a9763d4",
        "8fbae004c59e754d71df67e392b6ae4e29293113ddc2ec86592a0431d16306d8",
        "a6d13fcd7a18442e6076f5e1e7c887ad5de40a019824bdfa9fe740d302e8d861",
    ];

    /// NUT-02 version 1, first vector: keys and id.
    pub const KEYSET_V1: ([(u64, &str); 4], &str) = (
        [
            (
                1,
                "03a40f20667ed53513075dc51e715ff2046cad64eb68960632269ba7f0210e38bc",
            ),
            (
                2,
                "03fd4ce5a16b65576145949e6f99f445f8249fee17c606b688b504a849cdc452de",
            ),
            (
                4,
                "02648eccfa4c026960966276fa5a4cae46ce0fd432211a4f449bf84f13aa5f8303",
            ),
            (
                8,
                "02fdfd6796bfeac490cbee12f778f867f0a2c68f6508d17c649759ea0dc3547528",
            ),
        ],
        "00456a94ab4e1c46",
    );

    /// NUT-02 version 2, vector 1: keys, input_fee_ppk 100, final_expiry 2059210353.
    pub const KEYSET_V2_FEE_EXPIRY: ([(u64, &str); 4], &str) = (
        KEYSET_V1.0,
        "015ba18a8adcd02e715a58358eb618da4a4b3791151a4bee5e968bb88406ccf76a",
    );

    /// NUT-02 version 2, vectors 2 and 3: 64 keys, with final expiry 2059210353
    /// and without.
    pub const KEYSET_V2_64: [(u64, &str); 64] = [
        (
            1,
            "03ba786a2c0745f8c30e490288acd7a72dd53d65afd292ddefa326a4a3fa14c566",
        ),
        (
            2,
            "03361cd8bd1329fea797a6add1cf1990ffcf2270ceb9fc81eeee0e8e9c1bd0cdf5",
        ),
        (
            4,
            "036e378bcf78738ddf68859293c69778035740e41138ab183c94f8fee7572214c7",
        ),
        (
            8,
            "03909d73beaf28edfb283dbeb8da321afd40651e8902fcf5454ecc7d69788626c0",
        ),
        (
            16,
            "028a36f0e6638ea7466665fe174d958212723019ec08f9ce6898d897f88e68aa5d",
        ),
        (
            32,
            "03a97a40e146adee2687ac60c2ba2586a90f970de92a9d0e6cae5a4b9965f54612",
        ),
        (
            64,
            "03ce86f0c197aab181ddba0cfc5c5576e11dfd5164d9f3d4a3fc3ffbbf2e069664",
        ),
        (
            128,
            "0284f2c06d938a6f78794814c687560a0aabab19fe5e6f30ede38e113b132a3cb9",
        ),
        (
            256,
            "03b99f475b68e5b4c0ba809cdecaae64eade2d9787aa123206f91cd61f76c01459",
        ),
        (
            512,
            "03d4db82ea19a44d35274de51f78af0a710925fe7d9e03620b84e3e9976e3ac2eb",
        ),
        (
            1024,
            "031fbd4ba801870871d46cf62228a1b748905ebc07d3b210daf48de229e683f2dc",
        ),
        (
            2048,
            "0276cedb9a3b160db6a158ad4e468d2437f021293204b3cd4bf6247970d8aff54b",
        ),
        (
            4096,
            "02fc6b89b403ee9eb8a7ed457cd3973638080d6e04ca8af7307c965c166b555ea2",
        ),
        (
            8192,
            "0320265583e916d3a305f0d2687fcf2cd4e3cd03a16ea8261fda309c3ec5721e21",
        ),
        (
            16384,
            "036e41de58fdff3cb1d8d713f48c63bc61fa3b3e1631495a444d178363c0d2ed50",
        ),
        (
            32768,
            "0365438f613f19696264300b069d1dad93f0c60a37536b72a8ab7c7366a5ee6c04",
        ),
        (
            65536,
            "02408426cfb6fc86341bac79624ba8708a4376b2d92debdf4134813f866eb57a8d",
        ),
        (
            131072,
            "031063e9f11c94dc778c473e968966eac0e70b7145213fbaff5f7a007e71c65f41",
        ),
        (
            262144,
            "02f2a3e808f9cd168ec71b7f328258d0c1dda250659c1aced14c7f5cf05aab4328",
        ),
        (
            524288,
            "038ac10de9f1ff9395903bb73077e94dbf91e9ef98fd77d9a2debc5f74c575bc86",
        ),
        (
            1048576,
            "0203eaee4db749b0fc7c49870d082024b2c31d889f9bc3b32473d4f1dfa3625788",
        ),
        (
            2097152,
            "033cdb9d36e1e82ae652b7b6a08e0204569ec7ff9ebf85d80a02786dc7fe00b04c",
        ),
        (
            4194304,
            "02c8b73f4e3a470ae05e5f2fe39984d41e9f6ae7be9f3b09c9ac31292e403ac512",
        ),
        (
            8388608,
            "025bbe0cfce8a1f4fbd7f3a0d4a09cb6badd73ef61829dc827aa8a98c270bc25b0",
        ),
        (
            16777216,
            "037eec3d1651a30a90182d9287a5c51386fe35d4a96839cf7969c6e2a03db1fc21",
        ),
        (
            33554432,
            "03280576b81a04e6abd7197f305506476f5751356b7643988495ca5c3e14e5c262",
        ),
        (
            67108864,
            "03268bfb05be1dbb33ab6e7e00e438373ca2c9b9abc018fdb452d0e1a0935e10d3",
        ),
        (
            134217728,
            "02573b68784ceba9617bbcc7c9487836d296aa7c628c3199173a841e7a19798020",
        ),
        (
            268435456,
            "0234076b6e70f7fbf755d2227ecc8d8169d662518ee3a1401f729e2a12ccb2b276",
        ),
        (
            536870912,
            "03015bd88961e2a466a2163bd4248d1d2b42c7c58a157e594785e7eb34d880efc9",
        ),
        (
            1073741824,
            "02c9b076d08f9020ebee49ac8ba2610b404d4e553a4f800150ceb539e9421aaeee",
        ),
        (
            2147483648,
            "034d592f4c366afddc919a509600af81b489a03caf4f7517c2b3f4f2b558f9a41a",
        ),
        (
            4294967296,
            "037c09ecb66da082981e4cbdb1ac65c0eb631fc75d85bed13efb2c6364148879b5",
        ),
        (
            8589934592,
            "02b4ebb0dda3b9ad83b39e2e31024b777cc0ac205a96b9a6cfab3edea2912ed1b3",
        ),
        (
            17179869184,
            "026cc4dacdced45e63f6e4f62edbc5779ccd802e7fabb82d5123db879b636176e9",
        ),
        (
            34359738368,
            "02b2cee01b7d8e90180254459b8f09bbea9aad34c3a2fd98c85517ecfc9805af75",
        ),
        (
            68719476736,
            "037a0c0d564540fc574b8bfa0253cca987b75466e44b295ed59f6f8bd41aace754",
        ),
        (
            137438953472,
            "021df6585cae9b9ca431318a713fd73dbb76b3ef5667957e8633bca8aaa7214fb6",
        ),
        (
            274877906944,
            "02b8f53dde126f8c85fa5bb6061c0be5aca90984ce9b902966941caf963648d53a",
        ),
        (
            549755813888,
            "029cc8af2840d59f1d8761779b2496623c82c64be8e15f9ab577c657c6dd453785",
        ),
        (
            1099511627776,
            "03e446fdb84fad492ff3a25fc1046fb9a93a5b262ebcd0151caa442ea28959a38a",
        ),
        (
            2199023255552,
            "02d6b25bd4ab599dd0818c55f75702fde603c93f259222001246569018842d3258",
        ),
        (
            4398046511104,
            "03397b522bb4e156ec3952d3f048e5a986c20a00718e5e52cd5718466bf494156a",
        ),
        (
            8796093022208,
            "02d1fb9e78262b5d7d74028073075b80bb5ab281edcfc3191061962c1346340f1e",
        ),
        (
            17592186044416,
            "030d3f2ad7a4ca115712ff7f140434f802b19a4c9b2dd1c76f3e8e80c05c6a9310",
        ),
        (
            35184372088832,
            "03e325b691f292e1dfb151c3fb7cad440b225795583c32e24e10635a80e4221c06",
        ),
        (
            70368744177664,
            "03bee8f64d88de3dee21d61f89efa32933da51152ddbd67466bef815e9f93f8fd1",
        ),
        (
            140737488355328,
            "0327244c9019a4892e1f04ba3bf95fe43b327479e2d57c25979446cc508cd379ed",
        ),
        (
            281474976710656,
            "02fb58522cd662f2f8b042f8161caae6e45de98283f74d4e99f19b0ea85e08a56d",
        ),
        (
            562949953421312,
            "02adde4b466a9d7e59386b6a701a39717c53f30c4810613c1b55e6b6da43b7bc9a",
        ),
        (
            1125899906842624,
            "038eeda11f78ce05c774f30e393cda075192b890d68590813ff46362548528dca9",
        ),
        (
            2251799813685248,
            "02ec13e0058b196db80f7079d329333b330dc30c000dbdd7397cbbc5a37a664c4f",
        ),
        (
            4503599627370496,
            "02d2d162db63675bd04f7d56df04508840f41e2ad87312a3c93041b494efe80a73",
        ),
        (
            9007199254740992,
            "0356969d6aef2bb40121dbd07c68b6102339f4ea8e674a9008bb69506795998f49",
        ),
        (
            18014398509481984,
            "02f4e667567ebb9f4e6e180a4113bb071c48855f657766bb5e9c776a880335d1d6",
        ),
        (
            36028797018963968,
            "0385b4fe35e41703d7a657d957c67bb536629de57b7e6ee6fe2130728ef0fc90b0",
        ),
        (
            72057594037927936,
            "02b2bc1968a6fddbcc78fb9903940524824b5f5bed329c6ad48a19b56068c144fd",
        ),
        (
            144115188075855872,
            "02e0dbb24f1d288a693e8a49bc14264d1276be16972131520cf9e055ae92fba19a",
        ),
        (
            288230376151711744,
            "03efe75c106f931a525dc2d653ebedddc413a2c7d8cb9da410893ae7d2fa7d19cc",
        ),
        (
            576460752303423488,
            "02c7ec2bd9508a7fc03f73c7565dc600b30fd86f3d305f8f139c45c404a52d958a",
        ),
        (
            1152921504606846976,
            "035a6679c6b25e68ff4e29d1c7ef87f21e0a8fc574f6a08c1aa45ff352c1d59f06",
        ),
        (
            2305843009213693952,
            "033cdc225962c052d485f7cfbf55a5b2367d200fe1fe4373a347deb4cc99e9a099",
        ),
        (
            4611686018427387904,
            "024a4b806cf413d14b294719090a9da36ba75209c7657135ad09bc65328fba9e6f",
        ),
        (
            9223372036854775808,
            "0377a6fe114e291a8d8e991627c38001c8305b23b9e98b1c7b1893f5cd0dda6cad",
        ),
    ];
    pub const KEYSET_V2_64_EXPIRY_ID: &str =
        "01ab6aa4ff30390da34986d84be5274b48ad7a74265d791095bfc39f4098d9764f";
    pub const KEYSET_V2_64_ID: &str =
        "012fbb01a4e200c76df911eeba3b8fe1831202914b24664f4bccbd25852a6708f8";
    pub const FINAL_EXPIRY: u64 = 2_059_210_353;

    /// NUT-00 V3 tokens: the valid one, and the same with a longer memo padded and
    /// unpadded.
    pub const TOKEN_V3: &str = "cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vODMzMy5zcGFjZTozMzM4IiwicHJvb2ZzIjpbeyJhbW91bnQiOjIsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6IjQwNzkxNWJjMjEyYmU2MWE3N2UzZTZkMmFlYjRjNzI3OTgwYmRhNTFjZDA2YTZhZmMyOWUyODYxNzY4YTc4MzciLCJDIjoiMDJiYzkwOTc5OTdkODFhZmIyY2M3MzQ2YjVlNDM0NWE5MzQ2YmQyYTUwNmViNzk1ODU5OGE3MmYwY2Y4NTE2M2VhIn0seyJhbW91bnQiOjgsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6ImZlMTUxMDkzMTRlNjFkNzc1NmIwZjhlZTBmMjNhNjI0YWNhYTNmNGUwNDJmNjE0MzNjNzI4YzcwNTdiOTMxYmUiLCJDIjoiMDI5ZThlNTA1MGI4OTBhN2Q2YzA5NjhkYjE2YmMxZDVkNWZhMDQwZWExZGUyODRmNmVjNjlkNjEyOTlmNjcxMDU5In1dfV0sInVuaXQiOiJzYXQiLCJtZW1vIjoiVGhhbmsgeW91LiJ9";
    pub const TOKEN_V3_PADDED: &str = "cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vODMzMy5zcGFjZTozMzM4IiwicHJvb2ZzIjpbeyJhbW91bnQiOjIsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6IjQwNzkxNWJjMjEyYmU2MWE3N2UzZTZkMmFlYjRjNzI3OTgwYmRhNTFjZDA2YTZhZmMyOWUyODYxNzY4YTc4MzciLCJDIjoiMDJiYzkwOTc5OTdkODFhZmIyY2M3MzQ2YjVlNDM0NWE5MzQ2YmQyYTUwNmViNzk1ODU5OGE3MmYwY2Y4NTE2M2VhIn0seyJhbW91bnQiOjgsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6ImZlMTUxMDkzMTRlNjFkNzc1NmIwZjhlZTBmMjNhNjI0YWNhYTNmNGUwNDJmNjE0MzNjNzI4YzcwNTdiOTMxYmUiLCJDIjoiMDI5ZThlNTA1MGI4OTBhN2Q2YzA5NjhkYjE2YmMxZDVkNWZhMDQwZWExZGUyODRmNmVjNjlkNjEyOTlmNjcxMDU5In1dfV0sInVuaXQiOiJzYXQiLCJtZW1vIjoiVGhhbmsgeW91IHZlcnkgbXVjaC4ifQ==";
    pub const TOKEN_V3_UNPADDED: &str = "cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vODMzMy5zcGFjZTozMzM4IiwicHJvb2ZzIjpbeyJhbW91bnQiOjIsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6IjQwNzkxNWJjMjEyYmU2MWE3N2UzZTZkMmFlYjRjNzI3OTgwYmRhNTFjZDA2YTZhZmMyOWUyODYxNzY4YTc4MzciLCJDIjoiMDJiYzkwOTc5OTdkODFhZmIyY2M3MzQ2YjVlNDM0NWE5MzQ2YmQyYTUwNmViNzk1ODU5OGE3MmYwY2Y4NTE2M2VhIn0seyJhbW91bnQiOjgsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6ImZlMTUxMDkzMTRlNjFkNzc1NmIwZjhlZTBmMjNhNjI0YWNhYTNmNGUwNDJmNjE0MzNjNzI4YzcwNTdiOTMxYmUiLCJDIjoiMDI5ZThlNTA1MGI4OTBhN2Q2YzA5NjhkYjE2YmMxZDVkNWZhMDQwZWExZGUyODRmNmVjNjlkNjEyOTlmNjcxMDU5In1dfV0sInVuaXQiOiJzYXQiLCJtZW1vIjoiVGhhbmsgeW91IHZlcnkgbXVjaC4ifQ";
    /// A V3 token with the wrong prefix.
    pub const TOKEN_V3_BAD_PREFIX: &str = "casshuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vODMzMy5zcGFjZTozMzM4IiwicHJvb2ZzIjpbeyJhbW91bnQiOjIsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6IjQwNzkxNWJjMjEyYmU2MWE3N2UzZTZkMmFlYjRjNzI3OTgwYmRhNTFjZDA2YTZhZmMyOWUyODYxNzY4YTc4MzciLCJDIjoiMDJiYzkwOTc5OTdkODFhZmIyY2M3MzQ2YjVlNDM0NWE5MzQ2YmQyYTUwNmViNzk1ODU5OGE3MmYwY2Y4NTE2M2VhIn0seyJhbW91bnQiOjgsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6ImZlMTUxMDkzMTRlNjFkNzc1NmIwZjhlZTBmMjNhNjI0YWNhYTNmNGUwNDJmNjE0MzNjNzI4YzcwNTdiOTMxYmUiLCJDIjoiMDI5ZThlNTA1MGI4OTBhN2Q2YzA5NjhkYjE2YmMxZDVkNWZhMDQwZWExZGUyODRmNmVjNjlkNjEyOTlmNjcxMDU5In1dfV0sInVuaXQiOiJzYXQiLCJtZW1vIjoiVGhhbmsgeW91LiJ9";
    /// NUT-00 V4 tokens: one keyset with a memo, and two keysets.
    pub const TOKEN_V4_SINGLE: &str = "cashuBpGF0gaJhaUgArSaMTR9YJmFwgaNhYQFhc3hAOWE2ZGJiODQ3YmQyMzJiYTc2ZGIwZGYxOTcyMTZiMjlkM2I4Y2MxNDU1M2NkMjc4MjdmYzFjYzk0MmZlZGI0ZWFjWCEDhhhUP_trhpXfStS6vN6So0qWvc2X3O4NfM-Y1HISZ5JhZGlUaGFuayB5b3VhbXVodHRwOi8vbG9jYWxob3N0OjMzMzhhdWNzYXQ=";
    pub const TOKEN_V4_MULTI: &str = "cashuBo2F0gqJhaUgA_9SLj17PgGFwgaNhYQFhc3hAYWNjMTI0MzVlN2I4NDg0YzNjZjE4NTAxNDkyMThhZjkwZjcxNmE1MmJmNGE1ZWQzNDdlNDhlY2MxM2Y3NzM4OGFjWCECRFODGd5IXVW-07KaZCvuWHk3WrnnpiDhHki6SCQh88-iYWlIAK0mjE0fWCZhcIKjYWECYXN4QDEzMjNkM2Q0NzA3YTU4YWQyZTIzYWRhNGU5ZjFmNDlmNWE1YjRhYzdiNzA4ZWIwZDYxZjczOGY0ODMwN2U4ZWVhY1ghAjRWqhENhLSsdHrr2Cw7AFrKUL9Ffr1XN6RBT6w659lNo2FhAWFzeEA1NmJjYmNiYjdjYzY0MDZiM2ZhNWQ1N2QyMTc0ZjRlZmY4YjQ0MDJiMTc2OTI2ZDNhNTdkM2MzZGNiYjU5ZDU3YWNYIQJzEpxXGeWZN5qXSmJjY8MzxWyvwObQGr5G1YCCgHicY2FtdWh0dHA6Ly9sb2NhbGhvc3Q6MzMzOGF1Y3NhdA";

    /// RFC 4231 HMAC-SHA-256 test cases 1, 2, 3, 4, 6 and 7: (key hex, data hex, MAC).
    pub const HMAC_RFC4231: [(&str, &str, &str); 6] = [
        (
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "4869205468657265",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            "4a656665",
            "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            "0102030405060708090a0b0c0d0e0f10111213141516171819",
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];
}

#[cfg(test)]
mod tests {
    use super::vectors as v;
    use super::*;

    fn sk(h: &str) -> SecretKey {
        SecretKey::from_slice(&hex::decode(h).unwrap()).unwrap()
    }

    fn pt(h: &str) -> PublicKey {
        parse_point_hex(h).unwrap()
    }

    fn b32(h: &str) -> [u8; 32] {
        hex::decode(h).unwrap().try_into().unwrap()
    }

    #[test]
    fn hmac_rfc4231() {
        for (k, d, m) in v::HMAC_RFC4231 {
            let mac = hmac_sha256(&hex::decode(k).unwrap(), &hex::decode(d).unwrap());
            assert_eq!(hex::encode(mac), m);
        }
    }

    #[test]
    fn nut00_hash_to_curve_blind_sign() {
        for (m, p) in v::HASH_TO_CURVE {
            assert_eq!(
                hex::encode(hash_to_curve(&hex::decode(m).unwrap()).unwrap().serialize()),
                p
            );
        }
        for (x, r, b) in v::BLIND {
            let got = blind_message(&hex::decode(x).unwrap(), &sk(r)).unwrap();
            assert_eq!(hex::encode(got.serialize()), b);
        }
        for (k, b, c) in v::SIGN {
            let (got, dleq) = sign_blinded(&sk(k), &pt(b)).unwrap();
            assert_eq!(hex::encode(got.serialize()), c);
            let a = PublicKey::from_secret_key(SECP256K1, &sk(k));
            assert!(dleq_verify(&a, &pt(b), &got, &dleq));
        }
    }

    #[test]
    fn nut12_vectors() {
        let (pts, e) = v::HASH_E;
        assert_eq!(hex::encode(hash_e(&pts.map(pt))), e);

        let [a, big_a, b, c, e, s] = v::DLEQ_DETERMINISTIC;
        assert_eq!(
            PublicKey::from_secret_key(SECP256K1, &sk(a)),
            pt(big_a),
            "A = aG"
        );
        let (got_c, dleq) = sign_blinded(&sk(a), &pt(b)).unwrap();
        assert_eq!(got_c, pt(c));
        assert_eq!(hex::encode(dleq.e), e);
        assert_eq!(hex::encode(dleq.s), s);
        assert!(dleq_verify(&pt(big_a), &pt(b), &pt(c), &dleq));

        let [big_a, b, c, e, s] = v::DLEQ_BLIND_SIGNATURE;
        let good = DleqProof {
            e: b32(e),
            s: b32(s),
        };
        assert!(dleq_verify(&pt(big_a), &pt(b), &pt(c), &good));
        let other = pt(v::HASH_TO_CURVE[0].1);
        let mut bad_e = good;
        bad_e.e[31] ^= 1;
        let mut bad_s = good;
        bad_s.s[31] ^= 1;
        assert!(!dleq_verify(&pt(big_a), &pt(b), &pt(c), &bad_e));
        assert!(!dleq_verify(&pt(big_a), &pt(b), &pt(c), &bad_s));
        assert!(!dleq_verify(&pt(big_a), &other, &pt(c), &good));
        assert!(!dleq_verify(&pt(big_a), &pt(b), &other, &good));
        assert!(!dleq_verify(&other, &pt(b), &pt(c), &good));
        // Scalars out of range never verify.
        assert!(!dleq_verify(
            &pt(big_a),
            &pt(b),
            &pt(c),
            &DleqProof {
                e: [0; 32],
                s: good.s
            }
        ));
        assert!(!dleq_verify(
            &pt(big_a),
            &pt(b),
            &pt(c),
            &DleqProof {
                e: good.e,
                s: [0xff; 32]
            }
        ));

        let [big_a, secret, c, e, s, r] = v::DLEQ_PROOF;
        let d = ProofDleq {
            e: b32(e),
            s: b32(s),
            r: b32(r),
        };
        assert!(dleq_verify_proof(&pt(big_a), secret.as_bytes(), &pt(c), &d));
        let mut bad_r = d;
        bad_r.r[0] ^= 1;
        assert!(!dleq_verify_proof(
            &pt(big_a),
            secret.as_bytes(),
            &pt(c),
            &bad_r
        ));
        assert!(!dleq_verify_proof(&pt(big_a), b"other", &pt(c), &d));
    }

    #[test]
    fn nut02_keyset_ids() {
        let keys = |ks: &[(u64, &str)]| ks.iter().map(|(a, p)| (*a, pt(p))).collect::<Vec<_>>();
        let (k4, id) = v::KEYSET_V1;
        assert_eq!(keyset_id_v1(&keys(&k4)), id);
        let mut rev = keys(&k4);
        rev.reverse();
        assert_eq!(keyset_id_v1(&rev), id, "sorted by amount");
        let (k4, id) = v::KEYSET_V2_FEE_EXPIRY;
        assert_eq!(
            keyset_id_v2(&keys(&k4), "sat", Some(100), Some(v::FINAL_EXPIRY)),
            id
        );
        let k64 = keys(&v::KEYSET_V2_64);
        assert_eq!(
            keyset_id_v2(&k64, "sat", Some(0), Some(v::FINAL_EXPIRY)),
            v::KEYSET_V2_64_EXPIRY_ID
        );
        assert_eq!(keyset_id_v2(&k64, "sat", Some(0), None), v::KEYSET_V2_64_ID);
        assert_eq!(keyset_id_v2(&k64, "sat", None, Some(0)), v::KEYSET_V2_64_ID);
        for id in [
            v::KEYSET_V1.1,
            v::KEYSET_V2_64_ID,
            &v::KEYSET_V2_64_ID[..16],
        ] {
            check_keyset_id(id).unwrap();
        }
        for id in [
            "",
            "00456A94AB4E1C46",
            "02456a94ab4e1c46",
            "00456a94ab4e1c",
            &v::KEYSET_V2_64_ID[..64],
            "zz456a94ab4e1c46",
        ] {
            assert!(check_keyset_id(id).is_err(), "{id}");
        }
        let id66_v0 = format!("00{}", &v::KEYSET_V2_64_ID[2..]);
        assert!(check_keyset_id(&id66_v0).is_err());
    }

    #[test]
    fn hub_keysets_by_day_and_chain() {
        let seed = [7u8; 32];
        let k = derive_keyset(&seed, "signet", 20_425);
        assert_eq!(k.keys.len(), 32);
        assert!(k.keys.iter().enumerate().all(|(i, m)| m.amount == 1 << i));
        assert_eq!(k.keys[31].amount, 2_147_483_648);
        assert_eq!(k.id, keyset_id_v2(&k.public_keys(), "sat", None, None));
        assert_eq!(k.id.len(), 66);
        assert_eq!(
            derive_keyset(&seed, "signet", 20_425).id,
            k.id,
            "deterministic"
        );
        assert_ne!(derive_keyset(&seed, "signet", 20_426).id, k.id);
        assert_ne!(derive_keyset(&seed, "testnet4", 20_425).id, k.id);
        assert_ne!(derive_keyset(&[8; 32], "signet", 20_425).id, k.id);
        // The NUL after the chain name: "ab" on day d is not "a" on another day.
        assert_ne!(
            derive_key(&seed, "ab", 0, 0),
            derive_key(&seed, "a", 0x6200, 0)
        );
        let mut msg = seed.to_vec();
        msg.extend_from_slice(b"signet\0");
        msg.extend_from_slice(&20_425u32.to_le_bytes());
        msg.extend_from_slice(&[5, 0]);
        assert_eq!(
            k.keys[5].secret.secret_bytes(),
            tagged_hash(tags::KEY, &msg)
        );
        assert!(!format!("{k:?}").contains(&hex::encode(k.keys[0].secret.secret_bytes())));
    }

    #[test]
    fn bdhke_round_trip_on_a_hub_keyset() {
        let k = derive_keyset(&[1; 32], "regtest", 1);
        let key = k.key(64).unwrap();
        let secret = b"407915bc212be61a77e3e6d2aeb4c727980bda51cd06a6afc29e2861768a7837";
        let r = sk("99fce58439fc37412ab3468b73db0569322588f62fb3a49182d67e23d877824a");
        let b = blind_message(secret, &r).unwrap();
        let (c_blind, dleq) = sign_blinded(&key.secret, &b).unwrap();
        assert_eq!(
            sign_blinded(&key.secret, &b).unwrap(),
            (c_blind, dleq),
            "deterministic"
        );
        assert!(dleq_verify(&key.public, &b, &c_blind, &dleq));
        assert!(
            !dleq_verify(&k.key(32).unwrap().public, &b, &c_blind, &dleq),
            "wrong A"
        );
        let c = unblind_signature(&c_blind, &r, &key.public).unwrap();
        assert!(verify_proof(&key.secret, secret, &c));
        assert!(!verify_proof(&k.key(32).unwrap().secret, secret, &c));
        assert!(!verify_proof(&key.secret, b"another secret", &c));
        let d = ProofDleq {
            e: dleq.e,
            s: dleq.s,
            r: r.secret_bytes(),
        };
        assert!(dleq_verify_proof(&key.public, secret, &c, &d));
    }

    #[test]
    fn json_types_are_strict() {
        let m: BlindedMessage = serde_json::from_str(
            r#"{"amount":8,"id":"009a1f293253e41e","B_":"02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2","x":1}"#,
        )
        .unwrap();
        assert_eq!(m.id.as_str(), "009a1f293253e41e");
        assert_eq!(
            serde_json::from_str::<BlindedMessage>(&serde_json::to_string(&m).unwrap()).unwrap(),
            m
        );
        let uncompressed = hex::encode(pt(v::SIGN[0].1).serialize_uncompressed());
        for bad in [
            format!(r#"{{"amount":8,"id":"009a1f293253e41e","B_":"{uncompressed}"}}"#),
            r#"{"amount":8,"id":"009A1F293253E41E","B_":"02a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2"}"#.into(),
            r#"{"amount":8,"id":"009a1f293253e41e","B_":"04a9acc1e48c25eeeb9289b5031cc57da9fe72f3fe2861d264bdc074209b107ba2"}"#.into(),
            r#"{"amount":8,"id":"009a1f293253e41e","B_":"020000000000000000000000000000000000000000000000000000000000000005"}"#.into(),
        ] {
            assert!(serde_json::from_str::<BlindedMessage>(&bad).is_err(), "{bad}");
        }
        let s = BlindSignature {
            amount: 8,
            id: KeysetIdStr::parse("00882760bfa2eb41").unwrap(),
            c: Point(pt(v::SIGN[1].2)),
            dleq: Some(DleqProof {
                e: [1; 32],
                s: [2; 32],
            }),
        };
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains(r#""C_":"0398bc"#));
        assert_eq!(serde_json::from_str::<BlindSignature>(&j).unwrap(), s);
    }

    #[test]
    fn nut00_tokens() {
        let t = parse_token(v::TOKEN_V3).unwrap();
        assert_eq!(t.mint, "https://8333.space:3338");
        assert_eq!(t.unit, "sat");
        assert_eq!(t.memo.as_deref(), Some("Thank you."));
        assert_eq!(t.proofs.len(), 2);
        assert_eq!(t.amount(), Some(10));
        assert_eq!(t.proofs[0].id.as_str(), "009a1f293253e41e");
        assert_eq!(
            t.proofs[1].secret,
            "fe15109314e61d7756b0f8ee0f23a624acaa3f4e042f61433c728c7057b931be"
        );
        let p = parse_token(v::TOKEN_V3_PADDED).unwrap();
        assert_eq!(p.memo.as_deref(), Some("Thank you very much."));
        assert_eq!(parse_token(v::TOKEN_V3_UNPADDED).unwrap(), p);
        assert!(parse_token(v::TOKEN_V3_BAD_PREFIX).is_err());
        assert!(parse_token(&v::TOKEN_V3["cashuA".len()..]).is_err());

        let s = parse_token(v::TOKEN_V4_SINGLE).unwrap();
        assert_eq!(
            (s.mint.as_str(), s.unit.as_str(), s.memo.as_deref()),
            ("http://localhost:3338", "sat", Some("Thank you"))
        );
        assert_eq!(s.proofs[0].id.as_str(), "00ad268c4d1f5826");
        assert_eq!(
            encode_token_v4(&s).unwrap(),
            v::TOKEN_V4_SINGLE,
            "the published bytes"
        );
        let m = parse_token(v::TOKEN_V4_MULTI).unwrap();
        assert_eq!(m.proofs.len(), 3);
        assert_eq!(m.memo, None);
        assert_eq!(
            m.proofs
                .iter()
                .map(|p| (p.amount, p.id.as_str()))
                .collect::<Vec<_>>(),
            [
                (1, "00ffd48b8f5ecf80"),
                (2, "00ad268c4d1f5826"),
                (1, "00ad268c4d1f5826")
            ]
        );
        let enc = encode_token_v4(&m).unwrap();
        assert_eq!(enc.trim_end_matches('='), v::TOKEN_V4_MULTI);
        assert_eq!(parse_token(&enc).unwrap(), m);

        // V3 to V4 keeps every field.
        let v4 = encode_token_v4(&t).unwrap();
        assert_eq!(parse_token(&v4).unwrap(), t);
    }

    fn proof(secret: &str) -> Proof {
        Proof {
            amount: 4,
            id: KeysetIdStr::parse(v::KEYSET_V2_64_ID).unwrap(),
            secret: secret.into(),
            c: Point(pt(v::SIGN[1].2)),
            dleq: Some(ProofDleq {
                e: [1; 32],
                s: [2; 32],
                r: [3; 32],
            }),
            witness: Some("w".into()),
        }
    }

    fn token(proofs: Vec<Proof>) -> Token {
        Token {
            mint: "https://hub.example/ehash".into(),
            unit: "sat".into(),
            memo: None,
            proofs,
        }
    }

    /// The encoder's CBOR without its checks, to build tokens a parser must refuse.
    fn raw_v4(t: &Token) -> String {
        let proofs = t
            .proofs
            .iter()
            .map(|p| {
                Value::Map(vec![
                    (tv("a"), Value::Integer(p.amount.into())),
                    (tv("s"), tv(&p.secret)),
                    (tv("c"), Value::Bytes(p.c.0.serialize().to_vec())),
                ])
            })
            .collect();
        let group = Value::Map(vec![
            (tv("i"), Value::Bytes(t.proofs[0].id.to_bytes())),
            (tv("p"), Value::Array(proofs)),
        ]);
        let top = Value::Map(vec![
            (tv("t"), Value::Array(vec![group])),
            (tv("m"), tv(&t.mint)),
            (tv("u"), tv(&t.unit)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&top, &mut out).unwrap();
        format!("cashuB{}", general_purpose::URL_SAFE.encode(out))
    }

    #[test]
    fn tokens_are_bounded() {
        let t = token(vec![proof("x")]);
        let enc = encode_token_v4(&t).unwrap();
        assert_eq!(parse_token(&enc).unwrap(), t, "dleq and witness round-trip");
        assert_eq!(t.proofs[0].id.to_bytes().len(), 33);

        for secret in ["[\"P2PK\",{}]", " \t\n[\"HTLC\",{}]", "", &"s".repeat(513)] {
            assert!(encode_token_v4(&token(vec![proof(secret)])).is_err());
            assert!(
                parse_token(&raw_v4(&token(vec![proof(secret)]))).is_err(),
                "{secret:?}"
            );
        }
        assert!(parse_token(&raw_v4(&token(vec![proof(&"s".repeat(512))]))).is_ok());
        assert!(is_structured_secret("\u{c}[1]"));
        assert!(!is_structured_secret("\u{a0}[1]"), "only ASCII whitespace");
        assert!(!is_structured_secret("a[1]"));

        let many = token((0..=MAX_PROOFS).map(|_| proof("x")).collect());
        assert!(encode_token_v4(&many).is_err());
        let ok = token((0..MAX_PROOFS).map(|_| proof("x")).collect());
        assert!(parse_token(&encode_token_v4(&ok).unwrap()).is_ok());

        for amount in [0, 3, 6] {
            let mut p = proof("x");
            p.amount = amount;
            assert!(encode_token_v4(&token(vec![p])).is_err());
        }
        assert!(parse_token(&format!("cashuB{}", "A".repeat(MAX_TOKEN_LEN))).is_err());
        assert!(parse_token("cashuB!!!!").is_err());
        assert!(parse_token("cashuC").is_err());

        // Trailing bytes, duplicate keys and a bad point in otherwise valid CBOR.
        let mut b = b64_decode(&enc["cashuB".len()..]).unwrap();
        b.push(0);
        assert!(parse_token(&format!("cashuB{}", general_purpose::URL_SAFE.encode(&b))).is_err());
        let dup = Value::Map(vec![
            (tv("t"), Value::Array(vec![])),
            (tv("m"), tv("a")),
            (tv("m"), tv("b")),
            (tv("u"), tv("sat")),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&dup, &mut out).unwrap();
        assert!(parse_token(&format!("cashuB{}", general_purpose::URL_SAFE.encode(&out))).is_err());
        let mut b = b64_decode(&enc["cashuB".len()..]).unwrap();
        let c = pt(v::SIGN[1].2).serialize();
        let i = b.windows(33).position(|w| w == c).unwrap();
        b[i] = 0x04;
        assert!(parse_token(&format!("cashuB{}", general_purpose::URL_SAFE.encode(&b))).is_err());
    }

    #[test]
    fn amounts_sum_within_u64() {
        let mut big = proof("x");
        big.amount = 1 << 63;
        let t = token(vec![big.clone(), big.clone()]);
        assert_eq!(t.amount(), None);
        assert!(t.check().is_err());
        assert!(encode_token_v4(&t).is_err());
        assert!(parse_token(&raw_v4(&t)).is_err(), "2^63 + 2^63");
        let one = token(vec![big]);
        assert_eq!(one.amount(), Some(1 << 63));
        assert!(parse_token(&raw_v4(&one)).is_ok());
    }

    #[test]
    fn interleaved_keysets_round_trip_grouped() {
        let mut other = proof("y");
        other.id = KeysetIdStr::parse(v::KEYSET_V1.1).unwrap();
        let t = token(vec![proof("a"), other, proof("b")]);
        let enc = encode_token_v4(&t).unwrap();
        let back = parse_token(&enc).unwrap();
        assert_eq!(back, t.grouped());
        let order: Vec<&str> = back.proofs.iter().map(|p| p.secret.as_str()).collect();
        assert_eq!(order, ["a", "b", "y"]);
        assert_eq!(encode_token_v4(&back).unwrap(), enc);
        assert_eq!(back.grouped(), back);

        // An encoding parse_token would refuse is not written.
        let mut w = proof("x");
        w.witness = Some("w".repeat(MAX_WITNESS_LEN));
        assert!(encode_token_v4(&token(vec![w; 64])).is_err());
    }

    #[test]
    fn dleq_boundary_scalars() {
        let [big_a, b, c, e, s] = v::DLEQ_BLIND_SIGNATURE;
        let n = b32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let mut one = [0u8; 32];
        one[31] = 1;
        for (e2, s2) in [
            (n, b32(s)),
            (b32(e), n),
            (b32(e), [0; 32]),
            ([0; 32], b32(s)),
        ] {
            let p = DleqProof { e: e2, s: s2 };
            assert!(!dleq_verify(&pt(big_a), &pt(b), &pt(c), &p));
        }
        // A = G, e = s = 1: R1 = G - G is the point at infinity.
        let g = pt(big_a);
        assert!(!dleq_verify(
            &g,
            &pt(b),
            &pt(c),
            &DleqProof { e: one, s: one }
        ));
        let [big_a, secret, c, e, s, _] = v::DLEQ_PROOF;
        for r in [[0u8; 32], n] {
            let d = ProofDleq {
                e: b32(e),
                s: b32(s),
                r,
            };
            assert!(!dleq_verify_proof(
                &pt(big_a),
                secret.as_bytes(),
                &pt(c),
                &d
            ));
        }
        // Unblinding r·A with r gives the point at infinity, never a point.
        let r = sk(v::BLIND[0].1);
        let ra = g.mul_tweak(SECP256K1, &Scalar::from(r)).unwrap();
        assert_eq!(unblind_signature(&ra, &r, &g), Err(EhashError::Infinity));
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |k: usize| {
            let mut v = Value::Array(vec![]);
            for _ in 1..k {
                v = Value::Array(vec![v]);
            }
            v
        };
        let base = token(vec![proof("x")]);
        let with_x = |x: Value| {
            let Value::Map(mut top) = ciborium::from_reader::<Value, _>(
                &b64_decode(&raw_v4(&base)["cashuB".len()..]).unwrap()[..],
            )
            .unwrap() else {
                unreachable!()
            };
            top.push((tv("x"), x));
            let mut out = Vec::new();
            ciborium::into_writer(&Value::Map(top), &mut out).unwrap();
            format!("cashuB{}", general_purpose::URL_SAFE.encode(out))
        };
        // The top map is the first level.
        assert!(parse_token(&with_x(nested(MAX_CBOR_DEPTH - 1))).is_ok());
        assert!(parse_token(&with_x(nested(MAX_CBOR_DEPTH))).is_err());

        let v3 = |k: usize| {
            let p = serde_json::to_string(&proof("x")).unwrap();
            let j = format!(
                r#"{{"x":{}{},"token":[{{"mint":"m","proofs":[{p}]}}]}}"#,
                "[".repeat(k),
                "]".repeat(k)
            );
            format!("cashuA{}", general_purpose::URL_SAFE.encode(j))
        };
        assert!(parse_token(&v3(MAX_JSON_DEPTH - 1)).is_ok());
        assert!(parse_token(&v3(MAX_JSON_DEPTH)).is_err());
        assert!(
            !json_too_deep(br#"["[[[[", "\"[["]"#, 1),
            "brackets in strings"
        );
    }

    #[test]
    fn audit_ids() {
        let npub = Key32([9; 32]);
        let o1 = (8u64, pt(v::SIGN[0].1).serialize());
        let o2 = (1u64, pt(v::SIGN[1].2).serialize());
        let id = issuance_id(&npub, v::KEYSET_V2_64_ID, &[o1, o2]);
        assert_eq!(
            id,
            issuance_id(&npub, v::KEYSET_V2_64_ID, &[o2, o1]),
            "order free"
        );
        assert_ne!(id, issuance_id(&npub, v::KEYSET_V2_64_ID, &[o1]));
        assert_ne!(
            id,
            issuance_id(&Key32([8; 32]), v::KEYSET_V2_64_ID, &[o1, o2])
        );
        assert_ne!(id, issuance_id(&npub, v::KEYSET_V1.1, &[o1, o2]));
        assert_ne!(
            id,
            issuance_id(&npub, v::KEYSET_V2_64_ID, &[(16, o1.1), o2])
        );
        let mut body = npub.0.to_vec();
        body.push(66);
        body.extend_from_slice(v::KEYSET_V2_64_ID.as_bytes());
        body.push(2);
        for (a, b) in [o1, o2] {
            body.extend_from_slice(&a.to_le_bytes());
            body.extend_from_slice(&b);
        }
        assert_eq!(
            id.0,
            tagged_hash(tags::ISSUANCE, &body),
            "02a9 sorts before 0398"
        );

        let script = [0x00, 0x14, 1, 2, 3];
        let r = redeem_id(&[o1.1, o2.1], &script);
        assert_eq!(r, redeem_id(&[o2.1, o1.1], &script));
        assert_ne!(r, redeem_id(&[o1.1, o2.1], &script[..4]));
        assert_ne!(r, redeem_id(&[o1.1], &script));
        assert_ne!(redemption_account(&r), r);
        assert_eq!(
            redemption_account(&r).0,
            tagged_hash("hashbridge/ehash-redeem", &r.0)
        );
    }
}
