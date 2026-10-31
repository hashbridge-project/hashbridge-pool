//! BIP-340 Schnorr keys, and Nostr `npub`/`nsec` bech32 encoding.

use crate::util::Key32;
use bech32::{Bech32, Hrp};
use secp256k1::{schnorr::Signature, Keypair, Message, SecretKey, XOnlyPublicKey, SECP256K1};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("invalid secret key")]
    BadSecret,
    #[error("invalid public key")]
    BadPubkey,
    #[error("bech32: {0}")]
    Bech32(String),
    #[error("expected hrp {expected}, got {got}")]
    WrongHrp { expected: &'static str, got: String },
}

pub struct SigningKey {
    kp: Keypair,
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self { kp: self.kp }
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({})", self.pubkey().hex())
    }
}

impl SigningKey {
    pub fn generate() -> Self {
        let (sk, _) = SECP256K1.generate_keypair(&mut rand::thread_rng());
        Self {
            kp: Keypair::from_secret_key(SECP256K1, &sk),
        }
    }

    pub fn from_secret_bytes(b: &[u8; 32]) -> Result<Self, KeyError> {
        let sk = SecretKey::from_slice(b).map_err(|_| KeyError::BadSecret)?;
        Ok(Self {
            kp: Keypair::from_secret_key(SECP256K1, &sk),
        })
    }

    /// Accepts `nsec1...` or 64 hex characters.
    pub fn parse(s: &str) -> Result<Self, KeyError> {
        let s = s.trim();
        let bytes = if s.starts_with("nsec1") {
            decode_bech32(s, "nsec")?
        } else {
            let mut b = [0u8; 32];
            hex::decode_to_slice(s, &mut b).map_err(|_| KeyError::BadSecret)?;
            b
        };
        Self::from_secret_bytes(&bytes)
    }

    /// Deterministic test key: secret = SHA256(seed). Used by fixtures and the devnet only.
    pub fn from_seed(seed: &str) -> Self {
        let mut s = crate::hash::sha256(seed.as_bytes());
        loop {
            if let Ok(k) = Self::from_secret_bytes(&s) {
                return k;
            }
            s = crate::hash::sha256(&s);
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.kp.secret_bytes()
    }

    pub fn nsec(&self) -> String {
        encode_bech32("nsec", &self.secret_bytes())
    }

    pub fn pubkey(&self) -> Key32 {
        Key32(self.kp.x_only_public_key().0.serialize())
    }

    pub fn npub(&self) -> String {
        npub_encode(&self.pubkey())
    }

    /// BIP-340 signature over a 32-byte digest with all-zero auxiliary randomness,
    /// so fixtures are reproducible by the Python implementation.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> [u8; 64] {
        let msg = Message::from_digest(*digest);
        SECP256K1
            .sign_schnorr_with_aux_rand(&msg, &self.kp, &[0u8; 32])
            .serialize()
    }
}

pub fn verify_digest(pk: &Key32, digest: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Ok(xonly) = XOnlyPublicKey::from_slice(&pk.0) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig) else {
        return false;
    };
    SECP256K1
        .verify_schnorr(&sig, &Message::from_digest(*digest), &xonly)
        .is_ok()
}

fn encode_bech32(hrp: &str, data: &[u8; 32]) -> String {
    let hrp = Hrp::parse(hrp).expect("static hrp");
    bech32::encode::<Bech32>(hrp, data).expect("32 bytes always encodes")
}

fn decode_bech32(s: &str, expected: &'static str) -> Result<[u8; 32], KeyError> {
    let (hrp, data) = bech32::decode(s).map_err(|e| KeyError::Bech32(e.to_string()))?;
    if hrp.to_lowercase() != expected {
        return Err(KeyError::WrongHrp {
            expected,
            got: hrp.to_string(),
        });
    }
    data.try_into()
        .map_err(|_| KeyError::Bech32("expected 32 bytes".into()))
}

pub fn npub_encode(pk: &Key32) -> String {
    encode_bech32("npub", &pk.0)
}

/// Accepts `npub1...` or 64 hex characters and checks the key is on the curve.
pub fn parse_pubkey(s: &str) -> Result<Key32, KeyError> {
    let s = s.trim();
    let bytes = if s.starts_with("npub1") {
        decode_bech32(s, "npub")?
    } else {
        let mut b = [0u8; 32];
        hex::decode_to_slice(s, &mut b).map_err(|_| KeyError::BadPubkey)?;
        b
    };
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| KeyError::BadPubkey)?;
    Ok(Key32(bytes))
}

/// A miner's ledger id from `npub1...` or 64 hex characters. Unlike
/// [`parse_pubkey`] it does not require a curve point, because an address
/// miner's id ([`address_miner_id`]) is a hash, not a key.
pub fn parse_miner_id(s: &str) -> Result<Key32, KeyError> {
    let s = s.trim();
    if s.starts_with("npub1") {
        return decode_bech32(s, "npub").map(Key32);
    }
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b).map_err(|_| KeyError::BadPubkey)?;
    Ok(Key32(b))
}

/// The ledger identity of a miner that mines as its payout address (ADR-006
/// §6): `TaggedHash("hashbridge/address-miner", script)` over the address's
/// output script. It stands wherever an npub does (receipts, snapshot leaves,
/// the API's miner paths), but it is not a public key and nothing signs with it.
pub fn address_miner_id(script: &[u8]) -> Key32 {
    Key32(crate::hash::tagged_hash(
        crate::hash::tags::ADDRESS_MINER,
        script,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_round_trip() {
        let k = SigningKey::from_seed("test");
        let d = crate::hash::sha256(b"msg");
        let sig = k.sign_digest(&d);
        assert!(verify_digest(&k.pubkey(), &d, &sig));
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!verify_digest(&k.pubkey(), &d, &bad));
    }

    #[test]
    fn npub_round_trip() {
        let k = SigningKey::from_seed("npub");
        let n = k.npub();
        assert!(n.starts_with("npub1"));
        assert_eq!(parse_pubkey(&n).unwrap(), k.pubkey());
        assert_eq!(parse_pubkey(&k.pubkey().hex()).unwrap(), k.pubkey());
        let k2 = SigningKey::parse(&k.nsec()).unwrap();
        assert_eq!(k2.pubkey(), k.pubkey());
    }

    #[test]
    fn address_miner_id_is_a_tagged_hash_and_parses_back() {
        let script = crate::btc::address_to_script(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Some("mainnet"),
        )
        .unwrap();
        let id = address_miner_id(&script);
        assert_eq!(
            id.0,
            crate::hash::tagged_hash("hashbridge/address-miner", &script)
        );
        assert_ne!(address_miner_id(&script[..21]), id);
        // Ids parse back from hex and npub form whether or not they are curve
        // points; parse_pubkey refuses those that are not.
        assert_eq!(parse_miner_id(&id.hex()).unwrap(), id);
        assert_eq!(parse_miner_id(&npub_encode(&id)).unwrap(), id);
        let off_curve = (0u8..)
            .map(|i| address_miner_id(&[i]))
            .find(|k| XOnlyPublicKey::from_slice(&k.0).is_err())
            .unwrap();
        assert!(parse_pubkey(&off_curve.hex()).is_err());
        assert_eq!(parse_miner_id(&off_curve.hex()).unwrap(), off_curve);
        assert!(parse_miner_id("tb1qxyz").is_err());
    }

    /// BIP-340 test vector 0 (secret key 3, aux_rand zero, message zero).
    #[test]
    fn bip340_vector_0() {
        let mut sk = [0u8; 32];
        sk[31] = 3;
        let k = SigningKey::from_secret_bytes(&sk).unwrap();
        assert_eq!(
            k.pubkey().hex().to_uppercase(),
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
        );
        let sig = k.sign_digest(&[0u8; 32]);
        assert_eq!(
            hex::encode(sig).to_uppercase(),
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
        );
    }
}
