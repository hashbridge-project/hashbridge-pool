//! Authority keys in SRI's text format (spec §4.7): the public key is
//! base58check of `[0x01, 0x00] || x_only_pubkey[32]` (a LE u16 version 1);
//! SRI's secret keys are base58check of the 32 bytes with no prefix
//! (`stratum-apps/src/key_utils`).

use crate::error::{dbg, Error, Result};

/// `authority_pubkey` → the 32-byte x-only key `noise_sv2` wants. Checks the
/// version prefix and that the bytes are a point on the curve.
pub fn parse_authority_pubkey(s: &str) -> Result<[u8; 32]> {
    let raw = bs58::decode(s.trim())
        .with_check(None)
        .into_vec()
        .map_err(|e| Error::AuthorityKey(format!("not base58check: {e}")))?;
    if raw.len() != 34 || raw[..2] != [1, 0] {
        return Err(Error::AuthorityKey(format!(
            "not an SV2 authority key (want 34 bytes starting 01 00, got {} bytes)",
            raw.len()
        )));
    }
    let key: [u8; 32] = raw[2..].try_into().expect("34 - 2");
    noise_sv2::Initiator::from_raw_k(key)
        .map_err(|e| Error::AuthorityKey(format!("not an x-only public key: {}", dbg(e))))?;
    Ok(key)
}

/// The text form of an x-only authority public key.
pub fn encode_authority_pubkey(key: &[u8; 32]) -> String {
    let mut raw = vec![1u8, 0];
    raw.extend_from_slice(key);
    bs58::encode(raw).with_check().into_string()
}

/// An SRI `authority_secret_key` → 32 secret bytes (used by the mock pool and SV2 ingress).
pub fn parse_authority_secret(s: &str) -> Result<[u8; 32]> {
    let raw = bs58::decode(s.trim())
        .with_check(None)
        .into_vec()
        .map_err(|e| Error::AuthorityKey(format!("not base58check: {e}")))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| Error::AuthorityKey(format!("want 32 secret bytes, got {}", raw.len())))
}

/// The text form of a 32-byte authority secret key (SRI base58check, no version prefix).
pub fn encode_authority_secret(key: &[u8; 32]) -> String {
    bs58::encode(key).with_check().into_string()
}

/// The authority key pair in every SRI example config (public, secret). A
/// published test pair: for the mock pool and tests only.
pub const SRI_EXAMPLE_AUTHORITY: (&str, &str) = (
    "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72",
    "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n",
);

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn spec_test_vector() {
        // sv2-spec 4.7.1
        let k =
            parse_authority_pubkey("9bXiEd8boQVhq7WddEcERUL5tyyJVFYdU8th3HfbNXK3Yw6GRXh").unwrap();
        let h = hex(&k);
        assert!(h.starts_with("76637000979c1c11"), "{h}");
        assert!(h.ends_with("b08a7455"), "{h}");
        assert_eq!(
            encode_authority_pubkey(&k),
            "9bXiEd8boQVhq7WddEcERUL5tyyJVFYdU8th3HfbNXK3Yw6GRXh"
        );
    }

    #[test]
    fn sri_example_pair_matches() {
        let public = parse_authority_pubkey(SRI_EXAMPLE_AUTHORITY.0).unwrap();
        let secret = parse_authority_secret(SRI_EXAMPLE_AUTHORITY.1).unwrap();
        assert_eq!(encode_authority_secret(&secret), SRI_EXAMPLE_AUTHORITY.1);
        assert!(hex(&public).starts_with("24ee3c3804a1aaa4"));
        assert!(hex(&public).ends_with("092b6ce7"));
        noise_sv2::Responder::from_authority_kp(
            &public,
            &secret,
            std::time::Duration::from_secs(3600),
        )
        .expect("secret matches public");
    }

    #[test]
    fn lab_key_parses() {
        parse_authority_pubkey("9baBkAbwfo13xEdZQ8gtrnEc6crZfSQDK63fcBibBDwgayLMcrM").unwrap();
    }

    #[test]
    fn rejects_bad_keys() {
        // the secret has no version prefix and is 32 bytes
        assert!(parse_authority_pubkey(SRI_EXAMPLE_AUTHORITY.1).is_err());
        // bad checksum
        assert!(
            parse_authority_pubkey("9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH73").is_err()
        );
        assert!(parse_authority_pubkey("").is_err());
    }
}
