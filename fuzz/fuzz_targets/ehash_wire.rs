//! eHash (B#8, `hubledger::ehash`): Cashu tokens, NUT JSON types, points and DLEQ
//! proofs from arbitrary bytes. Everything here is what a wallet or anyone
//! holding a token sends the hub's mint.
//!
//! Byte 0 selects the surface (mod 7):
//! - 0: `parse_token` on the rest as text; a parsed token re-encodes as V4 and
//!   parses back to itself
//! - 1: `hash_to_curve` and `blind_message` on the rest as a secret
//! - 2: the NUT JSON types (`Proof`, `BlindedMessage`, `BlindSignature`, a list of
//!   outputs) deserialized, and what parses round-trips
//! - 3: `A || B_ || C_ || e || s || r || secret`: points parsed, `dleq_verify` and
//!   `dleq_verify_proof` (never panic; a verified proof's tampered copy fails)
//! - 4: `a || B_`: `sign_blinded`'s proof always verifies, under `A` only
//! - 5: `cashuB` around the rest, base64url-encoded (the CBOR decoder directly)
//! - 6: `cashuA` around the rest, base64url-encoded (the V3 JSON decoder directly)
#![no_main]

use base64::Engine as _;
use hubledger::ehash::{
    blind_message, dleq_verify, dleq_verify_proof, encode_token_v4, hash_to_curve, parse_point,
    parse_scalar, parse_token, sign_blinded, BlindSignature, BlindedMessage, DleqProof, Proof,
    ProofDleq, PublicKey, MAX_TOKEN_LEN,
};
use libfuzzer_sys::fuzz_target;

fn token_round_trip(s: &str) {
    let Ok(t) = parse_token(s) else {
        return;
    };
    assert!(!t.proofs.is_empty() && t.proofs.len() <= 256);
    assert!(t.amount().is_some(), "a parsed token's sum fits a u64");
    match encode_token_v4(&t) {
        Ok(enc) => {
            assert!(enc.len() <= MAX_TOKEN_LEN);
            // V4 groups the proofs by keyset id, so [K1, K2, K1] comes back as
            // [K1, K1, K2].
            let t2 = parse_token(&enc).expect("an encoded token parses");
            assert_eq!(t2, t.grouped());
            assert_eq!(
                encode_token_v4(&t2).expect("re-encodes"),
                enc,
                "encoding is deterministic"
            );
        }
        // CBOR with indefinite lengths or long heads can encode longer than it
        // parsed; the encoder refuses what parse_token would refuse.
        Err(e) => assert!(e.to_string().contains("longer than"), "{e}"),
    }
    for p in &t.proofs {
        let _ = p.y();
    }
}

fn json_round_trip<T>(b: &[u8])
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    if let Ok(v) = serde_json::from_slice::<T>(b) {
        let j = serde_json::to_vec(&v).expect("serializes");
        assert_eq!(serde_json::from_slice::<T>(&j).expect("re-parses"), v);
    }
}

fn split<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (h, t) = b.split_at_checked(N)?;
    *b = t;
    h.try_into().ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 7 {
        0 => {
            if let Ok(s) = std::str::from_utf8(rest) {
                token_round_trip(s);
            }
        }
        1 => {
            if let Ok(y) = hash_to_curve(rest) {
                assert_eq!(y.serialize()[0], 2, "hash_to_curve picks the even point");
                if let Ok(r) = parse_scalar(&hubledger::sha256(rest)) {
                    let _ = blind_message(rest, &r);
                }
            }
        }
        2 => {
            json_round_trip::<Proof>(rest);
            json_round_trip::<BlindedMessage>(rest);
            json_round_trip::<BlindSignature>(rest);
            json_round_trip::<Vec<BlindedMessage>>(rest);
        }
        3 => {
            let mut b = rest;
            let (Some(a), Some(bb), Some(c), Some(e), Some(s)) = (
                split::<33>(&mut b),
                split::<33>(&mut b),
                split::<33>(&mut b),
                split::<32>(&mut b),
                split::<32>(&mut b),
            ) else {
                return;
            };
            let pts: Vec<Option<PublicKey>> =
                [a, bb, c].iter().map(|p| parse_point(p).ok()).collect();
            let (Some(pa), Some(pb), Some(pc)) = (pts[0], pts[1], pts[2]) else {
                return;
            };
            let proof = DleqProof { e, s };
            if dleq_verify(&pa, &pb, &pc, &proof) {
                let mut bad = proof;
                bad.e[31] ^= 1;
                assert!(!dleq_verify(&pa, &pb, &pc, &bad));
            }
            if let Some(r) = split::<32>(&mut b) {
                let _ = dleq_verify_proof(&pa, b, &pc, &ProofDleq { e, s, r });
            }
        }
        4 => {
            let mut b = rest;
            let (Some(a), Some(bb)) = (split::<32>(&mut b), split::<33>(&mut b)) else {
                return;
            };
            let (Ok(a), Ok(pb)) = (parse_scalar(&a), parse_point(&bb)) else {
                return;
            };
            let Ok((c, proof)) = sign_blinded(&a, &pb) else {
                return;
            };
            let pa = PublicKey::from_secret_key(hubledger::ehash::secp(), &a);
            assert!(
                dleq_verify(&pa, &pb, &c, &proof),
                "a hub signature verifies"
            );
            if let Ok(other) = parse_point(&pa.negate(hubledger::ehash::secp()).serialize()) {
                assert!(!dleq_verify(&other, &pb, &c, &proof), "under A only");
            }
        }
        5 => {
            let s = format!(
                "cashuB{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rest)
            );
            token_round_trip(&s);
        }
        _ => {
            let s = format!(
                "cashuA{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rest)
            );
            token_round_trip(&s);
        }
    }
});
