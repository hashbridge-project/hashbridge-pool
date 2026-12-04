//! Arrangement 2 (B#6, TDR 06 step 7): a miner mining the upstream path into
//! its own account at the primary pool. The pool pays the miner, so the hub owes
//! nothing for this work and keeps no score for it; it signs one
//! [`AccountReceipt`] per share instead, so audit rules 2, 10 and 11 can count
//! the work it routed there.
//!
//! - A pool user is 1 to 64 bytes of `[A-Za-z0-9._-]`, the first alphanumeric,
//!   case kept, and never a string that parses as a Bitcoin address on any
//!   network: SRI reads address-like `user_identity` strings as a payout mode
//!   (TDR 06a §9 item 13).
//! - The account id is `TaggedHash("hashbridge/pool-account", pool_name || 0x00 || pool_user)`.
//!   A valid pool name ([`crate::fpps::valid_pool_name`]) holds no 0x00 byte, so
//!   the pair is read back unambiguously.
//! - An account receipt is `version u8 (1) || hub_npub(32) || miner_npub(32) ||
//!   share_hash(32) || local_target u32 || account_id(32) || pool_target u32 ||
//!   sent u8 (0 or 1) || unix_ms u64`, 146 bytes little-endian, signed (BIP-340,
//!   tag `hubledger/account-receipt`) and followed by the 64-byte signature, 210
//!   bytes in all. It is a struct of its own, so version 1 [`crate::Receipt`]
//!   bytes and the two-valued [`crate::Path`] never change.
//!
//! `fixtures/v1/account-receipt.json` pins all of it for `tools/pyledger` and `web/hb.js`.

use crate::btc;
use crate::hash::{tagged_hash, tags, Hash32};
use crate::keys::{verify_digest, SigningKey};
use crate::ser::{DecodeError, Reader, Writer};
use crate::target;
use crate::util::{hex_array, Key32};
use serde::{Deserialize, Serialize};

/// The longest pool user, in bytes.
pub const POOL_USER_MAX: usize = 64;

/// The one account receipt format so far.
pub const ACCOUNT_RECEIPT_V1: u8 = 1;
/// The signed body's length.
pub const ACCOUNT_RECEIPT_BODY_LEN: usize = 1 + 32 + 32 + 32 + 4 + 32 + 4 + 1 + 8;
/// The body and its signature.
pub const ACCOUNT_RECEIPT_LEN: usize = ACCOUNT_RECEIPT_BODY_LEN + 64;

/// Whether `s` is a Bitcoin address on any network, read either way a pool
/// might read it: segwit with HRP `bc`, `tb` or `bcrt` (BIP-173, BIP-350), or
/// base58check P2PKH and P2SH. A string that is segwit only under some other
/// HRP is still read as base58check, as Bitcoin Core's `DecodeDestination`
/// would, where rust-bitcoin's `Address::from_str` stops at the segwit error.
pub fn is_bitcoin_address(s: &str) -> bool {
    btc::any_address_to_script(s).is_ok() || btc::legacy_address_to_script(s).is_ok()
}

/// Whether `s` may name a miner's own account at a pool: 1 to 64 bytes of
/// `[A-Za-z0-9._-]`, the first ASCII alphanumeric, neither a Bitcoin address
/// ([`is_bitcoin_address`]) nor one followed by `.` and a worker name: SRI's
/// solo payout mode reads `<address>[.<worker>]`, splitting at the first `.`.
pub fn valid_pool_user(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=POOL_USER_MAX).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
        && !is_bitcoin_address(s)
        && !s.split('.').next().is_some_and(is_bitcoin_address)
}

/// The id of `pool_user`'s account at the pool named `pool_name` (the primary
/// pool's name in the terms): `TaggedHash("hashbridge/pool-account", pool_name ||
/// 0x00 || pool_user)`. Case is kept: `Alice` and `alice` are two accounts.
pub fn pool_account_id(pool_name: &str, pool_user: &str) -> Key32 {
    let mut msg = Vec::with_capacity(pool_name.len() + 1 + pool_user.len());
    msg.extend_from_slice(pool_name.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(pool_user.as_bytes());
    Key32(tagged_hash(tags::POOL_ACCOUNT, &msg))
}

/// The hub's signed record of one share credited to a miner's own pool account
/// (arrangement 2). No score, no snapshot and no FPPS due: the pool pays the
/// miner. `sent` says whether the hub sent the share to the pool, which it must
/// whenever `share_hash` meets `pool_target` (rule 11 (a)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountReceipt {
    /// [`ACCOUNT_RECEIPT_V1`]; any other value is refused.
    pub version: u8,
    pub hub_npub: Key32,
    pub miner_npub: Key32,
    /// The share's block header hash in internal byte order, read as a
    /// little-endian number against targets, as [`crate::Receipt`]'s is.
    pub share_hash: Key32,
    /// The compact target the share was credited at (its job's).
    pub local_target: u32,
    /// [`pool_account_id`] of the account the work went to.
    pub account_id: Key32,
    /// The compact target the pool set on the account's channel.
    pub pool_target: u32,
    /// Whether the hub sent the share to the pool (byte 1) or not (byte 0).
    pub sent: bool,
    pub unix_ms: u64,
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

/// A JSON object only: serde's derive also reads a struct from a positional
/// array, which `tools/pyledger` and `web/hb.js` refuse, so the derived reader
/// is reached through a map visitor alone.
impl<'de> Deserialize<'de> for AccountReceipt {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct MapOnly;
        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = AccountReceipt;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an account receipt object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                let j = AccountReceiptJson::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                AccountReceipt::try_from(j).map_err(serde::de::Error::custom)
            }
        }
        d.deserialize_map(MapOnly)
    }
}

/// [`AccountReceipt`]'s JSON as read, before its version is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountReceiptJson {
    version: u8,
    hub_npub: Key32,
    miner_npub: Key32,
    share_hash: Key32,
    local_target: u32,
    account_id: Key32,
    pool_target: u32,
    sent: bool,
    unix_ms: u64,
    #[serde(with = "hex_array")]
    sig: [u8; 64],
}

impl TryFrom<AccountReceiptJson> for AccountReceipt {
    type Error = String;

    fn try_from(j: AccountReceiptJson) -> Result<Self, String> {
        if j.version != ACCOUNT_RECEIPT_V1 {
            return Err(format!("unknown account receipt version {}", j.version));
        }
        Ok(AccountReceipt {
            version: j.version,
            hub_npub: j.hub_npub,
            miner_npub: j.miner_npub,
            share_hash: j.share_hash,
            local_target: j.local_target,
            account_id: j.account_id,
            pool_target: j.pool_target,
            sent: j.sent,
            unix_ms: j.unix_ms,
            sig: j.sig,
        })
    }
}

/// A target a share can be held to: `bits` decoded as Bitcoin Core's
/// `SetCompact` does, `None` when negative, past 256 bits, or zero (which no
/// hash meets).
fn usable_target(bits: u32) -> Option<target::U256> {
    target::from_compact_checked(bits).filter(|t| !t.is_zero())
}

impl AccountReceipt {
    /// An unsigned version-1 receipt (all-zero signature).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hub_npub: Key32,
        miner_npub: Key32,
        share_hash: Key32,
        local_target: u32,
        account_id: Key32,
        pool_target: u32,
        sent: bool,
        unix_ms: u64,
    ) -> Self {
        AccountReceipt {
            version: ACCOUNT_RECEIPT_V1,
            hub_npub,
            miner_npub,
            share_hash,
            local_target,
            account_id,
            pool_target,
            sent,
            unix_ms,
            sig: [0; 64],
        }
    }

    /// The signed body: [`ACCOUNT_RECEIPT_BODY_LEN`] bytes.
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.version)
            .raw(&self.hub_npub.0)
            .raw(&self.miner_npub.0)
            .raw(&self.share_hash.0)
            .u32(self.local_target)
            .raw(&self.account_id.0)
            .u32(self.pool_target)
            .u8(u8::from(self.sent))
            .u64(self.unix_ms);
        w.into_inner()
    }

    pub fn digest(&self) -> Hash32 {
        tagged_hash(tags::ACCOUNT_RECEIPT, &self.body_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        self.sig = key.sign_digest(&self.digest());
    }

    /// The signature is `hub_npub`'s over a version-1 body.
    pub fn verify(&self) -> bool {
        self.version == ACCOUNT_RECEIPT_V1
            && verify_digest(&self.hub_npub, &self.digest(), &self.sig)
    }

    /// The body and its signature: [`ACCOUNT_RECEIPT_LEN`] bytes.
    pub fn to_bytes(&self) -> [u8; ACCOUNT_RECEIPT_LEN] {
        let mut out = [0u8; ACCOUNT_RECEIPT_LEN];
        out[..ACCOUNT_RECEIPT_BODY_LEN].copy_from_slice(&self.body_bytes());
        out[ACCOUNT_RECEIPT_BODY_LEN..].copy_from_slice(&self.sig);
        out
    }

    /// Decode exactly [`ACCOUNT_RECEIPT_LEN`] bytes: version 1 only, `sent` 0 or
    /// 1. The signature is not checked here ([`Self::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        if r.u8()? != ACCOUNT_RECEIPT_V1 {
            return Err(DecodeError::Invalid("account receipt version"));
        }
        let hub_npub = Key32(r.array()?);
        let miner_npub = Key32(r.array()?);
        let share_hash = Key32(r.array()?);
        let local_target = r.u32()?;
        let account_id = Key32(r.array()?);
        let pool_target = r.u32()?;
        let sent = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::Invalid("account receipt sent")),
        };
        let out = AccountReceipt {
            version: ACCOUNT_RECEIPT_V1,
            hub_npub,
            miner_npub,
            share_hash,
            local_target,
            account_id,
            pool_target,
            sent,
            unix_ms: r.u64()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(out)
    }

    /// Whether the share meets the pool's target, `share_hash` read as a
    /// little-endian number ([`target::meets`], as for every share). `None` when
    /// `pool_target` is no usable target: negative, past 256 bits, or zero.
    /// Rule 11 (a): `Some(true)` needs `sent`.
    pub fn meets_pool_target(&self) -> Option<bool> {
        usable_target(self.pool_target).map(|t| target::meets(&self.share_hash.0, t))
    }

    /// The share's weight, [`target::share_weight`] of `local_target`; `None` when
    /// `local_target` is no usable target, which `share_weight` alone would count
    /// as `u64::MAX` of work.
    pub fn share_weight(&self) -> Option<u64> {
        usable_target(self.local_target).map(|_| target::share_weight(self.local_target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(sent: bool) -> AccountReceipt {
        let hub = SigningKey::from_seed("account-test-hub");
        let mut r = AccountReceipt::new(
            hub.pubkey(),
            Key32([2; 32]),
            Key32([3; 32]),
            0x1d00_ffff,
            pool_account_id("pool.example", "alice.s19"),
            0x1c00_ffff,
            sent,
            1_762_563_600_123,
        );
        r.sign(&hub);
        r
    }

    #[test]
    fn layout_round_trip_and_signature() {
        let r = receipt(true);
        let b = r.to_bytes();
        assert_eq!(b.len(), 210);
        assert_eq!(r.body_bytes().len(), 146);
        assert_eq!(b[0], 1);
        assert_eq!(b[1 + 32 * 3 + 4 + 32 + 4], 1, "sent byte");
        assert_eq!(AccountReceipt::from_bytes(&b).unwrap(), r);
        assert!(r.verify());
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<AccountReceipt>(&json).unwrap(), r);
        let mut bad = r.clone();
        bad.sent = false;
        assert!(!bad.verify());
    }

    #[test]
    fn refuses_bad_bytes() {
        let b = receipt(false).to_bytes();
        let with = |i: usize, v: u8| {
            let mut c = b;
            c[i] = v;
            AccountReceipt::from_bytes(&c)
        };
        let version = Err(DecodeError::Invalid("account receipt version"));
        assert_eq!(with(0, 2), version);
        assert_eq!(with(0, 0), version);
        assert_eq!(
            with(137, 2),
            Err(DecodeError::Invalid("account receipt sent"))
        );
        assert_eq!(AccountReceipt::from_bytes(&b[..209]), Err(DecodeError::Eof));
        assert_eq!(AccountReceipt::from_bytes(&[]), Err(DecodeError::Eof));
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(
            AccountReceipt::from_bytes(&long),
            Err(DecodeError::Trailing(1))
        );
        // JSON: another version, or an unknown field, is refused too.
        let mut v = serde_json::to_value(receipt(false)).unwrap();
        v["version"] = 2.into();
        assert!(serde_json::from_value::<AccountReceipt>(v).is_err());
        let mut v = serde_json::to_value(receipt(false)).unwrap();
        v["extra"] = 1.into();
        assert!(serde_json::from_value::<AccountReceipt>(v).is_err());
        // Only an object: the ten fields as a positional array are refused.
        let v = serde_json::to_value(receipt(false)).unwrap();
        let fields = [
            "version",
            "hub_npub",
            "miner_npub",
            "share_hash",
            "local_target",
            "account_id",
            "pool_target",
            "sent",
            "unix_ms",
            "sig",
        ];
        let array = serde_json::Value::Array(fields.iter().map(|k| v[*k].clone()).collect());
        assert!(serde_json::from_value::<AccountReceipt>(array.clone()).is_err());
        assert!(serde_json::from_str::<AccountReceipt>(&array.to_string()).is_err());
        // -0 is no unsigned integer.
        let text = serde_json::to_string(&v).unwrap();
        let minus = text.replacen(
            &format!("\"unix_ms\":{}", v["unix_ms"]),
            "\"unix_ms\":-0",
            1,
        );
        assert_ne!(minus, text);
        assert!(serde_json::from_str::<AccountReceipt>(&minus).is_err());
        // A struct holding another version never verifies, even signed.
        let mut r = receipt(false);
        r.version = 2;
        r.sign(&SigningKey::from_seed("account-test-hub"));
        assert!(!r.verify());
    }

    #[test]
    fn pool_target_reads_the_hash_little_endian() {
        let mut r = receipt(false);
        r.pool_target = 0x1d00_ffff; // 0xffff << 208
        let t = target::from_compact(r.pool_target);
        let mut at = [0u8; 32];
        t.to_little_endian(&mut at);
        r.share_hash = Key32(at);
        assert_eq!(r.meets_pool_target(), Some(true), "equal meets");
        (t + 1).to_little_endian(&mut at);
        r.share_hash = Key32(at);
        assert_eq!(r.meets_pool_target(), Some(false));
        // Small read big-endian, huge read little-endian: does not meet.
        let mut h = [0u8; 32];
        h[31] = 0x01;
        r.share_hash = Key32(h);
        assert_eq!(r.meets_pool_target(), Some(false));
        let mut h = [0u8; 32];
        h[0] = 0xff;
        r.share_hash = Key32(h);
        assert_eq!(r.meets_pool_target(), Some(true));
        for bits in [0u32, 0x1d00_0000, 0x0480_0001, 0x2301_0000] {
            r.pool_target = bits;
            assert_eq!(r.meets_pool_target(), None, "{bits:#x}");
        }
    }

    #[test]
    fn share_weight_of_the_local_target() {
        let mut r = receipt(false);
        r.local_target = 0x1d00_ffff;
        assert_eq!(r.share_weight(), Some(65_536));
        r.local_target = 0x1b04_04cb;
        assert_eq!(r.share_weight(), Some(target::share_weight(0x1b04_04cb)));
        for bits in [0u32, 0x0480_0001, 0x2301_0000] {
            r.local_target = bits;
            assert_eq!(r.share_weight(), None, "{bits:#x}");
        }
    }

    #[test]
    fn pool_users() {
        let long_ok = "a".repeat(64);
        for ok in [
            "alice.s19",
            "Alice.s19",
            "a",
            "0",
            "rig-1_b.c",
            &long_ok,
            "bc1",
            "tb1qnotanaddress",
            "alice.bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        ] {
            assert!(valid_pool_user(ok), "{ok}");
        }
        let long_bad = "a".repeat(65);
        for bad in [
            "",
            &long_bad,
            ".alice",
            "_a",
            "-a",
            "alice s19",
            "alice/s19",
            "sri/donate",
            "alice,split=1",
            "é",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ",
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.s19",
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2.rig1",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy.",
        ] {
            assert!(!valid_pool_user(bad), "{bad}");
        }
        assert_ne!(
            pool_account_id("pool.example", "Alice.s19"),
            pool_account_id("pool.example", "alice.s19")
        );
        let mut msg = b"pool.example".to_vec();
        msg.push(0);
        msg.extend_from_slice(b"alice.s19");
        assert_eq!(
            pool_account_id("pool.example", "alice.s19").0,
            tagged_hash("hashbridge/pool-account", &msg)
        );
    }
}
