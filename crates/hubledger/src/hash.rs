use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];

/// Tags for BIP-340-style tagged hashes. Changing any of these is a format break.
pub mod tags {
    pub const RECEIPT: &str = "hubledger/receipt";
    pub const LEAF: &str = "hubledger/leaf";
    pub const ROOT: &str = "hubledger/root";
    pub const RESCALE: &str = "hubledger/rescale";
    pub const API: &str = "hubledger/api";
    /// Sharechain commitment carried in the coinbase (federation side).
    pub const SHARE_COMMIT: &str = "hashbridge/share-commit";
    /// The ledger id of a miner that mines as its payout address (ADR-006 §6).
    pub const ADDRESS_MINER: &str = "hashbridge/address-miner";
    /// An arrangement 2 receipt (B#6, `crate::account::AccountReceipt`).
    pub const ACCOUNT_RECEIPT: &str = "hubledger/account-receipt";
    /// A miner's own account at a pool: pool name, 0x00, pool user (B#6).
    pub const POOL_ACCOUNT: &str = "hashbridge/pool-account";
}

pub fn sha256(data: &[u8]) -> Hash32 {
    Sha256::digest(data).into()
}

pub fn sha256d(data: &[u8]) -> Hash32 {
    sha256(&sha256(data))
}

/// `SHA256(SHA256(tag) || SHA256(tag) || msg)` as in BIP-340.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> Hash32 {
    let t = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty() {
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn tagged_hash_matches_manual() {
        let t = sha256(b"x");
        let mut m = Vec::new();
        m.extend_from_slice(&t);
        m.extend_from_slice(&t);
        m.extend_from_slice(b"abc");
        assert_eq!(tagged_hash("x", b"abc"), sha256(&m));
    }
}
