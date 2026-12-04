//! `hubledger`: the consensus- and audit-critical data structures of a HashBridge hub.
//!
//! Everything a miner's auditor must reproduce bit-for-bit lives here: canonical
//! serialization (spec §6, little-endian fixed width), BIP-340 tagged hashes,
//! Schnorr receipts, ledger snapshots and their Merkle proofs, integer
//! score-based PPLNS (Phase plan 1.2), the per-miner payout split (audit rule 5),
//! and the small amount of Bitcoin serialization the hub needs to build coinbases.
//!
//! `tools/pyledger` is the second implementation; `fixtures/v1` pins both.

pub mod account;
pub mod btc;
pub mod canon;
pub mod due;
pub mod ehash;
pub mod fpps;
pub mod hash;
pub mod keyrot;
pub mod keys;
pub mod merkle;
pub mod nostr;
pub mod outage;
pub mod scoring;
pub mod ser;
pub mod split_auto;
pub mod target;
pub mod types;
pub mod util;

pub use account::{pool_account_id, valid_pool_user, AccountReceipt};
pub use hash::{sha256, sha256d, tagged_hash, Hash32};
pub use keys::{parse_pubkey, verify_digest, SigningKey};
pub use types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader, SNAPSHOT_V1, SNAPSHOT_V2};
pub use util::Key32;
