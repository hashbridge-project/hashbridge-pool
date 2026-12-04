//! Stratum V2 client for the HashBridge hub's upstream path (TDR 06 §5.2, TDR 06a).
//!
//! The hub talks to an SV2 pool as a Job Declaration client in **full-template
//! mode**: one Noise connection to the pool's mining port (an extended channel
//! with `REQUIRES_WORK_SELECTION`) and one to its Job Declarator Server
//! (`DECLARE_TX_DATA`). For every job set the hub builds, [`client`] declares
//! the template (`DeclareMiningJob`, answering `ProvideMissingTransactions`),
//! turns the activated token into a custom job at once (`SetCustomMiningJob`),
//! and then forwards the hub's pool-target shares (`SubmitSharesExtended`),
//! reporting verdicts as they come (errors per share, successes in batches).
//!
//! Layout:
//! - [`noise`]: the Noise NX stream over TCP (initiator and responder), adapted
//!   from SRI's `noise_stream.rs`.
//! - [`key`]: authority keys in SRI's base58check format.
//! - [`msg`]: frame parsing and the small builders for SV2 field types.
//! - [`coinbase`]: the SV2 coinbase (extranonce last in the scriptSig), its
//!   legacy and SegWit splits, the pool's and the JDS's rebuilds, Merkle and
//!   header helpers.
//! - [`client`]: the session ([`client::connect`]) with a handle for commands
//!   and an event stream.
//! - `sim` (feature `sim`): a mock pool + JDS on SRI's own pool-side channel
//!   code, with fault flags, for tests here and in the hub's harness.
//!
//! The crate is pure protocol and coinbase bytes: it does not depend on any
//! other hub crate. All SRI crates are pinned to one release set (stratum
//! v1.12.0 / stratum-core 0.6.0, the set `pool_sv2` v0.8.0 runs).

pub mod client;
pub mod coinbase;
pub mod error;
pub mod key;
#[cfg(feature = "sim")]
pub mod miner;
pub mod msg;
pub mod noise;
#[cfg(feature = "sim")]
pub mod sim;

pub use binary_sv2;
pub use codec_sv2;
pub use common_messages_sv2;
pub use framing_sv2;
pub use mining_sv2;
pub use noise_sv2;
pub use parsers_sv2;

pub use client::{
    connect, ChannelInfo, ClientConfig, Event, JobId, JobRequest, JobStage, Share, Sv2Handle,
    TemplateTx,
};
pub use coinbase::{Hash32, Sv2Coinbase, TxOut};
pub use error::{Conn, Error};
pub use key::{
    encode_authority_pubkey, encode_authority_secret, parse_authority_pubkey,
    parse_authority_secret,
};
