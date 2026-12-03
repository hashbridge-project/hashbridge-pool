//! Stratum V1 + `btcpool`/`btcagent` (`0x7F` `ExMessage`) client library and
//! deterministic mock pool simulator for the HashBridge hub.
//!
//! Layout:
//! - [`exmsg`]: exact `btcpool`/`btcagent` binary `ExMessage` (`0x7F`) codec.
//! - [`coinbase`]: Stratum V1 coinbase slicing (`sv1_parts`), `extranonce2`
//!   encoding (`encode_sv1_en2`), `short_job_id` parsing, and Bitcoin header /
//!   PoW helpers.
//! - [`wire`]: bounded interleaved JSON-RPC line + `0x7F` binary frame
//!   reader/writer.
//! - [`client`]: async upstream client ([`connect`]) with `Auto`/`BtcAgent`/
//!   `Off` negotiation, [`Sv1Handle`], and [`Event`] stream.
//! - [`sim`]: in-process deterministic [`sim::MockSv1Pool`] implementing both
//!   authentic `btcpool` agent mode and standard Stratum V1 pools.

pub mod client;
pub mod coinbase;
pub mod error;
pub mod exmsg;
#[cfg(feature = "sim")]
pub mod sim;
pub mod wire;

pub use client::{
    connect, AgentMode, ClientConfig, Event, NegotiatedMode, PoolJob, SessionInfo, Sv1Handle,
    Sv1Share,
};
pub use coinbase::{encode_sv1_en2, short_job_id, sv1_parts, Hash32};
pub use error::{Error, Result};
pub use exmsg::ExFrame;
pub use wire::{WireMsg, WireReader, WireWriter};
