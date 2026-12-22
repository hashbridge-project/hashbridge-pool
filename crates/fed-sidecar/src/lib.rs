//! Federation side of HashBridge (spec §5, §7, §9; Phase plan 2.2–2.3).
//!
//! - [`payout`]: the consensus-critical coinbase split among hubs (ADR-003).
//! - [`ipc`]: the engine <-> sidecar message set, length-prefixed CBOR.
//! - [`federation`]: an in-memory sharechain that applies the validation rules and
//!   the payout rule. It stands in for the P2Poolv2 node until the share-format
//!   extension lands upstream (Phase 2.1); it has no P2P layer, uncles or retarget.
//! - [`p2pool`]: a real P2Poolv2 block's window and the hub's part of it (ADR-005).
//! - [`fold`], [`intern`]: the payout rule over a full window, its scripts interned.
//! - [`payee`]: per-share payee lists, the dust fold and the output cap (TDR 05).
//! - [`network`]: a federation's launch parameters and its id (phase plan 2.5).
//! - [`node_ipc`]: the hub <-> HashBridge node message set, version 2 (ADR-006).

pub mod federation;
pub mod fold;
pub mod intern;
pub mod ipc;
pub mod network;
pub mod node_ipc;
pub mod p2pool;
pub mod payee;
pub mod payout;
