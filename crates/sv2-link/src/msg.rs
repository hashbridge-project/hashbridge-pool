//! Frame parsing and builders for SV2 field types (TDR 06a §3).
//!
//! Outbound messages are the `*Owned` structs of the subprotocol crates,
//! wrapped in their `parsers_sv2` enum and then in `AnyMessageOwned`; the
//! frame's message type, extension type (0) and channel bit come from
//! `IsSv2Message`, never set by hand.

use crate::coinbase::Hash32;
use crate::error::{dbg, Error, Result};
use binary_sv2::{
    B016MOwned, B0255Owned, B032Owned, B064KOwned, Seq0255Owned, Seq064KOwned, Str0255Owned,
    Sv2OptionOwned, U256Owned,
};
use codec_sv2::SerializedFrame;
use parsers_sv2::{
    AnyMessage, AnyMessageOwned, CommonMessagesOwned, IsSv2Message, JobDeclarationOwned,
    MiningOwned,
};

/// SV2 protocol version (the only one).
pub const PROTOCOL_VERSION: u16 = 2;

/// Mining protocol `SetupConnection.flags` bits.
pub const MINING_FLAG_REQUIRES_STANDARD_JOBS: u32 = 0b001;
pub const MINING_FLAG_REQUIRES_WORK_SELECTION: u32 = 0b010;
pub const MINING_FLAG_REQUIRES_VERSION_ROLLING: u32 = 0b100;

/// Mining protocol `SetupConnectionSuccess.flags` bits.
pub const MINING_SUCCESS_FLAG_REQUIRES_FIXED_VERSION: u32 = 0b001;

/// `SetupConnection.flags`, Mining protocol: REQUIRES_WORK_SELECTION (bit 1)
/// and REQUIRES_VERSION_ROLLING (bit 2), as SRI's JDC.
pub const MINING_FLAGS: u32 =
    MINING_FLAG_REQUIRES_WORK_SELECTION | MINING_FLAG_REQUIRES_VERSION_ROLLING;
/// `SetupConnection.flags`, Job Declaration protocol: DECLARE_TX_DATA (bit 0),
/// i.e. full-template mode. SRI's JDS refuses a connection without it.
pub const JDS_FLAGS_FULL_TEMPLATE: u32 = 0b1;

/// Parses an inbound frame (no TLV extensions negotiated).
pub fn parse_frame(mut f: SerializedFrame) -> Result<AnyMessageOwned> {
    let h = f.header();
    let m = AnyMessage::try_from((h, f.payload())).map_err(|e| Error::Parse(e.to_string()))?;
    Ok(m.into_owned())
}

/// Parses an inbound frame from an untrusted downstream mining client.
/// Rejects non-zero extension types and any message type outside the
/// client-to-server Common/Mining subset before deserializing the payload.
pub fn parse_downstream_mining_frame(mut f: SerializedFrame) -> Result<AnyMessageOwned> {
    let h = f.header();
    // Bit 15 of `ext_type()` is the SV2 `channel_msg` flag; bits 0..14 carry
    // the extension type (0 = core Common + Mining protocols).
    let ext = h.ext_type() & 0x7fff;
    if ext != 0 {
        return Err(Error::Protocol(format!(
            "unsupported SV2 extension type 0x{ext:04x}"
        )));
    }
    let msg_type = h.msg_type();
    if !matches!(
        msg_type,
        common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION
            | mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL
            | mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL
            | mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL
            | mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL
            | mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD
            | mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED
    ) {
        return Err(Error::Protocol(format!(
            "disallowed downstream SV2 message type 0x{msg_type:02x}"
        )));
    }
    let m = AnyMessage::try_from((h, f.payload())).map_err(|e| Error::Parse(e.to_string()))?;
    Ok(m.into_owned())
}

/// A short name for logs ("DeclareMiningJob", …).
pub fn name(m: &AnyMessageOwned) -> &'static str {
    parsers_sv2::message_type_to_name(m.message_type())
}

pub fn common(m: impl Into<CommonMessagesOwned>) -> AnyMessageOwned {
    AnyMessageOwned::Common(m.into())
}

pub fn mining(m: MiningOwned) -> AnyMessageOwned {
    AnyMessageOwned::Mining(m)
}

pub fn jd(m: JobDeclarationOwned) -> AnyMessageOwned {
    AnyMessageOwned::JobDeclaration(m)
}

pub fn str0255(s: &str) -> Result<Str0255Owned> {
    Str0255Owned::try_from(s).map_err(|e| Error::Encode(format!("STR0_255: {}", dbg(e))))
}

pub fn b032(v: Vec<u8>) -> Result<B032Owned> {
    B032Owned::try_from(v).map_err(|e| Error::Encode(format!("B0_32: {}", dbg(e))))
}

pub fn b0255(v: Vec<u8>) -> Result<B0255Owned> {
    B0255Owned::try_from(v).map_err(|e| Error::Encode(format!("B0_255: {}", dbg(e))))
}

pub fn b064k(v: Vec<u8>) -> Result<B064KOwned> {
    B064KOwned::try_from(v).map_err(|e| Error::Encode(format!("B0_64K: {}", dbg(e))))
}

pub fn b016m(v: Vec<u8>) -> Result<B016MOwned> {
    B016MOwned::try_from(v).map_err(|e| Error::Encode(format!("B0_16M: {}", dbg(e))))
}

pub fn u256(h: &Hash32) -> U256Owned {
    U256Owned::from(*h)
}

pub fn sv2_option_u32(v: Option<u32>) -> Sv2OptionOwned<u32> {
    Sv2OptionOwned::new(v)
}

pub fn seq064k_u256(v: &[Hash32]) -> Result<Seq064KOwned<U256Owned>> {
    Seq064KOwned::new(v.iter().map(u256).collect())
        .map_err(|e| Error::Encode(format!("SEQ0_64K: {}", dbg(e))))
}

pub fn seq0255_u256(v: &[Hash32]) -> Result<Seq0255Owned<U256Owned>> {
    Seq0255Owned::new(v.iter().map(u256).collect())
        .map_err(|e| Error::Encode(format!("SEQ0_255: {}", dbg(e))))
}

/// A `STR0_255`/`B0_255` error code as text.
pub fn text(s: &Str0255Owned) -> String {
    String::from_utf8_lossy(s.as_bytes()).into_owned()
}

pub fn hash(u: &U256Owned) -> Hash32 {
    u.to_array()
}
