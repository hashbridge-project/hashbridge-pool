//! `btcpool` / `btcagent` binary `ExMessage` (`0x7F`) wire codec.
//!
//! Verified against `btccom/btcpool` (`StratumSession.h`, `StratumSession.cc`,
//! `StratumMessageDispatcher.cc`, `StratumMinerBitcoin.cc`,
//! `StratumServerBitcoin.cc`, and `Stratum.h`).
//!
//! Frame layout (all multi-byte integers are little-endian):
//! ```text
//! | magic: u8 (0x7F) | cmd: u8 | len: u16 LE (total bytes incl. 4B header) | body... |
//! ```

use crate::error::{Error, Result};

/// Leading magic byte of every `btcpool`/`btcagent` binary frame (`CMD_MAGIC_NUMBER`).
pub const MAGIC: u8 = 0x7F;
/// Fixed header size: `magic (1) + cmd (1) + len (2)`.
pub const HEADER_LEN: usize = 4;
/// Highest valid `btcpool` agent session id (`0xFFFF` is reserved/invalid).
pub const MAX_SESSION_ID: u16 = 0xFFFE;

/// `btcpool` `StratumMessageDispatcher.cc` silently drops `REGISTER_WORKER`
/// frames outside `8..=100` bytes.
pub const MIN_REGISTER_FRAME_LEN: usize = 8;
pub const MAX_REGISTER_FRAME_LEN: usize = 100;
/// Encoder cap on `client_agent` bytes (`8 + 24 + 64 = 96 <= 100`).
pub const MAX_CLIENT_AGENT_LEN: usize = 24;
/// Encoder cap on `worker_name` bytes (`8 + 24 + 64 = 96 <= 100`).
pub const MAX_WORKER_NAME_LEN: usize = 64;

// Agent -> Pool commands.
pub const CMD_REGISTER_WORKER: u8 = 0x01;
pub const CMD_SUBMIT_SHARE: u8 = 0x02;
pub const CMD_SUBMIT_SHARE_WITH_TIME: u8 = 0x03;
pub const CMD_UNREGISTER_WORKER: u8 = 0x04;
pub const CMD_SUBMIT_SHARE_WITH_VER: u8 = 0x12;
pub const CMD_SUBMIT_SHARE_WITH_TIME_VER: u8 = 0x13;

// Pool -> Agent commands.
pub const CMD_MINING_SET_DIFF: u8 = 0x05;
pub const CMD_SUBMIT_RESPONSE: u8 = 0x10;

// Accepted `SUBMIT_RESPONSE` status codes (`Stratum.h:54-67`).
pub const STATUS_ACCEPT: i32 = 1_798_084_231;
pub const STATUS_ACCEPT_STALE: i32 = 950_395_421;
pub const STATUS_SOLVED: i32 = 1_422_486_894;
pub const STATUS_SOLVED_STALE: i32 = 1_713_984_938;

// Standard `btcpool`/Stratum rejection status codes.
pub const STATUS_JOB_NOT_FOUND_OR_STALE: i32 = 21;
pub const STATUS_DUPLICATE_SHARE: i32 = 22;
pub const STATUS_LOW_DIFFICULTY: i32 = 23;
pub const STATUS_UNAUTHORIZED: i32 = 24;
pub const STATUS_NOT_SUBSCRIBED: i32 = 25;
pub const STATUS_ILLEGAL_METHOD: i32 = 26;
pub const STATUS_ILLEGAL_PARAMS: i32 = 27;
pub const STATUS_IP_BANNED: i32 = 28;
pub const STATUS_INVALID_USERNAME: i32 = 29;
pub const STATUS_INTERNAL_ERROR: i32 = 30;
pub const STATUS_TIME_TOO_OLD: i32 = 31;
pub const STATUS_TIME_TOO_NEW: i32 = 32;
pub const STATUS_ILLEGAL_VERMASK: i32 = 33;
pub const STATUS_INVALID_SOLUTION: i32 = 34;
pub const STATUS_WRONG_NONCE_PREFIX: i32 = 35;
pub const STATUS_JOB_NOT_FOUND: i32 = 36;
pub const STATUS_STALE_SHARE: i32 = 37;

/// Sanitize a `client_agent` or `worker_name` string for `REGISTER_WORKER`:
/// keep printable ASCII excluding `'`, `"`, `\`, control characters, and NULs,
/// truncated to at most `max_len` bytes.
pub fn sanitize_ascii(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for b in s.bytes() {
        if out.len() >= max_len {
            break;
        }
        if (0x20..=0x7E).contains(&b) && b != b'\'' && b != b'"' && b != b'\\' {
            out.push(b as char);
        }
    }
    out
}

/// Whether a `SUBMIT_RESPONSE` status code indicates an accepted share.
pub fn is_accepted_status(status: i32) -> bool {
    matches!(
        status,
        STATUS_ACCEPT | STATUS_ACCEPT_STALE | STATUS_SOLVED | STATUS_SOLVED_STALE
    )
}

/// Map a `SUBMIT_RESPONSE` status code to a stable human-readable reason.
pub fn status_reason(status: i32) -> String {
    match status {
        STATUS_ACCEPT => "accepted".into(),
        STATUS_ACCEPT_STALE => "accepted-stale".into(),
        STATUS_SOLVED => "solved".into(),
        STATUS_SOLVED_STALE => "solved-stale".into(),
        STATUS_JOB_NOT_FOUND_OR_STALE => "job-not-found-or-stale".into(),
        STATUS_DUPLICATE_SHARE => "duplicate-share".into(),
        STATUS_LOW_DIFFICULTY => "low-difficulty".into(),
        STATUS_UNAUTHORIZED => "unauthorized".into(),
        STATUS_NOT_SUBSCRIBED => "not-subscribed".into(),
        STATUS_ILLEGAL_METHOD => "illegal-method".into(),
        STATUS_ILLEGAL_PARAMS => "illegal-params".into(),
        STATUS_IP_BANNED => "ip-banned".into(),
        STATUS_INVALID_USERNAME => "invalid-username".into(),
        STATUS_INTERNAL_ERROR => "internal-error".into(),
        STATUS_TIME_TOO_OLD => "time-too-old".into(),
        STATUS_TIME_TOO_NEW => "time-too-new".into(),
        STATUS_ILLEGAL_VERMASK => "illegal-vermask".into(),
        STATUS_INVALID_SOLUTION => "invalid-solution".into(),
        STATUS_WRONG_NONCE_PREFIX => "wrong-nonce-prefix".into(),
        STATUS_JOB_NOT_FOUND => "job-not-found".into(),
        STATUS_STALE_SHARE => "stale-share".into(),
        c => format!("status-{c}"),
    }
}

/// Difficulty encoded by `MINING_SET_DIFF`'s `diff_exp` (`2^diff_exp`), or
/// `None` if `diff_exp > 63`.
pub fn diff_from_exp(diff_exp: u8) -> Option<f64> {
    if diff_exp <= 63 {
        Some((1u64 << diff_exp) as f64)
    } else {
        None
    }
}

/// Parse a 4-byte `ExMessage` header, returning `(cmd, total_frame_len)`.
pub fn parse_header(hdr: [u8; HEADER_LEN]) -> Result<(u8, usize)> {
    if hdr[0] != MAGIC {
        return Err(Error::Parse(format!(
            "invalid ExMessage magic 0x{:02x}",
            hdr[0]
        )));
    }
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    if len < HEADER_LEN {
        return Err(Error::Parse(format!(
            "ExMessage length {len} is smaller than header ({HEADER_LEN})"
        )));
    }
    Ok((hdr[1], len))
}

/// A decoded `btcpool`/`btcagent` `ExMessage` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExFrame {
    /// `0x01`: register a downstream worker session id (`0..=0xFFFE`).
    RegisterWorker {
        session_id: u16,
        client_agent: String,
        worker_name: String,
    },
    /// `0x04`: unregister a downstream worker session id (`0..=0xFFFE`).
    UnregisterWorker { session_id: u16 },
    /// `0x02` / `0x03` / `0x12` / `0x13`: submit a share for a registered
    /// session id. `version_mask` is `final_version ^ job_version` (XOR).
    SubmitShare {
        short_job_id: u8,
        session_id: u16,
        ex_nonce2: u32,
        nonce: u32,
        ntime: Option<u32>,
        version_mask: Option<u32>,
    },
    /// `0x05`: pool sets per-session difficulty `2^diff_exp` for `session_ids`.
    MiningSetDiff { diff_exp: u8, session_ids: Vec<u16> },
    /// `0x10`: pool verdict for the share at wrapping submission `index`.
    SubmitResponse { index: u16, status: i32 },
}

impl ExFrame {
    /// Encode this frame into its exact wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            ExFrame::RegisterWorker {
                session_id,
                client_agent,
                worker_name,
            } => {
                if *session_id > MAX_SESSION_ID {
                    return Err(Error::Encode(format!(
                        "session_id 0x{session_id:04x} exceeds max 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                let agent = sanitize_ascii(client_agent, MAX_CLIENT_AGENT_LEN);
                let worker = sanitize_ascii(worker_name, MAX_WORKER_NAME_LEN);
                let len = HEADER_LEN + 2 + agent.len() + 1 + worker.len() + 1;
                debug_assert!((MIN_REGISTER_FRAME_LEN..=MAX_REGISTER_FRAME_LEN).contains(&len));
                let mut out = Vec::with_capacity(len);
                out.push(MAGIC);
                out.push(CMD_REGISTER_WORKER);
                out.extend_from_slice(&(len as u16).to_le_bytes());
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(agent.as_bytes());
                out.push(0);
                out.extend_from_slice(worker.as_bytes());
                out.push(0);
                Ok(out)
            }
            ExFrame::UnregisterWorker { session_id } => {
                if *session_id > MAX_SESSION_ID {
                    return Err(Error::Encode(format!(
                        "session_id 0x{session_id:04x} exceeds max 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                let mut out = Vec::with_capacity(6);
                out.push(MAGIC);
                out.push(CMD_UNREGISTER_WORKER);
                out.extend_from_slice(&6u16.to_le_bytes());
                out.extend_from_slice(&session_id.to_le_bytes());
                Ok(out)
            }
            ExFrame::SubmitShare {
                short_job_id,
                session_id,
                ex_nonce2,
                nonce,
                ntime,
                version_mask,
            } => {
                if *session_id > MAX_SESSION_ID {
                    return Err(Error::Encode(format!(
                        "session_id 0x{session_id:04x} exceeds max 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                let (cmd, len): (u8, u16) = match (ntime, version_mask) {
                    (None, None) => (CMD_SUBMIT_SHARE, 15),
                    (Some(_), None) => (CMD_SUBMIT_SHARE_WITH_TIME, 19),
                    (None, Some(_)) => (CMD_SUBMIT_SHARE_WITH_VER, 19),
                    (Some(_), Some(_)) => (CMD_SUBMIT_SHARE_WITH_TIME_VER, 23),
                };
                let mut out = Vec::with_capacity(len as usize);
                out.push(MAGIC);
                out.push(cmd);
                out.extend_from_slice(&len.to_le_bytes());
                out.push(*short_job_id);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&ex_nonce2.to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                if let Some(t) = ntime {
                    out.extend_from_slice(&t.to_le_bytes());
                }
                if let Some(v) = version_mask {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Ok(out)
            }
            ExFrame::MiningSetDiff {
                diff_exp,
                session_ids,
            } => {
                if *diff_exp > 63 {
                    return Err(Error::Encode(format!(
                        "diff_exp {diff_exp} exceeds maximum 63"
                    )));
                }
                let count = u16::try_from(session_ids.len())
                    .map_err(|_| Error::Encode("too many session_ids for u16 count".into()))?;
                let len_usize = 7usize
                    .checked_add((count as usize) * 2)
                    .ok_or_else(|| Error::Encode("MINING_SET_DIFF length overflow".into()))?;
                let len = u16::try_from(len_usize)
                    .map_err(|_| Error::Encode("MINING_SET_DIFF exceeds 65535 bytes".into()))?;
                let mut out = Vec::with_capacity(len_usize);
                out.push(MAGIC);
                out.push(CMD_MINING_SET_DIFF);
                out.extend_from_slice(&len.to_le_bytes());
                out.push(*diff_exp);
                out.extend_from_slice(&count.to_le_bytes());
                for sid in session_ids {
                    out.extend_from_slice(&sid.to_le_bytes());
                }
                Ok(out)
            }
            ExFrame::SubmitResponse { index, status } => {
                let mut out = Vec::with_capacity(10);
                out.push(MAGIC);
                out.push(CMD_SUBMIT_RESPONSE);
                out.extend_from_slice(&10u16.to_le_bytes());
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(&status.to_le_bytes());
                Ok(out)
            }
        }
    }

    /// Decode a complete `ExMessage` frame slice (`bytes.len() == len`).
    pub fn decode(bytes: &[u8]) -> Result<ExFrame> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Parse(format!(
                "truncated ExMessage header ({} bytes)",
                bytes.len()
            )));
        }
        let (cmd, len) = parse_header([bytes[0], bytes[1], bytes[2], bytes[3]])?;
        if bytes.len() != len {
            return Err(Error::Parse(format!(
                "ExMessage length mismatch: header says {len}, got {}",
                bytes.len()
            )));
        }
        match cmd {
            CMD_REGISTER_WORKER => {
                if !(MIN_REGISTER_FRAME_LEN..=MAX_REGISTER_FRAME_LEN).contains(&len) {
                    return Err(Error::Parse(format!(
                        "REGISTER_WORKER length {len} outside {MIN_REGISTER_FRAME_LEN}..={MAX_REGISTER_FRAME_LEN}"
                    )));
                }
                let session_id = u16::from_le_bytes([bytes[4], bytes[5]]);
                if session_id > MAX_SESSION_ID {
                    return Err(Error::Parse(format!(
                        "REGISTER_WORKER session_id 0x{session_id:04x} exceeds 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                let body = &bytes[6..len];
                if body.last() != Some(&0) {
                    return Err(Error::Parse(
                        "REGISTER_WORKER missing trailing NUL terminator".into(),
                    ));
                }
                let first_nul = body.iter().position(|&b| b == 0).ok_or_else(|| {
                    Error::Parse("REGISTER_WORKER missing client_agent NUL".into())
                })?;
                if first_nul == body.len() - 1 {
                    return Err(Error::Parse(
                        "REGISTER_WORKER missing worker_name NUL".into(),
                    ));
                }
                let agent_bytes = &body[..first_nul];
                let worker_bytes = &body[first_nul + 1..body.len() - 1];
                if worker_bytes.contains(&0) {
                    return Err(Error::Parse(
                        "REGISTER_WORKER contains embedded NUL in worker_name".into(),
                    ));
                }
                let client_agent = std::str::from_utf8(agent_bytes)
                    .map_err(|_| Error::Parse("REGISTER_WORKER client_agent is not UTF-8".into()))?
                    .to_string();
                let worker_name = std::str::from_utf8(worker_bytes)
                    .map_err(|_| Error::Parse("REGISTER_WORKER worker_name is not UTF-8".into()))?
                    .to_string();
                Ok(ExFrame::RegisterWorker {
                    session_id,
                    client_agent,
                    worker_name,
                })
            }
            CMD_UNREGISTER_WORKER => {
                if len != 6 {
                    return Err(Error::Parse(format!(
                        "UNREGISTER_WORKER length must be 6, got {len}"
                    )));
                }
                let session_id = u16::from_le_bytes([bytes[4], bytes[5]]);
                if session_id > MAX_SESSION_ID {
                    return Err(Error::Parse(format!(
                        "UNREGISTER_WORKER session_id 0x{session_id:04x} exceeds 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                Ok(ExFrame::UnregisterWorker { session_id })
            }
            CMD_SUBMIT_SHARE
            | CMD_SUBMIT_SHARE_WITH_TIME
            | CMD_SUBMIT_SHARE_WITH_VER
            | CMD_SUBMIT_SHARE_WITH_TIME_VER => {
                let expected = match cmd {
                    CMD_SUBMIT_SHARE => 15,
                    CMD_SUBMIT_SHARE_WITH_TIME | CMD_SUBMIT_SHARE_WITH_VER => 19,
                    CMD_SUBMIT_SHARE_WITH_TIME_VER => 23,
                    _ => unreachable!(),
                };
                if len != expected {
                    return Err(Error::Parse(format!(
                        "SUBMIT_SHARE cmd 0x{cmd:02x} length must be {expected}, got {len}"
                    )));
                }
                let short_job_id = bytes[4];
                let session_id = u16::from_le_bytes([bytes[5], bytes[6]]);
                if session_id > MAX_SESSION_ID {
                    return Err(Error::Parse(format!(
                        "SUBMIT_SHARE session_id 0x{session_id:04x} exceeds 0x{MAX_SESSION_ID:04x}"
                    )));
                }
                let ex_nonce2 = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
                let nonce = u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]);
                let (ntime, version_mask) = match cmd {
                    CMD_SUBMIT_SHARE => (None, None),
                    CMD_SUBMIT_SHARE_WITH_TIME => (
                        Some(u32::from_le_bytes([
                            bytes[15], bytes[16], bytes[17], bytes[18],
                        ])),
                        None,
                    ),
                    CMD_SUBMIT_SHARE_WITH_VER => (
                        None,
                        Some(u32::from_le_bytes([
                            bytes[15], bytes[16], bytes[17], bytes[18],
                        ])),
                    ),
                    CMD_SUBMIT_SHARE_WITH_TIME_VER => (
                        Some(u32::from_le_bytes([
                            bytes[15], bytes[16], bytes[17], bytes[18],
                        ])),
                        Some(u32::from_le_bytes([
                            bytes[19], bytes[20], bytes[21], bytes[22],
                        ])),
                    ),
                    _ => unreachable!(),
                };
                Ok(ExFrame::SubmitShare {
                    short_job_id,
                    session_id,
                    ex_nonce2,
                    nonce,
                    ntime,
                    version_mask,
                })
            }
            CMD_MINING_SET_DIFF => {
                if len < 7 {
                    return Err(Error::Parse(format!(
                        "MINING_SET_DIFF length {len} is less than 7"
                    )));
                }
                let diff_exp = bytes[4];
                if diff_exp > 63 {
                    return Err(Error::Parse(format!(
                        "MINING_SET_DIFF diff_exp {diff_exp} exceeds 63"
                    )));
                }
                let count = u16::from_le_bytes([bytes[5], bytes[6]]) as usize;
                let expected = 7usize
                    .checked_add(count * 2)
                    .ok_or_else(|| Error::Parse("MINING_SET_DIFF length overflow".into()))?;
                if len != expected {
                    return Err(Error::Parse(format!(
                        "MINING_SET_DIFF length {len} != 7 + 2 * {count}"
                    )));
                }
                let mut session_ids = Vec::with_capacity(count);
                for i in 0..count {
                    let off = 7 + i * 2;
                    session_ids.push(u16::from_le_bytes([bytes[off], bytes[off + 1]]));
                }
                Ok(ExFrame::MiningSetDiff {
                    diff_exp,
                    session_ids,
                })
            }
            CMD_SUBMIT_RESPONSE => {
                if len != 10 {
                    return Err(Error::Parse(format!(
                        "SUBMIT_RESPONSE length must be 10, got {len}"
                    )));
                }
                let index = u16::from_le_bytes([bytes[4], bytes[5]]);
                let status = i32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
                Ok(ExFrame::SubmitResponse { index, status })
            }
            other => Err(Error::Parse(format!("unknown ExMessage cmd 0x{other:02x}"))),
        }
    }
}
