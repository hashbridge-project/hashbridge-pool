//! Hub <-> HashBridge node IPC, version 3 (ADR-006 steps 3 and 4, amending
//! spec §9).
//!
//! The node owns the template. The hub names its payout address once and its
//! snapshot root, with the snapshot's payee list (TDR 05), before each job
//! refresh; the node pushes work that commits both and takes the hub-shares
//! that meet the share chain target. Version 3 adds the list to `SetRoot`, and
//! a `SubmitResult` says `share: true` only once the share chain accepted the
//! share.
//! Framing is the same as [`crate::ipc`]: a 4-byte big-endian length and a CBOR
//! envelope `{v, id, msg}`. Bytes travel as lowercase hex, and the work and
//! submit fields use their `mining.notify` / `mining.submit` encodings.
//! `fixtures/node-ipc-v3.txt` pins the bytes; the node's codec is checked
//! against the same file.

use serde::{Deserialize, Serialize};

pub const NODE_IPC_VERSION: u16 = 3;
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// A node that sees a heavier fork of its share chain it cannot follow says so: as the
/// `reason` of its `GET /health`, and at the start of an [`Msg::Error`] (B6, ADR-0007 §4).
pub const UNRESOLVABLE_FORK: &str = "unresolvable_heavier_fork";

/// The start of an [`Msg::Error`] that refuses one `SetRoot` and nothing else: the link stays
/// up, and the node stays on the last root it took. Any other error ends the link, and so
/// does this one at a hub from before it was reserved.
pub const ROOT_REFUSED: &str = "root_refused:";

/// The start of a `SubmitResult.reason` that is no verdict: the node has the share, and cannot
/// say yet whether the share chain takes it.
pub const PENDING: &str = "pending:";

/// The `SubmitResult.reason` of a share the node was sent before.
pub const DUPLICATE_SHARE: &str = "duplicate share";

/// The `SubmitResult.reason` of a share on a job the node does not know. A node that restarted
/// forgot its jobs, and may have the share all the same, from before.
pub const JOB_NOT_FOUND: &str = "job not found";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Msg {
    // hub -> node
    Hello {
        token: String,
        payout_address: String,
        agent: String,
    },
    SetRoot {
        snapshot_seq: u32,
        root: String,
        /// The snapshot's payee list (TDR 05 §4), sorted by script.
        payees: Vec<IpcPayee>,
    },
    Submit {
        job_id: String,
        extranonce2: String,
        ntime: String,
        nonce: String,
        version: String,
    },

    // node -> hub
    Welcome {
        extranonce1: String,
        extranonce2_size: u8,
        version_mask: u32,
        network: String,
        genesis: String,
        /// The rules the node was built with. A node from before it said so leaves them out,
        /// and a hub from before it asked passes over them: the version stays 3.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ruleset_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_payees: Option<usize>,
    },
    Work {
        job_id: String,
        prevhash: String,
        coinb1: String,
        coinb2: String,
        merkle_branch: Vec<String>,
        version: String,
        nbits: String,
        ntime: String,
        clean: bool,
        share_bits: u32,
        snapshot_seq: u32,
    },
    SubmitResult {
        job_id: String,
        hash: String,
        share: bool,
        block: bool,
        reason: Option<String>,
    },
    Error {
        message: String,
    },
}

/// A payee list entry: the script in hex and its part in units of 2^-32.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcPayee {
    pub script: String,
    pub part: u32,
}

impl From<&crate::payee::Payee> for IpcPayee {
    fn from(p: &crate::payee::Payee) -> Self {
        IpcPayee {
            script: hex::encode(&p.script),
            part: p.part,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u16,
    pub id: u64,
    pub msg: Msg,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeIpcError {
    #[error("frame too large: {0} bytes")]
    TooLarge(usize),
    #[error("cbor: {0}")]
    Cbor(String),
    #[error("version mismatch: got {0}, speak {NODE_IPC_VERSION}")]
    Version(u16),
}

pub fn encode(id: u64, msg: Msg) -> Vec<u8> {
    let env = Envelope {
        v: NODE_IPC_VERSION,
        id,
        msg,
    };
    let mut body = Vec::new();
    ciborium::ser::into_writer(&env, &mut body).expect("serializing to a Vec cannot fail");
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// The body length a frame header announces, refused above [`MAX_FRAME`].
pub fn frame_len(header: [u8; 4]) -> Result<usize, NodeIpcError> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(NodeIpcError::TooLarge(len));
    }
    Ok(len)
}

/// Decode a frame body, refusing other versions.
pub fn decode_body(body: &[u8]) -> Result<Envelope, NodeIpcError> {
    let env: Envelope =
        ciborium::de::from_reader(body).map_err(|e| NodeIpcError::Cbor(e.to_string()))?;
    if env.v != NODE_IPC_VERSION {
        return Err(NodeIpcError::Version(env.v));
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The messages behind `fixtures/node-ipc-v3.txt`, in its order.
    fn samples() -> Vec<Msg> {
        vec![
            Msg::Hello {
                token: "secret".into(),
                payout_address: "tb1qm33t2l8lxf0wwrezecsmze6f8545e0spjze50k".into(),
                agent: "hashbridge-hub/0.1".into(),
            },
            Msg::Welcome {
                extranonce1: "0a0b0c0d".into(),
                extranonce2_size: 8,
                version_mask: 0x1fffe000,
                network: "signet".into(),
                genesis: "f4b9c349ee321f9c06dfaa641d31ea1e4210c98fc1cc071b1c386eff4c31709c".into(),
                ruleset_version: None,
                max_payees: None,
            },
            Msg::SetRoot {
                snapshot_seq: 42,
                root: "11".repeat(32),
                payees: vec![
                    IpcPayee {
                        script: format!("0014{}", "44".repeat(20)),
                        part: 0x4000_0000,
                    },
                    IpcPayee {
                        script: format!("5120{}", "55".repeat(32)),
                        part: 7,
                    },
                ],
            },
            Msg::Work {
                job_id: "1a2b".into(),
                prevhash: "00".repeat(32),
                coinb1: "01000000".into(),
                coinb2: "ffffffff".into(),
                merkle_branch: vec!["22".repeat(32)],
                version: "20000000".into(),
                nbits: "1d00ffff".into(),
                ntime: "6720a1b0".into(),
                clean: true,
                share_bits: 0x1b384bd7,
                snapshot_seq: 42,
            },
            Msg::Submit {
                job_id: "1a2b".into(),
                extranonce2: "0000000100000002".into(),
                ntime: "6720a1b0".into(),
                nonce: "deadbeef".into(),
                version: "00002000".into(),
            },
            Msg::SubmitResult {
                job_id: "1a2b".into(),
                hash: "33".repeat(32),
                share: true,
                block: false,
                reason: None,
            },
            Msg::Error {
                message: "bad token".into(),
            },
        ]
    }

    /// Prints the vector lines; run with `-- --ignored --nocapture` after a
    /// deliberate change to the message set.
    #[test]
    #[ignore]
    fn print_vectors() {
        for (id, msg) in samples().into_iter().enumerate() {
            println!("{}", hex::encode(encode(id as u64, msg)));
        }
    }

    #[test]
    fn frames_match_the_shared_vectors() {
        let vectors: Vec<&str> = include_str!("../../../fixtures/node-ipc-v3.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect();
        let msgs = samples();
        assert_eq!(vectors.len(), msgs.len());
        for (id, (msg, vector)) in msgs.into_iter().zip(vectors).enumerate() {
            let frame = encode(id as u64, msg.clone());
            assert_eq!(hex::encode(&frame), vector);
            let len = frame_len(frame[..4].try_into().unwrap()).unwrap();
            assert_eq!(len, frame.len() - 4);
            let env = decode_body(&frame[4..]).unwrap();
            assert_eq!((env.id, env.msg), (id as u64, msg));
        }
    }

    /// `Welcome` as builds before the rules were added have it.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "type")]
    enum OldMsg {
        Welcome {
            extranonce1: String,
            extranonce2_size: u8,
            version_mask: u32,
            network: String,
            genesis: String,
        },
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct OldEnvelope {
        v: u16,
        id: u64,
        msg: OldMsg,
    }

    /// The rules in a `Welcome` are read by a hub that knows them, passed over by one that
    /// does not, and a node that names none sends the bytes it always sent.
    #[test]
    fn old_and_new_peers_read_each_others_welcome() {
        let new = |ruleset_version, max_payees| Msg::Welcome {
            extranonce1: "0a0b0c0d".into(),
            extranonce2_size: 8,
            version_mask: 0x1fffe000,
            network: "signet".into(),
            genesis: "00".repeat(32),
            ruleset_version,
            max_payees,
        };
        let old = OldEnvelope {
            v: NODE_IPC_VERSION,
            id: 1,
            msg: OldMsg::Welcome {
                extranonce1: "0a0b0c0d".into(),
                extranonce2_size: 8,
                version_mask: 0x1fffe000,
                network: "signet".into(),
                genesis: "00".repeat(32),
            },
        };
        let named = encode(1, new(Some(2), Some(16)));
        assert_eq!(
            decode_body(&named[4..]).unwrap().msg,
            new(Some(2), Some(16))
        );
        let read: OldEnvelope = ciborium::de::from_reader(&named[4..]).unwrap();
        assert_eq!(read, old, "an old hub");

        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&old, &mut bytes).unwrap();
        assert_eq!(bytes, encode(1, new(None, None))[4..], "an old node");
        assert_eq!(decode_body(&bytes).unwrap().msg, new(None, None));
    }

    #[test]
    fn refuses_large_frames_and_other_versions() {
        assert!(matches!(
            frame_len([0xff; 4]),
            Err(NodeIpcError::TooLarge(_))
        ));
        let mut v1 = Vec::new();
        ciborium::ser::into_writer(
            &Envelope {
                v: 2,
                id: 0,
                msg: Msg::Error {
                    message: "old".into(),
                },
            },
            &mut v1,
        )
        .unwrap();
        assert!(matches!(decode_body(&v1), Err(NodeIpcError::Version(2))));
    }
}
