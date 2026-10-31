//! Engine <-> sidecar IPC (spec §9): every message carries `{ v, id }`; frames are a
//! 4-byte big-endian length followed by canonical CBOR of the envelope.
//!
//! `CoinbaseSpec` returns the coinbase outputs and commitment rather than raw
//! coinbase bytes: the engine owns the scriptSig (height, extranonce, tag), the
//! sidecar owns the outputs, and the sidecar re-checks the assembled coinbase on
//! `HubShareFound`.

use hubledger::btc::TxOut;
use hubledger::util::{hex_array, hex_vec, Key32};
use serde::{Deserialize, Serialize};

pub const IPC_VERSION: u16 = 1;
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Msg {
    // engine -> sidecar
    TemplateUpdate {
        template_id: u64,
        height: u32,
        prev_hash: Key32,
        coinbase_value: u64,
        mintime: u32,
        snapshot_seq: u32,
        hub_ledger_root: Key32,
        donation_bps: u16,
    },
    HubShareFound {
        template_id: u64,
        job_id: u64,
        #[serde(with = "hex_array")]
        header: [u8; 80],
        #[serde(with = "hex_vec")]
        coinbase_tx: Vec<u8>,
        merkle_branch: Vec<Key32>,
        #[serde(with = "hex_vec")]
        extranonce1: Vec<u8>,
        #[serde(with = "hex_vec")]
        extranonce2: Vec<u8>,
        miner_npub: Key32,
    },
    BlockSubmitted {
        block_hash: Key32,
        template_id: u64,
        bitcoind_result: String,
    },

    // sidecar -> engine
    FederationParams {
        share_version: u8,
        federation_target: u32,
        window_shares: u32,
        uncle_depth: u32,
        fee_policy: String,
        #[serde(with = "hex_vec")]
        project_script: Vec<u8>,
    },
    CoinbaseSpec {
        template_id: u64,
        outputs: Vec<TxOut>,
        commitment: Key32,
        federation_target: u32,
    },
    HubShareAck {
        share_hash: Key32,
        accepted: bool,
        reason: Option<String>,
        snapshot_seq: u32,
    },
    SnapshotReferenced {
        snapshot_seq: u32,
        share_hash: Key32,
    },
    WindowPayout {
        block_hash: Key32,
        height: u32,
        paid: Vec<PaidShare>,
        donation_sats: u64,
        total_sats: u64,
    },
    PeerBlockFound {
        block_hash: Key32,
        #[serde(with = "hex_array")]
        header: [u8; 80],
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidShare {
    pub share_hash: Key32,
    pub snapshot_seq: u32,
    pub sats: u64,
    /// Scripts of the share's payee list that the block's coinbase paid
    /// directly (TDR 05 §4); the hub's ledger does not credit them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paid_on_chain: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u16,
    pub id: u64,
    pub msg: Msg,
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("frame too large: {0} bytes")]
    TooLarge(usize),
    #[error("incomplete frame")]
    Incomplete,
    #[error("cbor: {0}")]
    Cbor(String),
    #[error("version mismatch: got {0}, speak {IPC_VERSION}")]
    Version(u16),
}

pub fn encode(env: &Envelope) -> Vec<u8> {
    let mut body = Vec::new();
    ciborium::ser::into_writer(env, &mut body).expect("serializing to a Vec cannot fail");
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode one frame from the front of `buf`; returns the envelope and bytes consumed.
pub fn decode(buf: &[u8]) -> Result<(Envelope, usize), IpcError> {
    if buf.len() < 4 {
        return Err(IpcError::Incomplete);
    }
    let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    if len > MAX_FRAME {
        return Err(IpcError::TooLarge(len));
    }
    if buf.len() < 4 + len {
        return Err(IpcError::Incomplete);
    }
    let env: Envelope =
        ciborium::de::from_reader(&buf[4..4 + len]).map_err(|e| IpcError::Cbor(e.to_string()))?;
    if env.v != IPC_VERSION {
        return Err(IpcError::Version(env.v));
    }
    Ok((env, 4 + len))
}

/// Encode then decode: used by in-process links so every message crosses the
/// real wire format.
pub fn round_trip(id: u64, msg: Msg) -> Result<Msg, IpcError> {
    let frame = encode(&Envelope {
        v: IPC_VERSION,
        id,
        msg,
    });
    Ok(decode(&frame)?.0.msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let msgs = vec![
            Msg::TemplateUpdate {
                template_id: 7,
                height: 100,
                prev_hash: Key32([1; 32]),
                coinbase_value: 312_500_000,
                mintime: 5,
                snapshot_seq: 9,
                hub_ledger_root: Key32([2; 32]),
                donation_bps: 100,
            },
            Msg::HubShareFound {
                template_id: 7,
                job_id: 3,
                header: [4; 80],
                coinbase_tx: vec![1, 2, 3],
                merkle_branch: vec![Key32([5; 32])],
                extranonce1: vec![0, 0, 0, 1],
                extranonce2: vec![9, 9, 9, 9],
                miner_npub: Key32([6; 32]),
            },
            Msg::WindowPayout {
                block_hash: Key32([8; 32]),
                height: 101,
                paid: vec![PaidShare {
                    share_hash: Key32([1; 32]),
                    snapshot_seq: 2,
                    sats: 3,
                    paid_on_chain: vec![],
                }],
                donation_sats: 1,
                total_sats: 4,
            },
        ];
        let mut stream = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            stream.extend(encode(&Envelope {
                v: 1,
                id: i as u64,
                msg: m.clone(),
            }));
        }
        let mut pos = 0;
        for (i, m) in msgs.iter().enumerate() {
            let (env, used) = decode(&stream[pos..]).unwrap();
            assert_eq!(env.id, i as u64);
            assert_eq!(&env.msg, m);
            pos += used;
        }
        assert_eq!(pos, stream.len());
    }

    #[test]
    fn rejects_bad_frames() {
        assert!(matches!(decode(&[0, 0]), Err(IpcError::Incomplete)));
        assert!(matches!(
            decode(&[0xff, 0xff, 0xff, 0xff]),
            Err(IpcError::TooLarge(_))
        ));
        let mut f = encode(&Envelope {
            v: 2,
            id: 0,
            msg: Msg::Error {
                message: "x".into(),
            },
        });
        assert!(matches!(decode(&f), Err(IpcError::Version(2))));
        f.truncate(f.len() - 1);
        assert!(matches!(decode(&f), Err(IpcError::Incomplete)));
    }
}
