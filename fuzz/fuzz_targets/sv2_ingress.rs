//! Coverage-guided fuzz target for native downstream Stratum V2 Noise ingress
//! (`sv2_link::msg`, `hub_api::sv2_ingress::Conn`, and `sv2_link` Noise NX
//! responder handshake).
//!
//! Byte 0 selects the entry point (mod 3):
//! - 0: Raw frame bytes + synthetic 6-byte headers into `parse_downstream_mining_frame`,
//!      plus `parse_user_identity` grammar invariants.
//! - 1: `arbitrary`-built sequence of valid Common/Mining messages mixed with raw
//!      frames, feeds, share verdicts, idle ticks, and ack flushes into `FuzzConn`.
//! - 2: Arbitrary initiator handshake bytes into `Handshake::responder(...).step_1`
//!      and `NoiseDecoder::next_handshake_frame` / `next_transport_frame`.
#![no_main]

use arbitrary::{Result, Unstructured};
use hub_api::sv2_ingress::{
    fuzz_support::{FuzzConn, FuzzOut},
    parse_user_identity, MAX_DOWNSTREAM_PAYLOAD,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use std::time::Duration;
use sv2_link::codec_sv2::{Handshake, MessageFrame, NoiseDecoder, NoiseEncoder, SerializedFrame};
use sv2_link::common_messages_sv2::{
    Protocol, SetupConnectionOwned, MESSAGE_TYPE_SETUP_CONNECTION,
};
use sv2_link::framing_sv2::SV2_FRAME_HEADER_SIZE;
use sv2_link::key::{parse_authority_pubkey, parse_authority_secret, SRI_EXAMPLE_AUTHORITY};
use sv2_link::mining_sv2::{
    CloseChannelOwned, OpenExtendedMiningChannelOwned, OpenStandardMiningChannelOwned,
    SubmitSharesExtendedOwned, SubmitSharesStandardOwned, UpdateChannelOwned,
    MESSAGE_TYPE_CLOSE_CHANNEL, MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL,
    MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL, MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED,
    MESSAGE_TYPE_SUBMIT_SHARES_STANDARD, MESSAGE_TYPE_UPDATE_CHANNEL,
};
use sv2_link::msg;
use sv2_link::noise_sv2::{Responder, ELLSWIFT_ENCODING_SIZE};
use sv2_link::parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, MiningOwned};

fn authority_kp() -> &'static ([u8; 32], [u8; 32]) {
    static KP: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    KP.get_or_init(|| {
        let pk = parse_authority_pubkey(SRI_EXAMPLE_AUTHORITY.0).expect("example authority pubkey");
        let sk = parse_authority_secret(SRI_EXAMPLE_AUTHORITY.1).expect("example authority secret");
        (pk, sk)
    })
}

fn check_allowed_downstream_frame(raw: &[u8]) {
    if raw.len() > MAX_DOWNSTREAM_PAYLOAD + SV2_FRAME_HEADER_SIZE {
        return;
    }
    let Ok(frame) = SerializedFrame::from_bytes(raw.to_vec()) else {
        return;
    };
    let h = frame.header();
    let ext = h.ext_type() & 0x7fff;
    let msg_type = h.msg_type();
    if let Ok(m) = msg::parse_downstream_mining_frame(frame) {
        assert_eq!(ext, 0, "accepted non-zero extension type 0x{ext:04x}");
        assert!(
            matches!(
                msg_type,
                MESSAGE_TYPE_SETUP_CONNECTION
                    | MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL
                    | MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL
                    | MESSAGE_TYPE_UPDATE_CHANNEL
                    | MESSAGE_TYPE_CLOSE_CHANNEL
                    | MESSAGE_TYPE_SUBMIT_SHARES_STANDARD
                    | MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED
            ),
            "accepted disallowed message type 0x{msg_type:02x}"
        );
        // Re-encoding a successfully decoded downstream message must not panic.
        let _ = MessageFrame::<AnyMessageOwned>::try_from(m);
    }
}

fn fuzz_frames_and_identity(rest: &[u8]) {
    // 1. Raw bytes directly into SerializedFrame + parse_downstream_mining_frame.
    check_allowed_downstream_frame(rest);

    // 2. Fix up the 24-bit payload length in the 6-byte SV2 header so libFuzzer
    //    explores all message payload decoders directly.
    if rest.len() >= SV2_FRAME_HEADER_SIZE
        && rest.len() <= MAX_DOWNSTREAM_PAYLOAD + SV2_FRAME_HEADER_SIZE
    {
        let mut framed = rest.to_vec();
        let plen = (framed.len() - SV2_FRAME_HEADER_SIZE) as u32;
        let lb = plen.to_le_bytes();
        framed[3] = lb[0];
        framed[4] = lb[1];
        framed[5] = lb[2];
        check_allowed_downstream_frame(&framed);
        // Also test with ext=0 forced so all 7 message types get deep coverage.
        framed[0] = 0;
        framed[1] &= 0x80;
        check_allowed_downstream_frame(&framed);
    }

    // 3. Fuzz user_identity grammar invariants.
    if let Ok(s) = std::str::from_utf8(rest) {
        if let Ok((user, opts)) = parse_user_identity(s) {
            assert!(!user.is_empty());
            assert!(s.len() <= 255);
            assert!(opts.len() <= 128);
            assert!(!opts.contains('?'));
            assert!(!s.bytes().any(|b| b.is_ascii_control()));
        }
    }
}

fn s255(u: &mut Unstructured, max_len: usize) -> Result<sv2_link::binary_sv2::Str0255Owned> {
    let n = u.int_in_range(0..=max_len.min(255))?;
    let mut b = vec![0u8; n];
    u.fill_buffer(&mut b)?;
    let text = String::from_utf8_lossy(&b);
    let truncated: String = text.chars().take(max_len).collect();
    let bounded = if truncated.len() > 255 {
        &truncated[..truncated.floor_char_boundary(255)]
    } else {
        &truncated
    };
    Ok(msg::str0255(bounded).unwrap_or_else(|_| msg::str0255("x").unwrap()))
}

fn pick_identity(u: &mut Unstructured) -> Result<sv2_link::binary_sv2::Str0255Owned> {
    match u.int_in_range(0u8..=9)? {
        0 => Ok(msg::str0255("alice.rig1").unwrap()),
        1 => Ok(msg::str0255("alice.rig2?split=50").unwrap()),
        2 => Ok(msg::str0255("alice.rig3?split=auto").unwrap()),
        3 => Ok(msg::str0255("alice.rig4?path=federation").unwrap()),
        4 => Ok(msg::str0255("alice.rig5?path=upstream").unwrap()),
        5 => Ok(msg::str0255("baduser.rig").unwrap()),
        6 => Ok(msg::str0255("alice?split=50?extra").unwrap()),
        7 => Ok(msg::str0255("?split=50").unwrap()),
        8 => Ok(msg::str0255("").unwrap()),
        _ => s255(u, 64),
    }
}

fn pick_channel_id(u: &mut Unstructured, conn: &FuzzConn) -> Result<u32> {
    let ids = conn.channel_ids();
    if !ids.is_empty() && u.ratio(3, 4)? {
        let idx = u.int_in_range(0..=(ids.len() - 1))?;
        Ok(ids[idx])
    } else {
        u.arbitrary()
    }
}

fn check_reply_targets(
    out: &[FuzzOut],
    expected_req: Option<u32>,
    expected_ch: Option<u32>,
    was_closed: bool,
    max_channels: usize,
) {
    if was_closed {
        assert!(out.is_empty(), "emitted output after connection closed");
        return;
    }
    assert!(
        out.len() <= max_channels.saturating_mul(4).saturating_add(16),
        "unbounded output burst: {}",
        out.len()
    );
    let mut opened_cid: Option<u32> = None;
    for item in out {
        if let FuzzOut::Send(m) = item {
            match m {
                AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(ok)) => {
                    if let Some(r) = expected_req {
                        assert_eq!(ok.request_id, r);
                    }
                    opened_cid = Some(ok.channel_id);
                }
                AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(ok)) => {
                    if let Some(r) = expected_req {
                        assert_eq!(ok.request_id, r);
                    }
                    opened_cid = Some(ok.channel_id);
                }
                AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)) => {
                    if let Some(r) = expected_req {
                        assert_eq!(e.request_id, r);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::UpdateChannelError(e)) => {
                    if let Some(c) = expected_ch {
                        assert_eq!(e.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)) => {
                    if let Some(c) = expected_ch {
                        assert_eq!(e.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(ok)) => {
                    if let Some(c) = expected_ch {
                        assert_eq!(ok.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::SetTarget(t)) => {
                    if let Some(c) = opened_cid.or(expected_ch) {
                        assert_eq!(t.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j)) => {
                    if let Some(c) = opened_cid.or(expected_ch) {
                        assert_eq!(j.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j)) => {
                    if let Some(c) = opened_cid.or(expected_ch) {
                        assert_eq!(j.channel_id, c);
                    }
                }
                AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(p)) => {
                    if let Some(c) = opened_cid.or(expected_ch) {
                        assert_eq!(p.channel_id, c);
                    }
                }
                AnyMessageOwned::Common(
                    CommonMessagesOwned::SetupConnectionSuccess(_)
                    | CommonMessagesOwned::SetupConnectionError(_),
                ) => {}
                _ => {}
            }
        }
    }
}

fn fuzz_conn_sequence(u: &mut Unstructured) -> Result<()> {
    let path = match u.int_in_range(0u8..=2)? {
        0 => "federation",
        1 => "upstream",
        _ => "split",
    };
    let max_workers = u.int_in_range(0u32..=16)?;
    let with_initial_jobs: bool = u.arbitrary()?;
    let narrow_mask: bool = u.arbitrary()?;
    let overflow_en1: bool = u.arbitrary()?;

    let mut conn = FuzzConn::new(
        path,
        max_workers,
        with_initial_jobs,
        narrow_mask,
        overflow_en1,
    );
    let max_ch = conn.max_channels();
    let steps = u.int_in_range(1usize..=64)?;
    let mut next_job_id: u64 = 10;

    for _ in 0..steps {
        let was_closed = conn.is_closed();
        let op = u.int_in_range(0u8..=10)?;
        let mut expected_req = None;
        let mut expected_ch = None;

        let out = match op {
            0 => {
                let proto = match u.int_in_range(0u8..=4)? {
                    0..=3 => Protocol::MiningProtocol,
                    _ => Protocol::JobDeclarationProtocol,
                };
                let min_v = if u.ratio(3, 4)? { 2 } else { u.arbitrary()? };
                let max_v = if u.ratio(3, 4)? { 2 } else { u.arbitrary()? };
                let flags: u32 = if u.ratio(3, 4)? {
                    u.int_in_range(0u32..=7)?
                } else {
                    u.arbitrary()?
                };
                conn.on_message(msg::common(SetupConnectionOwned {
                    protocol: proto,
                    min_version: min_v,
                    max_version: max_v,
                    flags,
                    endpoint_host: s255(u, 32)?,
                    endpoint_port: u.arbitrary()?,
                    vendor: s255(u, 16)?,
                    hardware_version: s255(u, 16)?,
                    firmware: s255(u, 16)?,
                    device_id: s255(u, 16)?,
                }))
            }
            1 => {
                let req_id: u32 = u.arbitrary()?;
                expected_req = Some(req_id);
                let target: [u8; 32] = if u.ratio(3, 4)? {
                    [0xff; 32]
                } else {
                    u.arbitrary()?
                };
                conn.on_message(msg::mining(MiningOwned::OpenStandardMiningChannel(
                    OpenStandardMiningChannelOwned {
                        request_id: req_id,
                        user_identity: pick_identity(u)?,
                        nominal_hash_rate: u.arbitrary()?,
                        max_target: msg::u256(&target),
                    },
                )))
            }
            2 => {
                let req_id: u32 = u.arbitrary()?;
                expected_req = Some(req_id);
                let target: [u8; 32] = if u.ratio(3, 4)? {
                    [0xff; 32]
                } else {
                    u.arbitrary()?
                };
                let min_en: u16 = if u.ratio(3, 4)? {
                    u.int_in_range(0u16..=8)?
                } else {
                    u.arbitrary()?
                };
                conn.on_message(msg::mining(MiningOwned::OpenExtendedMiningChannel(
                    OpenExtendedMiningChannelOwned {
                        request_id: req_id,
                        user_identity: pick_identity(u)?,
                        nominal_hash_rate: u.arbitrary()?,
                        max_target: msg::u256(&target),
                        min_extranonce_size: min_en,
                    },
                )))
            }
            3 => {
                let cid = pick_channel_id(u, &conn)?;
                expected_ch = Some(cid);
                conn.on_message(msg::mining(MiningOwned::SubmitSharesStandard(
                    SubmitSharesStandardOwned {
                        channel_id: cid,
                        sequence_number: u.arbitrary()?,
                        job_id: u.int_in_range(0u32..=16)?,
                        nonce: u.arbitrary()?,
                        ntime: u.arbitrary()?,
                        version: u.arbitrary()?,
                    },
                )))
            }
            4 => {
                let cid = pick_channel_id(u, &conn)?;
                expected_ch = Some(cid);
                let en_len = u.int_in_range(0usize..=12)?;
                let mut en = vec![0u8; en_len];
                u.fill_buffer(&mut en)?;
                conn.on_message(msg::mining(MiningOwned::SubmitSharesExtended(
                    SubmitSharesExtendedOwned {
                        channel_id: cid,
                        sequence_number: u.arbitrary()?,
                        job_id: u.int_in_range(0u32..=16)?,
                        nonce: u.arbitrary()?,
                        ntime: u.arbitrary()?,
                        version: u.arbitrary()?,
                        extranonce: msg::b032(en).unwrap(),
                    },
                )))
            }
            5 => {
                let cid = pick_channel_id(u, &conn)?;
                expected_ch = Some(cid);
                let target: [u8; 32] = if u.ratio(3, 4)? {
                    [0xff; 32]
                } else {
                    u.arbitrary()?
                };
                conn.on_message(msg::mining(MiningOwned::UpdateChannel(
                    UpdateChannelOwned {
                        channel_id: cid,
                        nominal_hash_rate: u.arbitrary()?,
                        maximum_target: msg::u256(&target),
                    },
                )))
            }
            6 => {
                let cid = pick_channel_id(u, &conn)?;
                expected_ch = Some(cid);
                conn.on_message(msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                    channel_id: cid,
                    reason_code: s255(u, 16)?,
                })))
            }
            7 => {
                // Mix raw frames into the state machine: a frame that fails to parse
                // never enters `Conn::on_message` and produces no success reply.
                let len = u.int_in_range(0usize..=256)?;
                let mut raw = vec![0u8; len];
                u.fill_buffer(&mut raw)?;
                if let Ok(frame) = SerializedFrame::from_bytes(raw) {
                    if let Ok(m) = msg::parse_downstream_mining_frame(frame) {
                        conn.on_message(m)
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                }
            }
            8 => {
                let upstream: bool = u.arbitrary()?;
                let prev_byte: u8 = u.arbitrary()?;
                let narrow: bool = u.arbitrary()?;
                let jid = next_job_id;
                next_job_id = next_job_id.wrapping_add(1);
                conn.on_feed(upstream, jid, prev_byte, narrow)
            }
            9 => conn.on_idle_tick(),
            _ => conn.flush_acks(),
        };

        check_reply_targets(&out, expected_req, expected_ch, was_closed, max_ch);
        assert!(
            conn.open_channels() <= max_ch,
            "open channels {} exceeded max {}",
            conn.open_channels(),
            max_ch
        );

        // Drive share verdicts back into `on_share_result` whenever SubmitShare is emitted.
        for item in out {
            if let FuzzOut::SubmitShare {
                channel_id,
                sequence_number,
                credited_diff,
            } = item
            {
                let closed_before = conn.is_closed();
                let accepted: bool = u.arbitrary()?;
                let err_kind: u8 = u.arbitrary()?;
                let follow = conn.on_share_verdict(
                    channel_id,
                    sequence_number,
                    credited_diff,
                    accepted,
                    err_kind,
                );
                check_reply_targets(&follow, None, Some(channel_id), closed_before, max_ch);
            }
        }
    }

    // Invariant: after close_all, nothing is ever emitted.
    conn.close_all();
    assert!(conn.is_closed());
    assert_eq!(conn.open_channels(), 0);
    assert!(conn
        .on_message(msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
            channel_id: 1,
            reason_code: msg::str0255("after").unwrap(),
        })))
        .is_empty());
    assert!(conn.on_idle_tick().is_empty());
    assert!(conn.flush_acks().is_empty());
    Ok(())
}

fn fuzz_noise_responder_step_1(rest: &[u8]) {
    let (pk, sk) = authority_kp();

    // 1. Feed arbitrary bytes through NoiseDecoder::next_handshake_frame::<Responder>.
    let mut dec = NoiseDecoder::new();
    let want = dec.writable_len();
    if rest.len() >= want {
        dec.writable().copy_from_slice(&rest[..want]);
        let _ = dec.next_handshake_frame::<Responder>();
    }

    // 2. Feed 64-byte ElligatorSwift payload directly into Handshake::responder(...).step_1.
    let mut payload = [0u8; ELLSWIFT_ENCODING_SIZE];
    let n = rest.len().min(ELLSWIFT_ENCODING_SIZE);
    payload[..n].copy_from_slice(&rest[..n]);
    let Ok(responder) = Responder::from_authority_kp(pk, sk, Duration::from_secs(3_600)) else {
        return;
    };
    if let Ok((second, transport)) = Handshake::responder(responder).step_1(payload) {
        let mut enc = NoiseEncoder::new();
        let _ = enc.encode_handshake(second);
        let (_est, dst) = transport.split();
        // If extra bytes remain, feed them into transport decryption (must cleanly reject bad MAC).
        let tail = &rest[n..];
        let mut tdec = NoiseDecoder::new();
        let twant = tdec.writable_len();
        if tail.len() >= twant {
            tdec.writable().copy_from_slice(&tail[..twant]);
            let _ = tdec.next_transport_frame(dst);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => fuzz_frames_and_identity(rest),
        1 => {
            let _ = fuzz_conn_sequence(&mut Unstructured::new(rest));
        }
        _ => fuzz_noise_responder_step_1(rest),
    }
});
