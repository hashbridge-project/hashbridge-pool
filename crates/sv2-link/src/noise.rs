//! A Noise NX stream over TCP, framed as SV2.
//!
//! Adapted from `stratum-apps/src/network_helpers/noise_stream.rs` in
//! `stratum-mining/sv2-apps` (tag v0.8.0), Copyright (c) the Stratum V2
//! developers, licensed MIT OR Apache-2.0. Changes: errors mapped to this
//! crate's, a TCP connect with timeout, a responder that can mint its
//! certificate at a given time, frames parsed into
//! `parsers_sv2::AnyMessageOwned`, and no `stratum-apps` dependency.
//!
//! [`NoiseReader::read_frame`] is not cancellation-safe: run each reader in
//! its own task and never put it in a `select!` arm.

use crate::error::{Error, Result};
use crate::msg;
use codec_sv2::{
    Decoded, Decrypted, Handshake, HandshakeMessage, InitiatorSent, MessageFrame, NoiseDecoder,
    NoiseEncoder, SerializedFrame, Transport, TransportDecryptState, TransportEncryptState,
    ENCRYPTED_SV2_FRAME_HEADER_SIZE, SV2_FRAME_PLAINTEXT_CHUNK_SIZE,
};
use noise_sv2::{
    Initiator, Responder, AEAD_MAC_LEN, ELLSWIFT_ENCODING_SIZE,
    INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE,
};
use parsers_sv2::AnyMessageOwned;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// Maximum plaintext payload bytes accepted on an untrusted inbound SV2
/// connection (just under 64 KiB). Set to one byte below
/// [`SV2_FRAME_PLAINTEXT_CHUNK_SIZE`] (65,519) so its encrypted payload length
/// (65,534 bytes) is strictly below `SV2_FRAME_CHUNK_SIZE` (65,535): any frame
/// declaring a larger payload asks for `65,535` bytes right after the 22-byte
/// encrypted header is decrypted and is rejected before allocating or reading
/// any payload bytes.
pub const MAX_INBOUND_PAYLOAD: usize = SV2_FRAME_PLAINTEXT_CHUNK_SIZE - 1;

/// The decrypting half of an established connection.
pub struct NoiseReader {
    r: OwnedReadHalf,
    dec: NoiseDecoder,
    st: Option<TransportDecryptState>,
    buf: Vec<u8>,
    got: usize,
}

/// Default socket write timeout on an established Noise stream (P-H14).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The encrypting half of an established connection.
pub struct NoiseWriter {
    w: OwnedWriteHalf,
    enc: NoiseEncoder,
    st: TransportEncryptState,
    write_timeout: Duration,
}

fn handshake_err(e: codec_sv2::Error) -> Error {
    Error::Handshake(e.to_string())
}

fn codec_err(e: codec_sv2::Error) -> Error {
    Error::Codec(e.to_string())
}

/// TCP connect (bounded by `timeout`), then the Noise handshake as initiator,
/// verifying the responder's certificate against `authority` (x-only key).
/// There is deliberately no way to connect without an authority key:
/// `noise_sv2`'s initiator without one accepts any responder.
pub async fn connect(
    addr: &str,
    authority: [u8; 32],
    timeout: Duration,
) -> Result<(NoiseReader, NoiseWriter)> {
    let sock = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout(format!("TCP connect to {addr}")))??;
    sock.set_nodelay(true)?;
    connect_stream(sock, authority, timeout).await
}

/// The initiator handshake over an already-connected socket. `timeout`
/// bounds the wait for the responder's message.
pub async fn connect_stream(
    sock: TcpStream,
    authority: [u8; 32],
    timeout: Duration,
) -> Result<(NoiseReader, NoiseWriter)> {
    let initiator =
        Initiator::from_raw_k(authority).map_err(|e| Error::AuthorityKey(format!("{e:?}")))?;
    let (mut r, mut w) = sock.into_split();
    let mut enc = NoiseEncoder::new();
    let mut dec = NoiseDecoder::new();
    // step_0 consumes the state: a failure from here on needs a new initiator.
    let (first, hs) = Handshake::initiator(initiator)
        .step_0()
        .map_err(handshake_err)?;
    send_handshake(&mut w, &mut enc, first, timeout).await?;
    let second = receive_handshake::<InitiatorSent>(&mut r, &mut dec, timeout).await?;
    let payload: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = second
        .payload()
        .try_into()
        .map_err(|_| Error::Handshake("responder message has the wrong size".into()))?;
    // The certificate is checked here: signed by `authority`, version 0, and
    // inside its validity window by the local clock (±10 s).
    let transport = hs.step_2(payload).map_err(handshake_err)?;
    Ok(halves(r, w, dec, enc, transport))
}

/// The responder side (the mock pool): the handshake over an accepted
/// socket. With `now`, the certificate is minted at that UNIX time instead of
/// the local clock (to test validity checks).
pub async fn accept(
    sock: TcpStream,
    responder: Box<Responder>,
    now: Option<u32>,
    timeout: Duration,
) -> Result<(NoiseReader, NoiseWriter)> {
    sock.set_nodelay(true)?;
    let (mut r, mut w) = sock.into_split();
    let mut enc = NoiseEncoder::new();
    let mut dec = NoiseDecoder::new();
    let first = receive_handshake::<Responder>(&mut r, &mut dec, timeout).await?;
    let payload: [u8; ELLSWIFT_ENCODING_SIZE] = first
        .payload()
        .try_into()
        .map_err(|_| Error::Handshake("initiator message has the wrong size".into()))?;
    let hs = Handshake::responder(responder);
    let (second, transport) = match now {
        None => hs.step_1(payload),
        Some(now) => hs.step_1_with_now_rng(payload, now, &mut rand::thread_rng()),
    }
    .map_err(handshake_err)?;
    send_handshake(&mut w, &mut enc, second, timeout).await?;
    Ok(halves(r, w, dec, enc, transport))
}

fn halves(
    r: OwnedReadHalf,
    w: OwnedWriteHalf,
    dec: NoiseDecoder,
    enc: NoiseEncoder,
    transport: Transport,
) -> (NoiseReader, NoiseWriter) {
    let (est, dst) = transport.split();
    (
        NoiseReader {
            r,
            dec,
            st: Some(dst),
            buf: Vec::new(),
            got: 0,
        },
        NoiseWriter {
            w,
            enc,
            st: est,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        },
    )
}

async fn send_handshake(
    w: &mut OwnedWriteHalf,
    enc: &mut NoiseEncoder,
    m: HandshakeMessage,
    timeout: Duration,
) -> Result<()> {
    let bytes = enc.encode_handshake(m);
    tokio::time::timeout(timeout, w.write_all(bytes.as_ref()))
        .await
        .map_err(|_| Error::Timeout("the Noise handshake write".into()))??;
    Ok(())
}

async fn receive_handshake<R: codec_sv2::ExpectsHandshakeMessage>(
    r: &mut OwnedReadHalf,
    dec: &mut NoiseDecoder,
    timeout: Duration,
) -> Result<HandshakeMessage> {
    loop {
        let mut b = vec![0u8; dec.writable_len()];
        match tokio::time::timeout(timeout, r.read_exact(&mut b)).await {
            Err(_) => return Err(Error::Timeout("the Noise handshake".into())),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(Error::Handshake(
                    "peer closed the connection during the handshake".into(),
                ))
            }
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(_)) => {}
        }
        dec.writable().copy_from_slice(&b);
        match dec.next_handshake_frame::<R>().map_err(handshake_err)? {
            Decoded::Frame(f) => return Ok(f),
            Decoded::Incomplete(_) => continue,
        }
    }
}

impl NoiseReader {
    /// One whole frame, unbounded. Not cancellation-safe.
    pub async fn read_frame(&mut self) -> Result<SerializedFrame> {
        self.read_frame_bounded(usize::MAX).await
    }

    /// One whole frame whose plaintext payload is at most `max_payload_bytes`,
    /// checked against the decrypted header before allocating or reading the
    /// payload buffer. Not cancellation-safe.
    pub async fn read_frame_bounded(
        &mut self,
        max_payload_bytes: usize,
    ) -> Result<SerializedFrame> {
        let max_enc_frame = if max_payload_bytes == usize::MAX {
            usize::MAX
        } else {
            let chunks = max_payload_bytes.div_ceil(SV2_FRAME_PLAINTEXT_CHUNK_SIZE);
            max_payload_bytes
                .saturating_add(chunks.saturating_mul(AEAD_MAC_LEN))
                .saturating_add(ENCRYPTED_SV2_FRAME_HEADER_SIZE)
        };
        let mut frame_enc_bytes: usize = 0;
        loop {
            // At most one chunk; 0 means the bytes are already buffered.
            let want = self.dec.writable_len();
            if frame_enc_bytes.saturating_add(want) > max_enc_frame {
                self.st = None;
                return Err(Error::FrameTooLarge {
                    len: frame_enc_bytes.saturating_add(want),
                    max: max_enc_frame,
                });
            }
            if self.buf.len() != want {
                self.buf.resize(want, 0);
                self.got = 0;
            }
            while self.got < want {
                let n = self.r.read(&mut self.buf[self.got..]).await?;
                if n == 0 {
                    return Err(Error::Closed);
                }
                self.got += n;
            }
            frame_enc_bytes = frame_enc_bytes.saturating_add(want);
            self.dec.writable().copy_from_slice(&self.buf);
            self.got = 0;
            // A decryption error consumes the state: the connection is dead.
            let st = self.st.take().ok_or_else(|| {
                Error::Codec("decryption failed earlier on this connection".into())
            })?;
            match self.dec.next_transport_frame(st).map_err(codec_err)? {
                Decrypted::Frame(mut f, st) => {
                    self.st = Some(st);
                    let plen = f.payload().len();
                    if plen > max_payload_bytes {
                        self.st = None;
                        return Err(Error::FrameTooLarge {
                            len: plen,
                            max: max_payload_bytes,
                        });
                    }
                    return Ok(f);
                }
                Decrypted::Incomplete(next_want, st) => {
                    if frame_enc_bytes.saturating_add(next_want) > max_enc_frame {
                        return Err(Error::FrameTooLarge {
                            len: frame_enc_bytes.saturating_add(next_want),
                            max: max_enc_frame,
                        });
                    }
                    self.st = Some(st);
                }
            }
        }
    }

    /// One whole frame, parsed. Not cancellation-safe.
    pub async fn read_message(&mut self) -> Result<AnyMessageOwned> {
        let f = self.read_frame().await?;
        msg::parse_frame(f)
    }

    /// One whole frame whose plaintext payload is at most `max_payload_bytes`,
    /// parsed. Not cancellation-safe.
    pub async fn read_message_bounded(
        &mut self,
        max_payload_bytes: usize,
    ) -> Result<AnyMessageOwned> {
        let f = self.read_frame_bounded(max_payload_bytes).await?;
        msg::parse_frame(f)
    }
}

impl NoiseWriter {
    /// Override the per-frame socket write timeout (defaults to [`DEFAULT_WRITE_TIMEOUT`]).
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write_timeout = timeout;
    }

    pub async fn send(&mut self, m: AnyMessageOwned) -> Result<()> {
        self.send_timed(m, self.write_timeout).await
    }

    pub async fn send_timed(&mut self, m: AnyMessageOwned, timeout: Duration) -> Result<()> {
        let frame = MessageFrame::<AnyMessageOwned>::try_from(m)
            .map_err(|e| Error::Encode(e.to_string()))?;
        let bytes = self
            .enc
            .encode_transport(frame, &mut self.st)
            .map_err(codec_err)?;
        tokio::time::timeout(timeout, self.w.write_all(bytes.as_ref()))
            .await
            .map_err(|_| Error::Timeout("socket write".into()))??;
        Ok(())
    }

    /// Send only the 22-byte encrypted SV2 frame header claiming a payload of
    /// `declared_payload_len` bytes, without sending the payload bytes. For
    /// testing that a bounded responder rejects oversize headers immediately
    /// before allocating or waiting for payload bytes.
    #[cfg(any(test, feature = "sim"))]
    pub async fn send_oversize_header_only(
        &mut self,
        msg_type: u8,
        declared_payload_len: usize,
    ) -> Result<()> {
        let len_u32: u32 = declared_payload_len
            .try_into()
            .map_err(|_| Error::Encode("payload length exceeds u32".into()))?;
        if len_u32 >= (1 << 24) {
            return Err(Error::Encode(
                "payload length exceeds 24-bit SV2 header".into(),
            ));
        }
        let len_bytes = len_u32.to_le_bytes();
        let mut raw = vec![0u8; framing_sv2::SV2_FRAME_HEADER_SIZE + declared_payload_len];
        raw[0] = 0;
        raw[1] = 0;
        raw[2] = msg_type;
        raw[3] = len_bytes[0];
        raw[4] = len_bytes[1];
        raw[5] = len_bytes[2];
        let frame = SerializedFrame::from_bytes(raw)
            .map_err(|e| Error::Encode(format!("raw frame: {e:?}")))?;
        let encrypted = self
            .enc
            .encode_transport(frame, &mut self.st)
            .map_err(codec_err)?;
        let enc: &[u8] = encrypted.as_ref();
        self.w
            .write_all(&enc[..ENCRYPTED_SV2_FRAME_HEADER_SIZE])
            .await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.w.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key;
    use common_messages_sv2::SetupConnectionSuccess;
    use tokio::net::TcpListener;

    async fn pair() -> ((NoiseReader, NoiseWriter), (NoiseReader, NoiseWriter)) {
        let public = key::parse_authority_pubkey(key::SRI_EXAMPLE_AUTHORITY.0).unwrap();
        let secret = key::parse_authority_secret(key::SRI_EXAMPLE_AUTHORITY.1).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (sock, _) = l.accept().await.unwrap();
            let resp =
                Responder::from_authority_kp(&public, &secret, Duration::from_secs(3600)).unwrap();
            accept(sock, resp, None, Duration::from_secs(5))
                .await
                .unwrap()
        });
        let client = connect(&addr, public, Duration::from_secs(5))
            .await
            .unwrap();
        let server = server.await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn bounded_reader_accepts_normal_and_rejects_oversize_header_immediately() {
        let ((_, mut cw), (mut sr, _)) = pair().await;
        // Normal frame passes.
        cw.send(msg::common(SetupConnectionSuccess {
            used_version: msg::PROTOCOL_VERSION,
            flags: 0,
        }))
        .await
        .unwrap();
        let m = sr.read_message_bounded(MAX_INBOUND_PAYLOAD).await.unwrap();
        assert!(matches!(
            m,
            AnyMessageOwned::Common(parsers_sv2::CommonMessagesOwned::SetupConnectionSuccess(_))
        ));
        assert!(sr.buf.capacity() <= 64, "normal read buffer stays tiny");

        // Hostile header claiming 70,000 bytes (only the 22-byte header is sent;
        // zero payload bytes are sent) must be rejected immediately without
        // allocating a payload buffer or timing out.
        cw.send_oversize_header_only(0x00, 70_000).await.unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            sr.read_frame_bounded(MAX_INBOUND_PAYLOAD),
        )
        .await
        .expect("must not wait for payload bytes")
        .unwrap_err();
        assert!(matches!(err, Error::FrameTooLarge { .. }), "{err:?}");
        assert!(
            sr.buf.capacity() <= 64,
            "oversize header must not allocate payload buffer (cap={})",
            sr.buf.capacity()
        );
    }

    #[tokio::test]
    async fn downstream_filter_allows_client_messages_and_rejects_server_and_extensions() {
        use common_messages_sv2::{Protocol, SetupConnectionOwned};
        use mining_sv2::{
            CloseChannelOwned, OpenExtendedMiningChannelOwned, OpenStandardMiningChannelOwned,
            SubmitSharesExtendedOwned, SubmitSharesStandardOwned, UpdateChannelOwned,
        };
        use parsers_sv2::MiningOwned;

        let ((_, mut cw), (mut sr, _)) = pair().await;
        let allowed = [
            msg::common(SetupConnectionOwned {
                protocol: Protocol::MiningProtocol,
                min_version: 2,
                max_version: 2,
                flags: 0,
                endpoint_host: msg::str0255("127.0.0.1").unwrap(),
                endpoint_port: 3336,
                vendor: msg::str0255("v").unwrap(),
                hardware_version: msg::str0255("h").unwrap(),
                firmware: msg::str0255("f").unwrap(),
                device_id: msg::str0255("d").unwrap(),
            }),
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: msg::str0255("alice").unwrap(),
                    nominal_hash_rate: 1.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            msg::mining(MiningOwned::OpenExtendedMiningChannel(
                OpenExtendedMiningChannelOwned {
                    request_id: 2,
                    user_identity: msg::str0255("alice").unwrap(),
                    nominal_hash_rate: 1.0,
                    max_target: msg::u256(&[0xff; 32]),
                    min_extranonce_size: 4,
                },
            )),
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: 1,
                nominal_hash_rate: 1.0,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                channel_id: 1,
                reason_code: msg::str0255("done").unwrap(),
            })),
            msg::mining(MiningOwned::SubmitSharesStandard(
                SubmitSharesStandardOwned {
                    channel_id: 1,
                    sequence_number: 1,
                    job_id: 1,
                    nonce: 0,
                    ntime: 0,
                    version: 0x2000_0000,
                },
            )),
            msg::mining(MiningOwned::SubmitSharesExtended(
                SubmitSharesExtendedOwned {
                    channel_id: 1,
                    sequence_number: 2,
                    job_id: 1,
                    nonce: 0,
                    ntime: 0,
                    version: 0x2000_0000,
                    extranonce: msg::b032(vec![0, 0, 0, 1]).unwrap(),
                },
            )),
        ];
        for m in allowed {
            cw.send(m).await.unwrap();
            let f = sr.read_frame_bounded(2_048).await.unwrap();
            msg::parse_downstream_mining_frame(f).expect("allowed client message");
        }

        // Server-to-client message rejected.
        cw.send(msg::common(SetupConnectionSuccess {
            used_version: 2,
            flags: 0,
        }))
        .await
        .unwrap();
        let f = sr.read_frame_bounded(2_048).await.unwrap();
        assert!(msg::parse_downstream_mining_frame(f).is_err());

        // Non-zero extension type (0x0002, Job Declaration) rejected.
        let ext_raw = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
        let ext_frame = SerializedFrame::from_bytes(ext_raw).unwrap();
        assert!(msg::parse_downstream_mining_frame(ext_frame).is_err());
    }

    /// P-H14: A wedged TCP peer that stops reading must cause `NoiseWriter::send`
    /// to return `Error::Timeout` within `write_timeout` once kernel socket
    /// buffers fill, instead of blocking the SV2 session forever.
    #[tokio::test]
    async fn p_h14_noise_writer_times_out_against_stalled_peer() {
        use job_declaration_sv2::ProvideMissingTransactionsSuccessOwned;
        use parsers_sv2::JobDeclarationOwned;

        let ((_cr, mut cw), (_sr, _sw)) = pair().await;
        // Keep `_sr` alive without ever reading from it so TCP window reaches 0.
        cw.set_write_timeout(Duration::from_millis(50));
        let payload = msg::b016m(vec![0xab; 60_000]).unwrap();
        let tx_list = binary_sv2::Seq064KOwned::new(vec![payload]).unwrap();

        let mut timed_out = false;
        for req_id in 0..2_000u32 {
            let m = msg::jd(JobDeclarationOwned::ProvideMissingTransactionsSuccess(
                ProvideMissingTransactionsSuccessOwned {
                    request_id: req_id,
                    transaction_list: tx_list.clone(),
                },
            ));
            match cw.send(m).await {
                Ok(()) => {}
                Err(Error::Timeout(_)) => {
                    timed_out = true;
                    break;
                }
                Err(e) => panic!("unexpected error before write timeout: {e}"),
            }
        }
        assert!(
            timed_out,
            "NoiseWriter::send must time out against a non-reading peer"
        );
    }
}
