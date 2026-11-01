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
};
use noise_sv2::{
    Initiator, Responder, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE,
};
use parsers_sv2::AnyMessageOwned;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// The decrypting half of an established connection.
pub struct NoiseReader {
    r: OwnedReadHalf,
    dec: NoiseDecoder,
    st: Option<TransportDecryptState>,
    buf: Vec<u8>,
    got: usize,
}

/// The encrypting half of an established connection.
pub struct NoiseWriter {
    w: OwnedWriteHalf,
    enc: NoiseEncoder,
    st: TransportEncryptState,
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
    send_handshake(&mut w, &mut enc, first).await?;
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
    send_handshake(&mut w, &mut enc, second).await?;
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
        NoiseWriter { w, enc, st: est },
    )
}

async fn send_handshake(
    w: &mut OwnedWriteHalf,
    enc: &mut NoiseEncoder,
    m: HandshakeMessage,
) -> Result<()> {
    let bytes = enc.encode_handshake(m);
    w.write_all(bytes.as_ref()).await?;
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
    /// One whole frame. Not cancellation-safe.
    pub async fn read_frame(&mut self) -> Result<SerializedFrame> {
        loop {
            // At most one chunk; 0 means the bytes are already buffered.
            let want = self.dec.writable_len();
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
            self.dec.writable().copy_from_slice(&self.buf);
            self.got = 0;
            // A decryption error consumes the state: the connection is dead.
            let st = self.st.take().ok_or_else(|| {
                Error::Codec("decryption failed earlier on this connection".into())
            })?;
            match self.dec.next_transport_frame(st).map_err(codec_err)? {
                Decrypted::Frame(f, st) => {
                    self.st = Some(st);
                    return Ok(f);
                }
                Decrypted::Incomplete(_, st) => self.st = Some(st),
            }
        }
    }

    /// One whole frame, parsed. Not cancellation-safe.
    pub async fn read_message(&mut self) -> Result<AnyMessageOwned> {
        let f = self.read_frame().await?;
        msg::parse_frame(f)
    }
}

impl NoiseWriter {
    pub async fn send(&mut self, m: AnyMessageOwned) -> Result<()> {
        let frame = MessageFrame::<AnyMessageOwned>::try_from(m)
            .map_err(|e| Error::Encode(e.to_string()))?;
        let bytes = self
            .enc
            .encode_transport(frame, &mut self.st)
            .map_err(codec_err)?;
        self.w.write_all(bytes.as_ref()).await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.w.shutdown().await;
    }
}
