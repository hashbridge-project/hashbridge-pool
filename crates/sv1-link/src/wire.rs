//! Bounded interleaved wire reader/writer for Stratum V1 JSON-RPC lines and
//! `btcpool`/`btcagent` `0x7F` binary `ExMessage` frames.

use crate::error::{Error, Result};
use crate::exmsg::{self, ExFrame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted JSON-RPC line length in bytes (including trailing `\n`).
pub const MAX_JSON_LINE: usize = 64 * 1024;
/// Maximum `ExMessage` frame length in bytes (`u16::MAX`).
pub const MAX_EX_FRAME: usize = 65_535;

/// One wire-level message decoded from an interleaved Stratum V1 / `ExMessage` stream.
#[derive(Debug, Clone, PartialEq)]
pub enum WireMsg {
    Json(serde_json::Value),
    Ex(ExFrame),
}

/// Attempt to decode one complete message from the front of `buf`, draining
/// the consumed bytes on success.
///
/// Returns `Ok(None)` when more bytes are needed, or `Err(Error::FrameTooLarge)`
/// / `Err(Error::Parse)` as soon as a framing or syntax bound is violated.
pub fn try_decode_buf(buf: &mut Vec<u8>) -> Result<Option<WireMsg>> {
    loop {
        if buf.is_empty() {
            return Ok(None);
        }
        if buf[0] == exmsg::MAGIC {
            if buf.len() < exmsg::HEADER_LEN {
                return Ok(None);
            }
            let (_cmd, len) = exmsg::parse_header([buf[0], buf[1], buf[2], buf[3]])?;
            if buf.len() < len {
                return Ok(None);
            }
            let res = ExFrame::decode(&buf[..len]);
            buf.drain(..len);
            return Ok(Some(WireMsg::Ex(res?)));
        }

        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            if nl + 1 > MAX_JSON_LINE {
                return Err(Error::FrameTooLarge(format!(
                    "JSON line length {} exceeds {MAX_JSON_LINE} bytes",
                    nl + 1
                )));
            }
            let mut line = &buf[..nl];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                buf.drain(..=nl);
                continue;
            }
            let res: std::result::Result<serde_json::Value, _> = serde_json::from_slice(line);
            buf.drain(..=nl);
            let val = res.map_err(|e| Error::Parse(format!("invalid JSON line: {e}")))?;
            return Ok(Some(WireMsg::Json(val)));
        }

        if buf.len() >= MAX_JSON_LINE {
            return Err(Error::FrameTooLarge(format!(
                "JSON line exceeds {MAX_JSON_LINE} bytes without newline"
            )));
        }
        return Ok(None);
    }
}

/// Bounded asynchronous reader for interleaved JSON-RPC lines and `0x7F` frames.
pub struct WireReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WireReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(4096),
        }
    }

    /// Read the next complete message, or `Ok(None)` on clean EOF.
    ///
    /// Never allocates beyond `MAX_EX_FRAME + 4096` bytes regardless of peer
    /// input.
    pub async fn read_msg(&mut self) -> Result<Option<WireMsg>> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(msg) = try_decode_buf(&mut self.buf)? {
                return Ok(Some(msg));
            }
            // Limit read size so `self.buf` stays strictly bounded even if the
            // peer sends an unbounded stream without newlines.
            let max_buf = MAX_EX_FRAME + 4096;
            let avail = max_buf.saturating_sub(self.buf.len()).min(chunk.len());
            if avail == 0 {
                return Err(Error::FrameTooLarge(
                    "wire read buffer reached hard bound".into(),
                ));
            }
            let n = self.inner.read(&mut chunk[..avail]).await?;
            if n == 0 {
                if self.buf.is_empty() || self.buf.iter().all(|b| b.is_ascii_whitespace()) {
                    self.buf.clear();
                    return Ok(None);
                }
                return Err(Error::Parse("unexpected EOF mid-frame".into()));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Asynchronous writer for interleaved JSON-RPC lines and `0x7F` frames.
pub struct WireWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> WireWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub async fn write_json(&mut self, val: &serde_json::Value) -> Result<()> {
        let mut bytes =
            serde_json::to_vec(val).map_err(|e| Error::Encode(format!("serialize JSON: {e}")))?;
        bytes.push(b'\n');
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn write_ex(&mut self, frame: &ExFrame) -> Result<()> {
        let bytes = frame.encode()?;
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.inner.write_all(bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }
}
