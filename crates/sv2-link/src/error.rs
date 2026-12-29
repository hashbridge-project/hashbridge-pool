//! Errors. None of SRI's errors implement `std::error::Error` (codec, parsers
//! and binary have `Display`, noise only `Debug`), so they are flattened into
//! strings here at the boundary.

use std::fmt;

/// Which of the two connections of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conn {
    /// The pool's mining port (Mining protocol, extended channel).
    Pool,
    /// The Job Declarator Server (Job Declaration protocol).
    Jds,
}

impl fmt::Display for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Conn::Pool => "pool",
            Conn::Jds => "jds",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("timed out waiting for {0}")]
    Timeout(String),
    #[error("connection closed by peer")]
    Closed,
    #[error("authority key: {0}")]
    AuthorityKey(String),
    /// Noise handshake failure, including a certificate that does not verify
    /// under the configured authority key or is outside its validity window.
    #[error("noise handshake: {0}")]
    Handshake(String),
    /// Encryption, decryption or framing failure on an established connection.
    /// A decryption error consumes the cipher state: the connection is dead.
    #[error("codec: {0}")]
    Codec(String),
    #[error("frame too large: {len} bytes (max {max})")]
    FrameTooLarge { len: usize, max: usize },
    #[error("cannot parse message: {0}")]
    Parse(String),
    #[error("cannot encode message: {0}")]
    Encode(String),
    #[error("{conn} refused SetupConnection: {code}")]
    SetupRefused { conn: Conn, code: String },
    #[error("pool refused OpenExtendedMiningChannel: {0}")]
    ChannelRefused(String),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("coinbase: {0}")]
    Coinbase(String),
    #[error("the session has ended")]
    SessionEnded,
    #[error("command queue full")]
    QueueFull,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Debug-format an SRI error that has no `std::error::Error` impl.
pub(crate) fn dbg<E: fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}
