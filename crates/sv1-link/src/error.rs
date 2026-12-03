//! Errors returned by `sv1-link`.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("timed out waiting for {0}")]
    Timeout(String),
    #[error("connection closed by peer")]
    Closed,
    #[error("frame too large: {0}")]
    FrameTooLarge(String),
    #[error("cannot parse message: {0}")]
    Parse(String),
    #[error("cannot encode message: {0}")]
    Encode(String),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("pool refused authorization: {0}")]
    AuthRefused(String),
    #[error("pool does not support btcagent mode: {0}")]
    AgentUnsupported(String),
    #[error("coinbase: {0}")]
    Coinbase(String),
    #[error("command queue is full")]
    QueueFull,
    #[error("the session has ended")]
    SessionEnded,
}

pub type Result<T> = std::result::Result<T, Error>;
