//! What the engine needs from a Bitcoin node: templates, the tip, block
//! submission and (mode A) sending a batched payment.

use hubledger::btc::TxOut;
use hubledger::Hash32;

#[derive(Debug, Clone)]
pub struct Template {
    pub height: u32,
    /// Internal byte order.
    pub prev_hash: Hash32,
    pub version: u32,
    pub bits: u32,
    pub curtime: u32,
    pub mintime: u32,
    pub coinbase_value: u64,
    /// Non-coinbase transactions, in block order.
    pub txids: Vec<Hash32>,
    pub txs: Vec<Vec<u8>>,
    /// `default_witness_commitment` scriptPubKey when the template has segwit txs.
    pub witness_commitment: Option<Vec<u8>>,
}

pub trait ChainBackend: Send + Sync {
    fn template(&self) -> anyhow::Result<Template>;
    /// `(height, hash)` of the best block.
    fn tip(&self) -> anyhow::Result<(u32, Hash32)>;
    /// Returns `Ok(None)` when accepted, `Ok(Some(reason))` when rejected.
    fn submit_block(&self, block: &[u8]) -> anyhow::Result<Option<String>>;
    /// Pay `outputs` from the hub's matured coinbase funds; returns the txid.
    fn send_payments(&self, from_script: &[u8], outputs: &[TxOut]) -> anyhow::Result<Hash32>;
    /// Hash and coinbase outputs of the main-chain block at `height`, `None` above the tip.
    fn coinbase_at(&self, height: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>>;
}
