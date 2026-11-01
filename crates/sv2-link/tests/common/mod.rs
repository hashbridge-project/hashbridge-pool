//! Test support: a client on a mock pool, templates, and a share grinder.
#![allow(dead_code)]

use std::time::Duration;
use sv2_link::client::{
    connect, ChannelInfo, ClientConfig, Event, JobRequest, Share, Sv2Handle, TemplateTx,
};
use sv2_link::coinbase::{self, Hash32, Sv2Coinbase, TxOut};
use sv2_link::sim::bitcoin;
use sv2_link::sim::{Sim, SimConfig, SimTip};
use tokio::sync::mpsc::UnboundedReceiver;

/// One hash in 16 meets it.
pub const EASY: Hash32 = {
    let mut t = [0xff; 32];
    t[31] = 0x0f;
    t
};

/// One hash in 256.
pub const HARDER: Hash32 = {
    let mut t = [0xff; 32];
    t[31] = 0x00;
    t
};

pub const X: usize = 16;

pub fn sim_cfg() -> SimConfig {
    SimConfig {
        channel_target: Some(EASY),
        share_batch_size: 3,
        ..Default::default()
    }
}

pub fn client_cfg(sim: &Sim) -> ClientConfig {
    let mut c = ClientConfig::new(
        sim.pool_addr.to_string(),
        sim.jds_addr.to_string(),
        sim.authority_pubkey,
        "hub1",
    );
    c.connect_timeout = Duration::from_secs(3);
    c.reply_timeout = Duration::from_secs(3);
    c.declare_timeout = Duration::from_secs(3);
    c.custom_job_timeout = Duration::from_secs(3);
    c
}

pub struct Client {
    pub h: Sv2Handle,
    pub ev: UnboundedReceiver<Event>,
}

impl Client {
    pub fn info(&self) -> ChannelInfo {
        self.h.channel_info()
    }

    pub async fn next(&mut self) -> Event {
        tokio::time::timeout(Duration::from_secs(8), self.ev.recv())
            .await
            .expect("no event within 8 s")
            .expect("event stream closed")
    }

    /// Every event up to and including the first that matches.
    pub async fn until(&mut self, pred: impl Fn(&Event) -> bool) -> Vec<Event> {
        let mut seen = Vec::new();
        loop {
            let e = self.next().await;
            let done = pred(&e);
            seen.push(e);
            if done {
                return seen;
            }
        }
    }

    /// Events until everything seen so far satisfies `done`.
    pub async fn until_all(&mut self, done: impl Fn(&[Event]) -> bool) -> Vec<Event> {
        let mut seen = Vec::new();
        while !done(&seen) {
            seen.push(self.next().await);
        }
        seen
    }

    /// Declares and waits for `JobActive`; returns (job, pool job id, target).
    pub async fn activate(&mut self, req: JobRequest) -> (u64, u32, Hash32) {
        let id = self.h.declare_job(req).unwrap();
        let evs = self.until(|e| matches!(e, Event::JobActive { job, .. } | Event::JobFailed { job, .. } if *job == id)).await;
        match evs.last().unwrap() {
            Event::JobActive {
                job,
                pool_job_id,
                target,
            } => (*job, *pool_job_id, *target),
            other => panic!("job {id} did not activate: {other:?} (events {evs:?})"),
        }
    }
}

pub async fn start(cfg: SimConfig) -> (Sim, Client) {
    let sim = Sim::start(cfg).await.unwrap();
    let c = client_with(&sim, client_cfg(&sim)).await;
    (sim, c)
}

pub async fn client_with(_sim: &Sim, cfg: ClientConfig) -> Client {
    let (h, ev) = connect(cfg).await.expect("connect to the mock pool");
    Client { h, ev }
}

/// A one-input SegWit transaction, unique per `i`.
pub fn tx(i: u8) -> TemplateTx {
    use bitcoin::hashes::Hash;
    let t = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array([i; 32]),
                vout: 0,
            },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::from_slice(&[vec![i, i]]),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1000 + i as u64),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    TemplateTx {
        txid: t.compute_txid().to_byte_array(),
        wtxid: t.compute_wtxid().to_byte_array(),
        data: bitcoin::consensus::serialize(&t),
    }
}

pub fn coinbase_for(info: &ChannelInfo, height: u32, txs: &[TemplateTx], n: usize) -> Sv2Coinbase {
    let wtxids: Vec<Hash32> = txs.iter().map(|t| t.wtxid).collect();
    let outputs = vec![
        TxOut {
            value: 312_500_000,
            script: info.pool_outputs[0].script.clone(),
        },
        TxOut {
            value: 0,
            script: coinbase::hbr1_commitment_script(&[0xab; 32]),
        },
        TxOut {
            value: 0,
            script: coinbase::witness_commitment_script(&coinbase::witness_commitment(&wtxids)),
        },
    ];
    Sv2Coinbase::new(height, Some(b"/hb-test/"), n, outputs).unwrap()
}

pub fn job(info: &ChannelInfo, tip: &SimTip, txs: &[TemplateTx], min_ntime: u32) -> JobRequest {
    JobRequest {
        version: 0x2000_0000,
        prev_hash: tip.prev_hash,
        nbits: tip.nbits,
        min_ntime,
        coinbase: coinbase_for(info, tip.height + 1, txs, info.full_extranonce_len()),
        transactions: txs.to_vec(),
    }
}

/// Grinds nonces from `*nonce` until the share hash meets (or, with
/// `meet = false`, misses) `target`. Returns the share and its hash.
pub fn grind(
    req: &JobRequest,
    prefix: &[u8],
    target: &Hash32,
    nonce: &mut u32,
    en: u32,
    meet: bool,
) -> (Share, Hash32) {
    let x = [&[0u8; 8][..], &en.to_be_bytes(), &[0u8; 4]].concat();
    let full = [prefix, &x].concat();
    let txids: Vec<Hash32> = req.transactions.iter().map(|t| t.txid).collect();
    let path = coinbase::merkle_branch(&txids);
    loop {
        let n = *nonce;
        *nonce = nonce.wrapping_add(1);
        let h = coinbase::share_hash(
            &req.coinbase,
            &full,
            &path,
            req.version,
            &req.prev_hash,
            req.min_ntime,
            req.nbits,
            n,
        )
        .unwrap();
        if coinbase::meets_target(&h, target) == meet {
            return (
                Share {
                    nonce: n,
                    ntime: req.min_ntime,
                    version: req.version,
                    extranonce: x,
                },
                h,
            );
        }
    }
}
