//! The coinbase round trip against SRI's own code: our `SetCustomMiningJob`
//! fed to `channels_sv2`'s pool-side `ExtendedChannel` (what `pool_sv2`
//! v0.8.0 runs) rebuilds to the same txid as our assembly, a share ground on
//! our side validates there, and the declared coinbase parses with `bitcoin`
//! the way the JDS reads it.

mod common;

use common::*;
use sv2_link::client::{
    declare_mining_job_msg, set_custom_mining_job_msg, ChannelInfo, JobRequest,
};
use sv2_link::coinbase::{self, sha256d, Hash32, TxOut};
use sv2_link::sim::bitcoin::{self, consensus, hashes::Hash, Target, Transaction};
use sv2_link::sim::channels_sv2::extranonce_manager::ExtranonceAllocator;
use sv2_link::sim::channels_sv2::server::extended::ExtendedChannel;
use sv2_link::sim::channels_sv2::server::share_accounting::ShareValidationResult;
use sv2_link::sim::SimTip;

fn pool_channel(target: Hash32) -> (ExtranonceAllocator, ExtendedChannel) {
    // pool_sv2: server_id 1, 20-byte extranonce, 2^24 channels
    let mut alloc = ExtranonceAllocator::new(vec![1], 20, 1 << 24).unwrap();
    let prefix = alloc.allocate_extended(8).unwrap();
    let mut ch = ExtendedChannel::new_for_pool(
        1,
        "hub1".into(),
        prefix,
        Target::from_le_bytes([0xff; 32]),
        0.0,
        true,
        16,
        10,
        6.0,
        "pool".into(),
        None,
    )
    .unwrap();
    ch.set_target(Target::from_le_bytes(target)).unwrap();
    (alloc, ch)
}

fn info_for(ch: &ExtendedChannel) -> ChannelInfo {
    ChannelInfo {
        channel_id: ch.get_channel_id(),
        extranonce_prefix: ch.get_extranonce_prefix().to_vec(),
        extranonce_size: ch.get_rollable_extranonce_size() as usize,
        target: ch.get_target().to_le_bytes(),
        group_channel_id: 0,
        pool_outputs: vec![TxOut {
            value: 0,
            script: [vec![0x00, 0x14], vec![0x5a; 20]].concat(),
        }],
        pool_flags: 2,
        jds_flags: 0,
    }
}

fn template(info: &ChannelInfo, n_txs: u8, nbits: u32) -> JobRequest {
    let tip = SimTip {
        prev_hash: [0x33; 32],
        nbits,
        height: 920_000 - 1,
    };
    let txs: Vec<_> = (0..n_txs).map(tx).collect();
    job(info, &tip, &txs, 1_760_000_000)
}

#[test]
fn pool_rebuilds_our_coinbase_and_validates_our_share() {
    for n_txs in [0u8, 1, 2, 5] {
        let (_alloc, mut ch) = pool_channel(EASY);
        let info = info_for(&ch);
        assert_eq!(info.full_extranonce_len(), 20);
        let req = template(&info, n_txs, 0x1d00_ffff);
        let scm = set_custom_mining_job_msg(info.channel_id, 7, vec![9; 8], &req).unwrap();
        let job_id = ch.on_set_custom_mining_job(scm).unwrap();
        let job = ch.get_active_job().unwrap();
        assert_eq!(job.get_job_id(), job_id);

        // Same txid from the pool's prefix/suffix and from our assembly.
        let p = info.extranonce_prefix.clone();
        let x: Vec<u8> = (0..16).map(|i| i * 7).collect();
        let theirs = [
            job.get_coinbase_tx_prefix_without_bip141(),
            p.clone(),
            x.clone(),
            job.get_coinbase_tx_suffix_without_bip141(),
        ]
        .concat();
        let full = [p.clone(), x.clone()].concat();
        assert_eq!(
            theirs,
            req.coinbase.legacy_tx(&full).unwrap(),
            "n_txs = {n_txs}"
        );
        assert_eq!(sha256d(&theirs), req.coinbase.txid(&full).unwrap());
        // ...and from the message fields the way the pool reads them.
        assert_eq!(
            coinbase::pool_rebuild_coinbase(
                req.coinbase.version,
                &req.coinbase.coinbase_prefix(),
                req.coinbase.sequence,
                &req.coinbase.outputs_bytes(),
                req.coinbase.locktime,
                &p,
                &x
            ),
            theirs
        );
        // The pool's path is ours.
        let path: Vec<Hash32> = job.get_merkle_path().iter().map(|u| u.to_array()).collect();
        let txids: Vec<Hash32> = req.transactions.iter().map(|t| t.txid).collect();
        assert_eq!(path, coinbase::merkle_branch(&txids));

        // A share ground here validates there; a low one does not.
        let mut nonce = 0;
        let (share, _) = grind(&req, &p, &EASY, &mut nonce, 1, true);
        let msg = mining_sv2::SubmitSharesExtendedOwned {
            channel_id: info.channel_id,
            sequence_number: 1,
            job_id,
            nonce: share.nonce,
            ntime: share.ntime,
            version: share.version,
            extranonce: share.extranonce.clone().try_into().unwrap(),
        };
        assert!(matches!(
            ch.validate_share(msg),
            Ok(ShareValidationResult::Valid(_))
        ));
        let (low, _) = grind(&req, &p, &EASY, &mut nonce, 1, false);
        let msg = mining_sv2::SubmitSharesExtendedOwned {
            channel_id: info.channel_id,
            sequence_number: 2,
            job_id,
            nonce: low.nonce,
            ntime: low.ntime,
            version: low.version,
            extranonce: low.extranonce.try_into().unwrap(),
        };
        assert!(ch.validate_share(msg).is_err());
    }
}

#[test]
fn a_block_share_rebuilds_the_block_the_pool_sees() {
    let (_alloc, mut ch) = pool_channel(EASY);
    let info = info_for(&ch);
    let req = template(&info, 3, 0x207f_ffff);
    let scm = set_custom_mining_job_msg(info.channel_id, 1, vec![1; 8], &req).unwrap();
    let job_id = ch.on_set_custom_mining_job(scm).unwrap();
    let p = info.extranonce_prefix.clone();
    let (share, hash) = grind(&req, &p, &EASY, &mut 0, 2, true);
    let msg = mining_sv2::SubmitSharesExtendedOwned {
        channel_id: info.channel_id,
        sequence_number: 1,
        job_id,
        nonce: share.nonce,
        ntime: share.ntime,
        version: share.version,
        extranonce: share.extranonce.clone().try_into().unwrap(),
    };
    let Ok(ShareValidationResult::BlockFound(h, None, cb)) = ch.validate_share(msg) else {
        panic!("not a block")
    };
    assert_eq!(h.to_byte_array(), hash);
    // The pool's block coinbase (with witness) is our SegWit serialization.
    let full = [p, share.extranonce].concat();
    assert_eq!(cb, req.coinbase.segwit_tx(&full).unwrap());
}

#[test]
fn the_jds_reads_our_declaration() {
    let (_alloc, ch) = pool_channel(EASY);
    let info = info_for(&ch);
    for n_txs in [0u8, 1, 4] {
        let req = template(&info, n_txs, 0x1d00_ffff);
        let d = declare_mining_job_msg(3, vec![0; 8], &req).unwrap();
        let prefix = d.coinbase_tx_prefix.to_owned_bytes();
        let suffix = d.coinbase_tx_suffix.to_owned_bytes();
        // Offset 43 holds the scriptSig length; the JDS fills N zero bytes.
        let (raw, n) = coinbase::jds_rebuild_coinbase(&prefix, &suffix).unwrap();
        assert_eq!(n, 20);
        let tx: Transaction = consensus::deserialize(&raw).unwrap();
        assert_eq!(tx.input.len(), 1);
        assert!(tx.input[0]
            .script_sig
            .as_bytes()
            .starts_with(&req.coinbase.coinbase_prefix()));
        assert_eq!(
            consensus::serialize(&tx.output),
            req.coinbase.outputs_bytes()
        );
        assert_eq!(
            tx.compute_txid().to_byte_array(),
            req.coinbase.txid(&[0; 20]).unwrap()
        );
        assert_eq!(tx.input[0].witness.len(), 1);
        // BIP-34 as Core writes it.
        let h = bitcoin::script::Builder::new()
            .push_int(920_000)
            .into_script();
        assert!(tx.input[0].script_sig.as_bytes().starts_with(h.as_bytes()));
        // The witness commitment matches the block's witness root
        // (computed here with `bitcoin`).
        let mut block_txs = vec![tx.clone()];
        for t in &req.transactions {
            block_txs.push(consensus::deserialize(&t.data).unwrap());
        }
        let witness_root = bitcoin::Block {
            header: bitcoin::block::Header {
                version: bitcoin::block::Version::from_consensus(req.version as i32),
                prev_blockhash: bitcoin::BlockHash::from_byte_array(req.prev_hash),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: req.min_ntime,
                bits: bitcoin::CompactTarget::from_consensus(req.nbits),
                nonce: 0,
            },
            txdata: block_txs.clone(),
        }
        .witness_root()
        .unwrap();
        let commitment =
            bitcoin::Block::compute_witness_commitment(&witness_root, &[0u8; 32]).to_byte_array();
        assert_eq!(
            commitment,
            coinbase::witness_commitment(
                &req.transactions.iter().map(|t| t.wtxid).collect::<Vec<_>>()
            )
        );
        // Our Merkle root matches bitcoin's.
        let root = bitcoin::merkle_tree::calculate_root(
            block_txs.iter().map(|t| t.compute_txid().to_raw_hash()),
        )
        .unwrap();
        let txids: Vec<Hash32> = req.transactions.iter().map(|t| t.txid).collect();
        assert_eq!(
            root.to_byte_array(),
            coinbase::merkle_root(
                &tx.compute_txid().to_byte_array(),
                &coinbase::merkle_branch(&txids)
            )
        );
    }
}
