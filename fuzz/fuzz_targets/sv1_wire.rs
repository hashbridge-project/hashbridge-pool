//! Untrusted Stratum V1 JSON-RPC lines, `btcpool`/`btcagent` `0x7F` binary
//! `ExMessage` frames, interleaved wire decoding across arbitrary chunk splits,
//! and SV1 coinbase slicing / `short_job_id` helpers.
//!
//! Byte 0 selects the surface (mod 4):
//! - 0: `exmsg::{parse_header, ExFrame::decode}` + re-encode idempotence
//! - 1: `wire::try_decode_buf` on arbitrary chunk splits
//! - 2: `wire::WireReader` over `&[u8]` (polled synchronously)
//! - 3: `coinbase::{sv1_parts, encode_sv1_en2, short_job_id, prevhash_from_stratum, ...}`
#![no_main]

use arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use sv1_link::coinbase::{
    block_header, encode_sv1_en2, meets_target, merkle_root_from_branch, prevhash_from_stratum,
    sha256d, short_job_id, stratum_prevhash, sv1_parts, target_from_bits, target_from_difficulty,
    MAX_COINBASE_BYTES, MAX_EXTRANONCE1_SIZE, MAX_EXTRANONCE2_SIZE, MIN_EXTRANONCE2_SIZE,
};
use sv1_link::exmsg::{self, ExFrame};
use sv1_link::wire::{self, WireReader, MAX_EX_FRAME};

fn noop_waker() -> Waker {
    const VTABLE: RawWakerVTable = RawWakerVTable::new(
        |p| RawWaker::new(p, &VTABLE),
        |_| {},
        |_| {},
        |_| {},
    );
    // Safety: no-op vtable with null pointer never dereferences the pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("in-memory Cursor AsyncRead returned Pending"),
    }
}

fn bytes(u: &mut Unstructured, max: usize) -> Result<Vec<u8>> {
    let n = u.int_in_range(0..=max)?;
    let mut b = vec![0u8; n];
    u.fill_buffer(&mut b)?;
    Ok(b)
}

fn fuzz_coinbase(u: &mut Unstructured) -> Result<()> {
    let c1 = bytes(u, 256)?;
    let en1 = bytes(u, MAX_EXTRANONCE1_SIZE + 8)?;
    let en2_size = u.int_in_range(0..=MAX_EXTRANONCE2_SIZE + 8)?;
    let c2 = bytes(u, 256)?;

    match sv1_parts(&c1, &en1, en2_size, &c2) {
        Ok((hc1, hc2, pad)) => {
            assert!(en1.len() <= MAX_EXTRANONCE1_SIZE);
            assert!((MIN_EXTRANONCE2_SIZE..=MAX_EXTRANONCE2_SIZE).contains(&en2_size));
            assert_eq!(pad, en2_size - MIN_EXTRANONCE2_SIZE);
            assert!(c1.len() + en1.len() + en2_size + c2.len() <= MAX_COINBASE_BYTES);

            let miner_en1: [u8; 4] = u.arbitrary()?;
            let miner_en2: [u8; 4] = u.arbitrary()?;
            let en2_hex = encode_sv1_en2(&miner_en1, &miner_en2, pad);
            assert_eq!(en2_hex.len(), 2 * en2_size);
            let en2_raw = hex::decode(&en2_hex).expect("encode_sv1_en2 produces valid hex");

            // Downstream coinbase must equal pool-reconstructed coinbase byte-for-byte.
            let downstream = [&hc1[..], &miner_en1[..], &miner_en2[..], &hc2[..]].concat();
            let upstream = [&c1[..], &en1[..], &en2_raw[..], &c2[..]].concat();
            assert_eq!(downstream, upstream);

            let prev: [u8; 32] = u.arbitrary()?;
            let s_prev = stratum_prevhash(&prev);
            assert_eq!(prevhash_from_stratum(&s_prev).unwrap(), prev);

            let txid = sha256d(&downstream);
            let mut branch = Vec::new();
            for _ in 0..u.int_in_range(0..=4)? {
                branch.push(u.arbitrary::<[u8; 32]>()?);
            }
            let root = merkle_root_from_branch(&txid, &branch);
            let hdr = block_header(
                u.arbitrary()?,
                &prev,
                &root,
                u.arbitrary()?,
                u.arbitrary()?,
                u.arbitrary()?,
            );
            let hash = sha256d(&hdr);
            let diff: f64 = u.arbitrary()?;
            if let Some(t) = target_from_difficulty(diff) {
                let _ = meets_target(&hash, t);
            }
            let _ = meets_target(&hash, target_from_bits(u.arbitrary()?));
        }
        Err(_) => {
            let over = en1.len() > MAX_EXTRANONCE1_SIZE
                || !(MIN_EXTRANONCE2_SIZE..=MAX_EXTRANONCE2_SIZE).contains(&en2_size)
                || c1.len() + en1.len() + en2_size + c2.len() > MAX_COINBASE_BYTES;
            assert!(over);
        }
    }

    let job_bytes = bytes(u, 32)?;
    if let Ok(s) = std::str::from_utf8(&job_bytes) {
        let _ = short_job_id(s);
    }
    let prev_bytes = bytes(u, 80)?;
    if let Ok(s) = std::str::from_utf8(&prev_bytes) {
        let _ = prevhash_from_stratum(s);
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            if rest.len() >= 4 {
                let _ = exmsg::parse_header([rest[0], rest[1], rest[2], rest[3]]);
            }
            if let Ok(frame) = ExFrame::decode(rest) {
                let encoded = frame.encode().expect("decoded ExFrame must re-encode");
                let decoded2 =
                    ExFrame::decode(&encoded).expect("re-encoded ExFrame must decode");
                let encoded2 = decoded2
                    .encode()
                    .expect("second encode must succeed");
                assert_eq!(encoded, encoded2, "ExFrame encode must be idempotent");
                if !matches!(frame, ExFrame::RegisterWorker { .. }) {
                    assert_eq!(decoded2, frame, "ExFrame round-trip mismatch");
                }
            }
        }
        1 => {
            // Feed `rest` in arbitrary chunks into `try_decode_buf`.
            let Some((&step_raw, payload)) = rest.split_first() else {
                return;
            };
            let step = (step_raw as usize % 64) + 1;
            let mut buf = Vec::new();
            for chunk in payload.chunks(step) {
                if buf.len() + chunk.len() > MAX_EX_FRAME + 4096 {
                    break;
                }
                buf.extend_from_slice(chunk);
                loop {
                    match wire::try_decode_buf(&mut buf) {
                        Ok(Some(_)) => continue,
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
            }
        }
        2 => {
            // Poll `WireReader` synchronously over the raw byte slice.
            let mut reader = WireReader::new(std::io::Cursor::new(rest));
            loop {
                match poll_ready(reader.read_msg()) {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        }
        _ => {
            let _ = fuzz_coinbase(&mut Unstructured::new(rest));
        }
    }
});
