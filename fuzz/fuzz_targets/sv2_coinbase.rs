//! The SV2 coinbase: built from fuzzed heights, tags, extranonce sizes and
//! outputs, split for the pool and the JDS, and rebuilt as the pool rebuilds
//! it. Beyond not panicking, the two serializations must agree with what the
//! pool rebuilds and with the JDS's fixed scriptSig-length offset.
#![no_main]

use arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use sv2_link::coinbase::{
    jds_rebuild_coinbase, parse_outputs, pool_rebuild_coinbase, sha256d, ParsedTx, Sv2Coinbase,
    TxOut, MAX_EXTRANONCE, SEGWIT_SCRIPT_SIG_LEN_OFFSET,
};

fn bytes(u: &mut Unstructured, max: usize) -> Result<Vec<u8>> {
    let n = u.int_in_range(0..=max)?;
    let mut b = vec![0u8; n];
    u.fill_buffer(&mut b)?;
    Ok(b)
}

fn outputs(u: &mut Unstructured) -> Result<Vec<TxOut>> {
    let mut outs = Vec::new();
    for _ in 0..u.int_in_range(0..=6)? {
        // Now and then a script large enough to reach the B0_64K bound, made
        // of one repeated byte so it costs the input three bytes, not 70 000.
        let script = if u.ratio(1u8, 16)? {
            vec![u.arbitrary::<u8>()?; u.int_in_range(60_000..=70_000)?]
        } else {
            bytes(u, 80)?
        };
        outs.push(TxOut {
            value: u.arbitrary()?,
            script,
        });
    }
    Ok(outs)
}

fn exercise(cb: &Sv2Coinbase, u: &mut Unstructured) -> Result<()> {
    let n = cb.full_extranonce_len;
    let prefix = cb.coinbase_prefix();
    assert_eq!(
        prefix.last().copied(),
        Some(n as u8),
        "prefix ends with PUSH(N)"
    );
    let s = cb.script_sig_len();

    let (lh, lt) = cb.legacy_parts();
    let (sh, st) = cb.segwit_parts();
    assert_eq!(
        sh[SEGWIT_SCRIPT_SIG_LEN_OFFSET] as usize, s,
        "the JDS reads the scriptSig length at offset 43"
    );
    assert!(lh.len() + n + lt.len() < sh.len() + n + st.len());

    let mut e = vec![0u8; n];
    u.fill_buffer(&mut e)?;
    let legacy = cb.legacy_tx(&e).expect("extranonce of the built length");
    let segwit = cb.segwit_tx(&e).expect("extranonce of the built length");
    assert_eq!(cb.txid(&e).unwrap(), sha256d(&legacy));
    assert!(segwit.len() > legacy.len());

    // The pool's rebuild from SetCustomMiningJob's fields, with E cut anywhere
    // into the extranonce prefix P and the share's extranonce X.
    let cut = u.int_in_range(0..=n)?;
    let rebuilt = pool_rebuild_coinbase(
        cb.version,
        &prefix,
        cb.sequence,
        &cb.outputs_bytes(),
        cb.locktime,
        &e[..cut],
        &e[cut..],
    );
    assert_eq!(
        rebuilt, legacy,
        "the pool rebuilds the coinbase the hub built"
    );
    assert_eq!(parse_outputs(&cb.outputs_bytes()).unwrap(), cb.outputs);

    // The JDS's rebuild from DeclareMiningJob's prefix and suffix: the SegWit
    // coinbase with N zero bytes where E goes.
    let (jds, jn) = jds_rebuild_coinbase(&sh, &st).expect("the JDS rebuilds our declaration");
    assert_eq!(jn, n);
    assert_eq!(jds, cb.segwit_tx(&vec![0; n]).unwrap());
    let parsed = ParsedTx::parse(&segwit).expect("our SegWit coinbase parses");
    assert_eq!(
        parsed.legacy_bytes(),
        legacy,
        "stripping the witness gives the txid bytes"
    );
    assert_eq!(parsed.outputs, cb.outputs);

    let p = bytes(u, MAX_EXTRANONCE + 4)?;
    let fixed = bytes(u, 8)?;
    match cb.sv1_parts(&p, &fixed) {
        Ok((c1, c2)) => {
            assert!(p.len() + fixed.len() <= n);
            assert_eq!(c1.len(), lh.len() + p.len() + fixed.len());
            assert_eq!(c2, lt);
        }
        Err(_) => assert!(p.len() + fixed.len() > n),
    }
    let wrong = bytes(u, MAX_EXTRANONCE + 4)?;
    if wrong.len() != n {
        assert!(cb.legacy_tx(&wrong).is_err());
        assert!(cb.segwit_tx(&wrong).is_err());
    }
    Ok(())
}

fn run(u: &mut Unstructured) -> Result<()> {
    // Through the constructor.
    let height: u32 = u.arbitrary()?;
    let tag = if u.arbitrary()? {
        Some(bytes(u, 90)?)
    } else {
        None
    };
    let n = u.int_in_range(0..=MAX_EXTRANONCE + 8)?;
    if let Ok(cb) = Sv2Coinbase::new(height, tag.as_deref(), n, outputs(u)?) {
        exercise(&cb, u)?;
    }

    // Any field values at all, used only once check() accepts them.
    let cb = Sv2Coinbase {
        version: u.arbitrary()?,
        script_prefix: bytes(u, 120)?,
        full_extranonce_len: u.int_in_range(0..=300)?,
        sequence: u.arbitrary()?,
        outputs: outputs(u)?,
        locktime: u.arbitrary()?,
    };
    if cb.check().is_ok() {
        exercise(&cb, u)?;
    }

    // The pool's rebuild and the outputs decoder on raw slices.
    let raw = bytes(u, 512)?;
    let _ = parse_outputs(&raw);
    let _ = ParsedTx::parse(&raw);
    // jds_rebuild_coinbase is only given what the hub itself declared
    // (exercise above): on raw bytes its CompactSize could ask for any length.
    let _ = pool_rebuild_coinbase(
        u.arbitrary()?,
        &bytes(u, 120)?,
        u.arbitrary()?,
        &raw,
        u.arbitrary()?,
        &bytes(u, 40)?,
        &bytes(u, 40)?,
    );
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(&mut Unstructured::new(data));
});
