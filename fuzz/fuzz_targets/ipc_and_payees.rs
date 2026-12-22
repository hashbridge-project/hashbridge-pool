//! The engine <-> sidecar IPC, the HashBridge node IPC (version 3), and the
//! consensus payee-list rule and payout over lists a node or peer hands us.
//! The first byte picks the surface (mod 4: sidecar IPC, node IPC, a payee
//! list, a paid window); the rest is its input.
#![no_main]

use arbitrary::{Result, Unstructured};
use fed_sidecar::payee::{self, Limits, Payee};
use fed_sidecar::payout::{self, Cut, Uncle, WindowShare};
use fed_sidecar::{ipc, node_ipc};
use libfuzzer_sys::fuzz_target;

/// A script that is often one of the standard payout forms, so the payout rule
/// runs past its address check, and otherwise arbitrary bytes.
fn script(u: &mut Unstructured) -> Result<Vec<u8>> {
    let body = |u: &mut Unstructured, n: usize| -> Result<Vec<u8>> {
        let mut b = vec![0u8; n];
        u.fill_buffer(&mut b)?;
        Ok(b)
    };
    Ok(match u.int_in_range(0u8..=5)? {
        0 => [&[0x00, 0x14][..], &body(u, 20)?].concat(),
        1 => [&[0x00, 0x20][..], &body(u, 32)?].concat(),
        2 => [&[0x51, 0x20][..], &body(u, 32)?].concat(),
        3 => [&[0x76, 0xa9, 0x14][..], &body(u, 20)?, &[0x88, 0xac][..]].concat(),
        4 => [&[0xa9, 0x14][..], &body(u, 20)?, &[0x87][..]].concat(),
        _ => {
            let n = u.int_in_range(0usize..=40)?;
            body(u, n)?
        }
    })
}

fn payees(u: &mut Unstructured, max: usize) -> Result<Vec<Payee>> {
    let n = u.int_in_range(0..=max)?;
    let mut list = Vec::with_capacity(n);
    for _ in 0..n {
        list.push(Payee {
            script: script(u)?,
            part: u.arbitrary()?,
        });
    }
    if u.arbitrary()? {
        list.sort();
        list.dedup_by(|a, b| a.script == b.script);
    }
    Ok(list)
}

fn cut(u: &mut Unstructured) -> Result<Option<Cut>> {
    if !u.arbitrary()? {
        return Ok(None);
    }
    Ok(Some(Cut {
        script: script(u)?,
        bps: u.arbitrary()?,
    }))
}

/// Mode 2: a payee list against the consensus rules, on its own so the list
/// does not use up the bytes a window needs.
fn lists(u: &mut Unstructured) -> Result<()> {
    let limits = limits(u)?;
    let list = payees(u, 300)?;
    let _ = payee::check_list(&list, &limits);
    let _ = payee::check_list(&list, &Limits::MAINNET);
    let _ = payee::check_list(&list, &Limits::TEST);
    let _ = payee::payee_root(&list);
    let _ = payee::part_of(u.arbitrary()?, u.arbitrary()?);
    Ok(())
}

fn limits(u: &mut Unstructured) -> Result<Limits> {
    Ok(Limits {
        max_payees: u.int_in_range(0..=300)?,
        max_outputs: u.int_in_range(0..=600)?,
        dust_sats: u.arbitrary()?,
        ..Limits::TEST
    })
}

/// Mode 3: a window paid by the consensus rule. The window is read first, so
/// short inputs still build one. Input layout (see fuzz/regressions):
/// share count, then per share: uncle count, uncles, script, difficulty,
/// payees; then total, donation, fee, chain, limits.
fn window(u: &mut Unstructured) -> Result<()> {
    let mut window = Vec::new();
    for _ in 0..u.int_in_range(0..=12)? {
        let mut uncles = Vec::new();
        for _ in 0..u.int_in_range(0..=2)? {
            uncles.push(Uncle {
                script: script(u)?,
                difficulty: u.arbitrary()?,
                payees: payees(u, 6)?,
            });
        }
        window.push(WindowShare {
            script: script(u)?,
            difficulty: u.arbitrary()?,
            uncles,
            payees: payees(u, 8)?,
        });
    }
    let total: u64 = u.arbitrary()?;
    let (donation, fee) = (cut(u)?, cut(u)?);
    let chain = *u.choose(&["mainnet", "testnet", "signet", "regtest", "bogus"])?;
    let limits = limits(u)?;
    let _ = payout::compute(&window, total, donation.as_ref(), fee.as_ref(), chain);
    if let Ok((r, w)) = payee::compute_with_weights(
        &window,
        total,
        donation.as_ref(),
        fee.as_ref(),
        chain,
        &limits,
    ) {
        // Weights saturate at u128::MAX as P2Poolv2's rule does, and only a
        // saturated total weight lets the floors sum past what there is to pay
        // (payout.rs, `pay`). Such a window is still run above, for panics; it
        // is only held to conservation when its total weight did not saturate.
        let unsaturated = w
            .total
            .values()
            .try_fold(0u128, |a, &x| a.checked_add(x))
            .is_some();
        if unsaturated {
            let paid: u128 = r.outputs.iter().map(|o| o.value as u128).sum();
            assert!(paid <= total as u128, "paid {paid} of {total}");
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            if let Ok((env, used)) = ipc::decode(rest) {
                assert!(used <= rest.len());
                let again = ipc::encode(&env);
                // A frame can re-encode larger than it came (`paid_on_chain`
                // arrives as CBOR byte strings and leaves as integer arrays),
                // and past MAX_FRAME the decoder rightly refuses it.
                if again.len() - 4 <= ipc::MAX_FRAME {
                    let (_, used2) = ipc::decode(&again).expect("a decoded frame re-encodes");
                    assert_eq!(used2, again.len());
                }
            }
        }
        1 => {
            if rest.len() >= 4 {
                let _ = node_ipc::frame_len([rest[0], rest[1], rest[2], rest[3]]);
            }
            // The link reads a body only after frame_len accepts its length.
            if rest.len() > node_ipc::MAX_FRAME {
                return;
            }
            if let Ok(env) = node_ipc::decode_body(rest) {
                let frame = node_ipc::encode(env.id, env.msg);
                if frame.len() - 4 <= node_ipc::MAX_FRAME {
                    let len = node_ipc::frame_len([frame[0], frame[1], frame[2], frame[3]])
                        .expect("our own frame is within bounds");
                    node_ipc::decode_body(&frame[4..4 + len]).expect("a decoded body re-encodes");
                }
            }
        }
        2 => {
            let _ = lists(&mut Unstructured::new(rest));
        }
        _ => {
            let _ = window(&mut Unstructured::new(rest));
        }
    }
});
