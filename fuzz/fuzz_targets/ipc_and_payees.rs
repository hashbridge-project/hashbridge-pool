//! The engine <-> sidecar IPC, the HashBridge node IPC (version 3), and the
//! consensus payee-list rule and payout over lists a node or peer hands us.
//! The first byte picks the surface; the rest is its input.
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

fn lists(u: &mut Unstructured) -> Result<()> {
    let limits = Limits {
        max_payees: u.int_in_range(0..=300)?,
        max_outputs: u.int_in_range(0..=600)?,
        dust_sats: u.arbitrary()?,
    };
    let list = payees(u, 300)?;
    let _ = payee::check_list(&list, &limits);
    let _ = payee::check_list(&list, &Limits::MAINNET);
    let _ = payee::payee_root(&list);
    let _ = payee::part_of(u.arbitrary()?, u.arbitrary()?);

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
    let _ = payout::compute(&window, total, donation.as_ref(), fee.as_ref(), chain);
    if let Ok(r) = payee::compute(
        &window,
        total,
        donation.as_ref(),
        fee.as_ref(),
        chain,
        &limits,
    ) {
        let paid: u128 = r.outputs.iter().map(|o| o.value as u128).sum();
        assert!(paid <= total as u128, "paid {paid} of {total}");
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            if let Ok((env, used)) = ipc::decode(rest) {
                assert!(used <= rest.len());
                let again = ipc::encode(&env);
                let (_, used2) = ipc::decode(&again).expect("a decoded frame re-encodes");
                assert_eq!(used2, again.len());
            }
        }
        1 => {
            if rest.len() >= 4 {
                let _ = node_ipc::frame_len([rest[0], rest[1], rest[2], rest[3]]);
            }
            if let Ok(env) = node_ipc::decode_body(rest) {
                let frame = node_ipc::encode(env.id, env.msg);
                let len = node_ipc::frame_len([frame[0], frame[1], frame[2], frame[3]])
                    .expect("our own frame is within bounds");
                node_ipc::decode_body(&frame[4..4 + len]).expect("a decoded body re-encodes");
            }
        }
        _ => {
            let _ = lists(&mut Unstructured::new(rest));
        }
    }
});
