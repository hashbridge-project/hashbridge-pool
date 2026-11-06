//! A hub's payee list names only the scripts its node takes in one (TDR 05; review
//! F-C2). The node's `check_payees` takes P2PKH, P2SH, P2WPKH, P2WSH and P2TR and
//! refuses the whole `SetRoot` for anything else, so a single leaf with another
//! script would leave the hub mining standalone for as long as the leaf lived. Such
//! a leaf stays with the hub's fallback output instead, and the hub pays it from its
//! ledger; so do the project's donations when its script is another.

use fed_sidecar::payee::{check_list, Limits, PART_ONE};
use harness::chain::SimChain;
use harness::load::{bits_for, hub_config, hub_key};
use hub_api::Engine;
use hubledger::btc::{is_standard_payout_script, script_to_address};
use hubledger::types::LedgerLeaf;
use hubledger::Key32;
use std::sync::Arc;

#[test]
fn a_hub_lists_only_scripts_the_node_takes() {
    let db = std::env::temp_dir()
        .join(format!("hb-payee-lists-{}.sqlite", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let h = |tag: u8| [tag; 32];
    let standard = [
        [&[0x76, 0xa9, 0x14][..], &h(1)[..20], &[0x88, 0xac][..]].concat(),
        [&[0xa9, 0x14][..], &h(2)[..20], &[0x87][..]].concat(),
        [&[0x00, 0x14][..], &h(3)[..20]].concat(),
        [&[0x00, 0x20][..], &h(4)[..]].concat(),
        [&[0x51, 0x20][..], &h(5)[..]].concat(),
    ];
    // Witness programs with an address, which the node will not list.
    let other = [
        [&[0x52, 0x20][..], &h(6)[..]].concat(),
        [&[0x51, 0x14][..], &h(7)[..20]].concat(),
        [&[0x60, 0x02][..], &h(8)[..2]].concat(),
    ];
    let mut c = hub_config(Some(db.clone()), "full", 30);
    c.identity.project_address = Some(script_to_address(&other[0], "regtest").unwrap());
    let fee_bps = c.identity.fee_bps;
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let mut e = Engine::new(c, hub_key(), chain, None, None).unwrap();
    e.refresh().unwrap();

    // A snapshot whose eight miners have a score of 1,000 and donate 1% each.
    let (&seq, held) = e.state.federation.snapshots.iter().next_back().unwrap();
    let mut snap = held.clone();
    snap.leaves = standard
        .iter()
        .chain(&other)
        .enumerate()
        .map(|(i, script)| LedgerLeaf {
            miner_npub: Key32([i as u8 + 1; 32]),
            payout_script: script.clone(),
            stored_score: 1_000,
            donation_bps: Some(100),
        })
        .collect();
    snap.leaves.sort_by_key(|l| l.miner_npub.0);
    snap.header.total_stored = 8_000;
    e.state.federation.snapshots.insert(seq + 1, snap);

    let list = e.payee_list(seq + 1).unwrap();
    check_list(&list, &Limits::for_chain("regtest")).unwrap();
    assert!(list.iter().all(|p| is_standard_payout_script(&p.script)));
    let mut listed: Vec<Vec<u8>> = list.iter().map(|p| p.script.clone()).collect();
    let mut want = standard.to_vec();
    listed.sort();
    want.sort();
    assert_eq!(
        listed, want,
        "the standard leaves, and neither the others nor the project"
    );
    // Each listed miner its own part; what the others and the donations would
    // have had stays with the hub's output.
    let part = u128::from(PART_ONE) * 1_000 * 9_900 * (10_000 - u128::from(fee_bps))
        / (8_000 * 100_000_000);
    assert!(list.iter().all(|p| u128::from(p.part) == part), "{list:?}");

    drop(e);
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{db}{s}"));
    }
}
