//! The ADR-004 payout rule reproduces coinbases that real P2Poolv2 v0.16.2 nodes
//! built in lab 0.2 (`fixtures/v1/payout-lab.json`, exported by
//! `lab/fed-export-vectors.py`): same outputs, same order, same satoshis.

use fed_sidecar::payout::{compute, Cut, WindowShare};
use hubledger::btc::TxOut;
use serde::Deserialize;

#[derive(Deserialize)]
struct Input {
    chain: String,
    total_sats: u64,
    donation: Option<Cut>,
    fee: Option<Cut>,
    window: Vec<WindowShare>,
}

#[derive(Deserialize)]
struct Case {
    height: u32,
    input: Input,
    coinbase_outputs: Vec<TxOut>,
}

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

#[test]
fn reproduces_p2poolv2_coinbases_from_the_lab() {
    let v: Vectors =
        serde_json::from_str(include_str!("../../../fixtures/v1/payout-lab.json")).unwrap();
    assert!(!v.cases.is_empty());
    for c in &v.cases {
        let i = &c.input;
        assert!(
            i.window.iter().any(|s| !s.uncles.is_empty()),
            "vectors should exercise uncles"
        );
        let r = compute(
            &i.window,
            i.total_sats,
            i.donation.as_ref(),
            i.fee.as_ref(),
            &i.chain,
        )
        .unwrap();
        assert_eq!(
            r.outputs, c.coinbase_outputs,
            "block {}: outputs differ from P2Poolv2's",
            c.height
        );
    }
}
