//! The checked-in fixtures must be exactly what the code generates today.
//! If this fails after an intentional format change: regenerate with
//! `scripts/cargo.sh run -p harness --bin gen-fixtures -- fixtures/v1`, then run
//! `python3 tools/pyledger/pyledger.py fixtures/v1` and amend the spec.

#[test]
fn fixtures_are_current() {
    let dir = std::env::temp_dir().join(format!("hb-fixtures-{}", std::process::id()));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_gen-fixtures"))
        .arg(&dir)
        .output()
        .expect("run gen-fixtures");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v1");
    for name in [
        "keys.json",
        "receipts.json",
        "snapshots.json",
        "rescale.json",
        "scoring.json",
        "payout.json",
        "payout-lists.json",
        "upstream-fpps.json",
        "split-auto.json",
        "key-rotation.json",
        "network-params.json",
        "ehash.json",
        "account-receipt.json",
    ] {
        let want = std::fs::read(repo.join(name)).unwrap_or_default();
        let got = std::fs::read(dir.join(name)).unwrap();
        assert!(want == got, "fixtures/v1/{name} is stale: regenerate it");
    }
    let _ = std::fs::remove_dir_all(dir);
}
