//! CLI round-trip test for `hb-hub sv2-key --out <FILE>`.

use hub_api::config::{HubConfig, Sv2AuthorityKey};
use std::process::Command;

#[test]
fn sv2_key_cli_generates_valid_0600_key_and_refuses_overwrite() {
    let dir = std::env::temp_dir().join(format!(
        "hb-sv2-key-test-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("sv2-authority.key");

    let out = Command::new(env!("CARGO_BIN_EXE_hb-hub"))
        .args(["sv2-key", "--out", key_path.to_str().unwrap()])
        .output()
        .expect("run hb-hub sv2-key");
    assert!(
        out.status.success(),
        "sv2-key failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pubkey_stdout = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let parsed_pk =
        sv2_link::parse_authority_pubkey(&pubkey_stdout).expect("valid authority_pubkey");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secret key file must be 0600");
    }

    let raw_secret = std::fs::read_to_string(&key_path).unwrap();
    let kp = Sv2AuthorityKey::parse(&raw_secret).expect("valid authority secret");
    assert_eq!(kp.public, parsed_pk);
    assert_eq!(kp.encode_pubkey(), pubkey_stdout);

    // Round-trip through HubConfig.
    let toml = format!(
        "[identity]\n\
         hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
         payout_script = \"0014751e76e8199196d454941c45d1b3a323f1433bd6\"\n\
         sv2_authority_key_file = {:?}\n\
         [[stratum]]\n\
         listen = \"127.0.0.1:3336\"\n\
         protocol = \"sv2\"\n\
         path = \"federation\"\n",
        key_path.to_str().unwrap()
    );
    let cfg = HubConfig::from_toml(&toml).unwrap();
    let loaded = cfg.sv2_authority_key().unwrap().unwrap();
    assert_eq!(loaded.encode_pubkey(), pubkey_stdout);

    // Refuses to overwrite an existing key file.
    let second = Command::new(env!("CARGO_BIN_EXE_hb-hub"))
        .args(["sv2-key", "--out", key_path.to_str().unwrap()])
        .output()
        .expect("run hb-hub sv2-key twice");
    assert!(
        !second.status.success(),
        "must refuse to overwrite existing key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
