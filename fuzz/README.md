# Fuzzing

Coverage-guided `cargo-fuzz` targets over every decoder that reads bytes from
someone else (phase plan 2.8, milestone 1). They grow from
`crates/harness/tests/hostile_bytes.rs`, which stays as the fixed-seed check
that runs with `cargo test`.

| Target | Covers |
| --- | --- |
| `hubledger_binary` | `Receipt`, `SnapshotHeader`, `Rescale`, `LedgerLeaf` (versions 1, 2 and any other byte); `btc::{parse_block, parse_outputs, coinbase_script_sig, coinbase_height, parse_commitment}`, `Header` round trip; canonical JSON is a fixed point after a parse; `canon::Envelope::verify` |
| `ipc_and_payees` | byte 0 picks: `ipc::decode` (re-encodes and decodes again), `node_ipc::{frame_len, decode_body}` (likewise), or structured payee lists and windows through `payee::{check_list, payee_root, part_of, compute}` and `payout::compute` (never pays more than the total) |
| `nostr_and_stratum_text` | `nostr::Event` JSON, `verify`, `keyrot::parse_rotation`, `fpps::parse_terms_event(_by)`, `relay::parse_relay_msg`, `keys::{parse_pubkey, parse_miner_id}`, `btc::{address_to_script (each chain), any_address_to_script, from_display_hex}`, `split::parse_password` on every port kind and default (a fixed split stays at most 100%) |
| `sv2_coinbase` | `Sv2Coinbase::new` and arbitrary field values past `check()`; the legacy, SegWit and SV1 parts, `legacy_tx`/`segwit_tx`/`txid`; the pool's `pool_rebuild_coinbase` must equal the hub's legacy coinbase for every cut of the extranonce, and the JDS's scriptSig length must sit at offset 43; `parse_outputs` round trip and on raw bytes |
| `sv1_wire` | `exmsg::{parse_header, ExFrame::decode}` + idempotent re-encoding; `wire::{try_decode_buf, WireReader}` interleaved JSON-RPC + `0x7F` framing across arbitrary chunk splits; `coinbase::{sv1_parts, encode_sv1_en2, short_job_id, prevhash_from_stratum}` and downstream/upstream coinbase equality |
| `ehash_wire` | `hubledger::ehash`: `parse_token` on `cashuA`/`cashuB` text and on raw CBOR and JSON bodies, with V4 re-encoding round trips; `hash_to_curve` and `blind_message`; the NUT JSON types (`Proof`, `BlindedMessage`, `BlindSignature`) round-tripped; compressed points and DLEQ verification on arbitrary bytes (a tampered copy of a verified proof fails); `sign_blinded`'s proof always verifies, under `A` only |
| `sv2_ingress` | byte 0 picks: downstream SV2 frame header & `parse_downstream_mining_frame` + `parse_user_identity` grammar invariants; `arbitrary`-built sequences of Common/Mining messages + raw frames + feeds + share verdicts into `hub_api::sv2_ingress::Conn` (channel/output caps, reply target matching, silence after close); and arbitrary initiator handshake bytes into `Handshake::responder(...).step_1` + transport decryption |

## Run

```sh
fuzz/smoke.sh                                  # all four, FUZZ_RUNS=10000 each
FUZZ_RUNS=1000000 fuzz/smoke.sh sv2_coinbase   # one target, longer
FUZZ_ARGS="-max_total_time=600" FUZZ_RUNS=-1 fuzz/smoke.sh ipc_and_payees
```

`smoke.sh` builds `hashbridge-fuzz:nightly` from `fuzz/Dockerfile` once (nightly
Rust, `cargo-fuzz`, `llvm-tools-preview`), seeds `fuzz/corpus/<target>` from
`fixtures/v1/*.json` and `fixtures/node-ipc-v3.txt` (`fuzz/seed_corpus.py`,
stdlib only), and runs each target under AddressSanitizer with overflow checks
and debug assertions on. It builds in the `hb-target` volume under
`/target/fuzz` (`FUZZ_TARGET_DIR`; a worktree building beside others sets its own, such as `/target/wt-<name>`), away from `/target/.cargo-lock`.
A crash leaves its input in `fuzz/artifacts/<target>/`; replay it with
`cargo fuzz run <target> fuzz/artifacts/<target>/<file>` in the same image.

`fuzz/` is a Cargo workspace of its own (the empty `[workspace]` in
`fuzz/Cargo.toml`), so the root workspace and its 1.88 builds never see it.
`fuzz/Cargo.lock` started as a copy of the root lockfile, so the decoders are
fuzzed against the dependency versions the hub ships with. The corpus and
artifacts directories are git-ignored.
