# HashBridge Pool

A federated, self-hosted Bitcoin mining pool. Hubs build their own templates on
their own node, share one sharechain for variance, and keep accounting that
every miner can audit cryptographically. The design is in [`docs/`](docs/README.md).

This repository is **v0.1**: everything the spec marks as new code ("write"),
running end to end against a simulated chain and an in-process federation.
The integrate-side components (Hydrapool's device-tested stratum, the P2Poolv2
sharechain node, Cashu mint, BDK wallet) are not wired in yet. See
[docs/implementation-status.md](docs/implementation-status.md) for the exact line.

## What works today

- **`hubledger`**: canonical serialization, BIP-340 tagged hashes and Schnorr
  receipts, ledger snapshots with Merkle proofs, integer Q64.64 score-based
  PPLNS with rescales, and the per-miner payout split. A pure-stdlib Python
  implementation (`tools/pyledger`) reproduces every fixture bit for bit.
- **Hub (`hb-hub`)**: Stratum V1 server (vardiff, version rolling, and
  `address.worker`, `npub.worker` and alias usernames), share engine with signed receipts, a snapshot on every
  job refresh committed in the coinbase, a signed HTTP API (NIP-98 for miner
  pages), payout bindings, mode A distribution, Prometheus metrics, and
  standalone fallback when the sidecar is down. Talks to Bitcoin Core over RPC.
- **Federation (`fed-sidecar`)**: the ADR-003 consensus payout rule, the
  engine↔sidecar IPC (length-prefixed CBOR), and a sharechain simulator that
  validates every hub-share's coinbase and commitment.
- **Auditor (`auditor`)**: all five audit rules, with evidence events (kind 1381).
- **Miner tools (`hb-miner`)**: `init` (key, alias, payout binding, stratum
  line) and a multi-threaded CPU miner.
- **Harness**: `hb-devnet` runs a whole federation with CPU miners on one
  machine. The cheating-hub tests show every cheat in the threat model being
  caught.

## Quick start (Docker only, no local Rust)

```bash
docker build -t hashbridge-dev:1.88 -f docker/dev.Dockerfile docker
```

```bash
scripts/cargo.sh test --workspace
```

```bash
python3 tools/pyledger/pyledger.py fixtures/v1
```

Run a local federation (3 hubs, 6 CPU miners, audits every 20 s):

```bash
DOCKER_ARGS="-p 3330-3360:3330-3360" scripts/cargo.sh run -p harness --bin hb-devnet -- --bind 0.0.0.0
```

Add `--cheat 1:underpay` (or `drop_share`, `undercount`, `substitute_script`,
`withhold_receipt`, `stale_proof`) to see the auditor flag hub 1.

Binary-level smoke test: `scripts/devnet-smoke.sh` (devnet → `hb-miner init`
→ mine → `auditor run`). Against a real Bitcoin Core regtest node:
`scripts/regtest-smoke.sh`.

## Layout

| Path | What |
| --- | --- |
| `crates/hubledger` | Audit-critical formats and arithmetic (no I/O) |
| `crates/fed-sidecar` | Payout rule, IPC, sharechain simulator |
| `crates/hub-api` | Hub engine, Stratum, HTTP API, bitcoind backend; `hb-hub` binary |
| `crates/auditor` | Five audit rules; `auditor` binary |
| `crates/hb-miner` | Onboarding + CPU miner; `hb-miner` binary |
| `crates/harness` | Simulated chain, devnet, cheat tests; `hb-devnet`, `gen-fixtures` |
| `fixtures/v1` | Cross-implementation test vectors |
| `tools/pyledger` | Second implementation (Python, stdlib only) |
| `examples/` | `hub.toml`, `auditor.toml` |
| `docs/` | Spec, phase plan, reference schemas, ADRs |

## Licence

AGPL-3.0-only (spec §1, ADR-001).
