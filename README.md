# HashBridge Pool

A federated, self-hosted Bitcoin mining pool. Hubs build their own templates on their own node,
share one sharechain for variance, and keep accounting that every miner can audit
cryptographically. The design is in [`docs/`](docs/README.md).

**Not for real funds yet.** Everything here runs on signet, a private signet or Testnet4, and no
release has had the external security review the plan requires before mainnet.
[docs/implementation-status.md](docs/implementation-status.md) has the exact line: what is built,
what still stands in for something, and what is not started.

## What it does

A miner points any Stratum V1 ASIC at a hub, with its bitcoin address as the username. Each share
gets a signed receipt. Each job commits a snapshot of the hub's ledger in its coinbase, so the hub
cannot change what it owes after the fact. A block pays miners directly in its coinbase, by the share
chain's window. The miner's auditor recomputes all of it from the chain and the hub's signed answers,
under twelve rules, and a rule that fails produces evidence anyone can re-check.

A hub can also send part of each worker's work to an ordinary Stratum V2 pool, declaring its own
templates and owing its miners FPPS on what that pool pays. A worker's password says how its work
divides: `split=50`, or `split=auto` to follow how much the federation can pay out.

## Run it

Everything runs in Docker. To run a hub on signet ([operator guide](docs/operator.md)):

```bash
scripts/hub-up.sh --chain signet --host hub.example --peer /dns4/seed.example/tcp/6884
```

To mine on one and audit it, see the [miner guide](docs/miner-guide.md): the username is your address.

To see it all on one machine, with no node and no hardware (3 hubs, 6 CPU miners, audits every 20 s):

```bash
docker build -t hashbridge-dev:1.88 -f docker/dev.Dockerfile docker
```

```bash
DOCKER_ARGS="-p 3330-3360:3330-3360" scripts/cargo.sh run -p harness --bin hb-devnet -- --bind 0.0.0.0
```

Add `--cheat 1:underpay` to watch the auditor catch hub 1.

## Develop

```bash
scripts/cargo.sh test --workspace
```

```bash
python -I tools/pyledger/pyledger.py fixtures/v1
```

[`docs/README.md`](docs/README.md) has the architecture, [`RELEASING.md`](RELEASING.md) the test commands, and [`lab/README.md`](lab/README.md)
the miner lab: a private signet with a real ASIC, a real SV2 pool and two real hubs.

## Layout

| Path | What |
| --- | --- |
| `crates/hubledger` | Audit-critical formats and arithmetic, with no I/O |
| `crates/fed-sidecar` | Consensus payout rule, node IPC, in-process sharechain for the devnet |
| `crates/hub-api` | Hub engine, Stratum, HTTP API, node link, relay client; `hb-hub` binary |
| `crates/auditor` | Audit rules 1 to 12; `auditor` binary |
| `crates/sv2-link` | Stratum V2 Job Declaration client |
| `crates/hb-miner` | Onboarding and a CPU miner; `hb-miner` binary |
| `crates/harness` | Simulated chain, pool and relay, the cheat tests; `hb-devnet`, `gen-fixtures` |
| `web/` | Miner web UI, compiled into the hub |
| `fixtures/v1` | Cross-implementation test vectors |
| `tools/pyledger` | Second implementation (Python, stdlib only) |
| `examples/` | `hub.toml`, `auditor.toml`: every key, explained |
| `docker/`, `docker-compose.yml` | Images, Compose profiles, Prometheus rules, Grafana board |
| `lab/` | The miner lab, and `two-hubs`, a federation of two |
| `docs/` | Spec, phase plan, schemas, ADRs, guides, API reference, NIP draft |

The federation node, a fork of P2Poolv2, is a separate repository under MIT or Apache-2.0
(`hashbridge-node`, ADR-006).

## Licence

AGPL-3.0-only (spec §1, ADR-001). The whitepaper, `docs/whitepaper.md` and its PDF, is the
one exception: it is licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
