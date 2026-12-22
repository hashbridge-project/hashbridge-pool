# Network parameter files

One file per network: what every hub on a federation has to agree on, and the seeds to
find it by. `[network] params_file` in `hub.toml` names one (`scripts/hub-up.sh` does this
for you). The hub refuses a node on a different chain, and publishes the file's hash as
`federation_id`.

The node compiles these values in. `genesis_time`, `floor_bits`, `ruleset_version`,
`max_payees` and `max_uncles` are build arguments (`HASHBRIDGE_GENESIS_TIME`,
`HASHBRIDGE_SHARE_FLOOR_BITS`, `HASHBRIDGE_RULESET_VERSION`, `HASHBRIDGE_MAX_PAYEES`,
`HASHBRIDGE_MAX_UNCLES`); the rest are constants in its source, listed here so that a change to
them is a visible change to the federation. The genesis hash commits only the time and the
floor, so two nodes of different rulesets can have one genesis hash: `federation_id` tells
them apart.

## Rulesets

`ruleset_version` names the consensus rules that `max_payees` and `max_uncles` belong to
(amendment 61, ADR-0007).

| Ruleset | `max_payees` | `max_uncles` | In the file |
| --- | --- | --- | --- |
| 1 | 256 | 3 | neither `ruleset_version` nor `max_uncles`; its `federation_id` is what it always was |
| 2 | 16 | 0 to 3 (3 unless the file says less) | both, and `federation_id` commits them |

The shipped files are ruleset 2's, for the chains to be started next: they keep the genesis time
and hash of the chains before them until those genesis ceremonies. A chain that was started under
ruleset 1 goes on under it: hubs, nodes and auditors on the Testnet4 chain running now use
`networks/legacy/testnet4-v1.toml` (`[network] params_file`, `[rules] network_file`), which
`scripts/hub-up.sh` and `scripts/join.sh` take for `--chain testnet4`. `networks/testnet4.toml` has that
chain's genesis hash and not its rules, so it names no seeds, and `hub-up.sh` refuses it until its own
genesis is in it. A hub that names no file takes ruleset 2's limits. The node says in `GET /health`
which rules it was built with, and the hub does not mine on one whose rules are not its file's.

> **Important:** Passing `HASHBRIDGE_SHARE_FLOOR_BITS` explicitly at Docker build time changes
> the compiled genesis hash, even if you pass the default floor value for that network. On
> public **Testnet4** (and any network using the default compiled floor), pass **only**
> `HASHBRIDGE_GENESIS_TIME` and leave `HASHBRIDGE_SHARE_FLOOR_BITS` unset (only pass it for
> private/custom networks created with `scripts/new-network.sh`).

Public **Testnet4** is live, under ruleset 1 (`networks/legacy/testnet4-v1.toml`), and carries
active federation seeds and a DNS seed. **Mainnet** has not launched (`HB_ALLOW_MAINNET=1` is required to opt in). A new
chain started after its compiled `genesis_time` mines at its floor until its height catches up,
one share for every 10 seconds of the gap. `scripts/new-network.sh` starts a private/custom
network at the current time and writes its file. `seeds` (libp2p multiaddrs) and `dns_seeds`
(`host:port` endpoints resolved asynchronously by the node for peer discovery) are excluded
from `federation_id` so seeds can be added or rotated without changing the federation.
