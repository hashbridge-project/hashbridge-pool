# Network parameter files

One file per network: what every hub on a federation has to agree on, and the seeds to
find it by. `[network] params_file` in `hub.toml` names one (`scripts/hub-up.sh` does this
for you). The hub refuses a node on a different chain, and publishes the file's hash as
`federation_id`.

The node compiles these values in. `genesis_time` and `floor_bits` are build arguments; the
rest are constants in its source, listed here so that a change to them is a visible change
to the federation. The genesis hash commits only the time and the floor.

> **Important:** Passing `HASHBRIDGE_SHARE_FLOOR_BITS` explicitly at Docker build time changes
> the compiled genesis hash, even if you pass the default floor value for that network. On
> public **Testnet4** (and any network using the default compiled floor), pass **only**
> `HASHBRIDGE_GENESIS_TIME` and leave `HASHBRIDGE_SHARE_FLOOR_BITS` unset (only pass it for
> private/custom networks created with `scripts/new-network.sh`).

Public **Testnet4** (`networks/testnet4.toml`) is live and carries active federation seeds and
a DNS seed. **Mainnet** has not launched (`HB_ALLOW_MAINNET=1` is required to opt in). A new
chain started after its compiled `genesis_time` mines at its floor until its height catches up,
one share for every 10 seconds of the gap. `scripts/new-network.sh` starts a private/custom
network at the current time and writes its file. `seeds` (libp2p multiaddrs) and `dns_seeds`
(`host:port` endpoints resolved asynchronously by the node for peer discovery) are excluded
from `federation_id` so seeds can be added or rotated without changing the federation.
