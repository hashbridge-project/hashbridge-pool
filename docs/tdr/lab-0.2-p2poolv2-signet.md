# Lab 0.2: P2Poolv2 on the private signet

Phase plan workstream 0.2. Status: first run, 2026-10-30, on the project server
(`lab/`, see `lab/README.md`). This checks TDR 01 against a running network. Its
earlier findings came from code reading only.

## Setup

- **P2Poolv2** v0.16.2 (`de1c1c73`, the TDR 00 pin), built from source with
  upstream's own Dockerfile (Rust 1.99, Debian trixie). Image `p2poolv2:0.16.2`.
- **Bitcoin Core** 28.1 on a private signet (`signetchallenge=51`), shared
  with the HashBridge hub lab.
- **Two nodes**, A and B (`lab/fed-up.sh`). Each sets `miner_address` (it owns
  every share it mines) and its own `pool_signature`. B dials A.
- **Miner**: one Bitaxe on node A, about 1.25 TH/s. Its username is a `tb1`
  address. No miner on node B.

## Findings

| # | Observation | Evidence | Consequence |
| --- | --- | --- | --- |
| 1 | **A new chain needs `[stratum] wait_for_chain_sync = false`.** The signet genesis share is dated 2026-04-22. On a fresh store the tip is that old, so `is_current()` (tip age ≤ `MAX_TIP_AGE_SECS`) never holds and stratum never opens. | Node log: "Share chain is not current, waiting before accepting stratum connections" | The bootstrap procedure for a private federation (2.5) must set this on the first node. Later nodes can sync normally. |
| 2 | **Peers cannot be named by hostname.** `dial_peers = ["/dns4/…"]` fails with "Multiaddr is not supported": the libp2p build has no DNS transport. | Node B log | Seed lists and `dial_peers` must carry IPs (`/ip4/…`). The lab gives node A a fixed IP on its own Docker network. That changes the seed-list format in 2.5. |
| 3 | **The peer id changes on every restart.** The node does not persist its libp2p key. | `local_peer_id` differs across restarts | `dial_peers` must not include `/p2p/<id>`. Peer allow-lists keyed by peer id would break on restart. |
| 4 | **The commitment placement matches TDR 01 §2.** The last output is `OP_RETURN PUSH32 <digest>` with value 0. A padding `OP_RETURN` comes just before it. Coinbase version 2, locktime = height − 1, sequence `0xfffffffe`. `pool_signature` is in the scriptSig. | `lab/fed-inspect.sh`: 32 of 32 coinbases | Confirms that v0.1's extra `OP_RETURN "HBR1"` output has no place in a P2Poolv2 coinbase (TDR 01 verdict). |
| 5 | **The payout rule matches TDR 01 §4 exactly, uncles included.** Weight = 10 × `Target::difficulty(signet)`. An uncle's miner gets 9·d; the nephew's miner gets a +1·d bonus. Payees are sorted by address string, each gets `floor(total·w/W)`, and the last address takes the remainder. | `lab/fed-payout-check.py`: 13 consecutive blocks match to the satoshi, with windows of 585–603 shares and 144 uncles | The rule ADR-004 adopts is the observed one, and the script's arithmetic can seed its fixtures. **Limit:** every uncle here was the Bitaxe's own, so the 9/1 split *between two miners* has not been observed. That needs a second ASIC on node B. |
| 6 | **The genesis share is a payee.** Its `miner_bitcoin_address` (`tb1qx6e0…`, the upstream key in `genesis_data`) carries weight in every window until it ages out. Being last in address order, it also takes the rounding remainder. | Coinbases pay `tb1qx6e0…` about 0.06 sBTC per block | A HashBridge federation genesis should name a project-controlled address, or accept this as a small donation to upstream's key. That is a 2.5 decision. |
| 7 | **The share target clamp holds.** Every mined share has `bits = 0x1b384bd7` (`MAX_POOL_TARGET`, difficulty ≈ 1,164). One Bitaxe settles at about one share per 4 s. A CPU miner cannot produce shares at all. | `/shares` API | Federation tests need ASIC-class hashrate per node, or a `sim` build. Plan 2.6's three-hub soak needs three ASICs or the sim. |
| 8 | **At signet's minimum difficulty, every share is also a block.** Early on, several shares fell in the same second and failed MTP ("Share timestamp … is not greater than"): 489 of 861 in the first 3 minutes, then none once the rate settled. | Node log | A lab artifact, not a P2Poolv2 defect. Signet difficulty can rise 4× per 2,016 blocks, so a realistic share/block ratio takes hours of mining. |
| 9 | **The nodes converge.** B synced A's full chain on connect and tracks the same tip hash. | `/chain_info` on both | Two-node sync works. Partition and latency behaviour is for 2.6. |

## Not yet observed

- **Uncles between different miners, and competing shares from two nodes.**
  These need a second ASIC on node B.
- **The behaviour past the 6,048-share maturity skip and the 120,960-share
  window.** That is about 7 h and 14 days at 4 s per share.
- **Block-before-sidecar ordering under load, and reorgs.**

## Tools

- `lab/fed-up.sh`: builds the image and writes both node configs.
- `lab/fed-inspect.sh [n]`: decodes coinbases and checks finding 4.
- `python3 -I lab/fed-payout-check.py [n]`: checks finding 5.
- Dashboards at `http://<host>:46884/dashboard` (A) and `:46885/dashboard` (B).
  The JSON API is on the same ports: `/chain_info`, `/shares`, `/dag`, `/share`.

Both scripts, and `lab/fed-window-check.sh`, were removed on 2026-10-31: they
read stock P2Poolv2's coinbases, which carry no payee lists (TDR 05), and the
auditor now checks the federated windows. They are in git history before
that date. The node no longer serves a dashboard (ADR-006 step 6).
