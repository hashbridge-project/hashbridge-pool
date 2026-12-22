# TDR 01: Sharechain internals

Phase plan workstream 0.4, first-issues ticket #5. Status: code reading only,
2026-10-28. The multi-node signet observation (0.2, ticket #3) has not been
done.

Primary checkout: **P2P-HEAD**, p2poolv2/p2poolv2 v0.16.2 at
`de1c1c7326e7fbdefca12a09eb168d462658f02e`. That is the code an upstream RFC
would patch. Material differences in **P2P-0.12** (v0.12.0, `8eca024b`, the
version Hydrapool v2.6.0 links) are marked "v0.12:". Paths are relative to the
repository root, and most are under `p2poolv2_lib/src/`, abbreviated `lib/`.
See [00-build.md](00-build.md) for the pins.

## 1. Share header and share block

`ShareHeader` (`lib/shares/share_block/mod.rs:58-106`):

| Field | Type | Line |
| --- | --- | --- |
| `prev_share_blockhash` | `BlockHash` (all zero = genesis, `:41-43`) | `:61` |
| `uncles` | `Vec<BlockHash>` | `:63` |
| `miner_bitcoin_address` | `bitcoin::Address`, the output that gets paid | `:66` |
| `miner_address` | `WitnessProgram`, sharechain owner, must be P2TR (`lib/shares/validation/mod.rs:878-887`) | `:79` |
| `bitcoin_header` | `bitcoin::block::Header` (the weak block) | `:81` |
| `bits` | `CompactTarget`, share target | `:83` |
| `time` | `u32`, miner-set | `:85` |
| `donation_address`, `donation` | `Option<Address>`, `Option<u16>` basis points | `:88`, `:91` |
| `fee_address`, `fee` | `Option<Address>`, `Option<u16>` basis points | `:94`, `:97` |
| `bitcoin_height` | `u64` | `:100` |
| `coinbase_proof` | `CoinbaseProof { midstate: [u8;32], prefix_length: u32, share_witness_root }` (`lib/shares/coinbase_proof.rs:61-83`) | `:105` |

`ShareBlock` (`lib/shares/share_block/mod.rs:358-380`) holds `header`,
`transactions: Vec<ShareTransaction>` (sharechain transactions, coinbase
first), `template_merkle_branches` (the coinbase's path to the Bitcoin merkle
root, at most 16 entries, `:566-569`) and `bitcoin_coinbase: Transaction`, the
Bitcoin coinbase the miner hashed. The coinbase is outside the share hash
(`:370-379`).

**Serialization** is hand-written rust-bitcoin consensus encoding
(`Encodable`/`Decodable`), not serde or bincode. The header is encoded in fixed
field order (`lib/shares/share_block/mod.rs:247-274`):
- `miner_bitcoin_address` is encoded as `u8 network_class || script_pubkey` (`:119-139`).
- Optional addresses are encoded as a bool flag plus the address (`:156-164`). `None` and `Some(0)` encode the same (`:304-312`).

The serde derives are for the JSON API and fixtures only. **The share hash** is
SHA256d over the full header encoding (`:221-226`).

v0.12: the header fields were different: `merkle_root`, `coinbase_value`,
`coinbaseaux_flags`, `witness_commitment`, `coinbase_nsecs`, `extranonce`, and
no `miner_address` or `coinbase_proof` (P2P-0.12
`lib/shares/share_block/mod.rs:50-94`). **The v0.12 and v0.16 wire formats are
incompatible.** Upstream already broke the format once between the version
Hydrapool runs and head.

## 2. The commitment

**Placement (v0.16).** The commitment is the *last output* of the Bitcoin
coinbase: `OP_RETURN OP_PUSHBYTES_32 <digest>`, with value 0
(`lib/stratum/work/coinbase.rs:95-109`). Just before it sits a zero-value
padding `OP_RETURN` output, sized so that everything before the commitment
output fills whole 64-byte SHA-256 blocks (`:111-162`). This lets
`CoinbaseProof` resume SHA-256 from a midstate and rebuild the txid from the
commitment output and locktime alone (`lib/shares/coinbase_proof.rs:170-205`).
The coinbase locktime is `height − 1`, with sequence `0xfffffffe`
(`lib/stratum/work/coinbase.rs:33,231`).

The doc comments in `lib/shares/share_commitment.rs:28-30,202` still say
"scriptSig", which is stale. v0.12 did put the commitment in the scriptSig, as a
32-byte push between extranonce and nsecs (P2P-0.12
`lib/stratum/work/coinbase.rs:139-149`). The wiki describes v0.12.

**Digest.** A single SHA-256 (not SHA256d, not tagged) over this byte string.
The only definition is `commitment_digest` (`lib/shares/share_commitment.rs:110-197`):

| # | Value | Encoding |
| --- | --- | --- |
| 1 | `prev_share_blockhash` | 32 bytes |
| 2 | `uncles` | CompactSize count + 32 bytes each |
| 3 | `bits` | u32 LE |
| 4 | `time` | u32 LE |
| 5 | `donation_address` | bool + **address string** (CompactSize length + bech32/base58 text, `:288-304`) |
| 6 | `donation` | u16 LE, `None` → 0 |
| 7 | `fee_address` | bool + address string |
| 8 | `fee` | u16 LE |
| 9 | `share_witness_root` | 32 bytes, BIP141-style root of the share's non-coinbase transactions (`lib/shares/transactions/coinbase.rs:128-140`) |
| 10 | `miner_bitcoin_address` | network class u8 + script_pubkey |
| 11 | `miner_address` | witness program codec |

That is **eleven values, not the wiki's eight**. The differences:
- Total coinbase value is not committed. The validator reads the total from the coinbase outputs (`lib/shares/validation/mod.rs:182-194,941-945`).
- `share_witness_root` and the sharechain `miner_address` are new.
- v0.12 encoded nine values: prev, uncles, bits, time, donation address, donation, fee address, fee, miner script (P2P-0.12 `lib/shares/share_commitment.rs:82-91,141-154`). It held `coinbase_value` in the struct (`:74`) but did not encode it.

### Extension slot or version bump?

**There is no version field anywhere**: not in `ShareHeader`, `ShareBlock`,
the commitment, or the P2P handshake (section 6). There are no reserved bytes,
no TLV and no optional trailing field. Every field is in fixed order and
covered by the hash.

Upstream does not do version negotiation. It isolates incompatible chains by
**genesis**. The protocol string is `/p2pool/<network>/<first 8 hex of genesis
hash>/1.0.0`, and it also serves as the Noise prologue and the identify
protocol (`lib/node/behaviour/request_response.rs:15-58`,
`lib/node/mod.rs:161-163`). The code's own comment says a reset "changes this
tag without anyone having to remember to bump a version"
(`lib/node/behaviour/request_response.rs:23-25`). An unknown message
discriminant fails to parse (`lib/node/messages.rs:438`), and the identify
`protocol_version` is logged, not checked (`lib/node/mod.rs:546-550`).

Where a 32-byte `hub_ledger_root` could go:

| Place | Format break? | Verdict |
| --- | --- | --- |
| New `ShareHeader` field + 12th commitment value | Yes. The share hash and the commitment digest both change, old peers fail decode or `CoinbaseProof::verify` (`lib/shares/coinbase_proof.rs:131-140`). | **The correct upstream change.** It takes a new genesis (upstream's mechanism) or a height-activated encoding that upstream would have to add. |
| Extra coinbase output (v0.1's `OP_RETURN "HBR1"`) | It doesn't break the format, but **peers reject it**. The validator rebuilds the whole Bitcoin coinbase from the window and header and requires byte equality (`lib/shares/validation/mod.rs:959-979`). | **Not possible** without a consensus change. |
| The scriptSig `pool_signature` push (or `aux_flags`) | No. `parse_bitcoin_coinbase_fields` reads both back from the received coinbase and the rebuild reuses them verbatim (`lib/stratum/work/coinbase.rs:347-431`, `lib/shares/validation/mod.rs:951-972`: "The pool signature in particular is a tag, not consensus"). | **Works today with no upstream change.** It is bound to the PoW through midstate → txid → merkle root. Limits: (a) the 16-byte cap is a local config check (`p2poolv2_config/src/lib.rs:59,157-161`), and the config value is a `String` (`:128`), so 32 raw bytes need a small local patch to the config and to coinbase2 parsing (`lib/stratum/work/coinbase.rs:294-321`); (b) the scriptSig's 100-byte limit leaves room for `"HBR1" ‖ root` (36 bytes) alongside the height, extranonce (1+12, `lib/stratum/session.rs:15,17`) and nsecs; (c) it lives in the block body, not the header, so header-only sync cannot see it; (d) no peer validates it. |

The spec asks peers for one thing only (§5 rule 6): that the root is "present
and well-formed (32 bytes)", with its content checked by the hub's own miners.
The scriptSig slot meets that requirement except for peer enforcement. Its
weakness is that a hub could omit the root and peers would not notice. Its
miners' auditors would, because auditor rule 3 already requires the root in
the coinbase.

**Verdict:** a format change is required for a first-class field; there is no
extension slot. The upstream RFC proposes the header field and twelfth
committed value ([rfc-hub-ledger-root.md](rfc-hub-ledger-root.md)). The
scriptSig `pool_signature` push is the no-fork fallback if upstream declines or
stalls, and the time-box (phase plan 0.8) should record it as the default fork
alternative.

## 3. Constants

| Constant | Value | Reference |
| --- | --- | --- |
| PPLNS window | **120,960 shares** (a share count, about 14 days at 10 s); sim build 80 | `lib/accounting/payout/sharechain_pplns/pplns_window.rs:26-42` |
| Coinbase maturity / payout skip | 6,048 shares; the first 6,048 shares of the chain are always mature | `pplns_window.rs:44-55,491-503` |
| `PAYOUT_DEPTH` | 6,048 + 120,960 | `pplns_window.rs:62` |
| Max uncles per share | 3 | `lib/shares/validation/mod.rs:161` |
| Uncle depth | 3 (uncle below the nephew, nephew − uncle ≤ 3) | `lib/store/dag_store.rs:19`, `lib/shares/validation/mod.rs:555-564` |
| Share interval / retarget | ASERT (integer aserti3, U512), anchored at genesis, 10 s ideal, 600 s half-life, recomputed every share | `lib/pool_difficulty.rs:59-113,258-273`, `lib/sim_overrides.rs:15-19` |
| Target clamp | never easier than `MAX_POOL_TARGET` = `0x1b384bd7` (no Bitcoin-difficulty floor despite the doc at `lib/pool_difficulty.rs:278-279`) | `lib/shares/share_block/mod.rs:32`, `lib/pool_difficulty.rs:282-298` |
| Future time / MTP | 120 s / 11 shares | `lib/shares/validation/mod.rs:163-165` |
| Body size limit | 200 KiB, **including the Bitcoin coinbase** | `lib/shares/validation/mod.rs:166-169,1129-1138` |
| Max coinbase outputs, dust floor, minimum payout | **none** | `lib/accounting/payout/payout_distribution.rs:124-163` has no filter |

v0.12 used a difficulty window, not a count (section 4), capped at
`MAX_PPLNS_WINDOW_SHARES` = 133,056 (P2P-0.12
`lib/accounting/payout/sharechain_pplns/pplns_window.rs:36-39`). The uncle
limits (3/3) and ASERT parameters were the same (P2P-0.12
`lib/pool_difficulty.rs:35,41`).

## 4. Coinbase output rule

The producer is `get_output_distribution`
(`lib/accounting/payout/payout_distribution.rs:56-89`). The validator is
`build_expected_outputs` (`lib/shares/validation/mod.rs:999-1035`). They run the
same steps:

1. **Donation, then fee**, from the *share's own header* (validator) or the
   node's own config (producer): `cut = total · bp / 10_000`, truncating, and
   the remainder carries on (`include_address_and_cut`,
   `lib/accounting/payout/payout_distribution.rs:93-118`). The fee is cut from
   what is left after the donation. Each cut applies only when both its
   address and a non-zero bp are present.
2. **Window**, anchored at `prev_share_blockhash`
   (`lib/shares/validation/mod.rs:924-925`, `payout_distribution.rs:44-47`).
   Skip `min(maturity − 1, paying_height − maturity)` immature shares
   (`pplns_window.rs:499-503`), then take the next 120,960 by parent links
   (`:414-436,513-538`). A window cut short by local cache eviction is
   `Unresolvable`, and the share is dropped without a verdict (`:345-354`,
   `lib/shares/validation/mod.rs:931-933`).
3. **Weight** is the integer difficulty of the *share target*,
   `Target::from_compact(bits).difficulty(network)` as u128, not the Bitcoin
   header's difficulty (`lib/shares/share_block/mod.rs:187-189`,
   `pplns_window.rs:455,765`). Every step is integer arithmetic (u128, saturating).
4. **Uncle weighting** (`pplns_window.rs:109-117,543-560`): every value is
   scaled by `DIFFICULTY_SCALE = 10`. For each share in the window:
   - its miner gets `10·d + Σ 1·d_uncle`, a nephew bonus of 10% per uncle;
   - each uncle's miner gets `9·d_uncle`.

   Uncles count only through a nephew in the window. An uncle whose header is
   missing is skipped with a warning (`:880-895`). Chain work also counts uncle
   work (`lib/store/organise/organise_header.rs:212-214`).
5. **Keyed by `miner_bitcoin_address`**, i.e. per payout address, not per
   pubkey (`pplns_window.rs:460,770,855`). Zero-weight addresses are dropped
   (`:591`).
6. **Split** (`append_proportional_distribution`,
   `payout_distribution.rs:124-163`):
   - sort the addresses by `address.to_string()`;
   - every address except the last gets `floor(total_sats · w / Σw)`;
   - **the lexicographically last address gets the rounding remainder.**
7. **Output order**: `[donation] [fee] [miners in address-string order]
   [BIP141 witness commitment] [padding OP_RETURN] [commitment OP_RETURN]`
   (`lib/stratum/work/coinbase.rs:229-251`). The transaction version must be 2
   (`lib/shares/validation/mod.rs:963`).
8. **No cap, no dust floor, no roll-over.** Every address with positive weight
   gets an output, even 0 or 1 sat. The only bound is the 200 KiB body limit,
   which includes the coinbase (`lib/shares/validation/mod.rs:1131-1132`). A
   share whose coinbase is larger is invalid, not truncated. An empty window is
   an error, with no bootstrap fallback (`lib/accounting/payout/sharechain_pplns/payout.rs:97-102`,
   `lib/shares/validation/mod.rs:1004-1008`).

v0.12 worked differently:
- It walked newest-first until the scaled difficulty reached `bitcoin_difficulty · difficulty_multiplier · 10` (P2P-0.12 `pplns_window.rs:286-299`, `lib/shares/validation/mod.rs:620-621`). `difficulty_multiplier` was a node-local config value (`lib/node/actor.rs:335`).
- It used `header.coinbase_value` (`lib/shares/validation/mod.rs:633`) and fell back to a `bootstrap_address` when the window was empty (`lib/accounting/payout/sharechain_pplns/payout.rs:79-100`).
- The uncle rule, the sort and the remainder rule were the same.

**Observation for the RFC thread (not verified by test).** Validation takes
`donation`, `donation_address`, `fee` and `fee_address` from the share's own
header and puts no bound on them (no check in `lib/shares/validation/` or
`p2poolv2_config/src/lib.rs:157-175`). A share with `fee = 10000` and its own
`fee_address` therefore looks valid while paying the window nothing. A value
above 10,000 makes `total_amount - div_amount` underflow in
`include_address_and_cut`. Either this is guarded somewhere we did not find, or
it should be raised upstream.

*Update, 2026-12-04 (Amendment 55):* it was not guarded. `hashbridge-node`
`291ca61e` refuses any share whose header sets these fields and subtracts with
a check. This repository does not record it having been raised upstream.

## 5. Validation of a peer's share

Admission (no store reads; trait docs `lib/shares/validation/mod.rs:347-404`):
- `validate_header_minimum_difficulty` (`:1198-1227`):
  - `miner_address` is P2TR;
  - at most 3 uncles;
  - the target is no easier than `MAX_POOL_TARGET`;
  - the PoW meets the declared target.
- `validate_coinbase_proof` (`:1043-1050` → `lib/shares/coinbase_proof.rs:131-205`):
  1. rebuild the commitment digest from the header and the proof's witness root;
  2. resume the midstate, append the commitment output and the locktime;
  3. SHA256d gives the txid; fold it through the branch;
  4. the result must equal `bitcoin_header.merkle_root`.

  **This is the commitment check.**
- `validate_body_matches_header` (`:1052-1127`) checks:
  - no duplicate wtxids;
  - the witness root matches;
  - the share coinbase is the canonical one;
  - the Bitcoin coinbase txid matches the proof;
  - the Bitcoin coinbase has no witness.

Full block (`validate_share_block`, `:1230-1256`):
- `bits` equals the ASERT target from the parent (`:1144-1196`).
- Uncle count, position, depth, not an ancestor, not already uncled (`:1275-1293,499-611`).
- Size, transaction count, scripts via libbitcoinconsensus, sigops (`:614-793,1129-1138`).

Chain context (`validate_with_chain_context`, `:1358-1367`):
- Timestamp no later than now + 120 s and above the MTP (`:1300-1350`).
- **Payout recomputed**: the expected outputs come from the window at `prev` and the coinbase total. The entire Bitcoin coinbase is rebuilt with the scriptSig items read from the received one, and byte equality is required (`:914-994`).
- Prevouts and maturity (`:1395-1436`).

Shares deeper than `PAYOUT_DEPTH` skip the payout check (`:1258-1273,204-206`).

Mapping to spec §5's rules:
1. PoW at the parent's target: yes.
2. Uncles exist, are within depth, are not already uncled: yes.
3. Rebuilt commitment matches: yes, via the proof.
4. Outputs equal the PPLNS split: yes, but **with no cap, no roll-over and no window-weighted donation**.
5. "Coinbase total equals subsidy plus fees of the template": **not checked**. The total is whatever the coinbase holds, because peers cannot see the template.
6. `hub_ledger_root`: absent upstream.
7. Submit to bitcoind first: not part of validation. Covered by the block path, observed in lab 0.2.

## 6. P2P transport and peer management

- **Transport**: TCP + Noise (the prologue is the protocol string) + Yamux
  (`lib/node/mod.rs:160-174`); libp2p 0.56 (`Cargo.toml:44-55`). There is
  **no gossipsub**, mDNS, relay or autonat.
- **Behaviours** (`lib/node/behaviour/mod.rs:26-108`):
  - Kademlia (memory store, server mode, bootstrap every 300 s, `lib/node/actor.rs:516`);
  - identify (agent `p2poolv2/<version>`);
  - ping (30 s);
  - request-response with a custom `ConsensusCodec`;
  - connection limits.
- **Protocol names**: `/p2pool/<network>/<genesis8>/1.0.0` and `/p2pool/<network>/<genesis8>/kad/1.0.0` (`lib/node/behaviour/request_response.rs:19-58`).
- **Framing**: u32 LE length + 4-byte SHA256d checksum + payload, at most 1 MiB, rejected before allocation (`request_response.rs:81-131`, `lib/node/messages.rs:17-27`). Trailing bytes after a message are not rejected (`request_response.rs:127`).
- **Messages** (1-byte discriminant, `lib/node/messages.rs:37-84`): `Inventory`, `NotFound`, `GetShareHeaders`, `GetShareBlocks`, `ShareHeaders` (batched, with deduplicated merkle branches, `:172-330`), `ShareBlock`, `GetData`, `Transaction`, `Handshake`, `Ack`.
- **Handshake** = `{ tip_height: u32, tip_hash: BlockHash }` (`lib/node/messages.rs:86-93`), with no version, no services field and no nonce. A peer whose tip differs gets a `getheaders` (`lib/node/p2p_message_handlers/receivers/handshake.rs:40-100`).
- **Sync limits**:
  - 900 headers per response (`lib/node/p2p_message_handlers/mod.rs:43`);
  - 500 blocks per getblocks (`receivers/getblocks.rs:18`);
  - 20 blocks per height (`lib/store/dag_store.rs:45`);
  - 16 block fetches in flight per peer, 10 s timeout (`lib/node/request_response_handler/block_fetcher/mod.rs:27,34`).
- **Peer limits** (config defaults, `p2poolv2_config/src/lib.rs:334-338,372-381`):
  - 10 pending connections each way;
  - **50 established inbound, 50 established outbound**;
  - 2 per peer.

  The idle timeout is 600 s (`lib/node/mod.rs:108`).
- **Address filtering**: only globally routable IPs enter Kademlia (`lib/node/address_filter.rs:12-111`).
- **DNS seeds**: testnet4 only (`seed.testnet4.p2poolv2.org`, port 46884, at most 16 addresses). Other networks have none (`lib/node/dns_seeds.rs:27-64`).
- **Reconnect** applies only to configured `dial_peers`, with backoff from 5 s to 300 s (`lib/node/peer_reconnector.rs:5-23`).

Spec §1 constraint 5 and §5 say "1,000 peers per node". The defaults are 100
established connections. That is a configuration value, not a protocol limit.

**Storage** (RocksDB, 19 column families, `lib/store/column_families.rs:7-51`).
The share data lives in:
- `header` (hash → consensus-encoded header, `lib/store/share_store.rs:120-131`);
- `block_metadata`, `block_height`, `block_index`;
- `uncles`;
- `template_merkle_branches` and `bitcoin_coinbase` (the body parts outside the header);
- the UTXO families.

The family named `share` is Hydrapool's PPLNS log (TDR 02), not the sharechain.

## Impact on v0.1

| # | Upstream fact | v0.1 today | Must v0.1 change? |
| --- | --- | --- | --- |
| 1 | No extension slot and no version field. Format changes go through a new genesis. | `SHARE_VERSION: u8 = 1` (`crates/fed-sidecar/src/federation.rs:21`), `share_version` in `FederationParams` and `params.toml` | **Yes (Phase 2.1).** Keep `share_version` as *our* parameter, but map it to a genesis / network tag, not a field on the wire. Spec §9 "negotiated on the P2P handshake as P2Poolv2 does" is wrong: P2Poolv2 negotiates nothing. Amend §5 and §9. |
| 2 | The commitment is P2Poolv2's own 11-value SHA-256 digest in the *last* coinbase output. Any extra output is rejected. | `share_commitment` (`crates/fed-sidecar/src/federation.rs:111-133`) is a tagged hash over our 9 values in an `OP_RETURN "HBR1"` output (implementation-status amendment 6) | **Yes, provisional item "serialization slot": verdict below.** The v0.1 commitment is a stand-in that no P2Poolv2 peer would accept. Phase 2.1 replaces it with upstream's `commitment_digest` plus the root. The root goes either in a twelfth value (RFC) or, as the fallback, in the scriptSig `pool_signature` push. Remove `template_id` and `coinbase_value` from the committed set: upstream commits neither. Our `donation_bps` maps to upstream's `donation`. |
| 3 | Window = 120,960 shares after a 6,048-share maturity skip, compiled-in constants | `window_shares = 25920` (params.toml, spec §5) with no maturity skip | **Yes, in Phase 2.** The window is upstream's constant, not ours, unless we fork. Amend spec §5 (25,920 → 120,960 + 6,048 skip, about 14 days plus 17 h). That stretches the "custody ≤ one PPLNS window" bound and hub-side snapshot retention, so §3 and the reference schemas' retention numbers need re-deriving. |
| 4 | Uncle weighting: uncle 9/10, nephew +1/10 per uncle, ×10 integer scale; ≤ 3 uncles, depth 3 | linear chain, no uncles (ADR-003 "Open") | **Yes, when uncles arrive (2.1/2.2).** `hub_weights` (`crates/fed-sidecar/src/federation.rs:186-206`) must apply the ×10/9/1 rule. Depth 3 and max 3 match `uncle_depth = 3`. |
| 5 | Weight = `Target::difficulty(network)` of the share target, u128 | `share_weight` = `floor(2^16 · diff1 / target)` (`crates/hubledger/src/target.rs:89-101`) | **Yes for the federation path.** The two are proportional only up to rounding, and consensus needs exact equality. The sidecar must use upstream's difficulty integer. The hub's local scoring may keep `share_weight` (TDR 02). |
| 6 | Payout: no cap, no dust floor, no roll-over, no unpaid weight. Sort by address string, remainder to the **last**. Donation then fee from the share's own header, taken off the top. | ADR-003 (`crates/fed-sidecar/src/payout.rs:57-171`): rank by weight + unpaid, `max_outputs = 256`, dust 1,000 sats with roll-over, remainder to the first, window-weighted donation output last | **Yes, provisional item "payout algorithm": verdict below.** Every ADR-003 element except proportional floor division differs from upstream. |
| 7 | Rule "coinbase total = subsidy + fees" is not checked by peers | spec §5 rule 5 | Amend spec §5: drop rule 5 or mark it local-only. |
| 8 | 50/50 connection defaults; no gossipsub | spec "1,000 peers" | Amend §1 constraint 5 / §5: it is a configuration value. Phase 2.6 soak should measure at the defaults. |
| 9 | v0.12 (Hydrapool) and v0.16 (head) formats are incompatible | n/a | The sidecar must track head, while a hub on Hydrapool v2.6.0 links v0.12. They cannot share one `p2poolv2_lib`. That favours keeping the sidecar a separate process, as spec §4 already says. |

### Verdict: serialization slot (provisional item)

**Version bump required; there is no slot.** Specifically:
- the upstream form is a twelfth committed value plus a header field, activated by a new genesis;
- the no-fork fallback is the scriptSig `pool_signature` push, which peers carry but do not validate;
- the v0.1 `OP_RETURN "HBR1"` output must go, because every P2Poolv2 peer would reject it.

ADR-002's format v1 for *our* audit objects (receipt, leaf, snapshot header,
`hub_ledger_root = TaggedHash("hubledger/root", SnapshotHeader)`) is
unaffected. Only how the root reaches the coinbase changes.

### Verdict: payout algorithm (provisional item)

**ADR-003 does not match upstream and must be superseded.** There are two
paths:

- **(a) Adopt upstream's rule unchanged.** Hubs are the payout addresses: no
  cap, no dust floor, address-string order, remainder to the last address.
  `unpaid_weight`, `max_outputs` and the replay checkpoint all disappear.
  Output count is bounded by the number of hubs in the 14-day window. At about
  31–43 bytes per output, the 200 KiB body limit allows several thousand, so a
  federation of hubs never reaches it. Dust outputs are consensus-valid in a
  coinbase, so dust is a cost (unspendable UTXOs) and not a validity problem.
- **(b) Propose ADR-003's cap and roll-over upstream** as a further consensus
  change. That is a much larger RFC, it changes P2Poolv2's own small-miner
  payouts, and it is unnecessary for hubs.

**Recommendation: (a).** Supersede ADR-003 with an ADR-004 that adopts the
upstream rule. Keep `fed_sidecar::payout` only as a reimplementation that is
checked against upstream vectors, or replace it with a call into
`p2poolv2_lib`. Regenerate `fixtures/v1/payout.json` and the Python
implementation in the same change.

The **project donation** also changes meaning. Upstream applies one donation
rate, the one in the header of the share that pays, to the whole coinbase. It
is not a window-weighted sum of each hub's rate. Spec §7's "sums
`hub_weight × hub_rate` across the window" is not expressible without a
consensus change. Under (a), every hub sets `donation_address` = the project
address and `donation` = its rate. The finding hub's rate then taxes the
window, and over many blocks the expected donation is the hashrate-weighted
average rate. Rule 5's per-miner due (implementation-status amendment 5,
`crates/hubledger/src/due.rs`) must gross up by the *paying share's* committed
rate, not by the hub's own rate. ADR-004 has to settle this, together with
whether the federation enforces a fixed project rate (that would be another
upstream change).
