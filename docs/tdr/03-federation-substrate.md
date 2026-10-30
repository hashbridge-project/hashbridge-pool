# TDR 03: Is P2Poolv2 the right federation substrate?

Status: desk evaluation, 2026-10-29. It builds on TDR 00–02, the RFC draft and
lab 0.2 for what P2Poolv2 v0.16.2 actually does. Facts about the other
candidates come from their repositories and docs, read on **2026-10-29**
(every external link below was accessed that day). Nothing in this TDR was run.
Where a claim could not be checked, it is marked *unverified*.

## 1. What Tier B needs

The criteria come from spec §1, §5, §7 and §11 and ADR-004:

1. **Commitment.** A per-hub `hub_ledger_root` is bound to the hub-share's
   proof of work. Ideally peers check that it is present and well formed
   (spec §5 rule 6).
2. **Non-custodial hub payment.** Each hub is paid by its own coinbase output,
   so no operator holds federation money (spec §7, "Federation → hub").
3. **Variance for small hubs.** The share difficulty and window length must
   give a 10–100 TH/s hub several hub-shares per window.
4. **Maturity.** Activity, maintainers, release cadence and format stability.
5. **Licence.** It must be combinable into AGPL-3.0-only HashBridge (ADR-001).
6. **Integration cost.** We already have the sidecar IPC
   (`crates/fed-sidecar/src/ipc.rs`), the ADR-004 payout port
   (`crates/fed-sidecar/src/payout.rs`, `fixtures/v1/payout*.json`) and
   `SidecarLink` (`crates/hub-api/src/sidecar.rs`).
7. **Upstream receptiveness** to the RFC (`docs/tdr/rfc-hub-ledger-root.md`).
8. **Operational fit.** Self-hosted, Docker, signet/testnet4 for testing.

## 2. Candidates and their current state

| Candidate | State on 2026-10-29 | Source |
| --- | --- | --- |
| **P2Poolv2** | Very active. 29 releases from v0.8.0 (2026-04-12) to v0.16.2 (2026-10-21), and 100+ commits in the last 30 days. One dominant author: `pool2win` has about 2,025 commits, the next contributor 31. 62 merged PRs from other authors. MIT OR Apache-2.0 since v0.15.3. No readiness label; the README documents signet in detail and lists testnet4 and mainnet systemd units. | [releases](https://github.com/p2poolv2/p2poolv2/releases), [contributors API](https://api.github.com/repos/p2poolv2/p2poolv2/contributors), [README](https://github.com/p2poolv2/p2poolv2), TDR 00 |
| **Braidpool** | Active on the `dev` branch: 74 commits in 2026, the latest 2026-10-28. `main` was last touched 2025-06-02. No releases. AGPL-3.0 (`COPYING`). The roadmap's "current" version is 0.0; 0.01 (CPUnet mining) is in progress. Public launch with payouts is version 0.5. Testing runs on **CPUnet**, a patched Bitcoin fork, not on signet or testnet4. | [dev commits](https://github.com/braidpool/braidpool/commits/dev), [roadmap](https://github.com/braidpool/braidpool/blob/dev/docs/roadmap.md), [spec](https://github.com/braidpool/braidpool/blob/dev/docs/braidpool_spec.md), [COPYING](https://github.com/braidpool/braidpool/blob/dev/COPYING) |
| **p2pool (forrestv)** | Dead. The last commit is 2018-09-19. Python 2, GPL-3.0. jtoomim's fork was last pushed 2022-07-21, and its last release (33.3) is from 2017. | [p2pool/p2pool](https://github.com/p2pool/p2pool), [jtoomim/p2pool](https://github.com/jtoomim/p2pool) |
| **OCEAN DATUM / TIDES** | The gateway is active: v0.5.0beta and v0.5.1beta on 2026-10-19, MIT. The pool side (DATUM Prime) is OCEAN's service; I found no open implementation. TIDES pays from the coinbase over a window of 8× network difficulty. The on-chain threshold is 0.01048576 BTC, and smaller balances go over Lightning (BOLT12). | [datum_gateway releases](https://github.com/OCEAN-xyz/datum_gateway/releases), [TIDES](https://ocean.xyz/docs/tides) (dated 2024-02-29), [Lightning payouts](https://ocean.xyz/docs/lightning) |
| **SV2 Job Declaration** | The SRI apps (pool, JDS, JDC, translator) live in `stratum-mining/sv2-apps`. They are labelled "alpha", MIT/Apache, at v0.8.0 (2026-09-17). Secondary sources say only Braiins Pool and DMND run JD in production. | [sv2-apps README](https://github.com/stratum-mining/sv2-apps), [releases](https://github.com/stratum-mining/sv2-apps/releases), [bitcoinindex blog, 2026](https://bitcoinindex-blog.pages.dev/blog/stratum-v2-in-2026-how-far-has-mining-decentralization-actua) (secondary) |
| **Hydrapool standalone** | v2.6.0 (2026-06-12) is the latest release, AGPL-3.0, and `pool2win` is again the main author (176 commits). It is P2Poolv2 v0.12's stratum and accounting without the sharechain (TDR 00, TDR 02 §0). | [releases](https://github.com/256foundation/hydrapool/releases) |
| **ckpool / public-pool** | ckpool is active (commits 2026-10-30, Bitcoin Core v32.1 IPC support) and GPL-3.0. public-pool was last committed 2026-06-05 and is GPL-3.0. Both are solo or centralized pool servers with no federation mechanism. | [ckpool](https://bitbucket.org/ckolivas/ckpool), [public-pool](https://github.com/benjamin-wilson/public-pool) |
| **Own minimal sharechain** | v0.1's stand-in is `crates/fed-sidecar/src/federation.rs` (518 lines): in-memory, linear, with no uncles, retarget, P2P or persistence (`docs/implementation-status.md`, "Simulated"). | repo |
| Others checked | Radpool (Delving Bitcoin, 2024-11; thread still active 2025-12) and P2share (Delving, 2025-11-07) are designs with no code. Hashpool is an ecash pool pattern, not a federation. | [Radpool](https://delvingbitcoin.org/t/radpool-decentralised-mining-pool-with-futures-contracts-for-payouts/1262), [P2share](https://delvingbitcoin.org/t/p2share-how-to-turn-any-network-or-testnet-into-a-bitcoin-miner/2093) |

## 3. Criterion by criterion

### 3.1 Commitment bound to PoW, checked by peers

| Candidate | Where the root goes | Bound to PoW | Checked by peers |
| --- | --- | --- | --- |
| P2Poolv2 today | scriptSig `pool_signature` push, with a local patch for 32 raw bytes (TDR 01 §2) | Yes: midstate → txid → merkle root | No. It is "a tag, not consensus" (`validation/mod.rs:951-972`) |
| P2Poolv2 + RFC | 12th committed value plus a header field | Yes | Yes (well-formedness) |
| P2Poolv2 fork, own genesis | Same as the RFC | Yes | Yes, and we could also add a version field |
| Braidpool | Its `CommittedMetadata` is a fixed struct with no extension field ([`committed_metadata/mod.rs`](https://github.com/braidpool/braidpool/blob/dev/node/src/committed_metadata/mod.rs)). `UncommittedMetadata` is not bound. | Only after a format change | Only after a format change |
| DATUM / OCEAN | `coinbase_tag_secondary` text, at most 60 characters. Base64 of 32 bytes is 44 characters ([`datum_conf.c`](https://github.com/OCEAN-xyz/datum_gateway/blob/master/src/datum_conf.c)). | Yes, if the tag is in the coinbase scriptSig (*unverified*) | No one but the hub's miners |
| SV2 JD | In the miner-declared coinbase, subject to pool policy (*unverified*) | Yes | No |
| Own sharechain | Anything we like | Yes | Yes |

Every option binds the root to PoW. **Only a sharechain we control, or an
accepted RFC, gets peer validation.** Peer validation is a nice-to-have, not a
hard requirement. Spec §5 rule 6 asks peers to check only well-formedness, and
auditor rule 3 already catches a missing root (TDR 01 §2). So the P2Poolv2
scriptSig path meets the audit design today.

### 3.2 Non-custodial payment of hubs

- **P2Poolv2** pays every payee in the window directly in the coinbase, with no
  cap and no dust floor. Lab 0.2 observed this to the satoshi
  (`docs/tdr/lab-0.2-p2poolv2-signet.md` finding 5; ADR-004).
- **Braidpool v1** also pays a PPLNS output per miner in the coinbase (spec,
  "This is a PPLNS payout mechanism"). Its later design moves to a FROST-signed
  rolling aggregation output (UHPO), which makes a signer federation the
  custodian.
- **TIDES** pays coinbase outputs to addresses above OCEAN's threshold. A hub
  aggregating many miners would usually clear it. But OCEAN alone decides the
  split, so this is trust in one company, not a federation.
- **SV2 JD pools** pay from pool custody under the pool's scheme (FPPS or
  PPLNS). Spec §8 already treats this path as hub-signed, not PoW-anchored.
- **Solo hubs** (ckpool, public-pool, Hydrapool) pay themselves. Any
  variance-sharing scheme between them would be a side contract or an escrow:
  custodial or trust-based, unless it is a sharechain under another name.

### 3.3 Variance for a federation of small hubs

P2Poolv2 has one global share target (ASERT, 10 s) and a window of 120,960
shares, about 14 days (TDR 01 §3). A hub's expected hub-shares per window are
`120,960 · h / H_fed`:

| Hub hashrate | Fed 100 PH/s | Fed 1 EH/s | Fed 9 EH/s |
| --- | --- | --- | --- |
| 10 TH/s | 12 | 1.2 | 0.13 |
| 100 TH/s | 121 | 12 | 1.3 |
| 1 PH/s | 1,210 | 121 | 13 |

The relative spread of a hub's weight is about `1/√n`. A 100 TH/s hub is
well served up to about 1 EH/s. A 10 TH/s hub (about eight Bitaxes)
is not, past 100 PH/s, and it should then join a bigger hub instead of running
its own. That is spec §8's decision rule unchanged. The difficulty floor
(`MAX_POOL_TARGET`, difficulty ≈ 1,164, about 0.5 TH/s federation-wide at 10 s)
only matters in the lab (lab 0.2 finding 7).

Braidpool is better in principle:
- Its beads target 150 ms–1 s (roadmap 0.1), so it produces 10–60× more shares at equal hashrate.
- Miners may also choose a harder per-bead difficulty (spec, "Miner-Selected Difficulty").

That advantage is on paper only, since no Braidpool network exists. TIDES at
OCEAN's scale has the lowest variance of all options, because OCEAN finds
blocks often. That is the trade-off of a single pool.

### 3.4 Maturity and format stability

P2Poolv2 is the only candidate that is both active and runnable on signet
today. Lab 0.2 ran two v0.16.2 nodes that converged and paid out exactly. Its
risks are real:

- **Format churn.** v0.12 and v0.16 are wire-incompatible (TDR 01 §1). Genesis
  resets are routine ([#536 "Update mainnet genesis"](https://github.com/p2poolv2/p2poolv2/pull/536),
  [#637 genesis hash in the network string](https://github.com/p2poolv2/p2poolv2/pull/637)).
- **Bus factor of one.** About 95% of the commits are `pool2win`'s, and the
  same person leads Hydrapool.
- **Rough edges** (lab 0.2): no DNS dialing, the peer id is not persisted, and
  a new chain needs `wait_for_chain_sync = false`.

Format churn is also an opening: a project that resets genesis often can take a
new header field cheaply. Braidpool is earlier on every axis: CPUnet only, no
releases, and payout code not visible on `dev`. Original p2pool is dead.

### 3.5 Licence

| Candidate | Licence | Combinable into AGPL-3.0-only? | Upstream contribution |
| --- | --- | --- | --- |
| P2Poolv2 ≥ v0.15.3 | MIT OR Apache-2.0 | Yes | Patches must be MIT/Apache, and `deny.toml` rejects copyleft dependencies (TDR 00) |
| Braidpool | AGPL-3.0 | Yes; this is the most natural fit | AGPL |
| datum_gateway | MIT | Yes | n/a (DATUM Prime is closed) |
| sv2-apps | MIT/Apache | Yes | MIT/Apache |
| p2pool, ckpool, public-pool | GPL-3.0 | Linking GPL-3.0 into AGPL-3.0 is allowed by GPL-3.0 §13 | n/a |

The permissive relicensing also makes a **fork of P2Poolv2 into our AGPL tree
legally trivial**. That matters for the fallback.

### 3.6 Integration cost given what is built

- **P2Poolv2** is the lowest-cost option. ADR-004 already ports its payout rule
  bit-for-bit, and the vectors include real coinbases
  (`fixtures/v1/payout-lab.json`). The sidecar IPC and `SidecarLink` were shaped
  for it, and `hubledger::target::p2pool_difficulty` matches its weight. The
  remaining work is phase 2.1:
  1. replace `share_commitment` / `OP_RETURN "HBR1"` with upstream's digest plus the root;
  2. adopt uncles, ASERT and the 120,960 window;
  3. run a real node behind the sidecar.
- **Braidpool** discards ADR-004 and the commitment work. Its share is a DAG
  bead with a different commitment (first output `OP_RETURN` of `BraidpoolMetadata`),
  and its payout rule is "yet to be determined" (spec). The cost cannot be
  estimated until it can be run.
- **DATUM** needs the hub engine to act as a DATUM client in place of
  `datum_gateway`, since our engine is the stratum server and owns the scriptSig
  (implementation-status amendment 4). Whether the DATUM wire protocol is
  documented well enough is *unverified*.
- **SV2 JD** is already planned as the Stage 0 upstream path (spec §11, phase
  3.3). It needs no new substrate.
- **Own sharechain from scratch** has to rebuild everything `federation.rs`
  lacks: P2P, sync, persistence, retarget, uncles, reorgs and DoS limits. That
  is the bulk of P2Poolv2 (TDR 01 §5–6) and the "months, not design" work
  ADR-001 rejected.

### 3.7 Upstream receptiveness

The RFC has not been posted (`docs/tdr/rfc-hub-ledger-root.md`, status), so
there is no direct evidence. The indirect evidence:
- Positive signs: P2Poolv2 merges outside PRs (62 merged), resets genesis
  freely, and its maintainer runs Hydrapool, which is the exact front-end
  pattern the RFC serves.
- Against: a single maintainer with a fast-moving tree may defer an opaque field
  that only HashBridge uses.

The RFC already asks for a generic name (`extension_root`), so other
front-ends (SV2 JD, ecash mints) can use the same slot. Braidpool has no
extension field either, and its design is still unsettled, so an RFC there
would be speculative.

### 3.8 Operational fit

- **P2Poolv2** has an upstream Dockerfile, built and run in lab 0.2. It
  supports signet, a testnet4 DNS seed (TDR 01 §6) and a `sim` build. Caveats:
  IP-only `dial_peers`, a share floor that needs ASIC hashrate in the lab, and
  a separate 1.99 toolchain (TDR 00).
- **Braidpool** ships a `docker-compose.yml` on `dev`, but it tests on CPUnet,
  so it would not reuse our signet lab.
- **DATUM** ships Docker and Debian packages but depends on OCEAN's service,
  which is mainnet-only as far as I could find (*unverified*).
- **SRI** apps have Docker and are alpha.

## 4. Scorecard

How to read it: `++` is strong, `+` adequate, `0` neutral or unknown, `−` weak,
`−−` disqualifying for Tier B.

| | Commitment | Non-custodial | Small-hub variance | Maturity | Licence | Integration cost | Upstream | Ops |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P2Poolv2 (RFC or scriptSig) | + (++ if RFC lands) | ++ | + | + (churn, bus factor 1) | ++ | ++ | 0 | + |
| P2Poolv2 fork, own genesis | ++ | ++ | + (window tunable) | + (rebase burden) | ++ | + | n/a | + |
| Braidpool | 0 (needs a format change) | + (v1) / − (FROST later) | ++ on paper | −− today | ++ | −− | 0 | − (CPUnet) |
| OCEAN DATUM / TIDES | + (tag, unchecked) | + (one company decides) | ++ | + | + | − | n/a | + |
| SV2 JD upstream | + (unchecked) | −− (pool custody) | ++ | + (alpha apps) | ++ | + (planned anyway) | n/a | + |
| Solo hubs + side scheme | + | −− for sharing | −− | ++ (ckpool) | + | − | n/a | ++ |
| Own sharechain from scratch | ++ | ++ | ++ (our choice) | −− | ++ | −− | n/a | 0 |
| Original p2pool | − | ++ | − (30 s shares, dead network) | −− | + | −− | −− | −− |

Two of these are not alternatives to a sharechain at all. **SV2 JD and DATUM
are upstream paths.** They fix variance at Stage 0–1 by trusting a pool. Spec
§11 already uses JD that way. DATUM deserves a place beside it. TIDES pays
qualifying addresses in the coinbase, so OCEAN never holds a hub's payout above
the threshold. That makes it arguably a better Stage 0 path than custodial JD
pools. In both cases snapshots stay hub-signed, as spec §8 describes.

## 5. Recommendation

**Keep P2Poolv2, with a named fallback: a HashBridge-genesis fork of P2Poolv2.**

1. **Primary path.** P2Poolv2 v0.16.x on a HashBridge genesis or the public
   network, with the root in the scriptSig `pool_signature` push now (TDR 01
   verdict) and the RFC posted this phase. Nothing else is runnable, licence-
   compatible and non-custodial at the hub level, and nothing else already
   matches our code: ADR-004's rule reproduces real P2Poolv2 coinbases.
2. **Fallback.** Fork P2Poolv2 under our own genesis and network tag. Add
   `ledger_root` as committed and peer-validated, plus a version byte. Track
   upstream releases by rebase. The permissive licence makes this clean.
   It is preferred over building a sharechain from scratch, which would redo
   the hard parts for no gain, and over Braidpool, which is not runnable.
3. **Upstream paths, not substrates.** Keep SV2 JD as the Stage 0 path (spec
   §11). Add an evaluation of OCEAN DATUM as a second upstream path: it pays
   above-threshold addresses in the coinbase, though on OCEAN's terms.
4. **Watch Braidpool.** Its fast beads and miner-selected difficulty would
   serve 10 TH/s-class hubs better than a 10 s global share. Re-evaluate when
   the conditions below are met.

**What would change this recommendation**

| Evidence | Then |
| --- | --- |
| The RFC is accepted, or upstream agrees to raw bytes in `pool_signature` | Stay on upstream P2Poolv2 with no fork. |
| The RFC is declined, *and* upstream objects to the scriptSig use, or plans to validate `pool_signature` | Take the fallback fork (phase plan 0.8 time-box). |
| No P2Poolv2 release or maintainer response for about 90 days, or another wire break lands after we pin | Take the fork and pin it. The bus factor of one makes this the most likely trigger. |
| The phase 2.6 soak shows P2Poolv2 cannot carry the federation (sync, partition, 50+50 peer limits) | Fix it in the fork first. Rewrite only if the fix is structural. |
| Braidpool publishes a release on signet or testnet4 with a fixed bead format, coinbase payouts, and an extension field or a maintainer yes to one | Re-run this TDR with Braidpool as a live candidate, mainly for small-hub variance. |
| Real hub sizes cluster below about 20 TH/s at a federation above 500 PH/s | Variance becomes the binding constraint. Weight Braidpool, or a fork with a shorter share interval, higher. |

## 6. Not verified

- Whether a P2Poolv2 network is live on mainnet or testnet4 today. The README
  lists the units, but I found no launch announcement.
- Whether DATUM's `coinbase_tag_secondary` lands in the scriptSig verbatim and
  is free for arbitrary text under OCEAN pooling, and whether the DATUM wire
  protocol is publicly specified.
- Whether SV2 JD pools allow an extra `OP_RETURN` in a declared coinbase.
- Production JD pool count and OCEAN's hashrate share (secondary sources only).
- Braidpool payout code on `dev`. No payout module is visible in the tree, and
  the roadmap was not cross-checked against code.
- Maintainer stance on the RFC (not posted).
