# Miner web UI

The per-npub dashboard from spec §8 (Phase plan 1.13): **Workers**, **Earnings**, **Audit** and **Payouts**. Aggregate pool panels stay in Grafana.

It is plain HTML and JavaScript with no build step and no third-party code. The hub compiles these files into its binary (`include_str!` in `crates/hub-api/src/api.rs`) and serves them at `/ui/`, so the page is served from the same origin as the API it reads. Editing a file here means rebuilding `hb-hub`.

| File | What it does |
| --- | --- |
| `hb.js` | SHA-256, BIP-340 sign and verify on secp256k1 (BigInt), bech32 `npub`/`nsec`, the hubledger byte formats, canonical JSON, envelope verification, NIP-01 and NIP-98 events. It mirrors `crates/hubledger` and needs neither `crypto.subtle` nor a secure context. |
| `app.js` | Login, API calls, the four pages |
| `hb.test.js` | Checks `hb.js` against the BIP-340 vector and `fixtures/v1`: `node web/hb.test.js` |

## Trust model

- **Every response is verified before it is shown.** The page checks BIP-340 over `TaggedHash("hubledger/api", canonical_json(body) || signed_at_ms LE64)` (`canon.rs`) and requires the signer to be the key from `/hub`. Canonical JSON is rebuilt from the wire text with each scalar's exact lexeme kept, because `JSON.parse` would change floats such as `0.0` and round integers above 2^53, and the signature would then fail. The header badge counts verified and failed envelopes.
- **Trust on first use for the hub key.** The first `/hub` key seen for an origin is pinned in `localStorage`. If it later changes, the page follows it only through a signed rotation (kind 1382), and says so. Anything else gets a red banner.
- **Login.** NIP-98 (`kind 27235`, with `u` and `method` tags, as `crates/hub-api/src/nip98.rs` expects) is signed for each `/miner/{npub}` load. There are three ways to sign in:
  - with a NIP-07 extension (`window.nostr`);
  - with a pasted `nsec` or hex secret, which stays in a closure for that tab only. It is never written to storage, and logging out zeroes it;
  - with an address or npub only, which needs no signature for a miner that mines as its address, or one that opted in to a public page. The page checks the answer's id against the address. `#/miner/<address or npub>` links straight to it.

## Pages

The header strip shows the hub's settings from `/hub`, and on a hub that offers `split=auto` today's value (TDR 06 §5.4): the federation fraction `f` it computed from yesterday's share chain and the upstream share auto workers mine, or the floor while today's value is pending.

- **Workers.** The data comes from `GET /miner/{npub}`: online state, the path the worker mines now, its split (the upstream share its password asked for, while it is connected) and the upstream share of its accepted work since 00:00 UTC (TDR 06 §5.3), last share, hashrate over 5 min, 1 h and 24 h (labelled as estimates), accepted, stale and rejected shares, and best share. A worker on a split port is one row, its counters summed over both paths.
- **Earnings.** Shows stored and real score, your slice of the next hub-share, pending balance, sats credited per paid block, and the upstream path. **Expected time to next payout** uses spec §2's formulas: a block every `600 s × H_network / H_fed`, plus coinbase maturity, then the distribution policy. Next to it are the odds of at least one block in 1, 7 and 30 days. There is deliberately no sats-per-day figure (spec §7, "Variance presentation"). The hub API does not publish federation hashrate yet, so you type `H_fed` and `H_network` in. They are remembered per browser.
- **Audit.** For the last N snapshots, rule 3 checks `TaggedHash("hubledger/root", header_hex) == hub_ledger_root` and that the header JSON matches its bytes. Rule 4 checks that your leaf's Merkle path from `/proof` reaches `header.tree_root`. A version-2 snapshot's leaf also commits your donation rate, and the page notes one that differs from your binding's (rule 5 fails it in the CLI). The page also checks the hub signature on every receipt from `/receipts`, compares the receipt count with accepted shares, and gives a ready-made `auditor.toml` and commands. The full rules 1–5 against the sharechain and chain are run by the `auditor` CLI, not the browser.
- **Payouts.** Shows your binding, the distribution policy, payout history with txids, and the hub's signed `/window` record for each block that paid you.

## Run it against the devnet

```bash
DOCKER_ARGS="-p 3330-3360:3330-3360" scripts/cargo.sh run -p harness --bin hb-devnet -- --bind 0.0.0.0
```

Open <http://localhost:3341/ui/> (hub 0). Sign in with the nsec field using a devnet miner key. The secret is `SHA256("devnet-miner-0-0")` in hex (`SigningKey::from_seed`). If ports 3330–3360 are taken, add `--base-port 3430` and publish `3430-3460` instead; hub 0's API is then on 3441.

To link the aggregate Grafana panels from the footer, set `localStorage["hb.grafana"] = "https://grafana.example"` in the browser console.
