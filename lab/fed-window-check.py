"""Check the hub's federated payouts (ADR-005 step 3) against an independent
rebuild of each window from the node's API. Reads `bitcoin-cli getblock <hash> 2`
JSON objects on stdin (from lab/fed-window-check.sh) and, for every block that
pays the hub and that the hub has paid out:

1. finds the paying share by Bitcoin header hash,
2. walks the window from its parent (P2Poolv2 v0.16.2: skip
   min(MATURITY - 1, p - MATURITY) shares, then take WINDOW),
3. checks every window payee's coinbase output against the payout rule,
4. splits the hub's output across its shares (10d + uncle bonus, uncles 9d;
   floor in hash order, remainder to the last) and compares with /window.

Lab tool, standard library only. Amounts are integers throughout."""
import decimal
import hashlib
import json
import struct
import sys
import urllib.request

NODE, HUB, HUB_ADDR = sys.argv[1], sys.argv[2], sys.argv[3]
MATURITY, WINDOW = 6048, 120960
POW_LIMIT = {"signet": 0x1E0377AE, "regtest": 0x207FFFFF}["signet"]


def get(base, path):
    with urllib.request.urlopen(base + path, timeout=30) as r:
        return json.loads(r.read())


def target(bits):
    exp, mant = bits >> 24, bits & 0x7FFFFF
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


def difficulty(bits):
    return target(POW_LIMIT) // target(bits)


def rev(h):
    return bytes.fromhex(h)[::-1]


def btc_hash(h):
    raw = struct.pack("<i", h["version"]) + rev(h["prev_blockhash"]) + rev(h["merkle_root"]) \
        + struct.pack("<III", h["time"], h["bits"], h["nonce"])
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest().hex()  # internal order


def index_chain():
    tip = get(NODE, "/chain_info")["chain_tip_height"]
    shares, by_btc = {}, {}
    h = 0
    while h <= tip:
        to = min(h + 99, tip)
        q = "?to=%d&num=%d" % (to, to - h + 1)
        hashes = {s["height"]: s["blockhash"] for s in get(NODE, "/shares" + q)["shares"]}
        hdrs = get(NODE, "/share_headers" + q)
        for i, x in enumerate(hdrs["headers"]):
            height = hdrs["from_height"] + i
            s = {"hash": hashes[height], "prev": x["prev_share_blockhash"], "height": height,
                 "bits": x["bits"], "addr": x["miner_bitcoin_address"], "uncles": x["uncles"],
                 "btc": btc_hash(x["bitcoin_header"])}
            shares[s["hash"]] = s
            by_btc[s["btc"]] = s
        h = to + 1
    for s in list(shares.values()):
        for u in s["uncles"]:
            if u not in shares:
                x = get(NODE, "/share?hash=" + u)[0]
                b = x["bitcoin_header"]
                shares[u] = {"hash": u, "prev": x["parent"], "height": x["height"] or 0,
                             "bits": int(x["bits"], 16), "addr": x["miner_bitcoin_address"],
                             "uncles": x["uncles"], "btc": bytes.fromhex(b["block_hash"])[::-1].hex()}
                by_btc[shares[u]["btc"]] = shares[u]
    return shares, by_btc


def blocks(text):
    dec, i = json.JSONDecoder(parse_float=decimal.Decimal), 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return
        b, i = dec.raw_decode(text, i)
        yield b


def main():
    shares, by_btc = index_chain()
    checked = mismatched = skipped = 0
    for b in blocks(sys.stdin.read()):
        outs = [(o["scriptPubKey"].get("address"), int(o["value"] * 100_000_000))
                for o in b["tx"][0]["vout"]]
        hub_sats = sum(v for a, v in outs if a == HUB_ADDR)
        if not hub_sats:
            continue
        internal = rev(b["hash"]).hex()
        try:
            env = get(HUB, "/window/" + internal)
        except urllib.error.HTTPError:
            skipped += 1  # not matured or not paid yet
            continue
        body = env.get("body", env)
        if isinstance(body, str):
            body = json.loads(body)
        paying = by_btc.get(internal)
        if paying is None:
            print("height %d: no share for block %s" % (b["height"], b["hash"]))
            mismatched += 1
            continue
        p = paying["height"]
        skip = min(MATURITY - 1, max(p - MATURITY, 0))
        weights, items, seen, cur = {}, {}, 0, paying["prev"]
        taken = 0
        while taken < WINDOW:
            s = shares[cur]
            if seen >= skip:
                taken += 1
                d = difficulty(s["bits"])
                bonus = 0
                for u in s["uncles"]:
                    us = shares[u]
                    du = difficulty(us["bits"])
                    weights[us["addr"]] = weights.get(us["addr"], 0) + 9 * du
                    bonus += du
                    if us["addr"] == HUB_ADDR:
                        items[us["btc"]] = items.get(us["btc"], 0) + 9 * du
                weights[s["addr"]] = weights.get(s["addr"], 0) + 10 * d + bonus
                if s["addr"] == HUB_ADDR:
                    items[s["btc"]] = items.get(s["btc"], 0) + 10 * d + bonus
            seen += 1
            if s["height"] == 0:
                break
            cur = s["prev"]
        # Payees: what the coinbase pays the window's addresses, by the rule.
        paid = {a: v for a, v in outs if a in weights}
        remaining = sum(paid.values())
        order = sorted(a for a in weights if weights[a] > 0)
        W = sum(weights[a] for a in order)
        expect, acc = {}, 0
        for i, a in enumerate(order):
            v = remaining - acc if i == len(order) - 1 else remaining * weights[a] // W
            expect[a] = v
            acc += v
        ok = expect == paid
        keys = sorted(items)
        Wh = sum(items.values())
        split, acc = {}, 0
        for i, k in enumerate(keys):
            v = hub_sats - acc if i == len(keys) - 1 else hub_sats * items[k] // Wh
            split[k] = v
            acc += v
        served = {s["share_hash"]: s["sats"] for s in body["shares"]}
        # The hub lists only parts it could attribute; others it reports.
        attributed_ok = all(split.get(k) == v for k, v in served.items())
        total_ok = body["total_sats"] == hub_sats
        checked += 1
        if not (ok and attributed_ok and total_ok):
            mismatched += 1
            print("height %d block %s: payees %s, split %s, total %s (hub %d parts, rebuilt %d)"
                  % (b["height"], b["hash"][:16], ok, attributed_ok, total_ok, len(served), len(split)))
        elif checked <= 3 or checked % 25 == 0:
            print("height %d block %s: %d window shares skipped %d, hub %d sats over %d shares (served %d) ok"
                  % (b["height"], b["hash"][:16], taken, skip, hub_sats, len(split), len(served)))
    print("\nblocks paying the hub and paid out: %d checked, %d mismatched, %d not paid yet"
          % (checked, mismatched, skipped))
    sys.exit(1 if mismatched else 0)


main()
