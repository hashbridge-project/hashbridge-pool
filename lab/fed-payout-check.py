"""Recompute P2Poolv2's coinbase split for recent blocks from the share DAG and compare
it with the coinbase to the satoshi (TDR 01 section 4):

- the window is the chain from the paying share's parent back to genesis (the lab
  chain is shorter than the 6,048-share maturity skip, so nothing is skipped);
- a share weighs 10 * Target::difficulty(signet); each uncle's miner gets
  9 * d_uncle and its nephew's miner a 1 * d_uncle bonus;
- payees are sorted by address string, each gets floor(total * w / W), and the
  last address takes the remainder.

    python3 -I lab/fed-payout-check.py [blocks]     (run in lab/, default 5)
"""
import json
import os
import subprocess
import sys
import urllib.request

API = "http://localhost:46884"
LAB = os.path.dirname(os.path.abspath(__file__))


def rpc_password():
    for line in open(os.path.join(LAB, ".env")):
        if line.startswith("RPCPASS="):
            return line.split("'")[1]
    raise SystemExit("no RPCPASS in lab/.env")


PASS = rpc_password()


def cli(*args):
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "bitcoind", "bitcoin-cli",
         "-conf=/etc/bitcoin/bitcoin.conf", "-rpcuser=hb", "-rpcpassword=" + PASS, *args],
        cwd=LAB, capture_output=True, text=True, check=True).stdout
    try:
        return json.loads(out)
    except ValueError:
        return out.strip()


def api(path):
    return json.load(urllib.request.urlopen(API + path))


def target(bits):
    return (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))


MAX_SIGNET = target(0x1E0377AE)  # rust-bitcoin max_attainable_target for signet


def difficulty(share):
    bits = share["bits"]
    return MAX_SIGNET // target(int(bits, 16) if isinstance(bits, str) else bits)


def main():
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    tip = api("/chain_info")["chain_tip_height"]
    shares, by_block = {}, {}
    for h in range(tip + 1):
        for s in api("/share?height=%d" % h):
            shares[s["blockhash"]] = s
            by_block[s["bitcoin_header"]["block_hash"]] = s
    height, checked, bad = cli("getblockcount"), 0, 0
    for bh in range(height, max(height - 2000, 0), -1):
        blk = cli("getblock", cli("getblockhash", str(bh)), "2")
        share = by_block.get(blk["hash"])
        if share is None:
            continue
        weights, uncles = {}, 0
        cur = share["parent"]
        while cur != "0" * 64:
            p = shares[cur]
            bonus = 0
            for u in p["uncles"]:
                us = shares[u]
                uncles += 1
                a = us["miner_bitcoin_address"]
                weights[a] = weights.get(a, 0) + 9 * difficulty(us)
                bonus += difficulty(us)
            a = p["miner_bitcoin_address"]
            weights[a] = weights.get(a, 0) + 10 * difficulty(p) + bonus
            cur = p["parent"]
        outs = [o for o in blk["tx"][0]["vout"] if "address" in o["scriptPubKey"]]
        total = sum(round(o["value"] * 1e8) for o in outs)
        W, addrs = sum(weights.values()), sorted(weights)
        expected = {a: total * weights[a] // W for a in addrs[:-1]}
        expected[addrs[-1]] = total - sum(expected.values())
        got = {o["scriptPubKey"]["address"]: round(o["value"] * 1e8) for o in outs}
        ok = expected == got
        bad += not ok
        print("block %d  share h%d  window %d shares, %d uncles  %s"
              % (bh, share["height"], share["height"], uncles, "MATCH" if ok else "MISMATCH"))
        if not ok:
            print("  expected", expected, "\n  got     ", got)
        checked += 1
        if checked == want:
            break
    sys.exit(1 if bad else 0)


main()
