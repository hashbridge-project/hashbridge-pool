"""Export real P2Poolv2 payout windows from the lab as test vectors: for each of the
last N blocks a node built, the window (every share from the paying share's parent
back to genesis, with uncles) and the coinbase outputs P2Poolv2 actually made.
`fixtures/v1/payout-lab.json` is this output; `fed-sidecar` and pyledger must
reproduce it (ADR-004).

    python3 -I lab/fed-export-vectors.py [blocks] > payout-lab.json   (run in lab/)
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


MAX_SIGNET = target(0x1E0377AE)


def bits_of(share):
    b = share["bits"]
    return int(b, 16) if isinstance(b, str) else b


def main():
    want = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    tip = api("/chain_info")["chain_tip_height"]
    shares, by_block = {}, {}
    for h in range(tip + 1):
        for s in api("/share?height=%d" % h):
            shares[s["blockhash"]] = s
            by_block[s["bitcoin_header"]["block_hash"]] = s
    script_of = {}
    for addr in {s["miner_bitcoin_address"] for s in shares.values()}:
        script_of[addr] = cli("validateaddress", addr)["scriptPubKey"]
    cases, height = [], cli("getblockcount")
    for bh in range(height, max(height - 2000, 0), -1):
        blk = cli("getblock", cli("getblockhash", str(bh)), "2")
        share = by_block.get(blk["hash"])
        if share is None:
            continue
        window, cur = [], share["parent"]
        while cur != "0" * 64:
            p = shares[cur]
            window.append({
                "script": script_of[p["miner_bitcoin_address"]],
                "difficulty": str(MAX_SIGNET // target(bits_of(p))),
                "uncles": [{"script": script_of[shares[u]["miner_bitcoin_address"]],
                            "difficulty": str(MAX_SIGNET // target(bits_of(shares[u])))}
                           for u in p["uncles"]],
            })
            cur = p["parent"]
        outs = [o for o in blk["tx"][0]["vout"] if o["scriptPubKey"]["type"] != "nulldata"]
        cases.append({
            "block_hash": blk["hash"],
            "height": bh,
            "share_hash": share["blockhash"],
            "share_height": share["height"],
            "input": {
                "chain": "signet",
                "total_sats": sum(round(o["value"] * 1e8) for o in outs),
                "donation": None,
                "fee": None,
                "window": window,
            },
            "coinbase_outputs": [{"script": o["scriptPubKey"]["hex"], "value": round(o["value"] * 1e8)}
                                 for o in outs],
        })
        if len(cases) == want:
            break
    json.dump({
        "source": "lab 0.2: P2Poolv2 v0.16.2 (de1c1c73) on the private signet, node A",
        "cases": cases,
    }, sys.stdout, indent=1)
    sys.stdout.write("\n")


main()
