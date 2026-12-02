#!/usr/bin/env python3
"""The part of Esplora's API the auditor reads, over Bitcoin Core RPC, so a full audit on
this private chain can run through `[sources.esplora]`. No public Esplora serves it. Its
field names, `/blocks/:height` batching, and `/tx/:txid/merkle-proof` match Esplora / mempool.space.

  RPC_URL=http://btc-a:38332 RPC_USER=hb RPC_PASS=... esplora-shim.py 3002
"""
import base64
import hashlib
import json
import os
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUTH = base64.b64encode(f"{os.environ['RPC_USER']}:{os.environ['RPC_PASS']}".encode()).decode()
URL = os.environ["RPC_URL"]
LOCK = threading.Lock()
COINBASES = {}
PROOFS = {}


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)})
    req = urllib.request.Request(
        URL, body.encode(), {"Authorization": f"Basic {AUTH}", "Content-Type": "text/plain"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["result"]


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_branch_pos0(txids_hex):
    level = [bytes.fromhex(t)[::-1] for t in txids_hex]
    branch = []
    idx = 0
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        branch.append(level[idx ^ 1][::-1].hex())
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        idx >>= 1
    return branch


def header_obj(b):
    obj = {
        "id": b["hash"],
        "height": b["height"],
        "version": b["version"],
        "merkle_root": b["merkleroot"],
        "timestamp": b["time"],
        "mediantime": b["mediantime"],
        "bits": int(b["bits"], 16),
        "nonce": b["nonce"],
    }
    if "previousblockhash" in b:
        obj["previousblockhash"] = b["previousblockhash"]
    return obj


def route(parts):
    """(content, body) for a path, or None."""
    match parts:
        case ["blocks", "tip", "height"]:
            return "text/plain", str(rpc("getblockcount"))
        case ["blocks", top_s]:
            top = int(top_s)
            lo = max(0, top - 9)
            out = []
            h = rpc("getblockhash", top)
            for _ in range(top - lo + 1):
                b = rpc("getblockheader", h, True)
                out.append(header_obj(b))
                if "previousblockhash" not in b:
                    break
                h = b["previousblockhash"]
            return "application/json", json.dumps(out)
        case ["block-height", h]:
            return "text/plain", rpc("getblockhash", int(h))
        case ["block", h]:
            return "application/json", json.dumps(header_obj(rpc("getblockheader", h, True)))
        case ["block", h, "raw"]:
            return "application/octet-stream", bytes.fromhex(rpc("getblock", h, 0))
        case ["block", h, "txid", "0"]:
            b = rpc("getblock", h, 2)
            cb = b["tx"][0]
            txids = [t["txid"] for t in b["tx"]]
            with LOCK:
                COINBASES[cb["txid"]] = cb["hex"]
                PROOFS[cb["txid"]] = {
                    "block_height": b["height"],
                    "merkle": merkle_branch_pos0(txids),
                    "pos": 0,
                }
            return "text/plain", cb["txid"]
        case ["tx", txid, "hex"]:
            with LOCK:
                return "text/plain", COINBASES[txid]
        case ["tx", txid, "merkle-proof"]:
            with LOCK:
                return "application/json", json.dumps(PROOFS[txid])
    return None


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = self.path.strip("/").split("/")
        try:
            found = route(parts)
        except Exception as e:  # any RPC failure is this server's, as Esplora's would be
            self.send_error(500, str(e)[:120])
            return
        if found is None:
            self.send_error(404)
            return
        kind, body = found
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
