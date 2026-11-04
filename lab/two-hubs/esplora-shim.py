#!/usr/bin/env python3
"""The part of Esplora's API the auditor reads, over Bitcoin Core RPC, so a full audit on
this private chain can run through `[sources.esplora]`. No public Esplora serves it. Its
field names and `mediantime` were checked against a real instance (mempool.space/signet).

  RPC_URL=http://btc-a:38332 RPC_USER=hb RPC_PASS=... esplora-shim.py 3002
"""
import base64
import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUTH = base64.b64encode(f"{os.environ['RPC_USER']}:{os.environ['RPC_PASS']}".encode()).decode()
URL = os.environ["RPC_URL"]


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)})
    req = urllib.request.Request(
        URL, body.encode(), {"Authorization": f"Basic {AUTH}", "Content-Type": "text/plain"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["result"]


def route(parts):
    """(content, body) for a path, or None."""
    match parts:
        case ["blocks", "tip", "height"]:
            return "text/plain", str(rpc("getblockcount"))
        case ["block-height", h]:
            return "text/plain", rpc("getblockhash", int(h))
        case ["block", h]:
            b = rpc("getblockheader", h, True)
            return "application/json", json.dumps({
                "id": h,
                "height": b["height"],
                "timestamp": b["time"],
                "mediantime": b["mediantime"],
                "bits": int(b["bits"], 16),
            })
        case ["block", h, "raw"]:
            return "application/octet-stream", bytes.fromhex(rpc("getblock", h, 0))
        case ["block", h, "txid", "0"]:
            return "text/plain", rpc("getblock", h, 1)["tx"][0]
        case ["tx", txid, "hex"]:
            return "text/plain", COINBASES[txid]
    return None


# Without txindex, a coinbase is found through its block, which the auditor just named.
COINBASES = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = self.path.strip("/").split("/")
        try:
            if parts[:1] == ["block"] and parts[2:] == ["txid", "0"]:
                b = rpc("getblock", parts[1], 2)
                COINBASES[b["tx"][0]["txid"]] = b["tx"][0]["hex"]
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
