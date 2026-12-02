#!/usr/bin/env python3
"""Seed the fuzz corpora from the fixtures every implementation agrees on.

    python3 -I fuzz/seed_corpus.py fixtures fuzz/corpus

Stdlib only. Writes one file per seed, named by its SHA-256, under
<out>/<target>/; existing files are left alone, so it can run before every
fuzz session. Seeds:
  hubledger_binary        every hex string in fixtures/v1/*.json (receipts,
                          headers, leaves, rescales, coinbases, blocks), and
                          each JSON object in them as text
  ipc_and_payees          the node IPC v3 frames (mode byte 0 and 1: whole
                          frame for the sidecar decoder, body for the node's)
  nostr_and_stratum_text  every JSON object holding an event, every string
                          (keys, npubs, addresses), and Stratum passwords
  sv2_coinbase            a few pseudo-random inputs of 64 to 4096 bytes, long
                          enough to build a coinbase on the first runs (its
                          input is structured; short inputs stop early)
"""
import hashlib
import json
import os
import re
import sys

HEX = re.compile(r"^(?:[0-9a-fA-F]{2}){4,}$")
# Per fixture file and kind: the fixtures hold tens of thousands of values, and
# a handful of each length range covers the formats; libFuzzer grows the rest.
PER_FILE = 40
PASSWORDS = [
    "x", "split=50", "split=auto", "path=federation", "path=upstream",
    "split=50,d=512", "d=1024", "split=101", "split=-1", "split=50.5",
    "split=auto,path=upstream", "",
]


def put(out, target, data):
    d = os.path.join(out, target)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, hashlib.sha256(data).hexdigest()[:40])
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(data)


def walk(v, strings, objects):
    if isinstance(v, dict):
        objects.append(v)
        for x in v.values():
            walk(x, strings, objects)
    elif isinstance(v, list):
        for x in v:
            walk(x, strings, objects)
    elif isinstance(v, str):
        strings.append(v)


def spread(values, k=PER_FILE):
    """Up to k distinct values, evenly spread from shortest to longest."""
    vs = sorted(set(values), key=lambda v: (len(v), v))
    if len(vs) <= k:
        return vs
    return [vs[i * (len(vs) - 1) // (k - 1)] for i in range(k)]


def main(fixtures, out):
    n = {"hubledger_binary": 0, "ipc_and_payees": 0, "nostr_and_stratum_text": 0}

    def seed(target, data):
        put(out, target, data)
        n[target] += 1

    v1 = os.path.join(fixtures, "v1")
    for name in sorted(os.listdir(v1)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(v1, name), encoding="utf-8") as f:
            doc = json.load(f)
        strings, objects = [], []
        walk(doc, strings, objects)
        hexes = [s for s in strings if HEX.match(s) and len(s) <= 2 * 65536]
        for s in spread(hexes):
            seed("hubledger_binary", bytes.fromhex(s))
        for s in spread([s for s in strings if len(s) <= 4096]):
            seed("nostr_and_stratum_text", s.encode())
        texts = [json.dumps(o, separators=(",", ":")) for o in objects]
        events = [t for t, o in zip(texts, objects) if "sig" in o and "pubkey" in o]
        for t in spread(events):
            seed("nostr_and_stratum_text", t.encode())
            seed("nostr_and_stratum_text", b'["EVENT","s",' + t.encode() + b"]")
        for t in spread([t for t in texts if len(t) <= 8192], 10):
            seed("hubledger_binary", t.encode())
    for p in PASSWORDS:
        put(out, "nostr_and_stratum_text", p.encode())
    for m in ['["EOSE","s"]', '["NOTICE","x"]', '["CLOSED","s","why"]',
              '["OK","' + "00" * 32 + '",true,""]']:
        put(out, "nostr_and_stratum_text", m.encode())

    with open(os.path.join(fixtures, "node-ipc-v3.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            frame = bytes.fromhex(line)
            put(out, "ipc_and_payees", b"\x00" + frame)
            put(out, "ipc_and_payees", b"\x01" + frame[4:])
            n["ipc_and_payees"] += 2
    n["sv2_coinbase"] = 0
    for i, size in enumerate([64, 128, 256, 512, 1024, 4096] * 4):
        block, data = hashlib.sha256(b"sv2-%d" % i).digest(), b""
        while len(data) < size:
            data += block
            block = hashlib.sha256(block).digest()
        seed("sv2_coinbase", data[:size])
    for t, c in n.items():
        print(f"seed_corpus: {t}: {c} seeds")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
