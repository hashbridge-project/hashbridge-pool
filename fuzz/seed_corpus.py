#!/usr/bin/env python3
"""Seed the fuzz corpora from the fixtures every implementation agrees on.

    python3 -I fuzz/seed_corpus.py fixtures fuzz/corpus

Stdlib only. Writes one file per seed, named by its SHA-256, under
<out>/<target>/; existing files are left alone, so it can run before every
fuzz session. Seeds:
  hubledger_binary        a spread of the hex strings in fixtures/v1/*.json
                          (headers, leaves, coinbases, blocks), whole signed
                          receipts and rescales (body || sig), and JSON
                          objects as text; from account-receipt.json, every
                          account receipt's bytes and JSON, the bytes and
                          JSON it refuses or reads, and every pool user
  ipc_and_payees          mode 0: version-1 sidecar IPC frames built here (and
                          the node's v3 frames, which it must refuse); mode 1:
                          the node IPC v3 frame bodies; modes 2 and 3:
                          pseudo-random structured inputs
  (any target)            the inputs under fuzz/regressions/<target>/, kept in
                          git: each once found a false positive or a bug
  nostr_and_stratum_text  JSON objects holding an event, strings (keys, npubs,
                          addresses), rotation\nconfirmation pairs, relay
                          frames and Stratum passwords
  sv2_coinbase            a few pseudo-random inputs of 64 to 4096 bytes, long
                          enough to build a coinbase on the first runs (its
                          input is structured; short inputs stop early)
  sv1_wire                mode 0: btcpool 0x7F ExMessage frames; modes 1 and 2:
                          interleaved JSON-RPC lines + 0x7F binary frames; mode
                          3: structured coinbase/short_job_id inputs
  ehash_wire              from fixtures/v1/ehash.json: mode 0: every token as
                          text; mode 1: hash_to_curve secrets; mode 2: NUT JSON
                          proofs, outputs and signatures; mode 3: DLEQ proofs as
                          A || B_ || C_ || e || s || r || secret; mode 4: a
                          scalar and an output; modes 5 and 6: the CBOR and JSON
                          inside the cashuB and cashuA tokens
  sv2_ingress             mode 0: valid downstream SV2 Mining/Common frame
                          headers and payloads plus user_identity strings;
                          mode 1: pseudo-random structured state-machine inputs;
                          mode 2: 64-byte Noise responder step-1 inputs
"""
import base64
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


def cbor(x):
    """The CBOR ciborium writes for these values: definite lengths, shortest
    heads."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
        raise ValueError(n)
    if x is None:
        return b"\xf6"
    if x is True or x is False:
        return b"\xf5" if x else b"\xf4"
    if isinstance(x, int):
        return head(0, x)
    if isinstance(x, str):
        b = x.encode()
        return head(3, len(b)) + b
    if isinstance(x, list):
        return head(4, len(x)) + b"".join(cbor(v) for v in x)
    if isinstance(x, dict):
        return head(5, len(x)) + b"".join(cbor(k) + cbor(v) for k, v in x.items())
    raise TypeError(x)


def ipc_v1_frames():
    """Sidecar IPC (fed_sidecar::ipc, version 1) frames, one per message kind
    the engine reads from the sidecar or writes to it."""
    k = lambda c: c * 64
    msgs = [
        {"type": "Error", "message": "x"},
        {"type": "BlockSubmitted", "block_hash": k("1"), "template_id": 7,
         "bitcoind_result": "accepted"},
        {"type": "SnapshotReferenced", "snapshot_seq": 4, "share_hash": k("2")},
        {"type": "HubShareAck", "share_hash": k("3"), "accepted": False,
         "reason": "stale", "snapshot_seq": 4},
        {"type": "PeerBlockFound", "block_hash": k("4"), "header": "00" * 80},
        {"type": "TemplateUpdate", "template_id": 7, "height": 100,
         "prev_hash": k("5"), "coinbase_value": 5000000000, "mintime": 1700000000,
         "snapshot_seq": 4, "hub_ledger_root": k("6"), "donation_bps": 50},
        {"type": "FederationParams", "share_version": 1,
         "federation_target": 0x207FFFFF, "window_shares": 8640,
         "uncle_depth": 3, "fee_policy": "none", "project_script": "0014" + "77" * 20},
        {"type": "CoinbaseSpec", "template_id": 7,
         "outputs": [{"value": 5000000000, "script": "0014" + "88" * 20}],
         "commitment": k("9"), "federation_target": 0x207FFFFF},
        {"type": "WindowPayout", "block_hash": k("a"), "height": 100,
         "paid": [{"share_hash": k("b"), "snapshot_seq": 4, "sats": 1000},
                  {"share_hash": k("c"), "snapshot_seq": 5, "sats": 2000,
                   "paid_on_chain": [[0, 20] + [0x99] * 20]}],
         "donation_sats": 0, "total_sats": 3000},
        {"type": "HubShareFound", "template_id": 7, "job_id": 9,
         "header": "00" * 80, "coinbase_tx": "01000000" + "00" * 60,
         "merkle_branch": [k("d")], "extranonce1": "00000001",
         "extranonce2": "0000000000000002", "miner_npub": k("e")},
    ]
    for i, m in enumerate(msgs):
        body = cbor({"v": 1, "id": i, "msg": m})
        yield len(body).to_bytes(4, "big") + body


def spread(values, k=PER_FILE):
    """Up to k distinct values, evenly spread from shortest to longest."""
    vs = sorted(set(values), key=lambda v: (len(v), v))
    if len(vs) <= k:
        return vs
    return [vs[i * (len(vs) - 1) // (k - 1)] for i in range(k)]


def noise(tag, size):
    """size deterministic pseudo-random bytes."""
    block, data = hashlib.sha256(tag).digest(), b""
    while len(data) < size:
        data += block
        block = hashlib.sha256(block).digest()
    return data[:size]


def main(fixtures, out):
    n = {"hubledger_binary": 0, "ipc_and_payees": 0, "nostr_and_stratum_text": 0,
         "sv2_coinbase": 0, "sv1_wire": 0, "ehash_wire": 0, "sv2_ingress": 0}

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
        # A signed receipt or rescale is its body followed by its signature.
        for o in objects:
            if isinstance(o.get("body_hex"), str) and isinstance(o.get("sig"), str):
                seed("hubledger_binary", bytes.fromhex(o["body_hex"] + o["sig"]))
        # A key rotation and its confirmation, one per line.
        for o in objects:
            if isinstance(o.get("rotation"), dict) and isinstance(o.get("confirmation"), dict):
                pair = (json.dumps(o["rotation"], separators=(",", ":")) + "\n"
                        + json.dumps(o["confirmation"], separators=(",", ":")))
                seed("nostr_and_stratum_text", pair.encode())
        texts = [json.dumps(o, separators=(",", ":")) for o in objects]
        events = [t for t, o in zip(texts, objects) if "sig" in o and "pubkey" in o]
        for t in spread(events):
            seed("nostr_and_stratum_text", t.encode())
            seed("nostr_and_stratum_text", b'["EVENT","s",' + t.encode() + b"]")
        for t in spread([t for t in texts if len(t) <= 8192], 10):
            seed("hubledger_binary", t.encode())
    for p in PASSWORDS:
        seed("nostr_and_stratum_text", p.encode())
    for m in ['["EOSE","s"]', '["NOTICE","x"]', '["CLOSED","s","why"]',
              '["OK","' + "00" * 32 + '",true,""]']:
        seed("nostr_and_stratum_text", m.encode())

    with open(os.path.join(fixtures, "node-ipc-v3.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            frame = bytes.fromhex(line)
            seed("ipc_and_payees", b"\x00" + frame)
            seed("ipc_and_payees", b"\x01" + frame[4:])
    for frame in ipc_v1_frames():
        seed("ipc_and_payees", b"\x00" + frame)
    for mode in (2, 3):
        for i, size in enumerate([32, 96, 256, 1024, 4096]):
            seed("ipc_and_payees", bytes([mode]) + noise(b"ipc-%d-%d" % (mode, i), size))
    for i, size in enumerate([64, 128, 256, 512, 1024, 4096] * 4):
        seed("sv2_coinbase", noise(b"sv2-%d" % i, size))
    sv1_ex_frames = [
        bytes.fromhex("7f010e0002016862007269673100"),
        bytes.fromhex("7f0406003412"),
        bytes.fromhex("7f020f000702014433221188776655"),
        bytes.fromhex("7f031300070201443322118877665522115065"),
        bytes.fromhex("7f121300070201443322118877665500600000"),
        bytes.fromhex("7f13170007020144332211887766552211506500600000"),
        bytes.fromhex("7f050b000a020001000200"),
        bytes.fromhex("7f100a002a0087962c6b"),
    ]
    for frame in sv1_ex_frames:
        seed("sv1_wire", b"\x00" + frame)
    interleaved = (
        b'{"id":1,"result":true,"error":null}\n'
        + sv1_ex_frames[-1]
        + b'{"id":null,"method":"mining.set_difficulty","params":[16]}\r\n'
        + sv1_ex_frames[-2]
    )
    for step in (1, 7, 32):
        seed("sv1_wire", b"\x01" + bytes([step]) + interleaved)
    seed("sv1_wire", b"\x02" + interleaved)
    for i, size in enumerate([64, 128, 256, 1024]):
        seed("sv1_wire", b"\x03" + noise(b"sv1-%d" % i, size))
    with open(os.path.join(v1, "ehash.json"), encoding="utf-8") as f:
        eh = json.load(f)
    H = bytes.fromhex
    for t in eh["tokens"]["valid"] + eh["tokens"]["invalid"]:
        tok = t["token"]
        seed("ehash_wire", b"\x00" + tok.encode())
        body = tok[6:].rstrip("=")
        try:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        except ValueError:
            continue
        if tok.startswith("cashuB"):
            seed("ehash_wire", b"\x05" + raw)
        elif tok.startswith("cashuA"):
            seed("ehash_wire", b"\x06" + raw)
    for v in eh["hash_to_curve"]:
        seed("ehash_wire", b"\x01" + H(v["secret_hex"]))
    for t in eh["tokens"]["valid"]:
        for p in t["proofs"]:
            seed("ehash_wire", b"\x02" + json.dumps(p, separators=(",", ":")).encode())
    for v in eh["flows"]:
        output = {"amount": v["amount"], "id": v["keyset"], "B_": v["B_"]}
        sig = {"amount": v["amount"], "id": v["keyset"], "C_": v["C_"], "dleq": {"e": v["e"], "s": v["s"]}}
        for doc in (output, [output, output], sig):
            seed("ehash_wire", b"\x02" + json.dumps(doc, separators=(",", ":")).encode())
        seed("ehash_wire", b"\x03" + H(v["A"]) + H(v["B_"]) + H(v["C_"]) + H(v["e"]) + H(v["s"])
             + H(v["r"]) + v["secret"].encode())
        seed("ehash_wire", b"\x04" + noise(v["secret"].encode(), 32) + H(v["B_"]))
    for v in eh["dleq"]:
        seed("ehash_wire", b"\x03" + H(v["A"]) + H(v["B_"]) + H(v["C_"]) + H(v["e"]) + H(v["s"]))
    with open(os.path.join(v1, "account-receipt.json"), encoding="utf-8") as f:
        ac = json.load(f)
    for r in ac["receipts"]:
        seed("hubledger_binary", bytes.fromhex(r["hex"]))
        seed("hubledger_binary", r["json"].encode())
    for t in ac["tampered"] + ac["refused_bytes"]:
        seed("hubledger_binary", bytes.fromhex(t["hex"]))
    for t in ac["refused_json"] + ac["forged_fields"] + ac["accepted_json"]:
        seed("hubledger_binary", t["json"].encode())
    for u in ac["pool_users"]["valid"] + [u["user"] for u in ac["pool_users"]["invalid"]]:
        seed("hubledger_binary", u.encode())
    # sv2_ingress seeds: mode 0 (downstream frames + user_identity), mode 1 (Conn), mode 2 (Noise step_1).
    sv2_setup_payload = (
        b"\x00" + b"\x02\x00" + b"\x02\x00" + b"\x04\x00\x00\x00"
        + b"\x09127.0.0.1" + b"\x08\x0d"
        + b"\x04test" + b"\x02v1" + b"\x030.1" + b"\x02d1"
    )
    sv2_frames = [
        b"\x00\x00\x00" + len(sv2_setup_payload).to_bytes(3, "little") + sv2_setup_payload,
        b"\x00\x00\x10" + (45).to_bytes(3, "little") + b"\x01\x00\x00\x00\x05alice\x00\x00\x80\x3f" + b"\xff" * 32,
        b"\x00\x00\x13" + (47).to_bytes(3, "little") + b"\x02\x00\x00\x00\x05alice\x00\x00\x80\x3f" + b"\xff" * 32 + b"\x04\x00",
        b"\x00\x80\x16" + (40).to_bytes(3, "little") + b"\x01\x00\x00\x00\x00\x00\x80\x3f" + b"\xff" * 32,
        b"\x00\x80\x18" + (9).to_bytes(3, "little") + b"\x01\x00\x00\x00\x04done",
        b"\x00\x80\x1a" + (24).to_bytes(3, "little") + b"\x01\x00\x00\x00" * 6,
        b"\x00\x80\x1b" + (29).to_bytes(3, "little") + b"\x01\x00\x00\x00" * 6 + b"\x04\x00\x00\x00\x01",
    ]
    for frame in sv2_frames:
        seed("sv2_ingress", b"\x00" + frame)
    for ident in (b"bc1qabc.rig1?split=auto", b"alice.s19?path=upstream", b"alice?bad?bad"):
        seed("sv2_ingress", b"\x00" + ident)
    for i, size in enumerate([64, 128, 256, 512, 1024]):
        seed("sv2_ingress", b"\x01" + noise(b"sv2-ingress-conn-%d" % i, size))
    for i, size in enumerate([64, 96, 128]):
        seed("sv2_ingress", b"\x02" + noise(b"sv2-ingress-hs-%d" % i, size))
    regressions = os.path.join(os.path.dirname(os.path.abspath(__file__)), "regressions")
    if os.path.isdir(regressions):
        for target in sorted(os.listdir(regressions)):
            for name in sorted(os.listdir(os.path.join(regressions, target))):
                with open(os.path.join(regressions, target, name), "rb") as f:
                    seed(target, f.read())
    for t, c in n.items():
        print(f"seed_corpus: {t}: {c} seeds")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
