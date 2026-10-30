#!/usr/bin/env python3
"""Second, independent implementation of the hubledger formats (Phase plan 1.1, 1.2, 2.2).

Standard library only. Reproduces every hash, signature, Merkle proof, score,
payout split and coinbase payout in fixtures/v1 bit-for-bit, or exits non-zero.

    python3 tools/pyledger/pyledger.py fixtures/v1
"""
import hashlib
import json
import sys

U64 = (1 << 64) - 1
U128 = (1 << 128) - 1
BPS = 10_000

# ---------------------------------------------------------------- hashing

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)

# ---------------------------------------------------------------- BIP-340 (reference algorithm)

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P)) % P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P)) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % P)


def _mul(pt, k):
    r = None
    for i in range(256):
        if (k >> i) & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
    return r


def _lift_x(x):
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y & 1 == 0 else P - y)


def _i(b):
    return int.from_bytes(b, "big")


def _b(x):
    return x.to_bytes(32, "big")


def pubkey(secret: bytes) -> bytes:
    return _b(_mul(G, _i(secret))[0])


def schnorr_sign(msg: bytes, secret: bytes, aux: bytes = bytes(32)) -> bytes:
    d0 = _i(secret)
    pt = _mul(G, d0)
    d = d0 if pt[1] % 2 == 0 else N - d0
    t = bytes(a ^ b for a, b in zip(_b(d), tagged_hash("BIP0340/aux", aux)))
    k0 = _i(tagged_hash("BIP0340/nonce", t + _b(pt[0]) + msg)) % N
    r = _mul(G, k0)
    k = k0 if r[1] % 2 == 0 else N - k0
    e = _i(tagged_hash("BIP0340/challenge", _b(r[0]) + _b(pt[0]) + msg)) % N
    return _b(r[0]) + _b((k + e * d) % N)


def schnorr_verify(msg: bytes, pk: bytes, sig: bytes) -> bool:
    pt = _lift_x(_i(pk))
    r, s = _i(sig[:32]), _i(sig[32:])
    if pt is None or r >= P or s >= N:
        return False
    e = _i(tagged_hash("BIP0340/challenge", sig[:32] + pk + msg)) % N
    rr = _add(_mul(G, s), _mul(pt, N - e))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r

# ---------------------------------------------------------------- bech32 (npub)

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_encode(hrp: str, data: bytes) -> str:
    acc, bits, five = 0, 0, []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(exp + five + [0] * 6) ^ 1
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in five + chk)

# ---------------------------------------------------------------- serialization

def le(v: int, n: int) -> bytes:
    return v.to_bytes(n, "little")


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + le(n, 2)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + le(n, 4)
    return b"\xff" + le(n, 8)


PATH = {"federation": 0, "upstream": 1}
H = bytes.fromhex


def receipt_body(f) -> bytes:
    return (H(f["hub_npub"]) + bytes([PATH[f["path"]]]) + H(f["miner_npub"]) + H(f["share_hash"])
            + le(f["local_target"], 4) + le(f["snapshot_seq"], 4) + le(f["scale_gen"], 2)
            + le(int(f["d_fp_after"]), 16) + le(int(f["stored_score_after"]), 16)
            + le(int(f["total_stored_after"]), 16) + le(f["unix_ms"], 8))


def leaf_bytes(f) -> bytes:
    s = H(f["payout_script"])
    return H(f["miner_npub"]) + compact_size(len(s)) + s + le(int(f["stored_score"]), 16)


def header_bytes(f) -> bytes:
    return (H(f["hub_npub"]) + bytes([PATH[f["path"]]]) + le(f["snapshot_seq"], 4) + le(f["scale_gen"], 2)
            + le(int(f["d_at_snapshot"]), 16) + le(int(f["total_stored"]), 16) + le(f["leaf_count"], 4)
            + H(f["tree_root"]) + le(f["donation_bps_committed"], 2) + le(f["taken_at_ms"], 8))


def rescale_body(f) -> bytes:
    return (H(f["hub_npub"]) + bytes([PATH[f["path"]]]) + le(f["scale_gen_old"], 2) + le(f["scale_gen_new"], 2)
            + le(int(f["factor_fp"]), 16) + le(f["at_snapshot_seq"], 4))

# ---------------------------------------------------------------- merkle

def merkle_root(leaves):
    if not leaves:
        return bytes(32)
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_verify(leaf, steps, root):
    cur = leaf
    for s in steps:
        h = H(s["h"])
        cur = sha256d(h + cur) if s["side"] == "L" else sha256d(cur + h)
    return cur == root

# ---------------------------------------------------------------- targets and scoring

DIFF1 = 0xFFFF << 208


def from_compact(bits: int) -> int:
    exp, mant = bits >> 24, bits & 0x7FFFFF
    if bits & 0x800000:
        return 0
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    v = mant << (8 * (exp - 3))
    return min(v, (1 << 256) - 1)


def share_weight(bits: int) -> int:
    t = from_compact(bits)
    if t == 0:
        return U64
    return min((DIFF1 << 16) // t, U64)


def mul_q64(a: int, b: int) -> int:
    return min((a * b) >> 64, U128)


class Ledger:
    def __init__(self, alpha: int, threshold: int):
        self.alpha, self.threshold = alpha, threshold
        self.d, self.gen, self.scores, self.total = 1 << 64, 0, {}, 0

    def credit(self, miner: str, w: int):
        self.d = max(mul_q64(self.d, self.alpha), 1)
        factor = None
        if self.d < (1 << self.threshold):
            factor = self.d
            self.scores = {k: mul_q64(v, factor) for k, v in self.scores.items()}
            self.scores = {k: v for k, v in self.scores.items() if v > 0}
            self.total = sum(self.scores.values())
            self.d, self.gen = 1 << 64, self.gen + 1
        c = (w << 64) // self.d
        self.scores[miner] = self.scores.get(miner, 0) + c
        self.total += c
        return c, factor

# ---------------------------------------------------------------- payout split and coinbase rule

def miner_due(v, score, total, mbps, cbps, fee_bps):
    mbps = min(mbps, BPS)
    if total == 0 or cbps >= BPS or score == 0:
        return 0, 0, 0
    gross = min(v * score * (BPS - mbps) // (total * (BPS - cbps)), U64)
    fee = gross * min(fee_bps, BPS) // BPS
    return gross, fee, gross - fee


def weighted_bps(pairs):
    den = sum(s for s, _ in pairs)
    return 0 if den == 0 else sum(s * min(b, BPS) for s, b in pairs) // den


def payout(hubs, total, max_outputs, dust, project, finder):
    W = sum(h["w"] for h in hubs)
    donation = 0
    if W > 0:
        donation = total * sum(h["w"] * min(h["bps"], BPS) for h in hubs) // (W * BPS)
        if donation < dust:
            donation = 0
    pool = total - donation
    ranked = sorted(((h["w"] + h["u"], h) for h in hubs if h["w"] + h["u"] > 0),
                    key=lambda x: (-x[0], x[1]["script"]))
    if not ranked:
        return [(total, finder)], donation, []
    kept = ranked[:max(max_outputs, 1)]
    while True:
        wp = sum(e for e, _ in kept)
        amounts = [pool * e // wp for e, _ in kept]
        nxt = [k for k, a in zip(kept, amounts) if a >= dust]
        if not nxt:
            kept, amounts = [ranked[0]], [pool]
            break
        if len(nxt) == len(kept):
            break
        kept = nxt
    amounts[0] += pool - sum(amounts)
    outs = [(a, h["script"]) for (_, h), a in zip(kept, amounts)]
    if donation > 0:
        outs.append((donation, project))
    paid = {h["script"] for _, h in kept}
    unpaid = [[h["script"].hex(), str(0 if h["script"] in paid else e)] for e, h in ranked]
    return outs, donation, unpaid

# ---------------------------------------------------------------- checks

FAILS = []


def check(cond, what):
    if not cond:
        FAILS.append(what)


def main(d):
    load = lambda n: json.load(open(f"{d}/{n}"))
    keys = load("keys.json")
    hub_sk = H(keys["hub"]["secret"])
    check(pubkey(hub_sk).hex() == keys["hub"]["pubkey"], "hub pubkey")
    check(bech32_encode("npub", pubkey(hub_sk)) == keys["hub"]["npub"], "hub npub")
    for i, m in enumerate(keys["miners"]):
        check(H(m["secret"]) == sha256(f"fixture-miner-{i}".encode()), f"miner {i} seed rule")
        check(pubkey(H(m["secret"])).hex() == m["pubkey"], f"miner {i} pubkey")

    for i, r in enumerate(load("receipts.json")["receipts"]):
        body = receipt_body(r["fields"])
        check(body.hex() == r["body_hex"], f"receipt {i} serialization")
        dg = tagged_hash("hubledger/receipt", body)
        check(dg.hex() == r["digest"], f"receipt {i} digest")
        sig = schnorr_sign(dg, hub_sk)
        check(sig.hex() == r["sig"], f"receipt {i} signature")
        check(schnorr_verify(dg, pubkey(hub_sk), sig), f"receipt {i} verify")

    for i, s in enumerate(load("snapshots.json")["snapshots"]):
        hashes = []
        for j, l in enumerate(s["leaves"]):
            b = leaf_bytes(l["fields"])
            check(b.hex() == l["hex"], f"snapshot {i} leaf {j} bytes")
            h = tagged_hash("hubledger/leaf", b)
            check(h.hex() == l["hash"], f"snapshot {i} leaf {j} hash")
            hashes.append(h)
        ids = [l["fields"]["miner_npub"] for l in s["leaves"]]
        check(ids == sorted(ids), f"snapshot {i} leaves sorted")
        root = merkle_root(hashes)
        check(root.hex() == s["tree_root"], f"snapshot {i} tree root")
        for j, p in enumerate(s["proofs"]):
            check(merkle_verify(hashes[j], p, root), f"snapshot {i} proof {j}")
        hb = header_bytes(s["header"])
        check(hb.hex() == s["header_hex"], f"snapshot {i} header bytes")
        check(tagged_hash("hubledger/root", hb).hex() == s["hub_ledger_root"], f"snapshot {i} hub_ledger_root")
        pairs = [(int(l["fields"]["stored_score"]), b) for l, b in zip(s["leaves"], s["miner_bps"])]
        cbps = weighted_bps(pairs)
        check(cbps == s["header"]["donation_bps_committed"], f"snapshot {i} committed donation")
        total = int(s["header"]["total_stored"])
        for j, (l, due) in enumerate(zip(s["leaves"], s["dues"])):
            g, f, n = miner_due(due["v_s"], int(l["fields"]["stored_score"]), total, due["miner_bps"], cbps, due["fee_bps"])
            check((g, f, n) == (due["gross"], due["fee"], due["net"]), f"snapshot {i} due {j}")

    rs = load("rescale.json")
    body = rescale_body(rs["fields"])
    check(body.hex() == rs["body_hex"], "rescale serialization")
    dg = tagged_hash("hubledger/rescale", body)
    check(dg.hex() == rs["digest"], "rescale digest")
    check(schnorr_sign(dg, hub_sk).hex() == rs["sig"], "rescale signature")

    sc = load("scoring.json")
    led = Ledger(int(sc["alpha_fp"]), sc["rescale_log2_threshold"])
    miners = sc["miners"]
    rescales = 0
    for i, t in enumerate(sc["trace"]):
        w = share_weight(t["local_target"])
        check(w == t["weight"], f"trace {i} weight")
        c, factor = led.credit(miners[t["miner"]], w)
        rescales += factor is not None
        ok = (str(led.d) == t["d_fp_after"] and str(c) == t["credit"]
              and str(led.scores[miners[t["miner"]]]) == t["stored_after"]
              and str(led.total) == t["total_after"] and led.gen == t["scale_gen"]
              and (None if factor is None else str(factor)) == t["rescale_factor"])
        check(ok, f"trace step {i}")
        if not ok:
            break
    check(rescales >= 1, "trace exercises a rescale")
    check(str(led.total) == sc["final_total"] and str(led.d) == sc["final_d_fp"], "final ledger state")
    check(sorted([k, str(v)] for k, v in led.scores.items()) == sorted(sc["final_scores"]), "final scores")

    po = load("payout.json")
    for i, case in enumerate(po["cases"]):
        inp, out = case["input"], case["output"]
        hubs = [{"script": H(h["script"]), "w": int(h["window_weight"]), "u": int(h["unpaid_weight"]),
                 "bps": h["donation_bps"]} for h in inp["hubs"]]
        outs, donation, unpaid = payout(hubs, inp["total_sats"], inp["params"]["max_outputs"],
                                        inp["params"]["dust_sats"], H(inp["project_script"]), H(inp["finder_script"]))
        got = [{"value": v, "script": s.hex()} for v, s in outs]
        check(got == out["outputs"], f"payout case {i} outputs")
        check(donation == out["donation_sats"], f"payout case {i} donation")
        check(unpaid == out["unpaid"], f"payout case {i} unpaid")
        check(sum(v for v, _ in outs) == inp["total_sats"], f"payout case {i} sums to total")

    if FAILS:
        print(f"FAIL: {len(FAILS)} mismatches")
        for f in FAILS[:30]:
            print("  " + f)
        return 1
    n_receipts = len(load("receipts.json")["receipts"])
    print(f"OK: keys, {n_receipts} receipts, {len(load('snapshots.json')['snapshots'])} snapshots, "
          f"1 rescale, {len(sc['trace'])}-share trace, {len(po['cases'])} payout windows reproduced bit-for-bit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fixtures/v1"))
