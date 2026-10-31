#!/usr/bin/env python3
"""Second, independent implementation of the hubledger formats (Phase plan 1.1, 1.2, 2.2).

Standard library only. Reproduces every hash, signature, Merkle proof, score,
payout split and coinbase payout (ADR-004) in fixtures/v1 bit-for-bit, or exits
non-zero.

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

_BECH32M = 0x2BC830A3


def segwit_address(script: bytes, chain: str) -> str:
    """scriptPubKey -> address as rust-bitcoin prints it (BIP-173 / BIP-350)."""
    if len(script) < 4 or len(script) > 42 or script[1] != len(script) - 2:
        raise ValueError("not a segwit script")
    if script[0] == 0:
        ver = 0
    elif 0x51 <= script[0] <= 0x60:
        ver = script[0] - 0x50
    else:
        raise ValueError("not a segwit script")
    hrp = {"mainnet": "bc", "main": "bc", "bitcoin": "bc", "regtest": "bcrt"}.get(chain, "tb")
    acc, bits, five = 0, 0, [ver]
    for byte in script[2:]:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    const = 1 if ver == 0 else _BECH32M
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(exp + five + [0] * 6) ^ const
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


PART_ONE = 1 << 32


def window_weights_by_list(window):
    """ADR-004 step 1 with TDR 05 payee lists: payee 10*d (+1*d_u per uncle), each
    uncle's payee 9*d_u, each split by its share's list (floor(w*part/2^32) per
    entry, the fallback script the rest). Returns weights by script, the weight
    of each script by the fallback it came through, and the fallback scripts."""
    total, via, fallbacks = {}, {}, set()

    def add(script, fallback, x):
        total[script] = min(total.get(script, 0) + x, U128)
        v = via.setdefault(script, {})
        v[fallback] = min(v.get(fallback, 0) + x, U128)

    def split(w, fallback, payees):
        rest = w
        for script, part in payees:
            x = w * part >> 32
            rest -= x
            add(script, fallback, x)
        add(fallback, fallback, rest)
        fallbacks.add(fallback)

    for sh in window:
        bonus = 0
        for u in sh["uncles"]:
            split(min(u["d"] * 9, U128), u["script"], u.get("payees", []))
            bonus = min(bonus + u["d"], U128)
        split(min(min(sh["d"] * 10, U128) + bonus, U128), sh["script"], sh.get("payees", []))
    return total, via, fallbacks


def window_weights(window):
    return window_weights_by_list(window)[0]


def payout(window, total, donation, fee, chain):
    """ADR-004 (P2Poolv2's rule): cuts off the top, then a split in address order."""
    r = pay(window_weights(window), total, donation, fee, chain)
    return r if isinstance(r, str) else r[:3]


def payout_lists(window, total, chain, limits):
    """TDR 05 §3: pay, fold payee-only scripts below dust_sats and then the
    smallest beyond max_outputs into the fallbacks they came through, pay again."""
    weights, via, fallbacks = window_weights_by_list(window)
    r = pay(weights, total, None, None, chain)
    if isinstance(r, str):
        return r
    outs, _, _, cuts = r
    amounts = {sc: v for v, sc in outs[cuts:]}
    remaining = len(amounts)
    fold = []
    for v, sc in sorted((v, sc) for sc, v in amounts.items() if sc not in fallbacks):
        if v < limits["dust_sats"] or remaining > limits["max_outputs"]:
            fold.append(sc)
            remaining -= 1
    if not fold:
        return r[:3]
    for sc in fold:
        weights.pop(sc, None)
        for f, x in via.pop(sc, {}).items():
            weights[f] = min(weights.get(f, 0) + x, U128)
    r = pay(weights, total, None, None, chain)
    return r if isinstance(r, str) else r[:3]


def derive_list(leaves, total, fee_bps, project, max_payees):
    """TDR 05 §4 (audit check F1): a hub's list from a snapshot."""
    if total == 0:
        return []
    fee = BPS - min(fee_bps, BPS)
    parts, donated = {}, 0
    for script, score, b in leaves:
        b = min(b, BPS)
        net = PART_ONE * score * (BPS - b) * fee // (total * BPS * BPS)
        parts[script] = parts.get(script, 0) + (net & U64)
        donated += score * b
    parts[project] = parts.get(project, 0) + ((PART_ONE * donated // (total * BPS)) & U64)
    ranked = sorted(((pt, sc) for sc, pt in parts.items() if pt > 0), key=lambda t: (-t[0], t[1]))
    ranked = ranked[:max_payees]
    if any(pt > 0xFFFFFFFF for pt, _ in ranked) or sum(pt for pt, _ in ranked) > PART_ONE:
        return "parts sum to more than the share"
    return sorted((sc, pt) for pt, sc in ranked)


def payee_root(lst):
    b = compact_size(len(lst))
    for sc, pt in lst:
        b += compact_size(len(sc)) + sc + pt.to_bytes(4, "little")
    return sha256d(b)


def pay(weights, total, donation, fee, chain):
    """ADR-004 steps 2-4 over weights by script: (outputs, donation, fee, cut outputs)."""
    for c in (donation, fee):
        if c is not None and c["bps"] > BPS:
            return "cut of %d bps exceeds 10000" % c["bps"]
    payees = []
    for script, wt in weights.items():
        if wt == 0:
            continue
        try:
            payees.append((segwit_address(script, chain), script, wt))
        except ValueError:
            return "payout script %s has no address form" % script.hex()
    if not payees:
        return "the window has no payee with weight"
    payees.sort(key=lambda p: p[0])
    outs, remaining, taken = [], total, []
    for c in (donation, fee):
        a = 0
        if c is not None and c["bps"] > 0 and remaining * c["bps"] <= U64:
            a = remaining * c["bps"] // BPS
            outs.append((a, c["script"]))
            remaining -= a
        taken.append(a)
    cuts = len(outs)
    W = min(sum(p[2] for p in payees), U128)
    paid = 0
    for k, (_, script, wt) in enumerate(payees):
        v = max(remaining - paid, 0) if k == len(payees) - 1 else remaining * wt // W
        paid += v
        outs.append((v, script))
    return outs, taken[0], taken[1], cuts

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
    # ADR-006 section 6: an address miner's ledger id is the tagged hash of its script.
    for i, a in enumerate(keys["address_miners"]):
        check(segwit_address(H(a["script"]), "signet") == a["address"], f"address miner {i} address")
        check(tagged_hash("hashbridge/address-miner", H(a["script"])).hex() == a["miner_id"],
              f"address miner {i} id")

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
    cut = lambda c: None if c is None else {"script": H(c["script"]), "bps": c["bps"]}
    for i, case in enumerate(po["cases"]):
        inp, out = case["input"], case["output"]
        window = [{"script": H(sh["script"]), "d": int(sh["difficulty"]),
                   "uncles": [{"script": H(u["script"]), "d": int(u["difficulty"])} for u in sh["uncles"]]}
                  for sh in inp["window"]]
        r = payout(window, inp["total_sats"], cut(inp["donation"]), cut(inp["fee"]), inp["chain"])
        if isinstance(r, str):
            check(out.get("error") == r, f"payout case {i} refusal")
            continue
        outs, donation, fee = r
        got = [{"script": s.hex(), "value": v} for v, s in outs]
        check(got == out.get("outputs"), f"payout case {i} outputs")
        check(donation == out["donation_sats"] and fee == out["fee_sats"], f"payout case {i} cuts")
        check(sum(v for v, _ in outs) == inp["total_sats"], f"payout case {i} sums to total")

    lab = load("payout-lab.json")
    for c in lab["cases"]:
        inp = c["input"]
        window = [{"script": H(sh["script"]), "d": int(sh["difficulty"]),
                   "uncles": [{"script": H(u["script"]), "d": int(u["difficulty"])} for u in sh["uncles"]]}
                  for sh in inp["window"]]
        r = payout(window, inp["total_sats"], cut(inp["donation"]), cut(inp["fee"]), inp["chain"])
        got = None if isinstance(r, str) else [{"script": s.hex(), "value": v} for v, s in r[0]]
        check(got == c["coinbase_outputs"], f"lab block {c['height']} coinbase")

    pl = load("payout-lists.json")
    payees = lambda ps: [(H(x["script"]), x["part"]) for x in ps]
    for i, case in enumerate(pl["windows"]):
        inp, out = case["input"], case["output"]
        window = [{"script": H(sh["script"]), "d": int(sh["difficulty"]), "payees": payees(sh.get("payees", [])),
                   "uncles": [{"script": H(u["script"]), "d": int(u["difficulty"]),
                               "payees": payees(u.get("payees", []))} for u in sh["uncles"]]}
                  for sh in inp["window"]]
        r = payout_lists(window, inp["total_sats"], inp["chain"], inp["limits"])
        if isinstance(r, str):
            check(out.get("error") == r, f"list window {i} refusal")
            continue
        got = [{"script": s.hex(), "value": v} for v, s in r[0]]
        check(got == out.get("outputs"), f"list window {i} outputs")
        check(sum(v for v, _ in r[0]) == inp["total_sats"], f"list window {i} sums to total")
    for i, case in enumerate(pl["derive"]):
        inp, out = case["input"], case["output"]
        leaves = [(H(l["script"]), int(l["score"]), l["donation_bps"]) for l in inp["leaves"]]
        r = derive_list(leaves, int(inp["total"]), inp["fee_bps"], H(inp["project_script"]), inp["max_payees"])
        if isinstance(r, str):
            check(out.get("error") == r, f"derive case {i} refusal")
            continue
        check([{"script": sc.hex(), "part": pt} for sc, pt in r] == out.get("list"), f"derive case {i} list")
        check(payee_root(r).hex() == out.get("payee_root"), f"derive case {i} payee_root")

    if FAILS:
        print(f"FAIL: {len(FAILS)} mismatches")
        for f in FAILS[:30]:
            print("  " + f)
        return 1
    n_receipts = len(load("receipts.json")["receipts"])
    print(f"OK: keys, {len(keys['address_miners'])} address miner ids, {n_receipts} receipts, {len(load('snapshots.json')['snapshots'])} snapshots, "
          f"1 rescale, {len(sc['trace'])}-share trace, {len(po['cases'])} payout windows, {len(pl['windows'])} payee-list windows, "
          f"{len(pl['derive'])} hub lists and {len(lab['cases'])} P2Poolv2 lab coinbases reproduced bit-for-bit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fixtures/v1"))
