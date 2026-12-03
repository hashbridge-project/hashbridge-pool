#!/usr/bin/env python3
"""Second, independent implementation of the hubledger formats (Phase plan 1.1, 1.2, 2.2).

Standard library only. Reproduces every hash, signature, Merkle proof, score,
payout split and coinbase payout (ADR-004) in fixtures/v1 bit-for-bit, the
upstream path's terms chain, daily FPPS rates and obligations (TDR 06 step 5,
method hb-fpps-1), and split=auto's daily federation fraction from the share
chain (TDR 06 step 6, method hb-auto-1), or exits non-zero.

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
    """Witness program -> address as rust-bitcoin prints it (BIP-173 / BIP-350)."""
    if len(script) < 4 or len(script) > 42 or script[1] != len(script) - 2:
        raise ValueError("not a segwit script")
    if script[0] == 0:
        ver = 0
    elif 0x51 <= script[0] <= 0x60:
        ver = script[0] - 0x50
    else:
        raise ValueError("not a segwit script")
    # Version 0 has two programs, P2WPKH's and P2WSH's (BIP-141).
    if ver == 0 and len(script) not in (22, 34):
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


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check(payload: bytes) -> str:
    """Base58 of payload || SHA256d(payload)[:4], a '1' for each leading zero byte."""
    data = payload + sha256d(payload)[:4]
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def script_address(script: bytes, chain: str) -> str:
    """scriptPubKey -> address as rust-bitcoin's Address::from_script prints it, the
    string the payout rule sorts by: base58check for P2PKH and P2SH (versions
    0x00/0x05 on mainnet, 0x6f/0xc4 on every test network), else a witness program."""
    main = chain in ("mainnet", "main", "bitcoin")
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return base58check(bytes([0x00 if main else 0x6F]) + script[3:23])
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return base58check(bytes([0x05 if main else 0xC4]) + script[2:22])
    return segwit_address(script, chain)


def standard_script(s: bytes) -> bool:
    """P2PKH, P2SH, P2WPKH, P2WSH or P2TR: what a payee list may name (TDR 05)."""
    n = len(s)
    return ((n == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac")
            or (n == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87)
            or (n == 22 and s[:2] == b"\x00\x14")
            or (n == 34 and s[:2] in (b"\x00\x20", b"\x51\x20")))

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


# Snapshot format versions (amendment 15). Version 1's bytes never change, so
# roots committed before version 2 keep verifying. Version 2 appends each
# leaf's donation rate (u16) and a version byte to the header; a version-1
# header has no such byte, so the two are told apart by length.
SNAPSHOT_V1, SNAPSHOT_V2 = 1, 2
HEADER_V1_LEN = 32 + 1 + 4 + 2 + 16 + 16 + 4 + 32 + 2 + 8


def leaf_bytes(f) -> bytes:
    """(npub, script, score), then the donation rate when the leaf commits one (version 2)."""
    s = H(f["payout_script"])
    b = H(f["miner_npub"]) + compact_size(len(s)) + s + le(int(f["stored_score"]), 16)
    if "donation_bps" in f:
        b += le(f["donation_bps"], 2)
    return b


def header_bytes(f) -> bytes:
    """Version 1's 117 bytes, then the version byte for any other version."""
    b = (H(f["hub_npub"]) + bytes([PATH[f["path"]]]) + le(f["snapshot_seq"], 4) + le(f["scale_gen"], 2)
         + le(int(f["d_at_snapshot"]), 16) + le(int(f["total_stored"]), 16) + le(f["leaf_count"], 4)
         + H(f["tree_root"]) + le(f["donation_bps_committed"], 2) + le(f["taken_at_ms"], 8))
    version = f.get("version", SNAPSHOT_V1)
    if version != SNAPSHOT_V1:
        b += bytes([version])
    return b


def header_version(b: bytes):
    """SnapshotHeader::from_bytes's version rule; None for bytes it refuses."""
    if len(b) == HEADER_V1_LEN:
        return SNAPSHOT_V1
    if len(b) == HEADER_V1_LEN + 1 and b[-1] == SNAPSHOT_V2:
        return SNAPSHOT_V2
    return None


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
            rest = max(rest - x, 0)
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


def check_list(lst, max_payees):
    """TDR 05 section 1, as the node's check_payees: None, or why the list is refused."""
    if len(lst) > max_payees:
        return "%d payees, more than %d" % (len(lst), max_payees)
    total = 0
    for i, (sc, pt) in enumerate(lst):
        if not standard_script(sc):
            return "payee script %s is not P2PKH, P2SH, P2WPKH, P2WSH or P2TR" % sc.hex()
        if pt == 0:
            return "a payee with no part"
        if i and lst[i - 1][0] >= sc:
            return "payee scripts are not sorted and unique"
        total += pt
    if total > PART_ONE:
        return "parts sum to more than the share"
    return None


def pay(weights, total, donation, fee, chain):
    """ADR-004 steps 2-4 over weights by script: (outputs, donation, fee, cut outputs)."""
    for c in (donation, fee):
        if c is not None and c["bps"] > BPS:
            return "cut of %d bps exceeds 10000" % c["bps"]
    payees = []
    for script, wt in sorted(weights.items()):
        if wt == 0:
            continue
        try:
            payees.append((script_address(script, chain), script, wt))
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

# ---------------------------------------------------------------- upstream FPPS (TDR 06 sections 5.6, 5.7)

DAY_S = 86_400
TERMS_DELAY_S = 86_400
PAST_SLACK_S = 7_200
UPSTREAM_TERMS = 1383


def nostr_id(ev) -> bytes:
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    return sha256(ser.encode())


def tag_of(ev, name):
    for t in ev["tags"]:
        if t and t[0] == name and len(t) > 1:
            return t[1]
    return None


TERMS_REQUIRED = {
    "seq", "prev", "effective_from", "pools", "arrangements",
    "hub_fee_bps", "donation_bps", "settle_days", "fpps_method", "payout_address",
}
TERMS_ALLOWED = TERMS_REQUIRED | {"split"}
POOL_REQUIRED = {
    "name", "mining_url", "jds_url", "authority_pubkey",
    "user_identity", "scheme", "pool_fee_bps",
}
POOL_ALLOWED = POOL_REQUIRED | {"protocol"}
SPLIT_KEYS = {"default", "share_interval_s", "target_blocks_per_month", "floor_bps"}


def _is_uint(v, hi):
    return type(v) is int and 0 <= v <= hi


def _is_safe_token(s, max_len):
    return (isinstance(s, str) and 1 <= len(s) <= max_len and s.isascii()
            and all(c.isalnum() or c in "._-" for c in s))


def _valid_pool_name(s):
    return (isinstance(s, str) and 1 <= len(s) <= 255
            and all(0x21 <= ord(c) <= 0x7E and c not in "\"'\\" for c in s))


def _no_dup_pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key")
        obj[k] = v
    return obj


def _reject_constant(c):
    raise ValueError(f"invalid JSON constant: {c}")


def parse_terms_json(raw):
    """Strict mirror of serde_json::from_str::<Terms> (#[serde(deny_unknown_fields)])."""
    try:
        t = json.loads(raw, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)
    except Exception:
        return None
    if not isinstance(t, dict):
        return None
    keys = set(t.keys())
    if not (TERMS_REQUIRED <= keys <= TERMS_ALLOWED):
        return None
    if not (_is_uint(t["seq"], 0xFFFF_FFFF)
            and (t["prev"] is None or isinstance(t["prev"], str))
            and _is_uint(t["effective_from"], U64)
            and isinstance(t["pools"], list)
            and isinstance(t["arrangements"], list)
            and all(_is_uint(a, 0xFF) for a in t["arrangements"])
            and _is_uint(t["hub_fee_bps"], 0xFFFF)
            and _is_uint(t["donation_bps"], 0xFFFF)
            and _is_uint(t["settle_days"], 0xFFFF_FFFF)
            and isinstance(t["fpps_method"], str)
            and isinstance(t["payout_address"], str)):
        return None
    for p in t["pools"]:
        if not isinstance(p, dict):
            return None
        pkeys = set(p.keys())
        if not (POOL_REQUIRED <= pkeys <= POOL_ALLOWED):
            return None
        if not (all(isinstance(p[k], str) for k in (
                "name", "mining_url", "jds_url", "authority_pubkey", "user_identity", "scheme"))
                and _is_uint(p["pool_fee_bps"], 0xFFFF)):
            return None
        if "protocol" in p and p["protocol"] is not None and not isinstance(p["protocol"], str):
            return None
    sp = t.get("split")
    if sp is not None:
        if not isinstance(sp, dict) or set(sp.keys()) != SPLIT_KEYS:
            return None
        if not (isinstance(sp["default"], str)
                and _is_uint(sp["share_interval_s"], 0xFFFF_FFFF)
                and _is_uint(sp["target_blocks_per_month"], 0xFFFF_FFFF)
                and _is_uint(sp["floor_bps"], 0xFFFF)):
            return None
    return t


def check_terms_chain(hub_hex, events):
    """hubledger::fpps::check_terms_chain: (versions, [(seq, why)])."""
    versions, problems = [], []
    for i, ev in enumerate(events):
        want = i + 1
        ok = (nostr_id(ev).hex() == ev["id"]
              and schnorr_verify(H(ev["id"]), H(ev["pubkey"]), H(ev["sig"])))
        if not ok:
            problems.append((want, "the event does not verify"))
            continue
        if ev["pubkey"] != hub_hex or ev["kind"] != UPSTREAM_TERMS:
            problems.append((want, "the event is not the hub's terms"))
            continue
        t = parse_terms_json(ev["content"])
        if t is None:
            problems.append((want, "the event holds no terms"))
            continue
        if (tag_of(ev, "seq") != str(t["seq"]) or tag_of(ev, "effective_from") != str(t["effective_from"])
                or tag_of(ev, "prev") != t["prev"]):
            problems.append((want, "the event has tags its content disagrees with"))
            continue
        if t["seq"] != want:
            problems.append((t["seq"], "is version %d of the chain, numbered %d" % (want, t["seq"])))
        prev = versions[-1] if versions else None
        if t["prev"] != (prev[0]["id"] if prev else None):
            problems.append((t["seq"], "does not name the version before it (a rewritten history)"))
        if prev is not None:
            if t["effective_from"] <= prev[1]["effective_from"]:
                problems.append((t["seq"], "takes effect no later than the version before it"))
            if ev["created_at"] < prev[0]["created_at"]:
                problems.append((t["seq"], "was published before the version before it"))
        delay = 0 if t["seq"] == 1 else TERMS_DELAY_S
        if t["effective_from"] < ev["created_at"] + delay:
            problems.append((t["seq"], "took effect %d s after it was published; a %s needs %d s" % (
                t["effective_from"] - ev["created_at"], "first version" if t["seq"] == 1 else "change", delay)))
        if t["fpps_method"] != "hb-fpps-1":
            problems.append((t["seq"], "names method %r" % t["fpps_method"]))
        if not t["pools"] or t["pools"][0]["scheme"] != "fpps":
            problems.append((t["seq"], "names no FPPS pool"))
        for idx, p in enumerate(t["pools"]):
            why = pool_problem(p, index=idx, is_primary=(idx == 0))
            if why:
                problems.append((t["seq"], why))
        why = split_problem(t["split"]) if t.get("split") is not None else None
        if why:
            problems.append((t["seq"], "has split terms that cannot be used: " + why))
        versions.append((ev, t))
    return versions, problems


def pool_problem(p, index=0, is_primary=False):
    """hubledger::fpps::PoolTerms::problem_in_chain."""
    name = p["name"]
    if not _valid_pool_name(name):
        return f"pool {index + 1} has invalid pool name"
    proto = p.get("protocol")
    if proto is None:
        proto = "sv2"
    if proto == "sv2":
        if not p["jds_url"] or not p["authority_pubkey"]:
            return f'pool "{name}" is sv2 without jds_url and authority_pubkey'
    elif proto == "sv1":
        if p["jds_url"] or p["authority_pubkey"]:
            return f'pool "{name}" is sv1 with jds_url or authority_pubkey'
    else:
        if _is_safe_token(proto, 32):
            return f'pool "{name}" names unknown protocol "{proto}"'
        return f'pool "{name}" names unknown protocol'
    if not p["mining_url"]:
        return f'pool "{name}" has empty mining_url'
    if not p["user_identity"]:
        return f'pool "{name}" has empty user_identity'
    if not is_primary and p["scheme"] != "fpps":
        if _is_safe_token(p["scheme"], 32):
            return f'pool "{name}" names scheme "{p["scheme"]}", not fpps'
        return f'pool "{name}" names non-fpps scheme'
    if p["pool_fee_bps"] > BPS:
        return f'pool "{name}" has pool_fee_bps {p["pool_fee_bps"]} above {BPS}'
    return None


def split_problem(sp):
    """hubledger::split_auto::SplitTerms::problem."""
    d = sp["default"]
    if not (d == "auto" or (d.isascii() and d.isdigit() and str(int(d)) == d and int(d) <= 100)):
        return "default is neither auto nor a percent"
    if sp["share_interval_s"] == 0:
        return "share_interval_s is 0"
    if sp["target_blocks_per_month"] == 0:
        return "target_blocks_per_month is 0"
    if sp["floor_bps"] > BPS:
        return "floor_bps is above 10000"
    return None


def in_force(versions, unix_ms):
    for ev, t in reversed(versions):
        if t["effective_from"] * 1000 <= unix_ms:
            return t
    return None


def mtp(times, h):
    w = sorted(times[max(0, h - 10):h + 1])
    return w[len(w) // 2]


def first_mtp_at_least(chain, t):
    for b in chain:
        if b["mediantime"] >= t:
            return b["height"]
    return None


def day_blocks(chain, day):
    """The day's blocks by the range rule, and the top of the range; None if not final."""
    start, end = day * DAY_S, (day + 1) * DAY_S
    hi = first_mtp_at_least(chain, end)
    if hi is None:
        return None
    lo = min(first_mtp_at_least(chain, start - PAST_SLACK_S), hi)
    return hi, [chain[h] for h in range(lo, hi + 1) if start <= chain[h]["time"] < end]


def rate_of(day, source, from_day, blocks):
    subsidy = sum(b["subsidy"] for b in blocks)
    fees = sum(b["totalfee"] for b in blocks)
    hardest = min(blocks, key=lambda b: from_compact(b["bits"]))
    return {"day": day, "source": source, "from_day": from_day, "blocks": len(blocks),
            "first_height": min(b["height"] for b in blocks), "last_height": max(b["height"] for b in blocks),
            "subsidy_sats": subsidy, "fees_sats": fees, "reward_sats": min((subsidy + fees) // len(blocks), U64),
            "bits": hardest["bits"]}


def rate_for(chain, day, first_day, memo):
    if day in memo:
        return memo[day]
    found = day_blocks(chain, day)
    if found is None:
        return None
    hi, blocks = found
    if blocks:
        r = rate_of(day, "day", day, blocks)
    elif day <= first_day:
        h = hi
        while chain[h]["time"] >= (day + 1) * DAY_S:
            h -= 1
        r = rate_of(day, "tip", day, [chain[h]])
    else:
        p = rate_for(chain, day - 1, first_day, memo)
        if p is None:
            return None
        r = dict(p, day=day, source="previous", blocks=0, first_height=None, last_height=None,
                 subsidy_sats=0, fees_sats=0)
    memo[day] = r
    return r


def fpps_value(work, bits, reward, pool_fee):
    keep = BPS - min(pool_fee, BPS)
    return min(work * from_compact(bits) * reward * keep // ((DIFF1 << 16) * BPS), U64)


def check_upstream(f, hub_sk):
    """fixtures/v1/upstream-fpps.json."""
    chain = f["chain"]
    times = [b["time"] for b in chain]
    for b in chain:
        check(b["mediantime"] == mtp(times, b["height"]), f"fpps block {b['height']} median time past")
    memo = {}
    for r in f["rates"]:
        got = rate_for(chain, r["day"], f["first_day"], memo)
        check(got == r["rate"], f"fpps rate of day {r['day']}")
    sources = {r["rate"]["source"] for r in f["rates"] if r["rate"]}
    check(sources == {"tip", "day", "previous"} and f["rates"][-1]["rate"] is None,
          "fpps rates cover the tip rule, a day, a previous day and a day not final")
    check(any(len({b["bits"] for b in day_blocks(chain, r["day"])[1]}) > 1
              for r in f["rates"] if r["rate"] and r["rate"]["source"] == "day"), "fpps a retarget day")
    hub_hex = f["terms"]["hub"]
    check(pubkey(hub_sk).hex() == hub_hex, "fpps terms hub key")
    events = f["terms"]["events"]
    for ev in events:
        content = json.loads(ev["content"])
        check(json.dumps(content, separators=(",", ":"), ensure_ascii=False) == ev["content"],
              f"terms {ev['id'][:8]} canonical content")
        check(schnorr_sign(H(ev["id"]), hub_sk).hex() == ev["sig"], f"terms {ev['id'][:8]} signature")
    versions, problems = check_terms_chain(hub_hex, events)
    check(problems == [] and len(versions) == 3, "fpps terms chain")
    _, late = check_terms_chain(hub_hex, f["terms"]["late"]["events"])
    check(late == [(p["seq"], p["why"]) for p in f["terms"]["late"]["problems"]] and late,
          "fpps late terms refused")
    sv1 = f["terms"]["sv1"]
    for ev in sv1["events"] + [c["event"] for c in sv1["invalid"]]:
        content = json.loads(ev["content"])
        check(json.dumps(content, separators=(",", ":"), ensure_ascii=False) == ev["content"],
              f"sv1 terms {ev['id'][:8]} canonical content")
        check(schnorr_sign(H(ev["id"]), hub_sk).hex() == ev["sig"], f"sv1 terms {ev['id'][:8]} signature")
    sv1_versions, sv1_problems = check_terms_chain(hub_hex, sv1["events"])
    check(sv1_problems == [] and len(sv1_versions) == 2, "fpps sv1 terms chain")
    for c in sv1["invalid"]:
        _, probs = check_terms_chain(hub_hex, [c["event"]])
        check(probs == [(p["seq"], p["why"]) for p in c["problems"]] and probs,
              f"fpps sv1 invalid terms refused: {c['case']}")
    work, early = {}, 0
    for r in f["receipts"]:
        t = in_force(versions, r["unix_ms"])
        if t is None:
            early += 1
            continue
        k = (r["unix_ms"] // 86_400_000, r["miner"], t["seq"])
        w, n = work.get(k, (0, 0))
        work[k] = (min(w + share_weight(r["local_target"]), U128), n + 1)
    check(early == f["early_receipts"], "fpps receipts before the first terms")
    want = {}
    for (day, miner, seq), (w, n) in work.items():
        if memo.get(day) is not None:
            want[(day, miner, seq)] = (w, n)
    got = {(o["day"], o["miner"], o["terms_seq"]): o for o in f["obligations"]}
    check(set(got) == set(want), "fpps obligation rows")
    for k, o in got.items():
        w, n = want.get(k, (None, None))
        t = versions[k[2] - 1][1]
        rate = memo[k[0]]
        v = fpps_value(int(o["work"]), rate["bits"], rate["reward_sats"], t["pools"][0]["pool_fee_bps"])
        gross, fee, net = miner_due(v, 1, 1, o["donation_bps"], 0, t["hub_fee_bps"])
        ob = {"value": v, "gross": gross, "donation": v - gross, "fee": fee, "net": net}
        check(str(w) == o["work"] and n == o["receipts"] and ob == o["obligation"], f"fpps obligation {k}")
    for i, c in enumerate(f["values"]):
        check(fpps_value(int(c["work"]), c["bits"], c["reward_sats"], c["pool_fee_bps"]) == c["value"],
              f"fpps value {i}")
    return len(f["rates"]), len(f["obligations"])

# ---------------------------------------------------------------- split=auto (TDR 06 section 5.4)

PERIOD_S = 2_592_000
AUTO_PAST_SLACK_S = 7_200
FINAL_DEPTH = 10


def median(times):
    w = sorted(times)
    return w[len(w) // 2]


def share_mtps(chain):
    """The share chain's median time past at each height (share times)."""
    times = [x["time"] for x in chain]
    return [median(times[max(0, h - 10):h + 1]) for h in range(len(times))]


def auto_day_shares(chain, mtps, day):
    """A day's shares by the range rule, linearly: (lo, hi, shares), None if not final."""
    start, end = day * DAY_S, (day + 1) * DAY_S
    hi = next((h for h, m in enumerate(mtps) if m >= end), None)
    if hi is None or len(chain) - 1 < hi + FINAL_DEPTH:
        return None
    lo = min(next((h for h, m in enumerate(mtps) if m >= max(start - AUTO_PAST_SLACK_S, 0)), hi), hi)
    return lo, hi, [chain[h] for h in range(lo, hi + 1) if start <= chain[h]["time"] < end]


def auto_kept(shares):
    """The shares whose Bitcoin target is within 4x of the day's median (upper middle); and how many left out."""
    if not shares:
        return [], 0
    m = sorted(from_compact(x["btc_bits"]) for x in shares)[len(shares) // 2]
    kept = [x for x in shares if from_compact(x["btc_bits"]) <= 4 * m and 4 * from_compact(x["btc_bits"]) >= m]
    return kept, len(shares) - len(kept)


def ratio_q64(btc_bits, bits):
    return (from_compact(btc_bits) << 64) // max(from_compact(bits), 1)


def raw_bps(p, m):
    return min(PERIOD_S * m * BPS // ((p["share_interval_s"] * p["target_blocks_per_month"]) << 64), U64)


def expected_milli(p, m):
    return min(PERIOD_S * m * 1000 // (p["share_interval_s"] << 64), U64)


def f_bps(p, m):
    floor = min(p["floor_bps"], BPS)
    return floor if m is None else min(max(raw_bps(p, m), floor), BPS)


def auto_value(chain, mtps, day, p):
    """Day `day`'s value from day - 1's shares; None while that day is not final."""
    found = auto_day_shares(chain, mtps, day - 1)
    if found is None:
        return None
    lo, hi, shares = found
    kept, left_out = auto_kept(shares)
    m = sum(ratio_q64(x["btc_bits"], x["bits"]) for x in kept) // len(kept) if kept else None
    f = f_bps(p, m)
    ref = lambda x: {"height": x["height"], "time": x["time"]}
    return {"day": day, "from_day": day - 1, "params": p, "lo": lo, "hi": hi, "shares": len(kept),
            "left_out": left_out,
            "first": ref(shares[0]) if shares else None, "last": ref(shares[-1]) if shares else None,
            "mean_q64": None if m is None else str(m),
            "expected_milli": None if m is None else expected_milli(p, m),
            "f_bps": f, "upstream_bps": BPS - f}


def auto_params_for_day(versions, day):
    """The split terms in force at the day's start, or version 1's on its first day."""
    t = in_force(versions, day * 86_400_000)
    if t is None and versions and versions[0][1]["effective_from"] // DAY_S == day:
        t = versions[0][1]
    sp = t.get("split") if t is not None else None
    if sp is None or split_problem(sp):
        return None
    return t["seq"], {k: sp[k] for k in ("share_interval_s", "target_blocks_per_month", "floor_bps")}


def check_split_auto(f, hub_sk):
    """fixtures/v1/split-auto.json."""
    chain = f["chain"]
    check([x["height"] for x in chain] == list(range(len(chain))), "auto chain heights")
    mtps = share_mtps(chain)
    check(all(a <= b for a, b in zip(mtps, mtps[1:])), "auto chain median time past never falls")
    kinds = set()
    for d in f["days"]:
        got = auto_value(chain, mtps, d["day"], d["params"])
        check(got == d["value"], f"auto value of day {d['day']} at {d['params']}")
        if got is not None:
            kinds.add("no shares" if got["mean_q64"] is None else
                      "floor" if got["f_bps"] == d["params"]["floor_bps"] else
                      "clamp" if got["f_bps"] == BPS else "mid")
        else:
            kinds.add("not final")
    check(kinds == {"no shares", "floor", "clamp", "mid", "not final"}, f"auto days cover every case: {kinds}")
    check(any(d["value"] and d["value"]["left_out"] for d in f["days"]), "auto a day leaves a share out")
    for i, r in enumerate(f["ratios"]):
        check(str(ratio_q64(r["btc_bits"], r["bits"])) == r["ratio_q64"], f"auto ratio {i}")
    p = f["filters"]["params"]
    outs = []
    for i, c in enumerate(f["filters"]["cases"]):
        kept, left_out = auto_kept(c["shares"])
        m = sum(ratio_q64(x["btc_bits"], x["bits"]) for x in kept) // len(kept) if kept else None
        check(left_out == c["left_out"] and (None if m is None else str(m)) == c["mean_q64"]
              and f_bps(p, m) == c["f_bps"], f"auto filter {i}")
        outs.append(left_out)
    check(0 in outs and 1 in outs and 2 in outs, "auto filters keep, leave one out, leave two out")
    for i, c in enumerate(f["fractions"]):
        p = c["params"]
        m = None if c["mean_q64"] is None else int(c["mean_q64"])
        check(f_bps(p, m) == c["f_bps"], f"auto fraction {i}")
        if m is not None:
            check(raw_bps(p, m) == c["raw_bps"] and expected_milli(p, m) == c["expected_milli"],
                  f"auto fraction {i} raw and expected")
    hub_hex = f["terms"]["hub"]
    check(pubkey(hub_sk).hex() == hub_hex, "auto terms hub key")
    events = f["terms"]["events"]
    for ev in events + [f["terms"]["bad"]["event"], f["terms"]["legacy"]]:
        content = json.loads(ev["content"])
        check(json.dumps(content, separators=(",", ":"), ensure_ascii=False) == ev["content"],
              f"auto terms {ev['id'][:8]} canonical content")
        check(nostr_id(ev).hex() == ev["id"], f"auto terms {ev['id'][:8]} id")
        check(schnorr_sign(H(ev["id"]), hub_sk).hex() == ev["sig"], f"auto terms {ev['id'][:8]} signature")
    versions, problems = check_terms_chain(hub_hex, events)
    check(problems == [] and len(versions) == 2, "auto terms chain")
    _, bad = check_terms_chain(hub_hex, [f["terms"]["bad"]["event"]])
    check(bad == [(p["seq"], p["why"]) for p in f["terms"]["bad"]["problems"]] and bad, "auto bad split terms refused")
    for c in f["terms"]["params_for_day"]:
        got = auto_params_for_day(versions, c["day"])
        want = None if c["terms_seq"] is None else (c["terms_seq"], c["params"])
        check(got == want, f"auto params of day {c['day']}")
    legacy, _ = check_terms_chain(hub_hex, [f["terms"]["legacy"]])
    check(auto_params_for_day(legacy, f["terms"]["params_for_day"][2]["day"]) is None, "auto legacy terms give none")
    return len(f["days"]), len(f["fractions"]), len(f["filters"]["cases"])

# ---------------------------------------------------------------- checks

FAILS = []


KEY_ROTATION = 1382


def rotation_link(rotation, confirmation):
    """hubledger::keyrot::parse_rotation: (old, new, [fed, upstream]), or None."""
    for ev in (rotation, confirmation):
        if ev["kind"] != KEY_ROTATION or nostr_id(ev).hex() != ev["id"]:
            return None
        if not schnorr_verify(H(ev["id"]), H(ev["pubkey"]), H(ev["sig"])):
            return None
    new = tag_of(rotation, "new_pubkey")
    if new is None or new == rotation["pubkey"] or confirmation["pubkey"] != new:
        return None
    if tag_of(confirmation, "e") != rotation["id"]:
        return None
    fed, up = tag_of(rotation, "effective_seq"), tag_of(rotation, "effective_seq_upstream")
    if fed is None or up is None:
        return None
    return rotation["pubkey"], new, [int(fed), int(up)]


def key_chain(anchor, links):
    """hubledger::keyrot::HubKeys::from_pairs: [(key, [fed, upstream])], or None."""
    if not links:
        return [(anchor, [0, 0])]
    spans = []
    for link in links:
        got = rotation_link(link["rotation"], link["confirmation"])
        if got is None:
            return None
        old, new, eff = got
        if not spans:
            spans = [(old, [0, 0])]
        last, start = spans[-1]
        if old != last or eff[0] < start[0] or eff[1] < start[1]:
            return None
        spans.append((new, eff))
    keys = [s[0] for s in spans]
    if len(set(keys)) != len(keys) or anchor not in keys:
        return None
    return spans


def key_at(spans, path, seq):
    i = 0 if path == "federation" else 1
    for key, start in reversed(spans):
        if start[i] <= seq:
            return key
    return spans[0][0]


def check_network_params(f):
    """fixtures/v1/network-params.json: a federation's id, its seeds and dns_seeds left out."""
    params = {k: v for k, v in f["params"].items() if k not in ("seeds", "dns_seeds")}
    body = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    check(tagged_hash("hubledger/federation", body.encode()).hex() == f["federation_id"],
          "federation id")
    with_dns = dict(f["params"], dns_seeds=["seed.example:6884"])
    params_dns = {k: v for k, v in with_dns.items() if k not in ("seeds", "dns_seeds")}
    body_dns = json.dumps(params_dns, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    check(tagged_hash("hubledger/federation", body_dns.encode()).hex() == f["federation_id"],
          "federation id ignores dns_seeds")


def check_key_rotation(f):
    """fixtures/v1/key-rotation.json."""
    k = f["keys"]
    for anchor in (k["a"], k["b"], k["c"]):
        spans = key_chain(anchor, f["chain"])
        check(spans is not None and spans[-1][0] == f["current"], "rotation chain from any key")
        for at in f["key_at"]:
            check(key_at(spans, at["path"], at["seq"]) == at["key"],
                  f"rotation key at {at['path']} {at['seq']}")
    check(key_chain(k["stranger"], f["chain"]) is None, "rotation chain refuses a stranger")
    for r in f["refused"]:
        check(key_chain(k["a"], r["chain"]) is None, f"rotation refused: {r['why']}")


def check(cond, what):
    if not cond:
        FAILS.append(what)


def main(d):
    load = lambda n: json.load(open(f"{d}/{n}", encoding="utf-8"))
    keys = load("keys.json")
    hub_sk = H(keys["hub"]["secret"])
    check(pubkey(hub_sk).hex() == keys["hub"]["pubkey"], "hub pubkey")
    check(bech32_encode("npub", pubkey(hub_sk)) == keys["hub"]["npub"], "hub npub")
    for i, m in enumerate(keys["miners"]):
        check(H(m["secret"]) == sha256(f"fixture-miner-{i}".encode()), f"miner {i} seed rule")
        check(pubkey(H(m["secret"])).hex() == m["pubkey"], f"miner {i} pubkey")
    # ADR-006 section 6: an address miner's ledger id is the tagged hash of its script.
    for i, a in enumerate(keys["address_miners"]):
        check(script_address(H(a["script"]), "signet") == a["address"], f"address miner {i} address")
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

    versions = set()
    for i, s in enumerate(load("snapshots.json")["snapshots"]):
        version = s["header"].get("version", SNAPSHOT_V1)
        versions.add(version)
        check(header_version(H(s["header_hex"])) == version, f"snapshot {i} version from its length")
        hashes = []
        for j, l in enumerate(s["leaves"]):
            # The header's version fixes the leaves' layout: a rate in each
            # version-2 leaf, none in a version-1 leaf.
            check(("donation_bps" in l["fields"]) == (version == SNAPSHOT_V2), f"snapshot {i} leaf {j} layout")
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
        if version == SNAPSHOT_V2:
            check([l["fields"]["donation_bps"] for l in s["leaves"]] == s["miner_bps"], f"snapshot {i} committed rates")
        pairs = [(int(l["fields"]["stored_score"]), b) for l, b in zip(s["leaves"], s["miner_bps"])]
        cbps = weighted_bps(pairs)
        check(cbps == s["header"]["donation_bps_committed"], f"snapshot {i} committed donation")
        total = int(s["header"]["total_stored"])
        for j, (l, due) in enumerate(zip(s["leaves"], s["dues"])):
            g, f, n = miner_due(due["v_s"], int(l["fields"]["stored_score"]), total, due["miner_bps"], cbps, due["fee_bps"])
            check((g, f, n) == (due["gross"], due["fee"], due["net"]), f"snapshot {i} due {j}")
    check(versions == {SNAPSHOT_V1, SNAPSHOT_V2}, "snapshots of both versions")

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
    for c in sc["compact"]:
        check(from_compact(c["bits"]) == int(c["target"], 16), f"compact {c['bits']:#010x} target")
        check(share_weight(c["bits"]) == c["weight"], f"compact {c['bits']:#010x} weight")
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
    for i, case in enumerate(pl["checks"]):
        inp, out = case["input"], case["output"]
        check(check_list(payees(inp["list"]), inp["max_payees"]) == out.get("error"), f"list check {i}")

    n_rates, n_obligations = check_upstream(load("upstream-fpps.json"), hub_sk)
    n_auto_days, n_auto_fractions, n_auto_filters = check_split_auto(load("split-auto.json"), hub_sk)
    check_key_rotation(load("key-rotation.json"))
    check_network_params(load("network-params.json"))

    if FAILS:
        print(f"FAIL: {len(FAILS)} mismatches")
        for f in FAILS[:30]:
            print("  " + f)
        return 1
    n_receipts = len(load("receipts.json")["receipts"])
    print(f"OK: keys, {len(keys['address_miners'])} address miner ids, {n_receipts} receipts, {len(load('snapshots.json')['snapshots'])} snapshots (versions 1 and 2), "
          f"1 rescale, {len(sc['trace'])}-share trace, {len(sc['compact'])} compact targets, {len(po['cases'])} payout windows, "
          f"{len(pl['windows'])} payee-list windows, {len(pl['derive'])} hub lists, {len(pl['checks'])} list checks, "
          f"{len(lab['cases'])} P2Poolv2 lab coinbases, an upstream terms chain, "
          f"{n_rates} daily FPPS rates, {n_obligations} upstream obligations, {n_auto_days} split=auto days"
          f", {n_auto_fractions} auto fractions and {n_auto_filters} Bitcoin-target filters reproduced bit-for-bit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fixtures/v1"))
