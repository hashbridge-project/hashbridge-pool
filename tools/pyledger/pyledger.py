#!/usr/bin/env python3
"""Second, independent implementation of the hubledger formats (Phase plan 1.1, 1.2, 2.2).

Standard library only. Reproduces every hash, signature, Merkle proof, score,
payout split and coinbase payout (ADR-004) in fixtures/v1 bit-for-bit, the
upstream path's terms chain, daily FPPS rates and obligations (TDR 06 step 5,
method hb-fpps-1), and split=auto's daily federation fraction from the share
chain (TDR 06 step 6, method hb-auto-1), or exits non-zero.

    python3 tools/pyledger/pyledger.py fixtures/v1
"""
import base64
import hashlib
import hmac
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
        if f.get("clock") is not None:
            b += bytes([2]) + b"".join(le(int(f["clock"][k]), 16) for k in
                                       ("q_work", "alpha_fp", "work_carry", "cum_work_quanta"))
    return b


def header_version(b: bytes):
    """SnapshotHeader::from_bytes's version rule; None for bytes it refuses."""
    if len(b) == HEADER_V1_LEN + 66 and b[117:119] == bytes([2, 2]):
        q, alpha, carry = (int.from_bytes(b[i:i+16], "little") for i in (119, 135, 151))
        return SNAPSHOT_V2 if 0 < alpha < 1 << 64 and carry < q else None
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


def payout_lists(window, total, chain, limits, stats=None):
    """TDR 05 §3 + ADR-0007 (B1): pay, iteratively fold payee-only scripts below
    dust_sats and beyond max_outputs into the fallbacks they came through until
    none remain to fold (maintained incrementally in O(log N) per fold), then
    cap remaining fallback outputs to max_outputs. `stats` takes the scripts folded
    and dropped with their weights, and each paid script's weight by fallback."""
    import heapq

    weights, via, fallbacks = window_weights_by_list(window)
    if stats is None:
        stats = {}
    stats.update(folded_scripts=0, folded_weight=0, dropped_scripts=0, dropped_weight=0)
    dropped = set()

    def folds(w):
        stats["folded_scripts"] += 1
        stats["folded_weight"] = min(stats["folded_weight"] + w, U128)

    r = pay(weights, total, None, None, chain)
    if isinstance(r, str):
        return r
    outs, _, _, cuts = r
    remaining_sats = sum(v for v, _ in outs[cuts:])
    total_w = 0
    for wt in weights.values():
        if wt > 0:
            total_w = min(total_w + wt, U128)
    if total_w > 0 and total_w < U128:
        def floor_of(wt):
            return (remaining_sats * wt) // total_w

        addr_str = {}
        active = {}
        heap = []
        sum_floors = 0
        for sc, wt in weights.items():
            if wt <= 0:
                continue
            a = script_address(sc, chain)
            addr_str[sc] = a
            active[sc] = wt
            f = floor_of(wt)
            sum_floors += f
            if sc not in fallbacks:
                heapq.heappush(heap, (f, sc))
        max_addr_dirty = True
        last_sc = None
        folded_any = False
        while heap:
            if max_addr_dirty:
                last_sc = max(active.keys(), key=lambda s: addr_str[s])
                max_addr_dirty = False
            rem = max(remaining_sats - sum_floors, 0)
            last_is_payee = last_sc in active and last_sc not in fallbacks
            last_entry = (floor_of(active[last_sc]) + rem, last_sc) if last_is_payee else None
            remaining = len(active)
            folded = []
            popped_last = False
            while heap or (last_entry is not None and not popped_last):
                # Skip stale heap entries (e.g. last_sc if already handled or already folded).
                while heap and (heap[0][1] not in active or (last_is_payee and heap[0][1] == last_sc)):
                    heapq.heappop(heap)
                p_top = heap[0] if heap else None
                l_top = last_entry if (last_entry is not None and not popped_last) else None
                if p_top is None and l_top is None:
                    break
                take_last = l_top is not None and (p_top is None or l_top < p_top)
                if take_last:
                    if l_top[0] < limits["dust_sats"] or remaining > limits["max_outputs"]:
                        folded.append(l_top[1])
                        popped_last = True
                        remaining -= 1
                    else:
                        break
                else:
                    if p_top[0] < limits["dust_sats"] or remaining > limits["max_outputs"]:
                        heapq.heappop(heap)
                        folded.append(p_top[1])
                        remaining -= 1
                    else:
                        break
            if not folded:
                break
            folded_any = True
            if last_is_payee and not popped_last:
                # Re-ensure last_sc stays in heap for future passes where another addr may be last.
                heapq.heappush(heap, (floor_of(active[last_sc]), last_sc))
            for sc in folded:
                w_p = active.pop(sc, 0)
                folds(w_p)
                weights.pop(sc, None)
                sum_floors -= floor_of(w_p)
                if sc == last_sc:
                    max_addr_dirty = True
                for fb, x in via.pop(sc, {}).items():
                    if x <= 0:
                        continue
                    prev = active.get(fb, 0)
                    if prev > 0:
                        sum_floors -= floor_of(prev)
                        nxt = min(prev + x, U128)
                        active[fb] = nxt
                        weights[fb] = nxt
                        sum_floors += floor_of(nxt)
                    else:
                        active[fb] = x
                        weights[fb] = x
                        sum_floors += floor_of(x)
                        if fb not in addr_str:
                            try:
                                addr_str[fb] = script_address(fb, chain)
                            except ValueError:
                                return f"payout script {fb.hex()} has no address form"
                        if addr_str[fb] > addr_str[last_sc]:
                            last_sc = fb
        if folded_any:
            r = pay(weights, total, None, None, chain)
            if isinstance(r, str):
                return r
    else:
        while True:
            outs, _, _, cuts = r
            amounts = {sc: v for v, sc in outs[cuts:]}
            remaining = len(amounts)
            fold = []
            for v, sc in sorted((v, sc) for sc, v in amounts.items() if sc not in fallbacks):
                if v < limits["dust_sats"] or remaining > limits["max_outputs"]:
                    fold.append(sc)
                    remaining -= 1
            if not fold:
                break
            for sc in fold:
                folds(weights.pop(sc, 0))
                for f, x in via.pop(sc, {}).items():
                    weights[f] = min(weights.get(f, 0) + x, U128)
            r = pay(weights, total, None, None, chain)
            if isinstance(r, str):
                return r
    outs, _, _, cuts = r
    post = outs[cuts:]
    if len(post) > limits["max_outputs"]:
        excess = len(post) - limits["max_outputs"]
        for _, sc in sorted((v, sc) for v, sc in post)[:excess]:
            dropped.add(sc)
            stats["dropped_scripts"] += 1
            stats["dropped_weight"] = min(stats["dropped_weight"] + weights.pop(sc, 0), U128)
        r = pay(weights, total, None, None, chain)
    stats.update(weights=weights, via=via, dropped=dropped)
    return r if isinstance(r, str) else r[:3]


def through_hub(window, total, chain, limits, hub):
    """What the coinbase paying a window gives the hub whose shares name `hub` as their
    fallback: its own output, and with its part of the outputs of the scripts it listed
    what it owes its miners by. A hub whose own output the cap dropped has neither (B1)."""
    stats = {}
    r = payout_lists(window, total, chain, limits, stats)
    if isinstance(r, str):
        return r
    weights, via, dropped = stats.pop("weights"), stats.pop("via"), stats.pop("dropped")
    paid = {sc: v for v, sc in r[0]}
    hub_sats = through = paid.get(hub, 0)
    # No output is not the same as a dropped one: a hub whose lists give its shares' whole
    # weight away has none either, and the coinbase paid those payees through it.
    if hub in dropped:
        through = 0
    else:
        for sc, v in paid.items():
            # A script folded into a fallback came through that fallback.
            if sc != hub and hub in via.get(sc, {}):
                through += v * via[sc][hub] // weights[sc]
    return dict(hub_sats=hub_sats, through_hub=through, folded_scripts=stats["folded_scripts"],
                folded_weight=str(stats["folded_weight"]), dropped_scripts=stats["dropped_scripts"],
                dropped_weight=str(stats["dropped_weight"]))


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
    W = sum(p[2] for p in payees)
    paid = 0
    for k, (_, script, wt) in enumerate(payees):
        v = remaining - paid if k == len(payees) - 1 else remaining * wt // W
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


def _parse_int(s):
    # serde_json reads -0 as the float -0.0, which no unsigned field takes.
    return -0.0 if s == "-0" else int(s)


def _strict_json(raw):
    """json.loads as serde_json reads text: a str only, no duplicate keys, no NaN
    or Infinity, -0 a float; None for anything it refuses (or too deep to read)."""
    if not isinstance(raw, str):
        return None
    try:
        return json.loads(raw, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant,
                          parse_int=_parse_int)
    except (ValueError, RecursionError):
        return None


def parse_terms_json(raw):
    """Strict mirror of serde_json::from_str::<Terms> (#[serde(deny_unknown_fields)])."""
    t = _strict_json(raw)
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
        if t["hub_fee_bps"] > BPS:
            problems.append((t["seq"], f"has hub_fee_bps {t['hub_fee_bps']} above {BPS}"))
        if t["donation_bps"] > BPS:
            problems.append((t["seq"], f"has donation_bps {t['donation_bps']} above {BPS}"))
        why = split_problem(t["split"]) if t.get("split") is not None else None
        if why:
            problems.append((t["seq"], "has split terms that cannot be used: " + why))
        why = arrangements_problem(t["arrangements"])
        if why:
            problems.append((t["seq"], why))
        versions.append((ev, t))
    return versions, problems


def arrangements_problem(a):
    """hubledger::fpps::arrangements_problem: [1] or [1, 2]."""
    if not isinstance(a, list) or not a:
        return "lists no arrangements"
    for x in a:
        if type(x) is not int or x not in (1, 2):
            return f"lists unknown arrangement {x!r}"
    if any(x >= y for x, y in zip(a, a[1:])):
        return "lists arrangements out of order or twice"
    if a[0] != 1:
        return "does not list arrangement 1"
    return None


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
    arr = f["terms"]["arrangements"]
    for ev in arr["events"] + [c["event"] for c in arr["invalid"]]:
        content = json.loads(ev["content"])
        check(json.dumps(content, separators=(",", ":"), ensure_ascii=False) == ev["content"],
              f"arrangements terms {ev['id'][:8]} canonical content")
        check(schnorr_sign(H(ev["id"]), hub_sk).hex() == ev["sig"], f"arrangements terms {ev['id'][:8]} signature")
    arr_versions, arr_problems = check_terms_chain(hub_hex, arr["events"])
    check(arr_problems == [] and [v[1]["arrangements"] for v in arr_versions] == [[1], [1, 2]],
          "fpps terms chain turning arrangement 2 on")
    for c in arr["invalid"]:
        _, probs = check_terms_chain(hub_hex, [c["event"]])
        check(probs == [(p["seq"], p["why"]) for p in c["problems"]] and len(probs) == 1,
              f"fpps terms arrangements {c['arrangements']} refused")
    for c in arr["unparsable"]:
        check(schnorr_sign(H(c["event"]["id"]), hub_sk).hex() == c["event"]["sig"],
              f"arrangements terms {c['arrangements']} signature")
        vs, probs = check_terms_chain(hub_hex, [c["event"]])
        check(vs == [] and probs == [(1, c["problem"])], f"fpps terms arrangements {c['arrangements']} unparsable")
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


def auto_value(chain, mtps, day, p, lag=1):
    """Day `day`'s value from day - 1's shares; None while that day is not final."""
    if lag == 1 and day == 0:
        raise ValueError("day 0 has no day before it")
    source = max(0, day - lag)
    found = (0, 0, []) if day < lag else auto_day_shares(chain, mtps, source)
    if lag == 2 and day >= lag and found and mtps[found[1] + 10] >= day * DAY_S:
        return None
    if found is None:
        return None
    lo, hi, shares = found
    kept, left_out = auto_kept(shares)
    m = sum(ratio_q64(x["btc_bits"], x["bits"]) for x in kept) // len(kept) if kept else None
    f = f_bps(p, m)
    ref = lambda x: {"height": x["height"], "time": x["time"]}
    return {"day": day, "from_day": source, "params": p, "lo": lo, "hi": hi, "shares": len(kept),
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


def check_work_v2(v):
    one = d = 1 << 64
    d = int(v.get("initial_d", one))
    scores = {}
    total = carry = quanta = gen = 0
    c = v["trace"][0]["header"]["clock"]
    q, alpha = int(c["q_work"]), int(c["alpha_fp"])

    def advance(start, n):
        a = alpha
        while n:
            if n & 1:
                start = start * a >> 64
            a = a * a >> 64
            n >>= 1
        return max(1, start)

    for row in v["trace"]:
        h = row["header"]
        n, carry = divmod(carry + row["weight"], q)
        quanta += n
        event = None
        if advance(d, n) < 1 << v["threshold"]:
            crossing, hi = 1, n
            while crossing < hi:
                mid = (crossing + hi) // 2
                if advance(d, mid) < 1 << v["threshold"]:
                    hi = mid
                else:
                    crossing = mid + 1
            factor = advance(d, crossing)
            scores = {k: s * factor >> 64 for k, s in scores.items()}
            event = {"scale_gen_old": gen, "scale_gen_new": gen+1, "factor_fp": str(factor)}
            gen += 1
            d, n = one, n - crossing
        d = advance(d, n)
        miner = row.get("miner", 0)
        scores[miner] = scores.get(miner, 0) + (row["weight"] << 64) // d
        total = sum(scores.values())
        check(row["rescale"] == event and (gen, d, total) ==
              (h["scale_gen"], int(h["d_at_snapshot"]), int(h["total_stored"])), "work scores")
        check(h["clock"] == dict(c, work_carry=str(carry), cum_work_quanta=str(quanta)), "clock")
        b = header_bytes(h)
        check(header_version(b) == 2 and b.hex() == row["hex"] and
              tagged_hash("hubledger/root", b).hex() == row["root"], "work commitment")


def check_split_auto(f, hub_sk):
    """fixtures/v1/split-auto.json."""
    chain = f["chain"]
    check([x["height"] for x in chain] == list(range(len(chain))), "auto chain heights")
    mtps = share_mtps(chain)
    check(all(a <= b for a, b in zip(mtps, mtps[1:])), "auto chain median time past never falls")
    kinds = set()
    check(f["v2"]["method"] == "hb-auto-2", "auto v2 method")
    for d in f["v2"]["days"]:
        check(auto_value(chain, mtps, d["day"], d["params"], 2) == d["value"], "auto v2 day")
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
    ids = set()
    for case in [f] + f["rulesets"]:
        params = {k: v for k, v in case["params"].items() if k not in ("seeds", "dns_seeds")}
        body = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        check(tagged_hash("hubledger/federation", body.encode()).hex() == case["federation_id"],
              "federation id")
        ids.add(case["federation_id"])
    check(len(ids) == 1 + len(f["rulesets"]), "each ruleset has a federation id of its own")
    check("ruleset_version" not in f["params"] and all(
        c["params"]["ruleset_version"] == 2 and c["params"]["max_payees"] == 16 for c in f["rulesets"]),
        "rulesets")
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



# ---------------------------------------------------------------- eHash (Cashu NUT-00, 01, 02, 12; B#8)


EHASH_DOMAIN = b"Secp256k1_HashToCurve_Cashu_"
EHASH_MAX_TOKEN_LEN = 131_072
EHASH_MAX_PROOFS = 256
EHASH_MAX_SECRET_LEN = 512
EHASH_MAX_MINT_URL_LEN = 1024
EHASH_MAX_UNIT_LEN = 32
EHASH_MAX_MEMO_LEN = 4096
EHASH_MAX_WITNESS_LEN = 4096
EHASH_KEYS = 32


def ec_decode(b: bytes):
    """A SEC1 compressed point (02/03 || x), or None."""
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    x = _i(b[1:])
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    if (y & 1) != (b[0] & 1):
        y = P - y
    return (x, y)


def ec_compressed(pt) -> bytes:
    return bytes([2 | (pt[1] & 1)]) + _b(pt[0])


def ec_uncompressed(pt) -> bytes:
    return b"\x04" + _b(pt[0]) + _b(pt[1])


def ec_neg(pt):
    return None if pt is None else (pt[0], (P - pt[1]) % P)


def hash_to_curve(secret: bytes):
    msg = sha256(EHASH_DOMAIN + secret)
    for counter in range(1 << 16):
        pt = ec_decode(b"\x02" + sha256(msg + counter.to_bytes(4, "little")))
        if pt is not None:
            return pt
    return None


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hash_e(*pts) -> bytes:
    return sha256("".join(ec_uncompressed(p).hex() for p in pts).encode())


def dleq_sign(a: int, b_):
    """NUT-12 with the deterministic nonce: (C_, e, s)."""
    A = _mul(G, a)
    c_ = _mul(b_, a)
    data = b"Cashu_DLEQ_R_v1" + ec_uncompressed(A) + ec_uncompressed(b_) + ec_uncompressed(c_)
    for ctr in range(256):
        r = _i(hmac_sha256(_b(a), data + bytes([ctr])))
        if not 0 < r < N:
            continue
        e = hash_e(_mul(G, r), _mul(b_, r), A, c_)
        s = (r + _i(e) * a) % N
        # An e of 0 or past n, or an s of 0: the next counter, as Rust does.
        if 0 < _i(e) < N and s != 0:
            return c_, e, _b(s)
    return None


def dleq_verify(A, b_, c_, e: bytes, s: bytes) -> bool:
    if A is None or b_ is None or c_ is None or len(e) != 32 or len(s) != 32:
        return False
    ei, si = _i(e), _i(s)
    if not (0 < ei < N and 0 < si < N):
        return False
    r1 = _add(_mul(G, si), ec_neg(_mul(A, ei)))
    r2 = _add(_mul(b_, si), ec_neg(_mul(c_, ei)))
    if r1 is None or r2 is None:
        return False
    return hash_e(r1, r2, A, c_) == e


def dleq_verify_proof(A, secret: bytes, c, e, s, r) -> bool:
    if A is None or c is None or len(r) != 32:
        return False
    ri = _i(r)
    y = hash_to_curve(secret)
    if y is None or not 0 < ri < N:
        return False
    b_ = _add(y, _mul(G, ri))
    c_ = _add(c, _mul(A, ri))
    return b_ is not None and c_ is not None and dleq_verify(A, b_, c_, e, s)


def keyset_id_v1(keys) -> str:
    return "00" + sha256(b"".join(ec_compressed(p) for _, p in sorted(keys))).hex()[:14]


def keyset_id_v2(keys, unit, fee=None, expiry=None) -> str:
    pre = ",".join(f"{a}:{ec_compressed(p).hex()}" for a, p in sorted(keys)) + f"|unit:{unit}"
    if fee:
        pre += f"|input_fee_ppk:{fee}"
    if expiry:
        pre += f"|final_expiry:{expiry}"
    return "01" + sha256(pre.encode()).hex()


def ehash_key(seed: bytes, chain: str, day: int, i: int) -> int:
    for ctr in range(256):
        k = _i(tagged_hash("hashbridge/ehash-key", seed + chain.encode() + b"\x00" + le(day, 4) + bytes([i, ctr])))
        if 0 < k < N:
            return k
    raise ValueError("no key")


def derive_keyset(seed: bytes, chain: str, day: int):
    keys = [(1 << i, ehash_key(seed, chain, day, i)) for i in range(EHASH_KEYS)]
    return keys, keyset_id_v2([(a, _mul(G, k)) for a, k in keys], "sat")


def issuance_id(npub: bytes, keyset_id: str, outputs) -> bytes:
    outs = sorted((b, a) for a, b in outputs)
    body = npub + compact_size(len(keyset_id.encode())) + keyset_id.encode() + compact_size(len(outs))
    body += b"".join(le(a, 8) + b for b, a in outs)
    return tagged_hash("hashbridge/ehash-issuance", body)


def redeem_id(ys, script: bytes) -> bytes:
    ys = sorted(ys)
    body = compact_size(len(ys)) + b"".join(ys) + compact_size(len(script)) + script
    return tagged_hash("hashbridge/ehash-redeem-id", body)


def redemption_account(rid: bytes) -> bytes:
    return tagged_hash("hashbridge/ehash-redeem", rid)


def swap_origin(ys, outputs) -> bytes:
    ys = sorted(ys)
    outs = sorted((b, a) for a, b in outputs)
    body = compact_size(len(ys)) + b"".join(ys) + compact_size(len(outs))
    body += b"".join(le(a, 8) + b for b, a in outs)
    return tagged_hash("hashbridge/ehash-swap", body)


def ehash_account() -> bytes:
    return tagged_hash("hashbridge/ehash-account", b"v1")


def keys_hash(keys) -> bytes:
    """hubledger::ehash::keys_hash: SHA-256 of "amount:pubkey_hex,..." by amount."""
    return sha256(",".join(f"{a}:{keys[a]}" for a in sorted(keys, key=int)).encode())


def is_structured_secret(s: str) -> bool:
    return s.lstrip(" \t\n\r\x0c").startswith("[")


def keyset_id_ok(s) -> bool:
    return (isinstance(s, str) and all(c in "0123456789abcdef" for c in s)
            and ((len(s) == 16 and s[:2] in ("00", "01")) or (len(s) == 66 and s[:2] == "01")))


def secret_ok(s) -> bool:
    return isinstance(s, str) and 1 <= len(s.encode()) <= EHASH_MAX_SECRET_LEN and not is_structured_secret(s)


class TokenError(Exception):
    pass


EHASH_MAX_CBOR_DEPTH = 64
EHASH_MAX_JSON_DEPTH = 64


class _IndefBytes(bytes):
    """Bytes read in chunks: ciborium leaves a bignum tag on them as a tag."""


def _cbor_decode(b: bytes):
    """CBOR as ciborium reads a token into a Value: definite and indefinite
    lengths, integers, byte and text strings, arrays, maps (as lists of pairs),
    tags (kept as ("tag", n, v), except a bignum of at most 16 definite bytes
    that fits a u64, which is an integer), floats, and false, true, null and
    undefined. Arrays, maps and tags nest at most 64 deep."""
    pos = 0
    brk = object()

    def take(n):
        nonlocal pos
        if n > len(b) - pos:
            raise TokenError("CBOR truncated")
        pos += n
        return b[pos - n:pos]

    def arg(ai):
        if ai < 24:
            return ai
        if ai <= 27:
            return int.from_bytes(take(1 << (ai - 24)), "big")
        raise TokenError("CBOR length")

    def string(major, ai):
        if ai != 31:
            return take(arg(ai)), False
        parts = []
        while True:
            c = take(1)[0]
            if c == 0xFF:
                return b"".join(parts), True
            if c >> 5 != major or c & 31 == 31:
                raise TokenError("CBOR chunk")
            parts.append(take(arg(c & 31)))

    def item(depth, allow_break=False):
        ib = take(1)[0]
        major, ai = ib >> 5, ib & 31
        if ib == 0xFF:
            if allow_break:
                return brk
            raise TokenError("CBOR break")
        if major == 0:
            return arg(ai)
        if major == 1:
            return -1 - arg(ai)
        if major == 2:
            raw, chunked = string(2, ai)
            return _IndefBytes(raw) if chunked else bytes(raw)
        if major == 3:
            try:
                return string(3, ai)[0].decode("utf-8")
            except UnicodeDecodeError:
                raise TokenError("CBOR text")
        if major == 7:
            if 20 <= ai <= 23:
                return ("simple", ai)
            if 25 <= ai <= 27:
                take(1 << (ai - 24))
                return ("float",)
            raise TokenError("CBOR simple value")
        if depth + 1 > EHASH_MAX_CBOR_DEPTH:
            raise TokenError("CBOR nested too deep")
        if major == 6:
            tag = arg(ai)
            v = item(depth + 1)
            if tag in (2, 3) and type(v) is bytes and len(v) <= 16 and _i(v) < 1 << 64:
                return _i(v) if tag == 2 else -1 - _i(v)
            return ("tag", tag, v)
        out = []
        if ai == 31:
            while True:
                k = item(depth + 1, True)
                if k is brk:
                    break
                out.append((k, item(depth + 1)) if major == 5 else k)
        else:
            n = arg(ai)
            if n * (2 if major == 5 else 1) > len(b) - pos:
                raise TokenError("CBOR truncated")
            for _ in range(n):
                out.append((item(depth + 1), item(depth + 1)) if major == 5 else item(depth + 1))
        return ("map", out) if major == 5 else out

    v = item(0)
    if pos != len(b):
        raise TokenError("bytes after the token")
    return v


def _fields(v, known):
    """A CBOR map's text keys in known, each at most once; other keys ignored."""
    if not (isinstance(v, tuple) and v[0] == "map"):
        raise TokenError("expected a map")
    out = {}
    for k, val in v[1]:
        if isinstance(k, str) and k in known:
            if k in out:
                raise TokenError(f"duplicate key {k}")
            out[k] = val
    return out


def _cbor_encode(x) -> bytes:
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    if isinstance(x, int):
        return head(0, x)
    if isinstance(x, bytes):
        return head(2, len(x)) + x
    if isinstance(x, str):
        b = x.encode()
        return head(3, len(b)) + b
    if isinstance(x, list):
        return head(4, len(x)) + b"".join(_cbor_encode(v) for v in x)
    if isinstance(x, dict):  # insertion order is the order written
        return head(5, len(x)) + b"".join(_cbor_encode(k) + _cbor_encode(v) for k, v in x.items())
    raise TypeError(x)


def _b64url_decode(s: str) -> bytes:
    s = s[:-2] if s.endswith("==") else s[:-1] if s.endswith("=") else s
    if len(s) % 4 == 1 or "=" in s:
        raise TokenError("base64")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise TokenError("base64")


def _check_token(t):
    if not 1 <= len(t["proofs"]) <= EHASH_MAX_PROOFS:
        raise TokenError("proof count")
    if not 1 <= len(t["mint"].encode()) <= EHASH_MAX_MINT_URL_LEN:
        raise TokenError("mint")
    if not 1 <= len(t["unit"].encode()) <= EHASH_MAX_UNIT_LEN:
        raise TokenError("unit")
    if t["memo"] is not None and len(t["memo"].encode()) > EHASH_MAX_MEMO_LEN:
        raise TokenError("memo")
    for p in t["proofs"]:
        a = p["amount"]
        if not (0 < a < 1 << 64 and a & (a - 1) == 0):
            raise TokenError("amount")
        if not secret_ok(p["secret"]):
            raise TokenError("secret")
        if p.get("witness") is not None and len(p["witness"].encode()) > EHASH_MAX_WITNESS_LEN:
            raise TokenError("witness")
    if sum(p["amount"] for p in t["proofs"]) >= 1 << 64:
        raise TokenError("proof amounts sum past 2^64 - 1")


# -- cashuA JSON, read as serde_json reads it into hubledger's structs: a known
#    field twice, or a lone surrogate in a known field's string or in any key of
#    a struct, is refused; unknown fields are skipped whatever they hold.

class _JObj(dict):
    def __init__(self, pairs):
        super().__init__(pairs)
        self.pairs = pairs


def _lone_surrogate(s: str) -> bool:
    # json.loads joins a valid pair into one code point; what is left is lone.
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _struct(o, known):
    if not isinstance(o, _JObj):
        raise TokenError("expected an object")
    out = {}
    for k, v in o.pairs:
        if _lone_surrogate(k):
            raise TokenError("lone surrogate")
        if k in known:
            if k in out:
                raise TokenError(f"duplicate field {k}")
            out[k] = v
    return out


def _text(v, optional=False):
    if v is None and optional:
        return None
    if not isinstance(v, str) or _lone_surrogate(v):
        raise TokenError("expected a string")
    return v


def _json_too_deep(s: str, limit: int) -> bool:
    """hubledger::ehash::json_too_deep."""
    depth, in_str, esc = 0, False, False
    for c in s:
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in "[{":
            depth += 1
            if depth > limit:
                return True
        elif c in "]}":
            depth = max(depth - 1, 0)
    return False


def _hex_exact(x, n):
    if not isinstance(x, str) or len(x) != 2 * n or any(c not in "0123456789abcdefABCDEF" for c in x):
        raise TokenError("hex")
    return x.lower()


def _proof_json(p):
    """A NUT-00 JSON proof, as serde reads hubledger::ehash::Proof."""
    f = _struct(p, ("amount", "id", "secret", "C", "dleq", "witness"))
    a, i = f.get("amount"), f.get("id")
    if not (isinstance(a, int) and not isinstance(a, bool) and 0 <= a < 1 << 64):
        raise TokenError("amount")
    if not keyset_id_ok(i):
        raise TokenError("id")
    c = _hex_exact(f.get("C"), 33)
    if ec_decode(bytes.fromhex(c)) is None:
        raise TokenError("C")
    out = {"amount": a, "id": i, "secret": _text(f.get("secret")), "C": c}
    if f.get("dleq") is not None:
        d = _struct(f["dleq"], ("e", "s", "r"))
        out["dleq"] = {k: _hex_exact(d.get(k), 32) for k in ("e", "s", "r")}
    w = _text(f.get("witness"), optional=True)
    if w is not None:
        out["witness"] = w
    return out


def _parse_v3(body: bytes):
    try:
        text = body.decode("utf-8")
        if _json_too_deep(text, EHASH_MAX_JSON_DEPTH):
            raise TokenError("V3 JSON nests too deep")
        doc = json.loads(text, object_pairs_hook=_JObj, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise TokenError("V3 JSON")
    top = _struct(doc, ("token", "unit", "memo"))
    entries = top.get("token")
    if not isinstance(entries, list):
        raise TokenError("V3 entries")
    entries = [_struct(e, ("mint", "proofs")) for e in entries]
    if not entries:
        raise TokenError("V3 entries")
    for e in entries:
        _text(e.get("mint"))
        if not isinstance(e.get("proofs"), list):
            raise TokenError("V3 proofs")
    if any(e["mint"] != entries[0]["mint"] for e in entries):
        raise TokenError("V3 from more than one mint")
    unit = _text(top.get("unit"), optional=True)
    memo = _text(top.get("memo"), optional=True)
    proofs = [_proof_json(p) for e in entries for p in e["proofs"]]
    return {"mint": entries[0]["mint"], "unit": "sat" if unit is None else unit, "memo": memo, "proofs": proofs}


def _parse_v4(body: bytes):
    top = _fields(_cbor_decode(body), ("t", "d", "m", "u"))
    if not isinstance(top.get("t"), list):
        raise TokenError("t")
    proofs = []
    for g in top["t"]:
        gf = _fields(g, ("i", "p"))
        i, ps = gf.get("i"), gf.get("p")
        if not isinstance(i, bytes) or len(i) not in (8, 33) or not keyset_id_ok(i.hex()):
            raise TokenError("i")
        if not isinstance(ps, list):
            raise TokenError("p")
        for p in ps:
            if len(proofs) == EHASH_MAX_PROOFS:
                raise TokenError("too many proofs")
            pf = _fields(p, ("a", "s", "c", "d", "w"))
            a, sec, c = pf.get("a"), pf.get("s"), pf.get("c")
            if not (isinstance(a, int) and 0 <= a < 1 << 64) or not isinstance(sec, str):
                raise TokenError("a or s")
            if not isinstance(c, bytes) or ec_decode(c) is None:
                raise TokenError("c")
            out = {"amount": a, "id": i.hex(), "secret": sec, "C": c.hex()}
            if "d" in pf:
                df = _fields(pf["d"], ("e", "s", "r"))
                if any(not isinstance(df.get(k), bytes) or len(df[k]) != 32 for k in "esr"):
                    raise TokenError("d")
                out["dleq"] = {k: df[k].hex() for k in "esr"}
            if "w" in pf:
                if not isinstance(pf["w"], str):
                    raise TokenError("w")
                out["witness"] = pf["w"]
            proofs.append(out)
    for k in ("m", "u"):
        if not isinstance(top.get(k), str):
            raise TokenError(k)
    if "d" in top and not isinstance(top["d"], str):
        raise TokenError("d")
    return {"mint": top["m"], "unit": top["u"], "memo": top.get("d"), "proofs": proofs}


def parse_token(s: str):
    """hubledger::ehash::parse_token: {mint, unit, memo, proofs} or TokenError."""
    try:
        if len(s.encode()) > EHASH_MAX_TOKEN_LEN:
            raise TokenError("too long")
        if s.startswith("cashuA"):
            t = _parse_v3(_b64url_decode(s[6:]))
        elif s.startswith("cashuB"):
            t = _parse_v4(_b64url_decode(s[6:]))
        else:
            raise TokenError("prefix")
        _check_token(t)
    except (RecursionError, UnicodeEncodeError):
        raise TokenError("unreadable")
    return t


def encode_token_v4(t) -> str:
    """hubledger::ehash::encode_token_v4: proofs grouped by id in first-seen
    order, keys t, d, m, u / i, p / a, s, c, d, w, padded base64_urlsafe."""
    _check_token(t)
    groups = {}
    for p in t["proofs"]:
        m = {"a": p["amount"], "s": p["secret"], "c": bytes.fromhex(p["C"])}
        if "dleq" in p:
            m["d"] = {k: bytes.fromhex(p["dleq"][k]) for k in "esr"}
        if "witness" in p:
            m["w"] = p["witness"]
        groups.setdefault(p["id"], []).append(m)
    top = {"t": [{"i": bytes.fromhex(i), "p": ps} for i, ps in groups.items()]}
    if t["memo"] is not None:
        top["d"] = t["memo"]
    top["m"] = t["mint"]
    top["u"] = t["unit"]
    out = "cashuB" + base64.urlsafe_b64encode(_cbor_encode(top)).decode()
    if len(out) > EHASH_MAX_TOKEN_LEN:
        raise TokenError("encoded token too long")
    return out


def binding_mode(tags):
    """hubledger::nostr::PayoutMode::from_tags: "A", "B", or None (refused)."""
    modes = [t for t in tags if t and t[0] == "mode"]
    if not modes:
        return "A"
    if len(modes) > 1 or len(modes[0]) < 2 or modes[0][1] not in ("A", "B"):
        return None
    return modes[0][1]


def check_ehash(f):
    """fixtures/v1/ehash.json (B#8)."""
    for i, v in enumerate(f["hmac_sha256"]):
        check(hmac_sha256(H(v["key"]), H(v["data"])).hex() == v["mac"], f"ehash hmac {i}")
    for i, v in enumerate(f["hash_to_curve"]):
        check(ec_compressed(hash_to_curve(H(v["secret_hex"]))).hex() == v["point"], f"ehash hash_to_curve {i}")
    for i, v in enumerate(f["blind"]):
        b = _add(hash_to_curve(H(v["secret_hex"])), _mul(G, _i(H(v["r"]))))
        check(ec_compressed(b).hex() == v["B_"], f"ehash blind {i}")
    for i, v in enumerate(f["sign"]):
        check(ec_compressed(_mul(ec_decode(H(v["B_"])), _i(H(v["k"])))).hex() == v["C_"], f"ehash sign {i}")
    pts = [ec_decode(H(p)) for p in f["hash_e"]["points"]]
    check(hash_e(*pts).hex() == f["hash_e"]["e"], "ehash hash_e")
    for i, v in enumerate(f["dleq"]):
        A, b_, c_ = (ec_decode(H(v[k])) for k in ("A", "B_", "C_"))
        check(dleq_verify(A, b_, c_, H(v["e"]), H(v["s"])) == v["valid"], f"ehash dleq {i}")
        if "a" in v:
            c2, e, s = dleq_sign(_i(H(v["a"])), b_)
            check((ec_compressed(c2).hex(), e.hex(), s.hex()) == (v["C_"], v["e"], v["s"]), f"ehash dleq {i} deterministic")
    for i, v in enumerate(f["dleq_proofs"]):
        ok = dleq_verify_proof(ec_decode(H(v["A"])), v["secret"].encode(), ec_decode(H(v["C"])),
                               H(v["e"]), H(v["s"]), H(v["r"]))
        check(ok == v["valid"], f"ehash dleq proof {i}")
    for i, v in enumerate(f["unblind_infinity"]):
        A = ec_decode(H(v["A"]))
        check(_add(ec_decode(H(v["C_"])), ec_neg(_mul(A, _i(H(v["r"]))))) is None, f"ehash unblind to infinity {i}")
    for i, v in enumerate(f["keyset_ids"]):
        keys = [(int(a), ec_decode(H(p))) for a, p in v["keys"].items()]
        got = keyset_id_v1(keys) if v["version"] == 1 else keyset_id_v2(keys, v["unit"], v["input_fee_ppk"], v["final_expiry"])
        check(got == v["id"], f"ehash keyset id {i}")
    secrets = {}
    for i, v in enumerate(f["keysets"]):
        keys, kid = derive_keyset(H(v["seed"]), v["chain"], v["day"])
        check(kid == v["id"], f"ehash keyset {i} id")
        check({str(a): ec_compressed(_mul(G, k)).hex() for a, k in keys} == v["keys"], f"ehash keyset {i} keys")
        check(keys_hash(v["keys"]).hex() == v["keys_hash"], f"ehash keyset {i} keys_hash")
        secrets[kid] = dict(keys)
    for i, v in enumerate(f["flows"]):
        k = secrets[v["keyset"]][v["amount"]]
        A = _mul(G, k)
        r = _i(H(v["r"]))
        y = hash_to_curve(v["secret"].encode())
        b_ = _add(y, _mul(G, r))
        c_, e, s = dleq_sign(k, b_)
        c = _add(c_, ec_neg(_mul(A, r)))
        got = {"A": A, "Y": y, "B_": b_, "C_": c_, "C": c}
        check(all(ec_compressed(got[n]).hex() == v[n] for n in got), f"ehash flow {i} points")
        check((e.hex(), s.hex()) == (v["e"], v["s"]), f"ehash flow {i} dleq")
        check(_mul(y, k) == c, f"ehash flow {i} verify")
    for i, v in enumerate(f["tokens"]["valid"]):
        try:
            t = parse_token(v["token"])
        except TokenError as e:
            check(False, f"ehash token {i}: {e}")
            continue
        check((t["mint"], t["unit"], t["memo"]) == (v["mint"], v["unit"], v["memo"]), f"ehash token {i} fields")
        check(t["proofs"] == v["proofs"], f"ehash token {i} proofs")
        check(encode_token_v4(t) == v["v4"], f"ehash token {i} V4 bytes")
    for v in f["tokens"]["invalid"]:
        try:
            parse_token(v["token"])
            check(False, f"ehash token refused: {v['why']}")
        except TokenError:
            pass
    for i, v in enumerate(f["issuance_ids"]):
        outs = [(o["amount"], H(o["B_"])) for o in v["outputs"]]
        check(issuance_id(H(v["npub"]), v["keyset_id"], outs).hex() == v["id"], f"ehash issuance id {i}")
    for i, v in enumerate(f["redeem_ids"]):
        rid = redeem_id([H(y) for y in v["ys"]], H(v["script"]))
        check(rid.hex() == v["id"], f"ehash redeem id {i}")
        check(redemption_account(rid).hex() == v["account"], f"ehash redemption account {i}")
    for i, v in enumerate(f["swap_origins"]):
        outs = [(o["amount"], H(o["B_"])) for o in v["outputs"]]
        check(swap_origin([H(y) for y in v["ys"]], outs).hex() == v["origin"], f"ehash swap origin {i}")
    check(ehash_account().hex() == f["ehash_account"], "ehash account")
    for v in f["structured_secrets"]:
        check(is_structured_secret(v["secret"]) == v["structured"], f"ehash structured {v['secret']!r}")
    for v in f["binding_modes"]:
        check(binding_mode(v["tags"]) == (None if v.get("error") else v["mode"]), f"ehash binding mode {v['tags']}")
    return len(f["flows"]), len(f["tokens"]["valid"]), len(f["tokens"]["invalid"])


# ---------------------------------------------------------------- arrangement 2 accounts (B#6)

POOL_USER_MAX = 64
ACCOUNT_RECEIPT_V1 = 1
ACCOUNT_RECEIPT_BODY_LEN = 1 + 32 + 32 + 32 + 4 + 32 + 4 + 1 + 8
ACCOUNT_RECEIPT_LEN = ACCOUNT_RECEIPT_BODY_LEN + 64
_POOL_USER_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_ALNUM = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")


def segwit_decode(s):
    """bech32 0.11's segwit::decode: (hrp, version, program) or None. At most 90
    characters, one case, v0 with the bech32 checksum and v1 to v16 with bech32m,
    zero padding of at most 4 bits, programs of 2 to 40 bytes and 20 or 32 for v0."""
    if not isinstance(s, str) or len(s) > 90 or not s.isascii() or (s != s.lower() and s != s.upper()):
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos > 83 or not all(33 <= ord(c) <= 126 for c in s[:pos]):
        return None
    hrp = s[:pos]
    data = [_CHARSET.find(c) for c in s[pos + 1:]]
    if not data or -1 in data or data[0] > 16 or len(data) < 7:
        return None
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _polymod(exp + data) != (1 if data[0] == 0 else _BECH32M):
        return None
    acc, bits, prog = 0, 0, []
    for v in data[1:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            prog.append((acc >> bits) & 0xFF)
    if bits > 4 or (acc & ((1 << bits) - 1)):
        return None
    if not 2 <= len(prog) <= 40 or (data[0] == 0 and len(prog) not in (20, 32)):
        return None
    return hrp, data[0], bytes(prog)


def from_base58check(s):
    """btc.rs from_base58check: the payload, or None (more than 50 characters,
    a character outside the alphabet, or a bad checksum)."""
    if not isinstance(s, str) or len(s) > 50:
        return None
    n = 0
    for c in s:
        i = _B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    data = b"\0" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(data) < 4:
        return None
    payload, chk = data[:-4], data[-4:]
    return payload if sha256d(payload)[:4] == chk else None


def is_bitcoin_address(s):
    """hubledger::account::is_bitcoin_address: segwit with HRP bc, tb or bcrt, or
    else base58check P2PKH or P2SH (a string that is segwit only under another HRP
    is still read as base58check, as base58-first parsers read it)."""
    seg = segwit_decode(s)
    if seg is not None and seg[0] in ("bc", "tb", "bcrt"):
        return True
    p = from_base58check(s)
    return p is not None and len(p) == 21 and p[0] in (0x00, 0x05, 0x6F, 0xC4)


def valid_pool_user(s):
    """hubledger::account::valid_pool_user: no address, nor an address then '.'
    and a worker (SRI's solo mode splits at the first '.')."""
    if not isinstance(s, str):
        return False
    b = s.encode("utf-8")
    return (1 <= len(b) <= POOL_USER_MAX and b[0] in _ALNUM
            and all(c in _POOL_USER_BYTES for c in b) and not is_bitcoin_address(s)
            and not is_bitcoin_address(s.split(".", 1)[0]))


def pool_account_id(pool_name, pool_user):
    return tagged_hash("hashbridge/pool-account", pool_name.encode() + b"\0" + pool_user.encode())


def _is_hex(v, n):
    return isinstance(v, str) and len(v) == 2 * n and all(c in "0123456789abcdefABCDEF" for c in v)


def account_receipt_body(f) -> bytes:
    """AccountReceipt::body_bytes from its fields; ValueError unless every field
    is what the receipt's JSON holds (exact-length hex, integers in range, a
    boolean sent, version 1), so no field can borrow a neighbour's bytes."""
    if not isinstance(f, dict):
        raise ValueError("account receipt fields: expected a dict")
    for k, n in ACCOUNT_RECEIPT_HEX.items():
        if not _is_hex(f.get(k), n):
            raise ValueError(f"account receipt fields: {k}")
    for k, hi in ACCOUNT_RECEIPT_INTS.items():
        if not _is_uint(f.get(k), hi):
            raise ValueError(f"account receipt fields: {k}")
    if f["version"] != ACCOUNT_RECEIPT_V1 or type(f.get("sent")) is not bool:
        raise ValueError("account receipt fields: version or sent")
    return (bytes([f["version"]]) + H(f["hub_npub"]) + H(f["miner_npub"]) + H(f["share_hash"])
            + le(f["local_target"], 4) + H(f["account_id"]) + le(f["pool_target"], 4)
            + bytes([1 if f["sent"] else 0]) + le(f["unix_ms"], 8))


def verify_account_receipt(f):
    """AccountReceipt::verify over its fields; False for malformed fields."""
    try:
        body = account_receipt_body(f)
    except ValueError:
        return False
    return schnorr_verify(tagged_hash("hubledger/account-receipt", body), H(f["hub_npub"]), H(f["sig"]))


def decode_account_receipt(b):
    """AccountReceipt::from_bytes: the fields as its JSON has them, or None."""
    if len(b) != ACCOUNT_RECEIPT_LEN or b[0] != ACCOUNT_RECEIPT_V1 or b[137] > 1:
        return None
    i = lambda a, n: int.from_bytes(b[a:a + n], "little")
    return {"version": b[0], "hub_npub": b[1:33].hex(), "miner_npub": b[33:65].hex(),
            "share_hash": b[65:97].hex(), "local_target": i(97, 4), "account_id": b[101:133].hex(),
            "pool_target": i(133, 4), "sent": b[137] == 1, "unix_ms": i(138, 8),
            "sig": b[ACCOUNT_RECEIPT_BODY_LEN:].hex()}


ACCOUNT_RECEIPT_HEX = {"hub_npub": 32, "miner_npub": 32, "share_hash": 32, "account_id": 32, "sig": 64}
ACCOUNT_RECEIPT_INTS = {"version": 0xFF, "local_target": 0xFFFF_FFFF, "pool_target": 0xFFFF_FFFF, "unix_ms": U64}


def account_receipt_from_json(raw):
    """serde_json::from_str::<AccountReceipt>: every field once, no other, the
    version 1; or None."""
    f = _strict_json(raw)
    if not isinstance(f, dict) or set(f) != set(ACCOUNT_RECEIPT_HEX) | set(ACCOUNT_RECEIPT_INTS) | {"sent"}:
        return None
    for k, n in ACCOUNT_RECEIPT_HEX.items():
        if not _is_hex(f[k], n):
            return None
        f[k] = f[k].lower()
    if not all(_is_uint(f[k], hi) for k, hi in ACCOUNT_RECEIPT_INTS.items()):
        return None
    if type(f["sent"]) is not bool or f["version"] != ACCOUNT_RECEIPT_V1:
        return None
    return f


def from_compact_checked(bits):
    """target::from_compact_checked: None for a negative target or one past 256 bits
    (and for anything but a u32)."""
    if not _is_uint(bits, 0xFFFF_FFFF):
        return None
    size, word = bits >> 24, bits & 0x7FFFFF
    if size <= 3:
        word, shift = word >> (8 * (3 - size)), 0
    else:
        shift = 8 * (size - 3)
    if word == 0:
        return 0
    if bits & 0x800000 or word.bit_length() + shift > 256:
        return None
    return word << shift


def usable_target(bits):
    t = from_compact_checked(bits)
    return t if t else None


def account_meets_pool_target(f):
    """AccountReceipt::meets_pool_target: the share hash read little-endian."""
    t = usable_target(f["pool_target"])
    if t is None or not _is_hex(f["share_hash"], 32):
        return None
    return int.from_bytes(H(f["share_hash"]), "little") <= t


def account_share_weight(f):
    return None if usable_target(f["local_target"]) is None else share_weight(f["local_target"])


def receipt_meets_local_target(f):
    """Receipt::meets_local_target: share_hash (LE) <= local_target; None on invalid/zero target."""
    t = usable_target(f["local_target"])
    if t is None or not _is_hex(f["share_hash"], 32):
        return None
    return int.from_bytes(H(f["share_hash"]), "little") <= t


def receipt_share_weight(f):
    """Receipt::share_weight: None on invalid/zero local_target."""
    return None if usable_target(f["local_target"]) is None else share_weight(f["local_target"])


def check_account_receipts(f, hub_sk):
    """fixtures/v1/account-receipt.json (B#6)."""
    hub = pubkey(hub_sk)
    check(hub.hex() == f["hub"], "account hub key")
    for v in f["account_ids"]:
        check(pool_account_id(v["pool_name"], v["pool_user"]).hex() == v["account_id"],
              f"account id {v['pool_name']}/{v['pool_user']}")
        check(valid_pool_user(v["pool_user"]), f"account id user {v['pool_user']} valid")
    check(len({v["account_id"] for v in f["account_ids"]}) == len(f["account_ids"]), "account ids distinct")
    for u in f["pool_users"]["valid"]:
        check(valid_pool_user(u), f"pool user {u!r} taken")
    for u in f["pool_users"]["invalid"]:
        check(not valid_pool_user(u["user"]), f"pool user {u['user']!r} refused ({u['why']})")
        if u["why"] == "a Bitcoin address":
            check(is_bitcoin_address(u["user"]), f"pool user {u['user']!r} is an address")
    for i, r in enumerate(f["receipts"]):
        fl = r["fields"]
        body = account_receipt_body(fl)
        check(body.hex() == r["body_hex"] and len(body) == ACCOUNT_RECEIPT_BODY_LEN, f"account receipt {i} body")
        dg = tagged_hash("hubledger/account-receipt", body)
        check(dg.hex() == r["digest"], f"account receipt {i} digest")
        check(schnorr_sign(dg, hub_sk).hex() == r["sig"] == fl["sig"], f"account receipt {i} signature")
        check(schnorr_verify(dg, hub, H(r["sig"])), f"account receipt {i} verify")
        check((body + H(r["sig"])).hex() == r["hex"], f"account receipt {i} wire bytes")
        check(decode_account_receipt(H(r["hex"])) == fl, f"account receipt {i} decode")
        text = json.dumps(fl, separators=(",", ":"))
        check(account_receipt_from_json(text) == fl, f"account receipt {i} JSON")
        check(json.loads(r["json"]) == fl and account_receipt_from_json(r["json"]) == fl, f"account receipt {i} serde JSON")
        check(verify_account_receipt(fl), f"account receipt {i} verify fields")
        check(account_meets_pool_target(fl) == r["meets_pool_target"], f"account receipt {i} meets pool target")
        w = account_share_weight(fl)
        check((None if w is None else str(w)) == r["share_weight"], f"account receipt {i} share weight")
    for t in f["tampered"]:
        fl = decode_account_receipt(H(t["hex"]))
        ok = fl is not None and schnorr_verify(
            tagged_hash("hubledger/account-receipt", account_receipt_body(fl)), H(fl["hub_npub"]), H(fl["sig"]))
        check(fl is not None and not ok, f"account receipt tampered: {t['why']}")
    for t in f["refused_bytes"]:
        check(decode_account_receipt(H(t["hex"])) is None, f"account receipt bytes refused: {t['why']}")
    for t in f["refused_json"]:
        check(account_receipt_from_json(t["json"]) is None, f"account receipt JSON refused: {t['why']}")
    for t in f["forged_fields"]:
        check(account_receipt_from_json(t["json"]) is None, f"account receipt forged JSON refused: {t['why']}")
        check(not verify_account_receipt(json.loads(t["json"])), f"account receipt forged fields do not verify: {t['why']}")
    for t in f["accepted_json"]:
        check(account_receipt_from_json(t["json"]) == t["fields"], f"account receipt JSON read: {t['why']}")
        check(verify_account_receipt(json.loads(t["json"])), f"account receipt JSON verifies: {t['why']}")
    for bad in (None, 7, b"alice", ["alice"]):
        check(valid_pool_user(bad) is False and not is_bitcoin_address(bad), f"pool user {bad!r} refused")
        check(account_receipt_from_json(bad) is None and not verify_account_receipt(bad), f"receipt {bad!r} refused")
    for bits in (-1, 1 << 32, 0x1_1D00_FFFF, True, 1.5, None):
        check(from_compact_checked(bits) is None, f"compact {bits!r} refused")
    for a in ([True], [True, 2], [1.0], [1.0, 2.0], [1 + 0j], (1, 2), 1, {1: "a"}, {1, 2}, None, "12"):
        check(arrangements_problem(a) is not None, f"arrangements {a!r} refused")
    return len(f["receipts"]), len(f["pool_users"]["valid"]) + len(f["pool_users"]["invalid"])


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

    # Hand-crafted PoW edge-case vectors (not generated by gen-fixtures, like payout-lab.json).
    for i, r in enumerate(load("receipts-pow.json")["receipts"]):
        fl = r["fields"]
        body = receipt_body(fl)
        check(body.hex() == r["body_hex"], f"receipts-pow {i} serialization")
        dg = tagged_hash("hubledger/receipt", body)
        check(dg.hex() == r["digest"], f"receipts-pow {i} digest")
        sig = schnorr_sign(dg, hub_sk)
        check(sig.hex() == r["sig"] == fl["sig"], f"receipts-pow {i} signature")
        check(schnorr_verify(dg, pubkey(hub_sk), sig), f"receipts-pow {i} verify")
        check(receipt_meets_local_target(fl) is r["meets_local_target"],
              f"receipts-pow {i} meets_local_target")
        w = receipt_share_weight(fl)
        check((None if w is None else str(w)) == r["share_weight"],
              f"receipts-pow {i} share_weight")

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
    check_work_v2(sc["work_v2"])
    check_work_v2(sc["work_v2_production"])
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
    list_window = lambda shares: [
        {"script": H(sh["script"]), "d": int(sh["difficulty"]), "payees": payees(sh.get("payees", [])),
         "uncles": [{"script": H(u["script"]), "d": int(u["difficulty"]),
                     "payees": payees(u.get("payees", []))} for u in sh["uncles"]]}
        for sh in shares]
    for i, case in enumerate(pl["attributions"]):
        inp = case["input"]
        got = through_hub(list_window(inp["window"]), inp["total_sats"], inp["chain"], inp["limits"], H(inp["hub"]))
        check(got == case["output"], f"attribution {i} ({inp['case']})")
    for i, case in enumerate(pl["windows"]):
        inp, out = case["input"], case["output"]
        window = list_window(inp["window"])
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
    n_flows, n_tokens, n_refused = check_ehash(load("ehash.json"))
    n_account_receipts, n_pool_users = check_account_receipts(load("account-receipt.json"), hub_sk)

    # Parity checks: v1 header ignores clock (P-M12), terms reject bps > 10000 (A-H1),
    # and receipt target/PoW helpers match Rust hubledger (A-H3).
    v1_snap = next(s for s in load("snapshots.json")["snapshots"] if s["header"].get("version", 1) == 1)
    v1_with_clock = dict(v1_snap["header"], clock={"q_work": "1", "alpha_fp": "1", "work_carry": "0", "cum_work_quanta": "0"})
    check(header_bytes(v1_with_clock).hex() == v1_snap["header_hex"], "v1 header ignores clock")
    v2_snap = next(s for s in load("snapshots.json")["snapshots"] if s["header"].get("version", 1) == 2)
    v2_null_clock = dict(v2_snap["header"], clock=None)
    check(header_bytes(v2_null_clock).hex() == v2_snap["header_hex"], "v2 header ignores null clock")
    fpps_ev0 = load("upstream-fpps.json")["terms"]["events"][0]
    for field, bad_val in (("hub_fee_bps", 65535), ("donation_bps", 10001)):
        bad_t = json.loads(fpps_ev0["content"])
        bad_t[field] = bad_val
        bad_ev = dict(fpps_ev0, content=json.dumps(bad_t, separators=(",", ":"), ensure_ascii=False))
        bad_ev["id"] = nostr_id(bad_ev).hex()
        bad_ev["sig"] = schnorr_sign(H(bad_ev["id"]), hub_sk).hex()
        _, bad_probs = check_terms_chain(keys["hub"]["pubkey"], [bad_ev])
        check(bad_probs == [(1, f"has {field} {bad_val} above {BPS}")], f"terms reject {field}={bad_val}")
    check(receipt_meets_local_target({"local_target": 0x1D00_FFFF, "share_hash": "01" + "00" * 31}) is True,
          "receipt meets local target")
    check(receipt_meets_local_target({"local_target": 0x1D00_FFFF, "share_hash": "ff" * 32}) is False,
          "receipt fails local target")
    for bad_bits in (0x0000_0000, 0x0480_0001, 0x2301_0000):
        rc = {"local_target": bad_bits, "share_hash": "00" * 32}
        check(receipt_meets_local_target(rc) is None and receipt_share_weight(rc) is None,
              f"receipt invalid local_target {bad_bits:#010x}")

    # Saturated-sum weights (three payees each at U128 over 100 sats -> 33, 33, 34; W4-M2 / N-M-e).
    sat_scripts = [b"\x00\x14" + bytes([i]) * 20 for i in (1, 2, 3)]
    sat_outs, _, _, _ = pay({s: U128 for s in sat_scripts}, 100, None, None, "signet")
    check([v for v, _ in sat_outs] == [33, 33, 34], "pay saturated-sum 33/33/34")
    sat_window = [{"script": s, "d": U128, "uncles": []} for s in sat_scripts]
    sat_fold = payout_lists(sat_window, 100, "signet", {"dust_sats": 10, "max_outputs": 16})
    check(not isinstance(sat_fold, str) and [v for v, _ in sat_fold[0]] == [33, 33, 34],
          "payout_lists saturated-sum 33/33/34")

    # split=auto day 0 parity (R9): lag=1 rejects day 0, lag=2 yields empty day 0.
    p_auto = {"share_interval_s": 10, "target_blocks_per_month": 10, "floor_bps": 1000}
    try:
        auto_value([], [], 0, p_auto, lag=1)
        check(False, "auto_value day 0 lag=1 should raise")
    except ValueError as exc:
        check("day 0 has no day before it" in str(exc), f"auto_value day 0 msg: {exc}")
    v2_d0 = auto_value([], [], 0, p_auto, lag=2)
    check(v2_d0 is not None and v2_d0["from_day"] == 0 and v2_d0["f_bps"] == 1000,
          "auto_value day 0 lag=2")

    if FAILS:
        print(f"FAIL: {len(FAILS)} mismatches")
        for f in FAILS[:30]:
            print("  " + f)
        return 1
    n_receipts = len(load("receipts.json")["receipts"])
    print(f"OK: keys, {len(keys['address_miners'])} address miner ids, {n_receipts} receipts, {len(load('snapshots.json')['snapshots'])} snapshots (versions 1 and 2), "
          f"1 rescale, {len(sc['trace'])}-share trace, {len(sc['compact'])} compact targets, {len(po['cases'])} payout windows, "
          f"{len(pl['windows'])} payee-list windows, {len(pl['attributions'])} hub attributions, {len(pl['derive'])} hub lists, {len(pl['checks'])} list checks, "
          f"{len(lab['cases'])} P2Poolv2 lab coinbases, an upstream terms chain, "
          f"{n_rates} daily FPPS rates, {n_obligations} upstream obligations, {n_auto_days} split=auto days"
          f", {n_auto_fractions} auto fractions, {n_auto_filters} Bitcoin-target filters, eHash (NUT-00/02/12 vectors, "
          f"{n_flows} mint flows, {n_tokens} tokens parsed and {n_refused} refused), "
          f"{n_account_receipts} account receipts and {n_pool_users} pool users (B#6) reproduced bit-for-bit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fixtures/v1"))
