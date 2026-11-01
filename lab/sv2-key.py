#!/usr/bin/env python3
"""Noise authority keys for the lab's SV2 apps (TDR 06), standard library only.

    python3 -I lab/sv2-key.py <dir> <name>    # creates <dir>/<name>.key and <dir>/<name>.pub
    python3 -I lab/sv2-key.py --self-test

Creates <name>.key (0600) with a fresh secret if it is missing, and writes
<name>.pub (0644) from it. Prints nothing secret. The encoding is SRI's
(stratum-apps 0.8.0, key_utils): the secret is base58check of the 32-byte
scalar; the public key is base58check of the key version 1 as u16 LE
(01 00) followed by the 32-byte x-only public key.
"""
import hashlib
import os
import secrets
import sys

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def mul(k, pt=G):
    out = None
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def checksum(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]


def b58check(data):
    data = data + checksum(data)
    n, s = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + s


def b58check_decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\0" * (len(s) - len(s.lstrip("1"))) + raw
    data, check = raw[:-4], raw[-4:]
    if checksum(data) != check:
        raise ValueError("bad base58check checksum")
    return data


def public_from_secret(secret_b58):
    k = int.from_bytes(b58check_decode(secret_b58), "big")
    if not 0 < k < N:
        raise ValueError("secret out of range")
    return b58check(b"\x01\x00" + mul(k)[0].to_bytes(32, "big"))


def new_secret():
    while True:
        k = int.from_bytes(secrets.token_bytes(32), "big")
        if 0 < k < N:
            return b58check(k.to_bytes(32, "big"))


def self_test():
    # SRI's published example pair (pool-config examples), not a lab key.
    sec = "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n"
    assert public_from_secret(sec) == "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
    s = new_secret()
    assert public_from_secret(s) == public_from_secret(s)
    print("ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    key = os.path.join(sys.argv[1], sys.argv[2] + ".key")
    pub = os.path.join(sys.argv[1], sys.argv[2] + ".pub")
    if not os.path.exists(key):
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(new_secret() + "\n")
    with open(key) as f:
        public = public_from_secret(f.read().strip())
    with open(pub, "w") as f:
        f.write(public + "\n")
    os.chmod(pub, 0o644)


if __name__ == "__main__":
    main()
