// HashBridge client-side verification: SHA-256, BIP-340 Schnorr over secp256k1,
// bech32 npub/nsec, the hubledger byte formats, canonical JSON and the signed
// API envelope. Everything is synchronous and dependency-free so it works in an
// insecure context (crypto.subtle is unavailable over plain http on a LAN IP).
// Must match crates/hubledger: canon.rs, hash.rs, keys.rs, merkle.rs, types.rs, nostr.rs, ehash.rs, account.rs.
(function (root) {
  'use strict';

  // ---- bytes ----

  const enc = new TextEncoder();
  const utf8 = (s) => enc.encode(s);

  function hex(b) {
    let s = '';
    for (const x of b) s += x.toString(16).padStart(2, '0');
    return s;
  }

  function unhex(s) {
    if (typeof s !== 'string' || s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('bad hex');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }

  function eq(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  const beInt = (b) => (b.length ? BigInt('0x' + hex(b)) : 0n);
  const be32 = (n) => unhex(n.toString(16).padStart(64, '0'));

  function leInt(b) {
    let n = 0n;
    for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
    return n;
  }

  // ---- SHA-256 ----

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256(msg) {
    const len = msg.length;
    const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(msg);
    padded[len] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
    dv.setUint32(padded.length - 4, (len << 3) >>> 0);
    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d;
      H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
    return out;
  }

  const sha256d = (b) => sha256(sha256(b));

  /** `SHA256(SHA256(tag) || SHA256(tag) || msg)` as in BIP-340. */
  function taggedHash(tag, msg) {
    const t = sha256(utf8(tag));
    return sha256(concat(t, t, msg));
  }

  const TAGS = {
    RECEIPT: 'hubledger/receipt',
    LEAF: 'hubledger/leaf',
    ROOT: 'hubledger/root',
    API: 'hubledger/api',
    ACCOUNT_RECEIPT: 'hubledger/account-receipt',
    POOL_ACCOUNT: 'hashbridge/pool-account',
  };

  // ---- secp256k1 / BIP-340 ----

  const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const G = [
    0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
    0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
  ];

  const mod = (a, m = P) => {
    const r = a % m;
    return r < 0n ? r + m : r;
  };

  function powMod(b, e, m) {
    let r = 1n;
    b = mod(b, m);
    while (e > 0n) {
      if (e & 1n) r = (r * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return r;
  }

  function inv(a, m = P) {
    let [lo, hi, x0, x1] = [mod(a, m), m, 1n, 0n];
    while (lo > 1n) {
      const q = hi / lo;
      [lo, hi] = [hi - q * lo, lo];
      [x0, x1] = [x1 - q * x0, x0];
    }
    return mod(x0, m);
  }

  // Jacobian coordinates; null is the point at infinity.
  function jDouble(p) {
    if (!p) return null;
    const [X, Y, Z] = p;
    if (Y === 0n) return null;
    const S = mod(4n * X * Y * Y);
    const M = mod(3n * X * X);
    const X3 = mod(M * M - 2n * S);
    return [X3, mod(M * (S - X3) - 8n * Y * Y * Y * Y), mod(2n * Y * Z)];
  }

  function jAdd(p, q) {
    if (!p) return q;
    if (!q) return p;
    const [X1, Y1, Z1] = p;
    const [X2, Y2, Z2] = q;
    const Z1Z1 = mod(Z1 * Z1);
    const Z2Z2 = mod(Z2 * Z2);
    const U1 = mod(X1 * Z2Z2);
    const U2 = mod(X2 * Z1Z1);
    const S1 = mod(Y1 * Z2 * Z2Z2);
    const S2 = mod(Y2 * Z1 * Z1Z1);
    if (U1 === U2) return S1 === S2 ? jDouble(p) : null;
    const H = mod(U2 - U1);
    const R = mod(S2 - S1);
    const HH = mod(H * H);
    const HHH = mod(H * HH);
    const X3 = mod(R * R - HHH - 2n * U1 * HH);
    return [X3, mod(R * (U1 * HH - X3) - S1 * HHH), mod(H * Z1 * Z2)];
  }

  function jMul(pt, k) {
    let r = null;
    let a = [pt[0], pt[1], 1n];
    while (k > 0n) {
      if (k & 1n) r = jAdd(r, a);
      a = jDouble(a);
      k >>= 1n;
    }
    return r;
  }

  function affine(p) {
    if (!p) return null;
    const zi = inv(p[2]);
    const zi2 = mod(zi * zi);
    return [mod(p[0] * zi2), mod(p[1] * zi2 * zi)];
  }

  function liftX(x) {
    if (x >= P) return null;
    const c = mod(x * x * x + 7n);
    const y = powMod(c, (P + 1n) / 4n, P);
    if (mod(y * y) !== c) return null;
    return [x, y & 1n ? P - y : y];
  }

  /** BIP-340 verification of a 64-byte signature over a 32-byte message. */
  function schnorrVerify(pub, msg, sig) {
    if (pub.length !== 32 || msg.length !== 32 || sig.length !== 64) return false;
    const Pt = liftX(beInt(pub));
    if (!Pt) return false;
    const r = beInt(sig.subarray(0, 32));
    const s = beInt(sig.subarray(32));
    if (r >= P || s >= N) return false;
    const e = mod(beInt(taggedHash('BIP0340/challenge', concat(sig.subarray(0, 32), pub, msg))), N);
    const R = affine(jAdd(jMul(G, s), jMul([Pt[0], P - Pt[1]], e)));
    if (!R || R[1] & 1n || R[0] !== r) return false;
    return true;
  }

  function pubFromSecret(sk) {
    const d = beInt(sk);
    if (d <= 0n || d >= N) throw new Error('invalid secret key');
    return be32(affine(jMul(G, d))[0]);
  }

  /** BIP-340 signing. `aux` defaults to fresh randomness. */
  function schnorrSign(sk, msg, aux) {
    aux = aux || randomBytes(32);
    const d0 = beInt(sk);
    if (d0 <= 0n || d0 >= N) throw new Error('invalid secret key');
    const Pt = affine(jMul(G, d0));
    const d = Pt[1] & 1n ? N - d0 : d0;
    const px = be32(Pt[0]);
    const auxHash = taggedHash('BIP0340/aux', aux);
    const t = be32(d).map((x, i) => x ^ auxHash[i]);
    const k0 = mod(beInt(taggedHash('BIP0340/nonce', concat(t, px, msg))), N);
    if (k0 === 0n) throw new Error('nonce is zero');
    const R = affine(jMul(G, k0));
    const k = R[1] & 1n ? N - k0 : k0;
    const rx = be32(R[0]);
    const e = mod(beInt(taggedHash('BIP0340/challenge', concat(rx, px, msg))), N);
    return concat(rx, be32(mod(k + e * d, N)));
  }

  function randomBytes(n) {
    const b = new Uint8Array(n);
    (root.crypto || require('crypto').webcrypto).getRandomValues(b);
    return b;
  }

  // ---- bech32 (NIP-19 npub / nsec) ----

  const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

  function polymod(values) {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const b = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  }

  const hrpExpand = (h) => [...h].map((c) => c.charCodeAt(0) >> 5).concat([0], [...h].map((c) => c.charCodeAt(0) & 31));

  function convertBits(data, from, to, pad) {
    let acc = 0;
    let bits = 0;
    const out = [];
    const maxv = (1 << to) - 1;
    for (const v of data) {
      acc = (acc << from) | v;
      bits += from;
      while (bits >= to) {
        bits -= to;
        out.push((acc >> bits) & maxv);
      }
    }
    if (pad) {
      if (bits) out.push((acc << (to - bits)) & maxv);
    } else if (bits >= from || (acc << (to - bits)) & maxv) {
      throw new Error('bad bech32 padding');
    }
    return out;
  }

  function bech32Encode(hrp, bytes) {
    const data = convertBits(bytes, 8, 5, true);
    const pm = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
    const chk = [0, 1, 2, 3, 4, 5].map((i) => (pm >>> (5 * (5 - i))) & 31);
    return hrp + '1' + data.concat(chk).map((d) => CHARSET[d]).join('');
  }

  function bech32Decode(s, expectHrp) {
    s = s.trim();
    if (s !== s.toLowerCase() && s !== s.toUpperCase()) throw new Error('mixed-case bech32');
    s = s.toLowerCase();
    const pos = s.lastIndexOf('1');
    if (pos < 1) throw new Error('bad bech32');
    const hrp = s.slice(0, pos);
    if (hrp !== expectHrp) throw new Error(`expected ${expectHrp}, got ${hrp}`);
    const data = [...s.slice(pos + 1)].map((c) => {
      const i = CHARSET.indexOf(c);
      if (i < 0) throw new Error('bad bech32 character');
      return i;
    });
    if (data.length < 6 || polymod(hrpExpand(hrp).concat(data)) !== 1) throw new Error('bad bech32 checksum');
    const bytes = convertBits(data.slice(0, -6), 5, 8, false);
    if (bytes.length !== 32) throw new Error('expected 32 bytes');
    return new Uint8Array(bytes);
  }

  const BECH32M = 0x2bc830a3;

  const looksLikeAddress = (s) => /^(bc|tb|bcrt)1/i.test(s.trim());

  /** A segwit address's output script (btc.rs address_to_script), with its hrp. */
  function addressToScript(addr) {
    const s = addr.trim().toLowerCase();
    const pos = s.lastIndexOf('1');
    const hrp = s.slice(0, pos);
    if (pos < 1 || !['bc', 'tb', 'bcrt'].includes(hrp)) throw new Error('not a bitcoin address');
    const data = [...s.slice(pos + 1)].map((c) => {
      const i = CHARSET.indexOf(c);
      if (i < 0) throw new Error('bad address character');
      return i;
    });
    if (data.length < 7) throw new Error('address too short');
    const check = polymod(hrpExpand(hrp).concat(data)) >>> 0;
    const version = data[0];
    if (check !== (version === 0 ? 1 : BECH32M)) throw new Error('bad address checksum');
    const program = convertBits(data.slice(1, -6), 5, 8, false);
    const fits = version === 0 ? program.length === 20 || program.length === 32 : program.length >= 2 && program.length <= 40;
    if (version > 16 || !fits) throw new Error('not a segwit address');
    return { hrp, script: new Uint8Array([version === 0 ? 0 : 0x50 + version, program.length, ...program]) };
  }

  /** A miner that mines as its address has this id (keys.rs address_miner_id). */
  const addressMinerId = (script) => taggedHash('hashbridge/address-miner', script);

  /** `npub1...` or 64 hex characters, checked to be on the curve (keys.rs parse_pubkey). */
  function parsePubkey(s) {
    s = s.trim();
    const b = s.startsWith('npub1') ? bech32Decode(s, 'npub') : unhex(s);
    if (b.length !== 32 || !liftX(beInt(b))) throw new Error('invalid public key');
    return b;
  }

  /** `nsec1...` or 64 hex characters (keys.rs SigningKey::parse). */
  function parseSecret(s) {
    s = s.trim();
    const b = s.startsWith('nsec1') ? bech32Decode(s, 'nsec') : unhex(s);
    if (b.length !== 32) throw new Error('invalid secret key');
    pubFromSecret(b);
    return b;
  }

  const npubEncode = (pk) => bech32Encode('npub', pk);

  // ---- hubledger byte formats ----

  class Reader {
    constructor(b) {
      this.b = b;
      this.p = 0;
    }
    take(n) {
      if (this.b.length - this.p < n) throw new Error('unexpected end of input');
      const s = this.b.subarray(this.p, this.p + n);
      this.p += n;
      return s;
    }
    u8() { return this.take(1)[0]; }
    int(n) { return leInt(this.take(n)); }
    compactSize() {
      const f = this.u8();
      if (f < 0xfd) return BigInt(f);
      const [w, min] = f === 0xfd ? [2, 0xfdn] : f === 0xfe ? [4, 0x10000n] : [8, 0x100000000n];
      const v = this.int(w);
      if (v < min) throw new Error('non-canonical compact size');
      return v;
    }
    varBytes() { return this.take(Number(this.compactSize())); }
    finish() {
      if (this.p !== this.b.length) throw new Error(`${this.b.length - this.p} trailing bytes`);
    }
  }

  const PATHS = ['federation', 'upstream'];

  function path(b) {
    if (b > 1) throw new Error('invalid path byte');
    return PATHS[b];
  }

  // Snapshot format versions (amendment 15): version 2 ends the header with a
  // version byte and each leaf with its donation rate; version 1 has neither.
  const SNAPSHOT_V1 = 1;
  const SNAPSHOT_V2 = 2;

  /** SnapshotHeader::from_bytes. Integers are returned as decimal strings, as the API does. */
  function decodeHeader(b) {
    const r = new Reader(b);
    const h = {
      hub_npub: hex(r.take(32)),
      path: path(r.u8()),
      snapshot_seq: Number(r.int(4)),
      scale_gen: Number(r.int(2)),
      d_at_snapshot: r.int(16).toString(),
      total_stored: r.int(16).toString(),
      leaf_count: Number(r.int(4)),
      tree_root: hex(r.take(32)),
      donation_bps_committed: Number(r.int(2)),
      taken_at_ms: Number(r.int(8)),
      version: SNAPSHOT_V1,
    };
    if (r.p < b.length) {
      h.version = r.u8();
      if (h.version !== SNAPSHOT_V2) throw new Error('invalid snapshot version');
    }
    if (r.p < b.length) {
      if (r.u8() !== 2) throw new Error('invalid scoring version');
      h.clock = {};
      for (const k of ['q_work', 'alpha_fp', 'work_carry', 'cum_work_quanta']) h.clock[k] = r.int(16).toString();
      const c = h.clock;
      if (BigInt(c.work_carry) >= BigInt(c.q_work) || !BigInt(c.alpha_fp) || BigInt(c.alpha_fp) >= 1n << 64n)
        throw new Error('invalid work clock');
    }
    r.finish();
    return h;
  }

  /** LedgerLeaf::from_bytes for a snapshot of format `version` (the header's). */
  function decodeLeaf(b, version) {
    const r = new Reader(b);
    const l = {
      miner_npub: hex(r.take(32)),
      payout_script: hex(r.varBytes()),
      stored_score: r.int(16).toString(),
    };
    if (version === SNAPSHOT_V2) l.donation_bps = Number(r.int(2));
    else if (version !== SNAPSHOT_V1) throw new Error('invalid snapshot version');
    r.finish();
    return l;
  }

  const RECEIPT_BODY_LEN = 32 + 1 + 32 + 32 + 4 + 4 + 2 + 16 * 3 + 8;

  /** Receipt::from_bytes plus its digest, for signature checks. */
  function decodeReceipt(b) {
    if (b.length !== RECEIPT_BODY_LEN + 64) throw new Error('receipt has the wrong length');
    const body = b.subarray(0, RECEIPT_BODY_LEN);
    const r = new Reader(body);
    const rc = {
      hub_npub: hex(r.take(32)),
      path: path(r.u8()),
      miner_npub: hex(r.take(32)),
      share_hash: hex(r.take(32)),
      local_target: Number(r.int(4)),
      snapshot_seq: Number(r.int(4)),
      scale_gen: Number(r.int(2)),
      d_fp_after: r.int(16).toString(),
      stored_score_after: r.int(16).toString(),
      total_stored_after: r.int(16).toString(),
      unix_ms: Number(r.int(8)),
    };
    r.finish();
    rc.digest = taggedHash(TAGS.RECEIPT, body);
    rc.sig = b.subarray(RECEIPT_BODY_LEN);
    return rc;
  }

  // ---- arrangement 2 accounts (B#6, account.rs, fpps.rs arrangements_problem) ----

  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

  /**
   * bech32 0.11's segwit::decode: { hrp, version, program } or null. At most 90
   * characters, one case, v0 with the bech32 checksum and v1 to v16 with bech32m,
   * zero padding of at most 4 bits, programs of 2 to 40 bytes and 20 or 32 for v0.
   * Unlike addressToScript it trims nothing and refuses mixed case.
   */
  function segwitDecode(s) {
    if (typeof s !== 'string' || s.length > 90 || /[^\x00-\x7f]/.test(s)) return null;
    if (s !== s.toLowerCase() && s !== s.toUpperCase()) return null;
    s = s.toLowerCase();
    const pos = s.lastIndexOf('1');
    if (pos < 1 || pos > 83) return null;
    const hrp = s.slice(0, pos);
    for (const c of hrp) {
      const o = c.charCodeAt(0);
      if (o < 33 || o > 126) return null;
    }
    const data = [...s.slice(pos + 1)].map((c) => CHARSET.indexOf(c));
    if (data.length < 7 || data.includes(-1) || data[0] > 16) return null;
    if (polymod(hrpExpand(hrp).concat(data)) !== (data[0] === 0 ? 1 : BECH32M)) return null;
    let acc = 0;
    let bits = 0;
    const prog = [];
    for (const v of data.slice(1, -6)) {
      acc = ((acc << 5) | v) & 0xfff;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        prog.push((acc >> bits) & 0xff);
      }
    }
    if (bits > 4 || acc & ((1 << bits) - 1)) return null;
    if (prog.length < 2 || prog.length > 40 || (data[0] === 0 && prog.length !== 20 && prog.length !== 32)) return null;
    return { hrp, version: data[0], program: new Uint8Array(prog) };
  }

  /** btc.rs from_base58check: the payload, or null (over 50 characters, outside the alphabet, bad checksum). */
  function fromBase58check(s) {
    if (typeof s !== 'string' || s.length > 50) return null;
    let n = 0n;
    for (const c of s) {
      const i = B58.indexOf(c);
      if (i < 0) return null;
      n = n * 58n + BigInt(i);
    }
    let zeros = 0;
    while (zeros < s.length && s[zeros] === '1') zeros++;
    let h = n === 0n ? '' : n.toString(16);
    if (h.length % 2) h = '0' + h;
    const data = concat(new Uint8Array(zeros), unhex(h));
    if (data.length < 4) return null;
    const payload = data.subarray(0, data.length - 4);
    return eq(sha256d(payload).subarray(0, 4), data.subarray(data.length - 4)) ? payload : null;
  }

  /**
   * account.rs is_bitcoin_address: segwit with HRP bc, tb or bcrt, or else
   * base58check P2PKH or P2SH (segwit under another HRP is still read as base58check).
   */
  function isBitcoinAddress(s) {
    const seg = segwitDecode(s);
    if (seg && ['bc', 'tb', 'bcrt'].includes(seg.hrp)) return true;
    const p = fromBase58check(s);
    return !!p && p.length === 21 && [0x00, 0x05, 0x6f, 0xc4].includes(p[0]);
  }

  /**
   * account.rs valid_pool_user: 1 to 64 bytes of [A-Za-z0-9._-], the first
   * alphanumeric, no address, and no address then '.' and a worker (SRI's solo mode).
   */
  const validPoolUser = (s) =>
    typeof s === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s) && !isBitcoinAddress(s) && !isBitcoinAddress(s.split('.')[0]);

  /** account.rs pool_account_id: TaggedHash("hashbridge/pool-account", pool_name || 0x00 || pool_user). */
  const poolAccountId = (poolName, poolUser) => taggedHash(TAGS.POOL_ACCOUNT, concat(utf8(poolName), new Uint8Array([0]), utf8(poolUser)));

  const ACCOUNT_RECEIPT = { V1: 1, BODY_LEN: 1 + 32 + 32 + 32 + 4 + 32 + 4 + 1 + 8, LEN: 1 + 32 + 32 + 32 + 4 + 32 + 4 + 1 + 8 + 64 };

  /** An unsigned integer as n little-endian bytes; throws unless 0 <= v < 2^(8n). */
  function leBytes(v, n) {
    if (typeof v !== 'bigint' && !Number.isSafeInteger(v)) throw new Error('expected an integer');
    let x = BigInt(v);
    if (x < 0n || x >= 1n << BigInt(8 * n)) throw new Error('integer out of range');
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      out[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    return out;
  }

  // A u64 as a Number when it is one exactly, else a BigInt.
  const u64Value = (n) => (n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n);

  const strictHex = (v, bytes) => typeof v === 'string' && v.length === 2 * bytes && /^[0-9a-fA-F]*$/.test(v);

  /**
   * AccountReceipt::body_bytes from its JSON fields. Throws unless every field is
   * what the receipt's JSON holds: version 1, exact-length hex (so no field can
   * borrow a neighbour's bytes), integers in range, a boolean sent.
   */
  function accountReceiptBody(f) {
    if (!f || typeof f !== 'object') throw new Error('account receipt fields: expected an object');
    if (f.version !== ACCOUNT_RECEIPT.V1) throw new Error('account receipt fields: version');
    for (const k of ['hub_npub', 'miner_npub', 'share_hash', 'account_id']) {
      if (!strictHex(f[k], 32)) throw new Error('account receipt fields: ' + k);
    }
    if (typeof f.sent !== 'boolean') throw new Error('account receipt fields: sent');
    return concat(
      new Uint8Array([f.version]), unhex(f.hub_npub), unhex(f.miner_npub), unhex(f.share_hash),
      leBytes(f.local_target, 4), unhex(f.account_id), leBytes(f.pool_target, 4),
      new Uint8Array([f.sent ? 1 : 0]), leBytes(f.unix_ms, 8),
    );
  }

  /**
   * AccountReceipt::from_bytes: { fields, digest, sig }, fields as the receipt's
   * JSON has them. Throws on anything but 210 bytes of version 1 with sent 0 or 1.
   */
  function decodeAccountReceipt(b) {
    if (!(b instanceof Uint8Array) || b.length !== ACCOUNT_RECEIPT.LEN) throw new Error('account receipt has the wrong length');
    const r = new Reader(b);
    const version = r.u8();
    if (version !== ACCOUNT_RECEIPT.V1) throw new Error('invalid account receipt version');
    const f = {
      version,
      hub_npub: hex(r.take(32)),
      miner_npub: hex(r.take(32)),
      share_hash: hex(r.take(32)),
      local_target: Number(r.int(4)),
      account_id: hex(r.take(32)),
      pool_target: Number(r.int(4)),
    };
    const sent = r.u8();
    if (sent > 1) throw new Error('invalid account receipt sent');
    f.sent = sent === 1;
    f.unix_ms = u64Value(r.int(8));
    f.sig = hex(r.take(64));
    r.finish();
    return { fields: f, digest: taggedHash(TAGS.ACCOUNT_RECEIPT, b.subarray(0, ACCOUNT_RECEIPT.BODY_LEN)), sig: b.subarray(ACCOUNT_RECEIPT.BODY_LEN) };
  }

  /** AccountReceipt::verify over its JSON fields; false for malformed fields. */
  function verifyAccountReceipt(f) {
    let body;
    try {
      body = accountReceiptBody(f);
    } catch (e) {
      return false;
    }
    if (!strictHex(f.sig, 64)) return false;
    return schnorrVerify(unhex(f.hub_npub), taggedHash(TAGS.ACCOUNT_RECEIPT, body), unhex(f.sig));
  }

  const ACCOUNT_RECEIPT_HEX = { hub_npub: 32, miner_npub: 32, share_hash: 32, account_id: 32, sig: 64 };
  const ACCOUNT_RECEIPT_INTS = { version: 0xffn, local_target: 0xffffffffn, pool_target: 0xffffffffn, unix_ms: (1n << 64n) - 1n };

  /**
   * serde_json::from_str::<AccountReceipt>: every field once and no other, the
   * version 1, sent a boolean, integers in range, hex of the right length.
   * Returns the fields as decodeAccountReceipt does; throws otherwise.
   */
  function accountReceiptFromJson(text) {
    const bad = (m) => {
      throw new Error('account receipt JSON: ' + m);
    };
    if (typeof text !== 'string') bad('expected a string');
    // A receipt is one flat object: anything nested is refused before parsing.
    if (jsonTooDeep(text, 1)) bad('nested value');
    const tree = parseRaw(text);
    jsonStringsValid(tree);
    if (tree.t !== 'o') bad('expected an object');
    const known = [...Object.keys(ACCOUNT_RECEIPT_HEX), ...Object.keys(ACCOUNT_RECEIPT_INTS), 'sent'];
    const node = Object.create(null);
    for (const [k, , v] of tree.entries) {
      if (!known.includes(k)) bad('unknown field ' + k);
      if (k in node) bad('duplicate field ' + k);
      node[k] = v;
    }
    const out = {};
    for (const k of known) {
      const v = node[k];
      if (!v) bad('missing field ' + k);
      if (k in ACCOUNT_RECEIPT_HEX) {
        if (v.t !== 's' || v.raw[0] !== '"') bad(k);
        const s = JSON.parse(v.raw);
        if (s.length !== 2 * ACCOUNT_RECEIPT_HEX[k] || /[^0-9a-fA-F]/.test(s)) bad(k);
        out[k] = s.toLowerCase();
      } else if (k === 'sent') {
        if (v.t !== 's' || (v.raw !== 'true' && v.raw !== 'false')) bad(k);
        out.sent = v.raw === 'true';
      } else {
        if (v.t !== 's' || !/^(?:0|[1-9]\d*)$/.test(v.raw)) bad(k);
        const n = BigInt(v.raw);
        if (n > ACCOUNT_RECEIPT_INTS[k]) bad(k);
        out[k] = u64Value(n);
      }
    }
    if (out.version !== ACCOUNT_RECEIPT.V1) bad('version');
    return out;
  }

  const U256_MAX = (1n << 256n) - 1n;

  /**
   * target.rs from_compact: negative or zero mantissa -> 0n, overflow past 256 bits -> U256_MAX.
   */
  function fromCompact(bits) {
    const exp = bits >>> 24;
    const mant = bits & 0x7fffff;
    if ((bits & 0x800000) !== 0 || mant === 0) return 0n;
    if (exp <= 3) return BigInt(mant >>> (8 * (3 - exp)));
    if (exp > 34) return U256_MAX;
    const shift = 8 * (exp - 3);
    if (mant.toString(2).length + shift > 256) return U256_MAX;
    return BigInt(mant) << BigInt(shift);
  }

  /** target.rs from_compact_checked: null for a negative target or one past 256 bits. */
  function fromCompactChecked(bits) {
    if (!Number.isInteger(bits) || bits < 0 || bits > 0xffffffff) return null;
    const size = bits >>> 24;
    let word = bits & 0x7fffff;
    let shift = 0;
    if (size <= 3) word >>>= 8 * (3 - size);
    else shift = 8 * (size - 3);
    if (word === 0) return 0n;
    if (bits & 0x800000 || word.toString(2).length + shift > 256) return null;
    return BigInt(word) << BigInt(shift);
  }

  const usableTarget = (bits) => {
    const t = fromCompactChecked(bits);
    return t ? t : null;
  };

  /** AccountReceipt::meets_pool_target: the share hash read little-endian; null for an unusable pool target. */
  function accountMeetsPoolTarget(f) {
    const t = usableTarget(f.pool_target);
    if (t === null || !strictHex(f.share_hash, 32)) return null;
    return leInt(unhex(f.share_hash)) <= t;
  }

  const DIFF1 = 0xffffn << 208n;
  const U64_MAX = (1n << 64n) - 1n;

  /** AccountReceipt::share_weight as a BigInt; null for an unusable local target. */
  function accountShareWeight(f) {
    const t = usableTarget(f.local_target);
    if (t === null) return null;
    const w = (DIFF1 << 16n) / t;
    return w > U64_MAX ? U64_MAX : w;
  }

  /** Receipt::meets_local_target: share_hash (LE) <= local_target; null for an unusable target. */
  function receiptMeetsLocalTarget(f) {
    const t = usableTarget(f.local_target);
    if (t === null || !strictHex(f.share_hash, 32)) return null;
    return leInt(unhex(f.share_hash)) <= t;
  }

  /** Receipt::share_weight as a BigInt; null for an unusable local target. */
  function receiptShareWeight(f) {
    return accountShareWeight(f);
  }

  /** fpps.rs check_terms_chain_by BPS bounds: returns problem strings for out-of-range BPS. */
  function termsBpsProblems(t) {
    const out = [];
    if (!t || typeof t !== 'object') return ['holds no terms'];
    if (Array.isArray(t.pools)) {
      for (const p of t.pools) {
        if (!Number.isInteger(p.pool_fee_bps) || p.pool_fee_bps < 0 || p.pool_fee_bps > 10000) {
          out.push(`pool "${p.name}" has pool_fee_bps ${p.pool_fee_bps} above 10000`);
        }
      }
    }
    if (!Number.isInteger(t.hub_fee_bps) || t.hub_fee_bps < 0 || t.hub_fee_bps > 10000) {
      out.push(`has hub_fee_bps ${t.hub_fee_bps} above 10000`);
    }
    if (!Number.isInteger(t.donation_bps) || t.donation_bps < 0 || t.donation_bps > 10000) {
      out.push(`has donation_bps ${t.donation_bps} above 10000`);
    }
    return out;
  }

  /** fpps.rs arrangements_problem: a terms version lists [1] or [1, 2]; else why not. */
  function arrangementsProblem(a) {
    if (!Array.isArray(a) || a.length === 0) return 'lists no arrangements';
    for (const x of a) if (x !== 1 && x !== 2) return 'lists unknown arrangement ' + (typeof x === 'number' ? String(x) : typeof x);
    for (let i = 1; i < a.length; i++) if (a[i - 1] >= a[i]) return 'lists arrangements out of order or twice';
    if (a[0] !== 1) return 'does not list arrangement 1';
    return null;
  }

  /**
   * A kind-1383 content's arrangements, read from the raw lexemes as serde reads
   * Vec<u8>: integers 0 to 255 written without sign, fraction or exponent.
   * JSON.parse would read [1.0] and [1e0] as [1]. Throws otherwise.
   */
  function termsArrangements(content) {
    const bad = (m) => {
      throw new Error('terms arrangements: ' + m);
    };
    if (typeof content !== 'string') bad('expected a string');
    if (jsonTooDeep(content, 8)) bad('too deep');
    const tree = parseRaw(content);
    if (tree.t !== 'o') bad('expected an object');
    const hits = tree.entries.filter((e) => e[0] === 'arrangements');
    if (hits.length !== 1 || hits[0][2].t !== 'a') bad('expected one list');
    return hits[0][2].items.map((n) => {
      if (n.t !== 's' || !/^(?:0|[1-9]\d{0,2})$/.test(n.raw) || Number(n.raw) > 255) bad('expected a byte');
      return Number(n.raw);
    });
  }

  /** `hub_ledger_root = TaggedHash("hubledger/root", header_bytes)`: audit rule 3's hash side. */
  const hubLedgerRoot = (headerBytes) => taggedHash(TAGS.ROOT, headerBytes);
  const leafHash = (leafBytes) => taggedHash(TAGS.LEAF, leafBytes);

  /** merkle.rs verify: side L means the sibling is on the left. Audit rule 4. */
  function merkleVerify(leaf, steps, root) {
    let cur = leaf;
    for (const s of steps) {
      const h = unhex(s.h);
      if (s.side === 'L') cur = sha256d(concat(h, cur));
      else if (s.side === 'R') cur = sha256d(concat(cur, h));
      else return false;
    }
    return eq(cur, root);
  }

  // ---- canonical JSON (canon.rs) ----
  //
  // The hub serializes the envelope with serde_json and signs canonical_json(body),
  // which re-serializes the same Value with sorted keys. So the canonical form is
  // the wire form with keys sorted and whitespace removed, and every scalar keeps
  // its exact wire lexeme. JSON.parse would lose that (floats such as 0.0 print as
  // "0" in JS but "0.0" in serde_json, and u64 above 2^53 would round), hence this
  // small parser that keeps raw lexemes.

  function parseRaw(text) {
    let i = 0;
    const ws = () => {
      while (i < text.length && ' \t\n\r'.includes(text[i])) i++;
    };
    const fail = (m) => {
      throw new Error(`JSON: ${m} at ${i}`);
    };
    function str() {
      const start = i++;
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
      if (i >= text.length) fail('unterminated string');
      i++;
      return text.slice(start, i);
    }
    function val() {
      ws();
      const c = text[i];
      if (c === '{') {
        i++;
        const entries = [];
        ws();
        if (text[i] === '}') {
          i++;
          return { t: 'o', entries };
        }
        for (;;) {
          ws();
          if (text[i] !== '"') fail('expected key');
          const raw = str();
          ws();
          if (text[i++] !== ':') fail('expected :');
          entries.push([JSON.parse(raw), raw, val()]);
          ws();
          if (text[i] === ',') i++;
          else if (text[i] === '}') {
            i++;
            return { t: 'o', entries };
          } else fail('expected , or }');
        }
      }
      if (c === '[') {
        i++;
        const items = [];
        ws();
        if (text[i] === ']') {
          i++;
          return { t: 'a', items };
        }
        for (;;) {
          items.push(val());
          ws();
          if (text[i] === ',') i++;
          else if (text[i] === ']') {
            i++;
            return { t: 'a', items };
          } else fail('expected , or ]');
        }
      }
      if (c === '"') return { t: 's', raw: str() };
      // RFC 8259 numbers: no leading zeros, any length.
      const lexeme = /(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
      lexeme.lastIndex = i;
      const m = lexeme.exec(text);
      if (!m) fail('unexpected token');
      i += m[0].length;
      return { t: 's', raw: m[0] };
    }
    const v = val();
    ws();
    if (i !== text.length) fail('trailing data');
    return v;
  }

  // Code-point order, which equals the UTF-8 byte order Rust's String sort uses.
  function cmpKey(a, b) {
    const x = Array.from(a);
    const y = Array.from(b);
    for (let k = 0; k < Math.min(x.length, y.length); k++) {
      const d = x[k].codePointAt(0) - y[k].codePointAt(0);
      if (d) return d;
    }
    return x.length - y.length;
  }

  function canonicalOf(node) {
    if (node.t === 's') return node.raw;
    if (node.t === 'a') return '[' + node.items.map(canonicalOf).join(',') + ']';
    // serde_json's Map keeps the last duplicate; mirror that before sorting.
    const byKey = new Map();
    for (const e of node.entries) byKey.set(e[0], e);
    const es = [...byKey.values()].sort((a, b) => cmpKey(a[0], b[0]));
    return '{' + es.map((e) => e[1] + ':' + canonicalOf(e[2])).join(',') + '}';
  }

  const field = (node, k) => node && node.t === 'o' && node.entries.filter((e) => e[0] === k).pop();

  /**
   * Parse and verify a signed envelope (canon.rs Envelope::verify):
   * BIP-340 over TaggedHash("hubledger/api", canonical_json(body) || signed_at_ms LE64).
   * Returns { ok, reason, envelope, body, canonical }.
   */
  function verifyEnvelope(text) {
    const tree = parseRaw(text);
    const env = JSON.parse(text);
    const bodyE = field(tree, 'body');
    const atE = field(tree, 'signed_at_ms');
    if (!bodyE || !atE || typeof env.sig !== 'string' || typeof env.hub_npub !== 'string') {
      return { ok: false, reason: 'not a signed envelope', envelope: env, body: env.body };
    }
    const canonical = canonicalOf(bodyE[2]);
    const at = BigInt(atE[2].raw);
    const le = new Uint8Array(8);
    for (let k = 0; k < 8; k++) le[k] = Number((at >> BigInt(8 * k)) & 0xffn);
    const digest = taggedHash(TAGS.API, concat(utf8(canonical), le));
    let ok = false;
    try {
      ok = schnorrVerify(unhex(env.hub_npub), digest, unhex(env.sig));
    } catch (e) {
      ok = false;
    }
    return { ok, reason: ok ? null : 'bad envelope signature', envelope: env, body: env.body, canonical };
  }

  // ---- NIP-01 events and NIP-98 ----

  function eventId(ev) {
    return sha256(utf8(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content])));
  }

  function signEvent(sk, tmpl) {
    const ev = {
      pubkey: hex(pubFromSecret(sk)),
      created_at: tmpl.created_at,
      kind: tmpl.kind,
      tags: tmpl.tags,
      content: tmpl.content,
    };
    const id = eventId(ev);
    return { id: hex(id), ...ev, sig: hex(schnorrSign(sk, id)) };
  }

  function verifyEvent(ev) {
    try {
      const id = eventId(ev);
      return hex(id) === ev.id && schnorrVerify(unhex(ev.pubkey), id, unhex(ev.sig));
    } catch (e) {
      return false;
    }
  }

  const KEY_ROTATION = 1382;

  const tagOf = (ev, name) => (ev.tags.find((t) => t[0] === name) || [])[1];

  /** A rotation and its confirmation (keyrot.rs parse_rotation): `{ old, next }`, or null. */
  function rotationLink({ rotation, confirmation }) {
    if (rotation.kind !== KEY_ROTATION || confirmation.kind !== KEY_ROTATION) return null;
    if (!verifyEvent(rotation) || !verifyEvent(confirmation)) return null;
    const next = tagOf(rotation, 'new_pubkey');
    if (!next || next === rotation.pubkey || confirmation.pubkey !== next) return null;
    if (tagOf(confirmation, 'e') !== rotation.id) return null;
    if (tagOf(rotation, 'effective_seq') === undefined) return null;
    if (tagOf(rotation, 'effective_seq_upstream') === undefined) return null;
    return { old: rotation.pubkey, next };
  }

  /**
   * The key a chain of rotations ends at, when it holds `known` and every link
   * was signed by the key before it and the key it names; otherwise null.
   */
  function keyChainEnd(known, links) {
    if (links.length === 0) return known;
    const keys = [];
    for (const l of links) {
      const link = rotationLink(l);
      if (!link) return null;
      if (keys.length === 0) keys.push(link.old);
      if (link.old !== keys[keys.length - 1]) return null;
      keys.push(link.next);
    }
    if (new Set(keys).size !== keys.length || !keys.includes(known)) return null;
    return keys[keys.length - 1];
  }

  const HTTP_AUTH = 27235;

  /** The unsigned kind-27235 template nip98.rs `auth_header` builds. */
  const nip98Template = (url, method, nowSecs) => ({
    kind: HTTP_AUTH,
    created_at: nowSecs,
    tags: [['u', url], ['method', method]],
    content: '',
  });

  const nip98Header = (ev) => 'Nostr ' + btoa(JSON.stringify(ev));

  /**
   * `path` with `hub=<pubkey>` added to its query: a private page's request names the
   * hub it is for. The token signs the query, so the hub takes it whatever address it
   * was reached at, and another hub it is shown to refuses it (nip98.rs).
   */
  const forHub = (path, pubkey) =>
    path + (path.includes('?') ? '&' : '?') + 'hub=' + encodeURIComponent(pubkey);

  /** A TOML basic string of `s`: what the hub sends is quoted, never TOML of its own. */
  const tomlString = (s) =>
    '"' +
    String(s).replace(/[\\"\u0000-\u001f\u007f]/g, (c) =>
      ({ '\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t' })[c] ||
      '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
    ) +
    '"';

  /**
   * Spaces requests `perSecond` a second at most: await the returned function before
   * each. A page that checks many snapshots then keeps under the hub's per-client limit
   * by itself (`[api] rate_limit_rps`, 20 by default).
   */
  function pacer(perSecond, now = () => Date.now(), sleep = (ms) => new Promise((r) => setTimeout(r, ms))) {
    let next = 0;
    return async function slot() {
      const t = now();
      const at = Math.max(t, next);
      next = at + 1000 / perSecond;
      if (at > t) await sleep(at - t);
    };
  }

  /** The effective upstream protocol of a pool (`'sv1'` or `'sv2'`, default `'sv2'`). */
  function poolProtocol(p) {
    return p && p.protocol === 'sv1' ? 'sv1' : 'sv2';
  }

  /**
   * The upstream pool a hub mines for, from `/hub`'s `upstream`: its name and
   * label (vetted or custom, TDR 06b), protocol when SV1, and which backup it is;
   * null without pools.
   */
  function upstreamPool(u) {
    if (!u || !Array.isArray(u.pools) || u.pools.length === 0) return null;
    const i = Math.max(0, u.pools.findIndex((p) => p.name === u.active_pool));
    const p = u.pools[i];
    const proto = poolProtocol(p) === 'sv1' ? ', SV1' : '';
    const backup = i > 0 ? `, backup ${i} of ${u.pools.length - 1}` : '';
    return `${p.name} (${p.label}${proto})${backup}`;
  }

  /**
   * The warning a hub minting eHash (mode B, amendment 54) shows on every page, from
   * `/hub`'s `payout_modes` and `ehash`; null when it does not mint.
   */
  function ehashBanner(h) {
    const e = h && h.ehash;
    const modes = (h && Array.isArray(h.payout_modes) && h.payout_modes) || [];
    if (!e || typeof e !== 'object' || !modes.includes('B')) return null;
    const hold = Number(e.hold_days);
    return (
      'Experimental: this hub mints eHash (payout mode B). Its tokens are IOUs of this hub alone, ' +
      'not bitcoin, and a hub that fails or cheats can leave them unpaid' +
      (Number.isFinite(e.max_outstanding_sats) ? ` (at most ${e.max_outstanding_sats} sats outstanding)` : '') +
      '. Redeem on chain often' +
      (Number.isFinite(hold) ? `; a balance left unminted ${hold} days is paid on chain` : '') +
      ', and audit with rule 12.'
    );
  }

  /**
   * Parse and validate peer hub origins (`http://` or `https://`, no userinfo),
   * deduplicated in input order. Returns `{ origins, invalid }`.
   */
  function parsePeerOrigins(input, limit = 16) {
    const items = Array.isArray(input)
      ? input
      : String(input || '')
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
    const origins = [];
    const invalid = [];
    const seen = new Set();
    for (const raw of items) {
      if (origins.length >= limit) break;
      try {
        const u = new URL(raw);
        if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password || !u.hostname) {
          invalid.push(raw);
          continue;
        }
        if (!seen.has(u.origin)) {
          seen.add(u.origin);
          origins.push(u.origin);
        }
      } catch (e) {
        invalid.push(raw);
      }
    }
    return { origins, invalid };
  }

  /** Extract `?peers=...` from a hash route (`#/federation?peers=...`) or `location.search`. */
  function extractPeersQuery(hash, search) {
    const h = String(hash || '');
    const qi = h.indexOf('?');
    if (qi >= 0) {
      const v = new URLSearchParams(h.slice(qi + 1)).get('peers');
      if (v != null) return v;
    }
    const s = String(search || '');
    if (s) {
      const v = new URLSearchParams(s.startsWith('?') ? s.slice(1) : s).get('peers');
      if (v != null) return v;
    }
    return '';
  }

  /**
   * Summarize agreement across `local` and `peers` hub snapshots
   * (`{ origin, chain, federation_id, height, error }`).
   */
  function compareFederationPeers(local, peers) {
    const list = Array.isArray(peers) ? peers : [];
    const valid = [local, ...list].filter((h) => h && !h.error && h.chain != null);
    const chains = new Set(valid.map((h) => h.chain));
    const feds = new Set(valid.map((h) => h.federation_id ?? null));
    const heights = valid.map((h) => h.height).filter((h) => typeof h === 'number' && Number.isFinite(h));
    const minHeight = heights.length ? Math.min(...heights) : null;
    const maxHeight = heights.length ? Math.max(...heights) : null;
    const heightSpread = heights.length ? maxHeight - minHeight : null;
    return {
      comparedCount: list.filter((p) => p && !p.error).length,
      totalPeers: list.length,
      chainAgree: valid.length > 0 && chains.size === 1,
      federationAgree: valid.length > 0 && feds.size === 1,
      hasFederation: Boolean(local && local.federation_id != null),
      heightAgree: heights.length > 0 && heightSpread === 0,
      heightSpread,
      minHeight,
      maxHeight,
    };
  }

  // ---- eHash, payout mode B (B#8; crates/hubledger/src/ehash.rs) ----
  //
  // Cashu NUT-00 BDHKE and tokens, NUT-02 keyset ids, NUT-12 DLEQ proofs, and the
  // hub's keysets and audit ids. Points are affine [x, y] BigInt pairs, null at
  // infinity; bytes in and out are Uint8Arrays.

  const EHASH = {
    DOMAIN: 'Secp256k1_HashToCurve_Cashu_',
    MAX_TOKEN_LEN: 131072,
    MAX_PROOFS: 256,
    MAX_SECRET_LEN: 512,
    MAX_MINT_URL_LEN: 1024,
    MAX_UNIT_LEN: 32,
    MAX_MEMO_LEN: 4096,
    MAX_WITNESS_LEN: 4096,
    MAX_CBOR_DEPTH: 64,
    MAX_JSON_DEPTH: 64,
  };

  function hmacSha256(key, data) {
    const k = new Uint8Array(64);
    k.set(key.length > 64 ? sha256(key) : key);
    const pad = (x) => k.map((b) => b ^ x);
    return sha256(concat(pad(0x5c), sha256(concat(pad(0x36), data))));
  }

  const toJ = (p) => (p ? [p[0], p[1], 1n] : null);
  const ptAdd = (p, q) => affine(jAdd(toJ(p), toJ(q)));
  const ptMul = (p, k) => (p ? affine(jMul(p, mod(k, N))) : null);
  const ptNeg = (p) => (p ? [p[0], mod(-p[1])] : null);

  /** A SEC1 compressed point (02/03 || x), or null. */
  function pointDecode(b) {
    if (!b || b.length !== 33 || (b[0] !== 2 && b[0] !== 3)) return null;
    const pt = liftX(beInt(b.subarray(1)));
    if (!pt) return null;
    return BigInt(b[0] & 1) === (pt[1] & 1n) ? pt : [pt[0], P - pt[1]];
  }

  const pointCompressed = (p) => concat(new Uint8Array([2 | Number(p[1] & 1n)]), be32(p[0]));
  const pointUncompressed = (p) => concat(new Uint8Array([4]), be32(p[0]), be32(p[1]));

  function hashToCurve(secret) {
    const msg = sha256(concat(utf8(EHASH.DOMAIN), secret));
    for (let c = 0; c < 65536; c++) {
      const ctr = new Uint8Array([c & 0xff, c >> 8, 0, 0]);
      const pt = pointDecode(concat(new Uint8Array([2]), sha256(concat(msg, ctr))));
      if (pt) return pt;
    }
    throw new Error('no point for this secret');
  }

  /** NUT-12 hash(R1, R2, A, C_): SHA-256 over the lowercase hex of the uncompressed points. */
  const hashE = (pts) => sha256(utf8(pts.map((p) => hex(pointUncompressed(p))).join('')));

  /** NUT-12 deterministic proof that log_G(A) == log_B_(C_), for the scalar a (a BigInt). */
  function dleqSign(a, B) {
    const A = ptMul(G, a);
    const C = ptMul(B, a);
    const data = concat(utf8('Cashu_DLEQ_R_v1'), pointUncompressed(A), pointUncompressed(B), pointUncompressed(C));
    for (let ctr = 0; ctr < 256; ctr++) {
      const r = beInt(hmacSha256(be32(a), concat(data, new Uint8Array([ctr]))));
      if (r <= 0n || r >= N) continue;
      const e = hashE([ptMul(G, r), ptMul(B, r), A, C]);
      const s = mod(r + beInt(e) * a, N);
      // An e of 0 or past n, or an s of 0: the next counter, as Rust does.
      if (beInt(e) <= 0n || beInt(e) >= N || s === 0n) continue;
      return { C_: C, e, s: be32(s) };
    }
    throw new Error('no DLEQ nonce');
  }

  function dleqVerify(A, B, C, e, s) {
    if (!e || !s || e.length !== 32 || s.length !== 32) return false;
    const ei = beInt(e);
    const si = beInt(s);
    if (!A || !B || !C || ei <= 0n || ei >= N || si <= 0n || si >= N) return false;
    const R1 = ptAdd(ptMul(G, si), ptNeg(ptMul(A, ei)));
    const R2 = ptAdd(ptMul(B, si), ptNeg(ptMul(C, ei)));
    return Boolean(R1 && R2) && eq(hashE([R1, R2, A, C]), e);
  }

  /** NUT-00 blinding, B_ = Y + rG, and unblinding, C = C_ - rA (r a BigInt). */
  /** null for an r outside 1..n or a missing point, and at the point at infinity. */
  const scalarOk = (r) => typeof r === 'bigint' && r > 0n && r < N;
  const blindMessage = (secret, r) => (scalarOk(r) ? ptAdd(hashToCurve(secret), ptMul(G, r)) : null);
  const unblindSignature = (Cb, r, A) => (Cb && A && scalarOk(r) ? ptAdd(Cb, ptNeg(ptMul(A, r))) : null);

  /** Carol's check of a proof passed on with its DLEQ: B_ = Y + rG, C_ = C + rA. */
  function dleqVerifyProof(A, secret, C, e, s, r) {
    if (!r || r.length !== 32) return false;
    const ri = beInt(r);
    if (!A || !C || ri <= 0n || ri >= N) return false;
    const B = ptAdd(hashToCurve(secret), ptMul(G, ri));
    const Cb = ptAdd(C, ptMul(A, ri));
    return Boolean(B && Cb) && dleqVerify(A, B, Cb, e, s);
  }

  /** keys: { "<amount>": "<compressed hex>" }, amounts as decimal strings. */
  const sortedKeys = (keys) =>
    Object.entries(keys).sort((x, y) => (BigInt(x[0]) < BigInt(y[0]) ? -1 : BigInt(x[0]) > BigInt(y[0]) ? 1 : 0));

  const keysetIdV1 = (keys) => '00' + hex(sha256(concat(...sortedKeys(keys).map(([, p]) => unhex(p))))).slice(0, 14);

  function keysetIdV2(keys, unit, inputFeePpk, finalExpiry) {
    let pre = sortedKeys(keys).map(([a, p]) => a + ':' + p.toLowerCase()).join(',') + '|unit:' + unit;
    if (inputFeePpk) pre += '|input_fee_ppk:' + inputFeePpk;
    if (finalExpiry) pre += '|final_expiry:' + finalExpiry;
    return '01' + hex(sha256(utf8(pre)));
  }

  const le32 = (n) => new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
  const le64 = (n) => {
    const out = new Uint8Array(8);
    let v = BigInt(n);
    for (let i = 0; i < 8; i++, v >>= 8n) out[i] = Number(v & 0xffn);
    return out;
  };

  function compactSize(n) {
    if (n < 0xfd) return new Uint8Array([n]);
    if (n <= 0xffff) return new Uint8Array([0xfd, n & 0xff, n >> 8]);
    return concat(new Uint8Array([0xfe]), le32(n));
  }

  /** The day's keyset for a chain, from a 32-byte seed: { id, keys: { amount: { secret, pub } }, pubs }. */
  function deriveKeyset(seed, chain, day) {
    const keys = {};
    const pubs = {};
    for (let i = 0; i < 32; i++) {
      let k = 0n;
      for (let ctr = 0; ctr < 256 && !k; ctr++) {
        const c = beInt(taggedHash('hashbridge/ehash-key', concat(seed, utf8(chain), new Uint8Array([0]), le32(day), new Uint8Array([i, ctr]))));
        if (c > 0n && c < N) k = c;
      }
      const amount = (1n << BigInt(i)).toString();
      const pub = ptMul(G, k);
      keys[amount] = { secret: k, pub };
      pubs[amount] = hex(pointCompressed(pub));
    }
    return { id: keysetIdV2(pubs, 'sat'), keys, pubs };
  }

  /** Unsigned byte order, as Rust sorts [u8; 33] (never the locale's collation). */
  function cmpBytes(a, b) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  }

  /** hubledger::ehash::issuance_id; outputs: [{ amount, B_ (33 bytes) }]. */
  function issuanceId(npub, keysetId, outputs) {
    const outs = outputs.slice().sort((x, y) => {
      const d = cmpBytes(x.B_, y.B_);
      return d || (BigInt(x.amount) < BigInt(y.amount) ? -1 : BigInt(x.amount) > BigInt(y.amount) ? 1 : 0);
    });
    const id = utf8(keysetId);
    const body = concat(npub, compactSize(id.length), id, compactSize(outs.length), ...outs.map((o) => concat(le64(o.amount), o.B_)));
    return taggedHash('hashbridge/ehash-issuance', body);
  }

  /** hubledger::ehash::redeem_id; the Ys are sorted here. */
  function redeemId(ys, script) {
    const sorted = ys.slice().sort(cmpBytes);
    return taggedHash('hashbridge/ehash-redeem-id', concat(compactSize(sorted.length), ...sorted, compactSize(script.length), script));
  }

  const redemptionAccount = (rid) => taggedHash('hashbridge/ehash-redeem', rid);

  /** hubledger::ehash::swap_origin; ys and outputs ({ amount, B_ }) are sorted here. */
  function swapOrigin(ys, outputs) {
    const sorted = ys.slice().sort(cmpBytes);
    const outs = outputs.slice().sort((x, y) => {
      const d = cmpBytes(x.B_, y.B_);
      return d || (BigInt(x.amount) < BigInt(y.amount) ? -1 : BigInt(x.amount) > BigInt(y.amount) ? 1 : 0);
    });
    const body = concat(compactSize(sorted.length), ...sorted, compactSize(outs.length), ...outs.map((o) => concat(le64(o.amount), o.B_)));
    return taggedHash('hashbridge/ehash-swap', body);
  }

  /** hubledger::ehash::ehash_account: the hub's eHash pseudo-account. */
  const ehashAccount = () => taggedHash('hashbridge/ehash-account', utf8('v1'));

  /** hubledger::ehash::keys_hash; keys: { "amount": "pubkey hex" }. */
  const keysHash = (keys) => sha256(utf8(Object.keys(keys).sort((a, b) => {
    const x = BigInt(a), y = BigInt(b);
    return x < y ? -1 : x > y ? 1 : 0;
  }).map((a) => `${a}:${keys[a]}`).join(',')));

  /** A NUT-10 well-known secret (a JSON array after optional ASCII whitespace). */
  const isStructuredSecret = (s) => s.replace(/^[ \t\n\r\f]*/, '').startsWith('[');

  /** A binding's payout mode (nostr.rs PayoutMode::from_tags): 'A', 'B', or null when refused. */
  function bindingMode(tags) {
    const modes = tags.filter((t) => t[0] === 'mode');
    if (!modes.length) return 'A';
    if (modes.length > 1 || (modes[0][1] !== 'A' && modes[0][1] !== 'B')) return null;
    return modes[0][1];
  }

  // -- tokens (NUT-00): cashuA (V3, JSON) and cashuB (V4, CBOR) parsed, V4 encoded.
  //    What is accepted is what hubledger accepts (ciborium and serde_json): see
  //    the tokens in fixtures/v1/ehash.json.

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  function b64urlDecode(s) {
    s = s.endsWith('==') ? s.slice(0, -2) : s.endsWith('=') ? s.slice(0, -1) : s;
    if (s.length % 4 === 1) throw new Error('base64');
    const out = [];
    let acc = 0;
    let bits = 0;
    for (const ch of s) {
      const v = B64.indexOf(ch === '+' ? '-' : ch === '/' ? '_' : ch);
      if (v < 0) throw new Error('base64');
      acc = ((acc << 6) | v) & 0xffff;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 0xff);
      }
    }
    return new Uint8Array(out);
  }

  function b64urlEncode(b) {
    let s = '';
    for (let i = 0; i < b.length; i += 3) {
      const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
      for (let j = 0; j < 4; j++) s += j <= b.length - i ? B64[(n >> (18 - 6 * j)) & 63] : '=';
    }
    return s;
  }

  const tokenErr = (m) => {
    throw new Error('token: ' + m);
  };

  /**
   * CBOR as ciborium reads a token into a Value: definite and indefinite lengths,
   * integers (BigInt), { bytes }, strings, arrays, { map: [[k, v]] }, { tag, value }
   * (except a bignum of at most 16 definite bytes that fits a u64, an integer),
   * { float }, and { simple } for false, true, null and undefined. Arrays, maps and
   * tags nest at most MAX_CBOR_DEPTH deep.
   */
  function cborDecode(b) {
    let pos = 0;
    const BREAK = {};
    const room = () => BigInt(b.length - pos);
    const take = (n) => {
      if (n > room()) tokenErr('CBOR truncated');
      pos += Number(n);
      return b.subarray(pos - Number(n), pos);
    };
    const arg = (ai) => {
      if (ai < 24) return BigInt(ai);
      if (ai <= 27) return beInt(take(BigInt(1 << (ai - 24))));
      return tokenErr('CBOR length');
    };
    const td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    function string(major, ai) {
      if (ai !== 31) return { raw: take(arg(ai)).slice(), chunked: false };
      const parts = [];
      for (;;) {
        const c = take(1n)[0];
        if (c === 0xff) return { raw: concat(...parts), chunked: true };
        if (c >> 5 !== major || (c & 31) === 31) tokenErr('CBOR chunk');
        parts.push(take(arg(c & 31)));
      }
    }
    function item(depth, allowBreak) {
      const ib = take(1n)[0];
      const major = ib >> 5;
      const ai = ib & 31;
      if (ib === 0xff) return allowBreak ? BREAK : tokenErr('CBOR break');
      if (major === 0) return arg(ai);
      if (major === 1) return -1n - arg(ai);
      if (major === 2) {
        const { raw, chunked } = string(2, ai);
        return { bytes: raw, chunked };
      }
      if (major === 3) {
        try {
          return td.decode(string(3, ai).raw);
        } catch (e) {
          return tokenErr('CBOR text');
        }
      }
      if (major === 7) {
        if (ai >= 20 && ai <= 23) return { simple: ai };
        if (ai >= 25 && ai <= 27) {
          take(BigInt(1 << (ai - 24)));
          return { float: true };
        }
        return tokenErr('CBOR simple value');
      }
      if (depth + 1 > EHASH.MAX_CBOR_DEPTH) tokenErr('CBOR nested too deep');
      if (major === 6) {
        const tag = arg(ai);
        const v = item(depth + 1);
        if ((tag === 2n || tag === 3n) && v && v.bytes && !v.chunked && v.bytes.length <= 16) {
          const n = beInt(v.bytes);
          if (n < 1n << 64n) return tag === 2n ? n : -1n - n;
        }
        return { tag, value: v };
      }
      const out = [];
      if (ai === 31) {
        for (;;) {
          const k = item(depth + 1, true);
          if (k === BREAK) break;
          out.push(major === 5 ? [k, item(depth + 1)] : k);
        }
      } else {
        const n = arg(ai);
        if ((major === 5 ? 2n * n : n) > room()) tokenErr('CBOR truncated');
        for (let i = 0n; i < n; i++) out.push(major === 5 ? [item(depth + 1), item(depth + 1)] : item(depth + 1));
      }
      return major === 5 ? { map: out } : out;
    }
    const v = item(0);
    if (pos !== b.length) tokenErr('bytes after the token');
    return v;
  }

  /** A CBOR map's text keys in known, each at most once; other keys ignored. */
  function cborFields(v, known) {
    if (!v || !v.map) tokenErr('expected a map');
    const out = Object.create(null);
    for (const [k, val] of v.map) {
      if (typeof k === 'string' && known.includes(k)) {
        if (k in out) tokenErr('duplicate key ' + k);
        out[k] = val;
      }
    }
    return out;
  }

  const isBytes = (v, n) => Boolean(v && v.bytes && (n === undefined || v.bytes.length === n));

  function cborEncode(x) {
    const head = (major, n) => {
      n = BigInt(n);
      if (n < 24n) return new Uint8Array([(major << 5) | Number(n)]);
      for (const [ai, size] of [[24, 1], [25, 2], [26, 4], [27, 8]]) {
        if (n < 1n << BigInt(8 * size)) {
          const out = new Uint8Array(1 + size);
          out[0] = (major << 5) | ai;
          for (let i = 0; i < size; i++) out[size - i] = Number((n >> BigInt(8 * i)) & 0xffn);
          return out;
        }
      }
      throw new Error('CBOR integer');
    };
    if (typeof x === 'number' || typeof x === 'bigint') return head(0, x);
    if (x instanceof Uint8Array) return concat(head(2, x.length), x);
    if (typeof x === 'string') {
      const b = utf8(x);
      return concat(head(3, b.length), b);
    }
    if (Array.isArray(x)) return concat(head(4, x.length), ...x.map(cborEncode));
    const es = Object.entries(x);
    return concat(head(5, es.length), ...es.map(([k, v]) => concat(cborEncode(k), cborEncode(v))));
  }

  const keysetIdOk = (s) =>
    typeof s === 'string' && /^[0-9a-f]*$/.test(s) && ((s.length === 16 && /^0[01]/.test(s)) || (s.length === 66 && s.startsWith('01')));
  const utf8Len = (s) => utf8(s).length;
  const safeAmount = (a) => (a <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(a) : a);

  function checkToken(t) {
    if (t.proofs.length < 1 || t.proofs.length > EHASH.MAX_PROOFS) tokenErr('proof count');
    if (utf8Len(t.mint) < 1 || utf8Len(t.mint) > EHASH.MAX_MINT_URL_LEN) tokenErr('mint');
    if (utf8Len(t.unit) < 1 || utf8Len(t.unit) > EHASH.MAX_UNIT_LEN) tokenErr('unit');
    if (t.memo != null && utf8Len(t.memo) > EHASH.MAX_MEMO_LEN) tokenErr('memo');
    let sum = 0n;
    for (const p of t.proofs) {
      const a = BigInt(p.amount);
      if (a <= 0n || a >= 1n << 64n || (a & (a - 1n)) !== 0n) tokenErr('amount');
      const n = utf8Len(p.secret);
      if (n < 1 || n > EHASH.MAX_SECRET_LEN || isStructuredSecret(p.secret)) tokenErr('secret');
      if (p.witness != null && utf8Len(p.witness) > EHASH.MAX_WITNESS_LEN) tokenErr('witness');
      sum += a;
    }
    if (sum >= 1n << 64n) tokenErr('proof amounts sum past 2^64 - 1');
    return t;
  }

  // cashuA JSON, read as serde_json reads it into hubledger's structs: a known
  // field twice, or a lone surrogate in a known field's string or in any key of a
  // struct, is refused; unknown fields are skipped whatever they hold, but every
  // string must still be valid JSON (escapes, no control characters).

  const loneSurrogate = (s) => /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);

  /** hubledger::ehash::json_too_deep. */
  function jsonTooDeep(s, limit) {
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (const c of s) {
      if (inStr) {
        if (esc) esc = false;
        else if (c === '\\') esc = true;
        else if (c === '"') inStr = false;
        continue;
      }
      if (c === '"') inStr = true;
      else if (c === '[' || c === '{') {
        if (++depth > limit) return true;
      } else if (c === ']' || c === '}') depth = Math.max(depth - 1, 0);
    }
    return false;
  }

  /** Every string lexeme in parseRaw's tree is JSON.parse'd once: bad escapes and control characters throw. */
  function jsonStringsValid(node) {
    if (node.t === 'a') node.items.forEach(jsonStringsValid);
    else if (node.t === 'o') node.entries.forEach((e) => jsonStringsValid(e[2]));
    else if (node.raw[0] === '"') JSON.parse(node.raw);
  }

  function jStruct(node, known) {
    if (!node || node.t !== 'o') tokenErr('expected an object');
    const out = Object.create(null);
    for (const [k, , v] of node.entries) {
      if (loneSurrogate(k)) tokenErr('lone surrogate');
      if (known.includes(k)) {
        if (k in out) tokenErr('duplicate field ' + k);
        out[k] = v;
      }
    }
    return out;
  }

  const jNull = (node) => !node || (node.t === 's' && node.raw === 'null');

  function jText(node, optional) {
    if (optional && jNull(node)) return null;
    if (!node || node.t !== 's' || node.raw[0] !== '"') tokenErr('expected a string');
    const s = JSON.parse(node.raw);
    if (loneSurrogate(s)) tokenErr('lone surrogate');
    return s;
  }

  function jHex(node, bytes) {
    const s = jText(node);
    if (s.length !== 2 * bytes || /[^0-9a-fA-F]/.test(s)) tokenErr('hex');
    return s.toLowerCase();
  }

  function proofFromJson(node) {
    const f = jStruct(node, ['amount', 'id', 'secret', 'C', 'dleq', 'witness']);
    const am = f.amount;
    if (!am || am.t !== 's' || !/^(?:0|[1-9]\d*)$/.test(am.raw)) tokenErr('amount');
    const amount = BigInt(am.raw);
    if (amount >= 1n << 64n) tokenErr('amount');
    const id = jText(f.id);
    if (!keysetIdOk(id)) tokenErr('id');
    const C = jHex(f.C, 33);
    if (!pointDecode(unhex(C))) tokenErr('C');
    const out = { amount: safeAmount(amount), id, secret: jText(f.secret), C };
    if (!jNull(f.dleq)) {
      const d = jStruct(f.dleq, ['e', 's', 'r']);
      out.dleq = { e: jHex(d.e, 32), s: jHex(d.s, 32), r: jHex(d.r, 32) };
    }
    const w = jText(f.witness, true);
    if (w != null) out.witness = w;
    return out;
  }

  function parseV3(body) {
    let tree;
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
      if (jsonTooDeep(text, EHASH.MAX_JSON_DEPTH)) tokenErr('V3 JSON nests too deep');
      tree = parseRaw(text);
      jsonStringsValid(tree);
    } catch (e) {
      tokenErr('V3 JSON');
    }
    const top = jStruct(tree, ['token', 'unit', 'memo']);
    if (!top.token || top.token.t !== 'a') tokenErr('V3 entries');
    const entries = top.token.items.map((e) => jStruct(e, ['mint', 'proofs']));
    if (!entries.length) tokenErr('V3 entries');
    const mints = entries.map((e) => jText(e.mint));
    if (entries.some((e) => !e.proofs || e.proofs.t !== 'a')) tokenErr('V3 proofs');
    if (mints.some((m) => m !== mints[0])) tokenErr('V3 from more than one mint');
    const unit = jText(top.unit, true);
    const memo = jText(top.memo, true);
    return {
      mint: mints[0],
      unit: unit == null ? 'sat' : unit,
      memo,
      proofs: entries.flatMap((e) => e.proofs.items.map(proofFromJson)),
    };
  }

  function parseV4(body) {
    const top = cborFields(cborDecode(body), ['t', 'd', 'm', 'u']);
    if (!Array.isArray(top.t)) tokenErr('t');
    const proofs = [];
    for (const g of top.t) {
      const gf = cborFields(g, ['i', 'p']);
      if (!isBytes(gf.i) || (gf.i.bytes.length !== 8 && gf.i.bytes.length !== 33) || !keysetIdOk(hex(gf.i.bytes))) tokenErr('i');
      if (!Array.isArray(gf.p)) tokenErr('p');
      for (const p of gf.p) {
        if (proofs.length === EHASH.MAX_PROOFS) tokenErr('too many proofs');
        const pf = cborFields(p, ['a', 's', 'c', 'd', 'w']);
        if (typeof pf.a !== 'bigint' || pf.a < 0n || typeof pf.s !== 'string') tokenErr('a or s');
        if (!isBytes(pf.c) || !pointDecode(pf.c.bytes)) tokenErr('c');
        const out = { amount: safeAmount(pf.a), id: hex(gf.i.bytes), secret: pf.s, C: hex(pf.c.bytes) };
        if ('d' in pf) {
          const df = cborFields(pf.d, ['e', 's', 'r']);
          for (const k of 'esr') if (!isBytes(df[k], 32)) tokenErr('d');
          out.dleq = { e: hex(df.e.bytes), s: hex(df.s.bytes), r: hex(df.r.bytes) };
        }
        if ('w' in pf) {
          if (typeof pf.w !== 'string') tokenErr('w');
          out.witness = pf.w;
        }
        proofs.push(out);
      }
    }
    if (typeof top.m !== 'string' || typeof top.u !== 'string') tokenErr('m or u');
    if ('d' in top && typeof top.d !== 'string') tokenErr('d');
    return { mint: top.m, unit: top.u, memo: 'd' in top ? top.d : null, proofs };
  }

  /** hubledger::ehash::parse_token: { mint, unit, memo, proofs: [NUT-00 JSON proofs] }, or throws. */
  function parseToken(s) {
    if (utf8Len(s) > EHASH.MAX_TOKEN_LEN) tokenErr('too long');
    if (s.startsWith('cashuA')) return checkToken(parseV3(b64urlDecode(s.slice(6))));
    if (s.startsWith('cashuB')) return checkToken(parseV4(b64urlDecode(s.slice(6))));
    return tokenErr('prefix');
  }

  /** hubledger::ehash::encode_token_v4 (the key order and padding pin the bytes). */
  function encodeTokenV4(t) {
    checkToken(t);
    const groups = new Map();
    for (const p of t.proofs) {
      const m = { a: BigInt(p.amount), s: p.secret, c: unhex(p.C) };
      if (p.dleq) m.d = { e: unhex(p.dleq.e), s: unhex(p.dleq.s), r: unhex(p.dleq.r) };
      if (p.witness != null) m.w = p.witness;
      if (!groups.has(p.id)) groups.set(p.id, []);
      groups.get(p.id).push(m);
    }
    const top = { t: [...groups].map(([i, p]) => ({ i: unhex(i), p })) };
    if (t.memo != null) top.d = t.memo;
    top.m = t.mint;
    top.u = t.unit;
    const out = 'cashuB' + b64urlEncode(cborEncode(top));
    if (out.length > EHASH.MAX_TOKEN_LEN) tokenErr('encoded token too long');
    return out;
  }

  function workCredit(state, weight, q, alpha, threshold, miner = 0) {
    const scores = new Map(state.scores);
    const one = 1n << 64n;
    let {d, total, carry, quanta, gen} = state;
    const sum = carry + weight;
    let n = sum / q;
    if (n >= 1n << 20n) throw new Error('excessive work');
    quanta += n;
    carry = sum % q;
    function advance(x, k) {
      for (let a = alpha; k; k >>= 1n, a = a*a >> 64n) if (k & 1n) x = x*a >> 64n;
      return x || 1n;
    }
    let rescale = null;
    if (advance(d, n) < 1n << threshold) {
      let lo = 1n, hi = n;
      while (lo < hi) {
        const mid = (lo + hi) / 2n;
        if (advance(d, mid) < 1n << threshold) hi = mid;
        else lo = mid + 1n;
      }
      const factor = advance(d, lo);
      for (const [id, score] of scores) scores.set(id, score * factor >> 64n);
      rescale = {scale_gen_old: gen, scale_gen_new: gen+1, factor_fp: String(factor)};
      gen++;
      n -= lo;
      d = one;
    }
    d = advance(d, n);
    scores.set(miner, (scores.get(miner) || 0n) + (weight << 64n) / d);
    total = 0n;
    for (const score of scores.values()) total += score;
    return {d, total, scores, carry, quanta, gen, rescale};
  }

  function autoValue(chain, day, params, lag = 1) {
    if (lag === 1 && day === 0) throw new Error('day 0 has no day before it');
    const source = Math.max(0, day - lag);
    const median = xs => xs.slice().sort((a, b) => a < b ? -1 : a > b ? 1 : 0)[xs.length >> 1];
    const mtps = chain.map((_, i) => median(chain.slice(Math.max(0, i - 10), i + 1).map(x => x.time)));
    const hi = day < lag ? 0 : mtps.findIndex(t => t >= (source + 1) * 86400);
    if (day >= lag && (hi < 0 || hi + 10 >= chain.length || (lag === 2 && mtps[hi + 10] >= day * 86400))) return null;
    const rawLo = day < lag ? 0 : mtps.findIndex(t => t >= Math.max(0, source * 86400 - 7200));
    const lo = day < lag ? 0 : Math.min(rawLo < 0 ? hi : rawLo, hi);
    const rows = day < lag ? [] : chain.slice(lo, hi + 1).filter(x => x.time >= source * 86400 && x.time < (source + 1) * 86400);
    const btc = x => fromCompact(x.btc_bits);
    const m = rows.length ? median(rows.map(btc)) : 0n;
    const kept = rows.length ? rows.filter(x => btc(x) <= 4n * m && 4n * btc(x) >= m) : [];
    const mean = kept.length ? kept.reduce((acc, x) => acc + (btc(x) << 64n) / (fromCompact(x.bits) || 1n), 0n) / BigInt(kept.length) : null;
    const scaled = (mean || 0n) * 2592000n;
    const denom = BigInt(Math.max(params.share_interval_s, 1)) << 64n;
    const floor = Math.min(params.floor_bps, 10000);
    const raw = scaled * 10000n / (denom * BigInt(Math.max(params.target_blocks_per_month, 1)));
    const f = mean === null ? floor : (raw > 10000n ? 10000 : Math.max(floor, Number(raw)));
    const milli = scaled * 1000n / denom;
    const ref = x => x ? { height: x.height, time: x.time } : null;
    return {
      day, from_day: source, params, lo, hi, shares: kept.length, left_out: rows.length - kept.length,
      first: ref(rows[0]), last: ref(rows.at(-1)), mean_q64: mean === null ? null : String(mean),
      expected_milli: mean === null ? null : Number(milli >= 1n << 64n ? (1n << 64n) - 1n : milli),
      f_bps: f, upstream_bps: 10000 - f,
    };
  }

  const HB = {
    workCredit, autoValue,
    hex, unhex, concat, eq, utf8,
    sha256, sha256d, taggedHash, TAGS,
    schnorrVerify, schnorrSign, pubFromSecret,
    bech32Encode, bech32Decode, parsePubkey, parseSecret, npubEncode,
    looksLikeAddress, addressToScript, addressMinerId,
    decodeHeader, decodeLeaf, decodeReceipt, hubLedgerRoot, leafHash, merkleVerify,
    segwitDecode, fromBase58check, isBitcoinAddress, validPoolUser, poolAccountId, ACCOUNT_RECEIPT,
    accountReceiptBody, decodeAccountReceipt, verifyAccountReceipt, accountReceiptFromJson,
    fromCompact, fromCompactChecked, accountMeetsPoolTarget, accountShareWeight,
    receiptMeetsLocalTarget, receiptShareWeight, termsBpsProblems, arrangementsProblem, termsArrangements,
    parseRaw, canonicalOf, verifyEnvelope,
    eventId, signEvent, verifyEvent, keyChainEnd, nip98Template, nip98Header, forHub, HTTP_AUTH,
    tomlString, pacer, poolProtocol, upstreamPool, ehashBanner, parsePeerOrigins, extractPeersQuery, compareFederationPeers,
    EHASH, hmacSha256, pointDecode, pointCompressed, pointUncompressed, hashToCurve, hashE, blindMessage,
    unblindSignature, dleqSign, dleqVerify,
    dleqVerifyProof, keysetIdV1, keysetIdV2, deriveKeyset, issuanceId, redeemId, redemptionAccount, swapOrigin, ehashAccount, keysHash,
    isStructuredSecret, bindingMode, parseToken, encodeTokenV4, b64urlDecode, b64urlEncode,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = HB;
  else root.HB = HB;
})(typeof globalThis !== 'undefined' ? globalThis : this);
