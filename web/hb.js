// HashBridge client-side verification: SHA-256, BIP-340 Schnorr over secp256k1,
// bech32 npub/nsec, the hubledger byte formats, canonical JSON and the signed
// API envelope. Everything is synchronous and dependency-free so it works in an
// insecure context (crypto.subtle is unavailable over plain http on a LAN IP).
// Must match crates/hubledger: canon.rs, hash.rs, keys.rs, merkle.rs, types.rs, nostr.rs.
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
      const m = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i, i + 64));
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

  const HB = {
    hex, unhex, concat, eq, utf8,
    sha256, sha256d, taggedHash, TAGS,
    schnorrVerify, schnorrSign, pubFromSecret,
    bech32Encode, bech32Decode, parsePubkey, parseSecret, npubEncode,
    looksLikeAddress, addressToScript, addressMinerId,
    decodeHeader, decodeLeaf, decodeReceipt, hubLedgerRoot, leafHash, merkleVerify,
    parseRaw, canonicalOf, verifyEnvelope,
    eventId, signEvent, verifyEvent, keyChainEnd, nip98Template, nip98Header, forHub, HTTP_AUTH,
    tomlString, pacer, poolProtocol, upstreamPool, parsePeerOrigins, extractPeersQuery, compareFederationPeers,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = HB;
  else root.HB = HB;
})(typeof globalThis !== 'undefined' ? globalThis : this);
