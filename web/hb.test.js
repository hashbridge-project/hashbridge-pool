// Checks web/hb.js against the Rust test vectors and fixtures/v1.
// Run from the repo root: node web/hb.test.js
'use strict';
const assert = require('assert');
const path = require('path');
const HB = require('./hb.js');

const fx = (name) => require(path.join(__dirname, '..', 'fixtures', 'v1', name));
const zero = new Uint8Array(32);
let n = 0;
const test = (name, f) => {
  f();
  n++;
  console.log('ok', name);
};

test('work clock, scores, rescale and roots', () => {
  const f = fx('scoring.json');
  for (const v of [f.work_v2, f.work_v2_production]) {
    let state = {d:BigInt(v.initial_d || 1n<<64n),carry:0n,quanta:0n,total:0n,gen:0};
    for (const row of v.trace) {
      const b = HB.unhex(row.hex), h = HB.decodeHeader(b);
      assert.deepStrictEqual(h,row.header);
      assert.strictEqual(HB.hex(HB.hubLedgerRoot(b)),row.root);
      state = HB.workCredit(state,BigInt(row.weight),BigInt(h.clock.q_work),BigInt(h.clock.alpha_fp),BigInt(v.threshold),row.miner);
      const {scores, ...result} = state;
      assert.deepStrictEqual(result,{carry:BigInt(h.clock.work_carry),quanta:BigInt(h.clock.cum_work_quanta),
        d:BigInt(h.d_at_snapshot),total:BigInt(h.total_stored),gen:h.scale_gen,rescale:row.rescale});
    }
  }
});

test('both split-auto source day rules', () => {
  const f = fx('split-auto.json');
  for (const [series, lag] of [[f,1],[f.v2,2]]) {
    assert.strictEqual(series.method, 'hb-auto-' + lag);
    for (const d of series.days) assert.deepStrictEqual(HB.autoValue(f.chain,d.day,d.params,lag),d.value);
  }
});

test('sha256 empty', () => {
  assert.strictEqual(HB.hex(HB.sha256(new Uint8Array())), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  // Crosses a padding boundary.
  const b = HB.utf8('a'.repeat(119));
  assert.strictEqual(HB.hex(HB.sha256(b)), require('crypto').createHash('sha256').update(b).digest('hex'));
});

test('bip340 vector 0 (keys.rs)', () => {
  const sk = new Uint8Array(32);
  sk[31] = 3;
  assert.strictEqual(HB.hex(HB.pubFromSecret(sk)).toUpperCase(), 'F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9');
  const sig = HB.schnorrSign(sk, zero, zero);
  assert.strictEqual(
    HB.hex(sig).toUpperCase(),
    'E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0',
  );
  assert(HB.schnorrVerify(HB.pubFromSecret(sk), zero, sig));
  sig[0] ^= 1;
  assert(!HB.schnorrVerify(HB.pubFromSecret(sk), zero, sig));
});

test('keys.json: npub and seed rule', () => {
  const k = fx('keys.json');
  for (const m of [k.hub, ...k.miners]) {
    assert.strictEqual(HB.hex(HB.pubFromSecret(HB.unhex(m.secret))), m.pubkey);
    assert.strictEqual(HB.npubEncode(HB.unhex(m.pubkey)), m.npub);
    assert.strictEqual(HB.hex(HB.parsePubkey(m.npub)), m.pubkey);
    const nsec = HB.bech32Encode('nsec', HB.unhex(m.secret));
    assert.strictEqual(HB.hex(HB.parseSecret(nsec)), m.secret);
  }
  assert.strictEqual(HB.hex(HB.sha256(HB.utf8('fixture-hub'))), k.hub.secret);
  assert.throws(() => HB.parsePubkey(k.hub.npub.slice(0, -1) + 'q'));
});

test('receipts.json: digest, signature, deterministic signing', () => {
  const k = fx('keys.json');
  for (const r of fx('receipts.json').receipts) {
    const rc = HB.decodeReceipt(HB.unhex(r.body_hex + r.sig));
    assert.strictEqual(HB.hex(rc.digest), r.digest);
    for (const f of Object.keys(r.fields)) if (f !== 'sig') assert.strictEqual(String(rc[f]), String(r.fields[f]), f);
    assert(HB.schnorrVerify(HB.unhex(rc.hub_npub), rc.digest, rc.sig));
    assert.strictEqual(HB.hex(HB.schnorrSign(HB.unhex(k.hub.secret), rc.digest, zero)), r.sig);
  }
});

test('receipts-pow.json: PoW target check and weight parity', () => {
  const k = fx('keys.json');
  const rows = fx('receipts-pow.json').receipts;
  assert(rows.some((r) => r.meets_local_target === true));
  for (const r of rows) {
    const rc = HB.decodeReceipt(HB.unhex(r.body_hex + r.sig));
    assert.strictEqual(HB.hex(rc.digest), r.digest);
    assert(HB.schnorrVerify(HB.unhex(rc.hub_npub), rc.digest, rc.sig));
    assert.strictEqual(HB.hex(HB.schnorrSign(HB.unhex(k.hub.secret), rc.digest, zero)), r.sig);
    assert.strictEqual(HB.receiptMeetsLocalTarget(rc), r.meets_local_target, r.why);
    const w = HB.receiptShareWeight(rc);
    assert.strictEqual(w === null ? null : String(w), r.share_weight, r.why);
  }
});

test('snapshots.json: rule 3 hash and rule 4 paths', () => {
  for (const s of fx('snapshots.json').snapshots) {
    const hb = HB.unhex(s.header_hex);
    assert.deepStrictEqual(HB.decodeHeader(hb), s.header);
    assert.strictEqual(HB.hex(HB.hubLedgerRoot(hb)), s.hub_ledger_root);
    s.leaves.forEach((l, i) => {
      assert.deepStrictEqual(HB.decodeLeaf(HB.unhex(l.hex), s.header.version), l.fields);
      assert.throws(() => HB.decodeLeaf(HB.unhex(l.hex), 3 - s.header.version));
      const h = HB.leafHash(HB.unhex(l.hex));
      assert.strictEqual(HB.hex(h), l.hash);
      assert(HB.merkleVerify(h, s.proofs[i], HB.unhex(s.tree_root)));
      const bad = h.slice();
      bad[0] ^= 1;
      assert(!HB.merkleVerify(bad, s.proofs[i], HB.unhex(s.tree_root)));
    });
  }
});

test('keys.json: a miner that mines as its address', () => {
  const k = fx('keys.json');
  assert(k.address_miners.length >= 3);
  for (const a of k.address_miners) {
    assert(HB.looksLikeAddress(a.address));
    const { hrp, script } = HB.addressToScript(a.address);
    assert.strictEqual(hrp, 'tb');
    assert.strictEqual(HB.hex(script), a.script);
    assert.strictEqual(HB.hex(HB.addressMinerId(script)), a.miner_id);
    // A checksum error anywhere is refused.
    const last = a.address.slice(-1) === 'q' ? 'p' : 'q';
    assert.throws(() => HB.addressToScript(a.address.slice(0, -1) + last));
  }
  assert(!HB.looksLikeAddress(k.hub.npub));
  assert.throws(() => HB.addressToScript('npub1abc'));
});

test('key-rotation.json: the chain the auditor follows', () => {
  const f = fx('key-rotation.json');
  for (const known of [f.keys.a, f.keys.b, f.keys.c]) {
    assert.strictEqual(HB.keyChainEnd(known, f.chain), f.current);
  }
  assert.strictEqual(HB.keyChainEnd(f.keys.stranger, f.chain), null);
  assert.strictEqual(HB.keyChainEnd(f.keys.a, []), f.keys.a);
  for (const r of f.refused) {
    if (r.why === 'takes effect before the last') continue; // the page reads no sequences
    assert.strictEqual(HB.keyChainEnd(f.keys.a, r.chain), null, r.why);
  }
});

test('canonical JSON (canon.rs sorted_and_compact)', () => {
  const t = HB.parseRaw('{"b": 1, "a": {"z": [1, {"y": "q", "x": null}], "c": "s"}}');
  assert.strictEqual(HB.canonicalOf(t), '{"a":{"c":"s","z":[1,{"x":null,"y":"q"}]},"b":1}');
  // Scalars keep their wire lexemes: serde_json prints 0.0, 1e21 and u64::MAX differently from JS.
  const u = HB.parseRaw('{"f":0.0,"g":1e21,"m":18446744073709551615,"s":"a\\"\\u0001"}');
  assert.strictEqual(HB.canonicalOf(u), '{"f":0.0,"g":1e21,"m":18446744073709551615,"s":"a\\"\\u0001"}');
});

test('envelope round trip', () => {
  const sk = HB.sha256(HB.utf8('api'));
  const bodyText = '{"x":"1","h":12.5}';
  const at = 5n;
  const le = new Uint8Array(8);
  le[0] = 5;
  const d = HB.taggedHash('hubledger/api', HB.concat(HB.utf8(HB.canonicalOf(HB.parseRaw(bodyText))), le));
  const sig = HB.hex(HB.schnorrSign(sk, d));
  const text = `{"hub_npub":"${HB.hex(HB.pubFromSecret(sk))}","api_version":1,"signed_at_ms":${at},"body":${bodyText},"sig":"${sig}"}`;
  assert(HB.verifyEnvelope(text).ok);
  assert(!HB.verifyEnvelope(text.replace('"1"', '"2"')).ok);
  assert(!HB.verifyEnvelope(text.replace('"signed_at_ms":5', '"signed_at_ms":6')).ok);
});

test('nip98 event', () => {
  const sk = HB.sha256(HB.utf8('m'));
  const ev = HB.signEvent(sk, HB.nip98Template('https://hub.example/miner/abc?x=1', 'GET', 1000));
  assert(HB.verifyEvent(ev));
  assert.strictEqual(ev.kind, 27235);
  assert.strictEqual(JSON.parse(Buffer.from(HB.nip98Header(ev).slice(6), 'base64')).id, ev.id);
});

test('a private request names its hub in the signed query', () => {
  const pk = 'ab'.repeat(32);
  assert.strictEqual(HB.forHub('/miner/npub1x', pk), `/miner/npub1x?hub=${pk}`);
  assert.strictEqual(HB.forHub('/miner/npub1x?path=upstream', pk), `/miner/npub1x?path=upstream&hub=${pk}`);
  const sk = HB.sha256(HB.utf8('m'));
  const url = 'http://192.168.1.5:8080' + HB.forHub('/miner/npub1x', pk);
  const ev = HB.signEvent(sk, HB.nip98Template(url, 'GET', 1000));
  assert(ev.tags[0][1].endsWith(`?hub=${pk}`));
});

test('toml strings: a hub value cannot add a line to the auditor config', () => {
  assert.strictEqual(HB.tomlString('wss://relay.example'), '"wss://relay.example"');
  assert.strictEqual(HB.tomlString('a"b\\c\nd\te\u0001'), '"a\\"b\\\\c\\nd\\te\\u0001"');
  const evil = HB.tomlString('wss://r"]\n[sources.bitcoind]\nrpc_url = "http://evil');
  assert(!/[\n\r]/.test(evil));
  // Its only bare quotes are the two around it.
  assert.strictEqual(evil.replace(/\\\\|\\"/g, '').split('"').length, 3);
});

test('pacer: n requests at once are spread over n / rate seconds', () => {
  let t = 1000;
  const slept = [];
  const slot = HB.pacer(4, () => t, (ms) => slept.push(ms));
  for (let i = 0; i < 5; i++) slot();
  assert.deepStrictEqual(slept, [250, 500, 750, 1000]);
  // After a quiet spell, the next goes at once.
  t += 5000;
  slept.length = 0;
  slot();
  assert.deepStrictEqual(slept, []);
});

test('ehashBanner: a minting hub warns, any other does not', () => {
  assert.strictEqual(HB.ehashBanner({ payout_modes: ['A'] }), null);
  assert.strictEqual(HB.ehashBanner({}), null);
  assert.strictEqual(HB.ehashBanner(null), null);
  assert.strictEqual(HB.ehashBanner({ payout_modes: ['A'], ehash: { hold_days: 7 } }), null);
  const t = HB.ehashBanner({
    payout_modes: ['A', 'B'],
    ehash: { experimental: true, hold_days: 7, max_outstanding_sats: 10000000 },
  });
  assert(t.startsWith('Experimental: this hub mints eHash'), t);
  assert(t.includes('at most 10000000 sats outstanding'), t);
  assert(t.includes('unminted 7 days'), t);
});

test('upstreamPool: the active pool, its label, and which backup', () => {
  const pools = [{ name: 'a', label: 'vetted' }, { name: 'b', label: 'custom' }];
  assert.strictEqual(HB.upstreamPool({ active_pool: 'a', pools }), 'a (vetted)');
  assert.strictEqual(HB.upstreamPool({ active_pool: 'b', pools }), 'b (custom), backup 1 of 1');
  assert.strictEqual(HB.upstreamPool({ pool: null, jobs: 'solo' }), null);
  assert.strictEqual(HB.upstreamPool(undefined), null);
});

test('poolProtocol and upstreamPool: SV1 and SV2 pools and upstream-fpps.json sv1 terms', () => {
  assert.strictEqual(HB.poolProtocol({ name: 'a' }), 'sv2');
  assert.strictEqual(HB.poolProtocol({ name: 'a', protocol: 'sv2' }), 'sv2');
  assert.strictEqual(HB.poolProtocol({ name: 's', protocol: 'sv1' }), 'sv1');
  assert.strictEqual(HB.poolProtocol(null), 'sv2');
  const mixed = [
    { name: 'sv2pool', label: 'vetted', protocol: 'sv2' },
    { name: 'sv1pool', label: 'custom', protocol: 'sv1' },
  ];
  assert.strictEqual(HB.upstreamPool({ active_pool: 'sv2pool', pools: mixed }), 'sv2pool (vetted)');
  assert.strictEqual(HB.upstreamPool({ active_pool: 'sv1pool', pools: mixed }), 'sv1pool (custom, SV1), backup 1 of 1');
  assert.strictEqual(HB.upstreamPool({ active_pool: 'sv1pool', pools: [mixed[1]] }), 'sv1pool (custom, SV1)');
  const fpps = fx('upstream-fpps.json');
  assert.strictEqual(fpps.terms.sv1.events.length, 2);
  for (const ev of fpps.terms.sv1.events) {
    assert(HB.verifyEvent(ev));
    const t = JSON.parse(ev.content);
    assert.strictEqual(HB.poolProtocol(t.pools[0]), 'sv1');
  }
  for (const ev of fpps.terms.events) {
    assert(HB.verifyEvent(ev));
    const t = JSON.parse(ev.content);
    assert.strictEqual(t.pools[0].protocol, undefined);
    assert.strictEqual(HB.poolProtocol(t.pools[0]), 'sv2');
  }
});

test('parsePeerOrigins: validates http/https origins, dedupes, rejects unsafe schemes', () => {
  const r = HB.parsePeerOrigins('https://hub2.example/ui/#/federation, http://127.0.0.1:8081/  https://hub2.example javascript:alert(1) ftp://bad.example https://u:p@cred.example not-a-url');
  assert.deepStrictEqual(r.origins, ['https://hub2.example', 'http://127.0.0.1:8081']);
  assert.deepStrictEqual(r.invalid, ['javascript:alert(1)', 'ftp://bad.example', 'https://u:p@cred.example', 'not-a-url']);
});

test('extractPeersQuery: reads peers from hash query or search', () => {
  assert.strictEqual(HB.extractPeersQuery('#/federation?peers=https://a.example,https://b.example', ''), 'https://a.example,https://b.example');
  assert.strictEqual(HB.extractPeersQuery('#/federation', '?peers=http://localhost:8081'), 'http://localhost:8081');
  assert.strictEqual(HB.extractPeersQuery('#/workers', ''), '');
});

test('compareFederationPeers: detects chain, federation_id, and height agreement', () => {
  const local = { origin: 'https://hub1.example', chain: 'testnet4', federation_id: 'fed1', height: 100 };
  const same = HB.compareFederationPeers(local, [
    { origin: 'https://hub2.example', chain: 'testnet4', federation_id: 'fed1', height: 100 },
  ]);
  assert.strictEqual(same.chainAgree, true);
  assert.strictEqual(same.federationAgree, true);
  assert.strictEqual(same.heightAgree, true);
  assert.strictEqual(same.heightSpread, 0);

  const diff = HB.compareFederationPeers(local, [
    { origin: 'https://hub2.example', chain: 'testnet4', federation_id: 'fed2', height: 99 },
    { origin: 'https://hub3.example', error: 'timeout' },
  ]);
  assert.strictEqual(diff.comparedCount, 1);
  assert.strictEqual(diff.totalPeers, 2);
  assert.strictEqual(diff.chainAgree, true);
  assert.strictEqual(diff.federationAgree, false);
  assert.strictEqual(diff.heightAgree, false);
  assert.strictEqual(diff.heightSpread, 1);
});

// ---- eHash (B#8): fixtures/v1/ehash.json, as tools/pyledger checks it ----

const ehash = fx('ehash.json');
const pt = (h) => HB.pointDecode(HB.unhex(h));
const ptHex = (p) => HB.hex(HB.pointCompressed(p));

test('ehash: HMAC-SHA256 (RFC 4231), hash_to_curve, blind, sign, hash_e', () => {
  for (const v of ehash.hmac_sha256) assert.strictEqual(HB.hex(HB.hmacSha256(HB.unhex(v.key), HB.unhex(v.data))), v.mac);
  for (const v of ehash.hash_to_curve) assert.strictEqual(ptHex(HB.hashToCurve(HB.unhex(v.secret_hex))), v.point);
  for (const v of ehash.blind) assert.strictEqual(ptHex(HB.blindMessage(HB.unhex(v.secret_hex), BigInt('0x' + v.r))), v.B_);
  for (const v of ehash.sign) assert.strictEqual(ptHex(HB.dleqSign(BigInt('0x' + v.k), pt(v.B_)).C_), v.C_);
  assert.strictEqual(HB.hex(HB.hashE(ehash.hash_e.points.map(pt))), ehash.hash_e.e);
  assert.strictEqual(HB.pointDecode(HB.unhex('04' + '00'.repeat(32))), null);
  assert.strictEqual(HB.pointDecode(HB.unhex('02' + '00'.repeat(31) + '05')), null);
});

test('ehash: NUT-12 DLEQ proofs, deterministic and tampered', () => {
  for (const [i, v] of ehash.dleq.entries()) {
    assert.strictEqual(HB.dleqVerify(pt(v.A), pt(v.B_), pt(v.C_), HB.unhex(v.e), HB.unhex(v.s)), v.valid, 'dleq ' + i);
    if (v.a) {
      const d = HB.dleqSign(BigInt('0x' + v.a), pt(v.B_));
      assert.deepStrictEqual([ptHex(d.C_), HB.hex(d.e), HB.hex(d.s)], [v.C_, v.e, v.s]);
    }
  }
  for (const [i, v] of ehash.dleq_proofs.entries()) {
    const ok = HB.dleqVerifyProof(pt(v.A), HB.utf8(v.secret), pt(v.C), HB.unhex(v.e), HB.unhex(v.s), HB.unhex(v.r));
    assert.strictEqual(ok, v.valid, 'dleq proof ' + i);
  }
});

test('ehash: unblinding to infinity, and scalars out of range', () => {
  for (const v of ehash.unblind_infinity) assert.strictEqual(HB.unblindSignature(pt(v.C_), BigInt('0x' + v.r), pt(v.A)), null);
  const A = pt(ehash.flows[0].A);
  assert.strictEqual(HB.blindMessage(HB.utf8('x'), 0n), null);
  assert.strictEqual(HB.unblindSignature(null, 1n, A), null);
  assert.strictEqual(HB.unblindSignature(A, 0n, A), null);
});

test('ehash: issuance and redemption ids sort by bytes in every locale', () => {
  const lc = String.prototype.localeCompare;
  // Danish and Norwegian collate 'aa' after 'z'; the ids must not depend on it.
  String.prototype.localeCompare = function (that) {
    return lc.call(this, that, 'da');
  };
  try {
    const ys = ['02aa', '02ff'].map((p) => HB.unhex(p + '00'.repeat(31)));
    const id = HB.hex(HB.redeemId(ys, new Uint8Array()));
    assert.strictEqual(HB.hex(HB.redeemId(ys.slice().reverse(), new Uint8Array())), id);
    const body = HB.concat(new Uint8Array([2]), ys[0], ys[1], new Uint8Array([0]));
    assert.strictEqual(id, HB.hex(HB.taggedHash('hashbridge/ehash-redeem-id', body)));
    for (const v of ehash.issuance_ids) {
      const outs = v.outputs.map((o) => ({ amount: o.amount, B_: HB.unhex(o.B_) }));
      assert.strictEqual(HB.hex(HB.issuanceId(HB.unhex(v.npub), v.keyset_id, outs)), v.id);
    }
  } finally {
    String.prototype.localeCompare = lc;
  }
});

test('ehash: NUT-02 keyset ids and the hub keysets', () => {
  for (const v of ehash.keyset_ids) {
    const id = v.version === 1 ? HB.keysetIdV1(v.keys) : HB.keysetIdV2(v.keys, v.unit, v.input_fee_ppk, v.final_expiry);
    assert.strictEqual(id, v.id);
  }
  for (const v of ehash.keysets) {
    const k = HB.deriveKeyset(HB.unhex(v.seed), v.chain, v.day);
    assert.strictEqual(k.id, v.id);
    assert.deepStrictEqual(k.pubs, v.keys);
  }
  const k = HB.deriveKeyset(HB.unhex(ehash.keysets[0].seed), ehash.keysets[0].chain, ehash.keysets[0].day);
  for (const v of ehash.flows) {
    const key = k.keys[String(v.amount)];
    assert.strictEqual(ptHex(key.pub), v.A);
    const y = HB.hashToCurve(HB.utf8(v.secret));
    assert.strictEqual(ptHex(y), v.Y);
    const r = BigInt('0x' + v.r);
    assert.strictEqual(ptHex(HB.blindMessage(HB.utf8(v.secret), r)), v.B_);
    const d = HB.dleqSign(key.secret, pt(v.B_));
    assert.deepStrictEqual([ptHex(d.C_), HB.hex(d.e), HB.hex(d.s)], [v.C_, v.e, v.s]);
    assert.strictEqual(ptHex(HB.unblindSignature(d.C_, r, key.pub)), v.C);
    assert.deepStrictEqual(HB.dleqSign(key.secret, y).C_, pt(v.C), 'C = kY');
    assert(HB.dleqVerifyProof(key.pub, HB.utf8(v.secret), pt(v.C), d.e, d.s, HB.unhex(v.r)));
  }
});

test('ehash: cashuA / cashuB tokens parsed, re-encoded, refused', () => {
  for (const v of ehash.tokens.valid) {
    const t = HB.parseToken(v.token);
    assert.deepStrictEqual([t.mint, t.unit, t.memo], [v.mint, v.unit, v.memo]);
    // require() reads 2^63 as a double, which holds it exactly; compare as BigInt.
    const big = (ps) => ps.map((p) => ({ ...p, amount: BigInt(p.amount) }));
    assert.deepStrictEqual(big(t.proofs), big(v.proofs));
    assert.strictEqual(HB.encodeTokenV4(t), v.v4);
  }
  for (const v of ehash.tokens.invalid) assert.throws(() => HB.parseToken(v.token), /token|base64/, v.why);
  // A token re-encodes with its proofs grouped by keyset; the grouped token reads back to the same bytes.
  for (const v of ehash.tokens.valid) assert.strictEqual(HB.encodeTokenV4(HB.parseToken(v.v4)), v.v4);
  const interleaved = ehash.tokens.valid.find((v) => new Set(v.proofs.map((p) => p.id)).size > 1 && v.proofs[0].id === v.proofs[2].id);
  assert(interleaved, 'an interleaved [K1, K2, K1] token is pinned');
  assert.deepStrictEqual(HB.parseToken(interleaved.v4).proofs.map((p) => p.secret), [0, 2, 1].map((i) => interleaved.proofs[i].secret));
  assert.strictEqual(HB.b64urlEncode(HB.b64urlDecode('YWJj')), 'YWJj');
});

test('ehash: issuance and redemption ids, structured secrets, binding mode', () => {
  for (const v of ehash.issuance_ids) {
    const outs = v.outputs.map((o) => ({ amount: o.amount, B_: HB.unhex(o.B_) }));
    assert.strictEqual(HB.hex(HB.issuanceId(HB.unhex(v.npub), v.keyset_id, outs)), v.id);
  }
  for (const v of ehash.redeem_ids) {
    const rid = HB.redeemId(v.ys.map(HB.unhex), HB.unhex(v.script));
    assert.strictEqual(HB.hex(rid), v.id);
    assert.strictEqual(HB.hex(HB.redemptionAccount(rid)), v.account);
  }
  for (const v of ehash.swap_origins) {
    const outs = v.outputs.map((o) => ({ amount: o.amount, B_: HB.unhex(o.B_) }));
    assert.strictEqual(HB.hex(HB.swapOrigin(v.ys.map(HB.unhex), outs)), v.origin);
  }
  assert.strictEqual(HB.hex(HB.ehashAccount()), ehash.ehash_account);
  for (const v of ehash.keysets) assert.strictEqual(HB.hex(HB.keysHash(v.keys)), v.keys_hash);
  for (const v of ehash.structured_secrets) assert.strictEqual(HB.isStructuredSecret(v.secret), v.structured, JSON.stringify(v.secret));
  for (const v of ehash.binding_modes) assert.strictEqual(HB.bindingMode(v.tags), v.error ? null : v.mode, JSON.stringify(v.tags));
});

// ---- arrangement 2 accounts (B#6): fixtures/v1/account-receipt.json and the terms' arrangements ----

const acct = fx('account-receipt.json');

test('account: pool account ids keep case', () => {
  for (const v of acct.account_ids) {
    assert.strictEqual(HB.hex(HB.poolAccountId(v.pool_name, v.pool_user)), v.account_id);
    assert(HB.validPoolUser(v.pool_user), v.pool_user);
  }
  assert.strictEqual(new Set(acct.account_ids.map((v) => v.account_id)).size, acct.account_ids.length);
});

test('account: pool users, addresses on every network refused', () => {
  for (const u of acct.pool_users.valid) assert.strictEqual(HB.validPoolUser(u), true, JSON.stringify(u));
  for (const u of acct.pool_users.invalid) {
    assert.strictEqual(HB.validPoolUser(u.user), false, JSON.stringify(u));
    if (u.why === 'a Bitcoin address') assert.strictEqual(HB.isBitcoinAddress(u.user), true, u.user);
    if (u.why === 'a Bitcoin address and a worker') assert.strictEqual(HB.isBitcoinAddress(u.user.split('.')[0]), true, u.user);
  }
  for (const bad of [null, 7, ['alice'], { toString: () => 'alice' }]) {
    assert.strictEqual(HB.validPoolUser(bad), false);
    assert.strictEqual(HB.isBitcoinAddress(bad), false);
  }
  assert.strictEqual(HB.validPoolUser(undefined), false);
  assert.strictEqual(HB.validPoolUser('alice\n'), false);
  // keys.json's address miners are addresses too.
  for (const a of fx('keys.json').address_miners) assert.strictEqual(HB.isBitcoinAddress(a.address), true);
});

test('account: receipts, bytes, signature, JSON, pool target and weight', () => {
  const k = fx('keys.json');
  assert.strictEqual(acct.hub, k.hub.pubkey);
  for (const r of acct.receipts) {
    // require() reads a u64 past 2^53 as a rounded double; the serde text keeps it exact.
    const loaded = r.fields;
    r.fields = HB.accountReceiptFromJson(r.json);
    for (const [k, v] of Object.entries(r.fields)) {
      assert.strictEqual(typeof v === 'bigint' ? Number(v) : v, loaded[k], k);
    }
    const body = HB.accountReceiptBody(r.fields);
    assert.strictEqual(body.length, HB.ACCOUNT_RECEIPT.BODY_LEN);
    assert.strictEqual(HB.hex(body), r.body_hex, r.why);
    const d = HB.decodeAccountReceipt(HB.unhex(r.hex));
    assert.deepStrictEqual(d.fields, r.fields, r.why);
    assert.strictEqual(HB.hex(d.digest), r.digest);
    assert.strictEqual(HB.hex(d.sig), r.sig);
    assert.strictEqual(HB.hex(HB.schnorrSign(HB.unhex(k.hub.secret), d.digest, zero)), r.sig);
    assert(HB.verifyAccountReceipt(d.fields), r.why);
    assert.strictEqual(HB.accountMeetsPoolTarget(r.fields), r.meets_pool_target, r.why);
    const w = HB.accountShareWeight(r.fields);
    assert.strictEqual(w, r.share_weight === null ? null : BigInt(r.share_weight), r.why);
  }
  assert(acct.receipts.some((r) => typeof r.fields.unix_ms === 'bigint'), 'a unix_ms past 2^53 is pinned');
  assert(acct.receipts.some((r) => r.share_weight === '18446744073709551615'), 'a saturated weight is pinned');
  for (const t of acct.forged_fields) {
    assert.throws(() => HB.accountReceiptFromJson(t.json), /JSON/, t.why);
    assert.strictEqual(HB.verifyAccountReceipt(JSON.parse(t.json)), false, t.why);
  }
  for (const t of acct.accepted_json) {
    assert.deepStrictEqual(HB.accountReceiptFromJson(t.json), t.fields, t.why);
    assert.strictEqual(HB.verifyAccountReceipt(JSON.parse(t.json)), true, t.why);
  }
  for (const bad of [undefined, null, 7, 'x', [], {}]) assert.strictEqual(HB.verifyAccountReceipt(bad), false);
  for (const bad of [undefined, 7, null, {}]) assert.throws(() => HB.accountReceiptFromJson(bad), /JSON/);
  assert.throws(() => HB.accountReceiptFromJson('['.repeat(5000) + ']'.repeat(5000)), /JSON/);
  for (const bits of [-1, 2 ** 32, 0x11d00ffff, 1.5, NaN, '0x1d00ffff', null]) assert.strictEqual(HB.fromCompactChecked(bits), null, String(bits));
  for (const t of acct.tampered) {
    const d = HB.decodeAccountReceipt(HB.unhex(t.hex));
    assert.strictEqual(HB.verifyAccountReceipt(d.fields), false, t.why);
  }
  for (const t of acct.refused_bytes) assert.throws(() => HB.decodeAccountReceipt(HB.unhex(t.hex)), /account receipt/, t.why);
  for (const t of acct.refused_json) assert.throws(() => HB.accountReceiptFromJson(t.json), /JSON/, t.why);
  // A struct holding another version never verifies.
  assert.strictEqual(HB.verifyAccountReceipt({ ...acct.receipts[0].fields, version: 2 }), false);
});

test('upstream-fpps.json: arrangements [1] and [1, 2], and lists no version may hold', () => {
  const arr = fx('upstream-fpps.json').terms.arrangements;
  const lists = arr.events.map((ev) => {
    assert(HB.verifyEvent(ev));
    return JSON.parse(ev.content).arrangements;
  });
  assert.deepStrictEqual(lists, [[1], [1, 2]]);
  for (const a of lists) assert.strictEqual(HB.arrangementsProblem(a), null);
  for (const ev of fx('upstream-fpps.json').terms.events) assert.strictEqual(HB.arrangementsProblem(JSON.parse(ev.content).arrangements), null);
  for (const c of arr.invalid) {
    assert(HB.verifyEvent(c.event));
    assert.deepStrictEqual(JSON.parse(c.event.content).arrangements, c.arrangements);
    assert.strictEqual(HB.arrangementsProblem(c.arrangements), c.problems[0].why, JSON.stringify(c.arrangements));
    assert.deepStrictEqual(HB.termsArrangements(c.event.content), c.arrangements);
  }
  for (const ev of arr.events) assert.deepStrictEqual(HB.termsArrangements(ev.content), JSON.parse(ev.content).arrangements);
  for (const c of arr.unparsable) {
    assert(HB.verifyEvent(c.event));
    assert.throws(() => HB.termsArrangements(c.event.content), /terms arrangements/, c.arrangements);
  }
  for (const a of [[true], [1.5], ['1'], [null], [Symbol('x')], [Object.create(null)], 7, null]) {
    assert.notStrictEqual(HB.arrangementsProblem(a), null);
  }
});

test('parity: fromCompact edges, receipt target/PoW, terms BPS bounds, and autoValue day-0/compact', () => {
  // fromCompact matches Rust hubledger::target::from_compact across all scoring.json compact vectors.
  for (const c of fx('scoring.json').compact) {
    assert.strictEqual(HB.fromCompact(c.bits), BigInt('0x' + c.target), 'compact ' + c.bits.toString(16));
  }
  // Negative / zero mantissa -> 0n; overflow past 256 bits -> U256_MAX.
  assert.strictEqual(HB.fromCompact(0x04800001), 0n);
  assert.strictEqual(HB.fromCompact(0x23000000), 0n);
  assert.strictEqual(HB.fromCompact(0x23000001), (1n << 256n) - 1n);

  // A-H3 parity: receipt target and PoW verification.
  assert.strictEqual(HB.receiptMeetsLocalTarget({ local_target: 0x1d00ffff, share_hash: '01' + '00'.repeat(31) }), true);
  assert.strictEqual(HB.receiptMeetsLocalTarget({ local_target: 0x1d00ffff, share_hash: 'ff'.repeat(32) }), false);
  assert.strictEqual(HB.receiptShareWeight({ local_target: 0x1d00ffff }), 65536n);
  for (const bad of [0x00000000, 0x04800001, 0x23010000]) {
    assert.strictEqual(HB.receiptMeetsLocalTarget({ local_target: bad, share_hash: '00'.repeat(32) }), null);
    assert.strictEqual(HB.receiptShareWeight({ local_target: bad }), null);
  }

  // A-H1 parity: terms BPS bounds reject hub_fee_bps / donation_bps / pool_fee_bps > 10000.
  assert.deepStrictEqual(HB.termsBpsProblems({ hub_fee_bps: 10000, donation_bps: 10000, pools: [{ name: 'p', pool_fee_bps: 10000 }] }), []);
  assert.deepStrictEqual(
    HB.termsBpsProblems({ hub_fee_bps: 65535, donation_bps: 10001, pools: [{ name: 'p', pool_fee_bps: 10001 }] }),
    [
      'pool "p" has pool_fee_bps 10001 above 10000',
      'has hub_fee_bps 65535 above 10000',
      'has donation_bps 10001 above 10000',
    ],
  );

  // P-M12 parity: autoValue rejects day 0 with lag=1 (matching split_auto::compute),
  // handles day 0 and 1 with lag=2 (matching split_auto::compute_v2), and handles
  // negative/overflowing compact bits without throwing TypeError.
  const params = { share_interval_s: 10, target_blocks_per_month: 10, floor_bps: 1000 };
  assert.throws(() => HB.autoValue([], 0, params, 1), /day 0 has no day before it/);
  const v2d0 = HB.autoValue([], 0, params, 2);
  assert.strictEqual(v2d0.from_day, 0);
  assert.strictEqual(v2d0.f_bps, 1000);
  assert.strictEqual(v2d0.upstream_bps, 9000);
  assert.strictEqual(v2d0.mean_q64, null);
  const v2d1 = HB.autoValue([], 1, params, 2);
  assert.strictEqual(v2d1.from_day, 0);
  assert.strictEqual(v2d1.f_bps, 1000);

  // Chain containing a negative btc_bits (0x04800001) and an overflowing bits (0x23010000):
  // Rust from_compact maps negative -> 0 and overflow -> U256::MAX (never throws).
  const day = 10;
  const edgeChain = [];
  for (let i = 0; i < 40; i++) {
    edgeChain.push({
      height: i,
      time: (day - 1) * 86400 + i * 6000,
      bits: i === 2 ? 0x23010000 : 0x1d00ffff,
      btc_bits: i === 3 ? 0x04800001 : 0x1d00ffff,
    });
  }
  const res = HB.autoValue(edgeChain, day, params, 1);
  assert(res !== null, 'day is final');
  assert.strictEqual(res.left_out, 1, 'negative btc_bits filtered out as 0 vs median');
  assert.strictEqual(res.f_bps, 10000);
});

console.log(`${n} passed`);
