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

console.log(`${n} passed`);
