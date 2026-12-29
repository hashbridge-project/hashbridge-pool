// Checks web/app.js helpers for auditor.toml generation (Add-2) and deep
// snapshot header comparison (Add-15).
// Run from the repo root: node web/app.test.js
'use strict';
const assert = require('assert');
const app = require('./app.js');

let n = 0;
const test = (name, f) => {
  f();
  n++;
  console.log('ok', name);
};

test('bitcoindDefaultsForChain maps standard Bitcoin Core ports and cookies', () => {
  assert.deepStrictEqual(app.bitcoindDefaultsForChain('mainnet'), {
    rpcUrl: 'http://127.0.0.1:8332',
    rpcCookie: '~/.bitcoin/.cookie',
  });
  assert.deepStrictEqual(app.bitcoindDefaultsForChain('bitcoin'), {
    rpcUrl: 'http://127.0.0.1:8332',
    rpcCookie: '~/.bitcoin/.cookie',
  });
  assert.deepStrictEqual(app.bitcoindDefaultsForChain('testnet4'), {
    rpcUrl: 'http://127.0.0.1:48332',
    rpcCookie: '~/.bitcoin/testnet4/.cookie',
  });
  assert.deepStrictEqual(app.bitcoindDefaultsForChain('signet'), {
    rpcUrl: 'http://127.0.0.1:38332',
    rpcCookie: '~/.bitcoin/signet/.cookie',
  });
  assert.deepStrictEqual(app.bitcoindDefaultsForChain('regtest'), {
    rpcUrl: 'http://127.0.0.1:18443',
    rpcCookie: '~/.bitcoin/regtest/.cookie',
  });
});

test('buildAuditorToml maps chain ports/cookies and p2pool_api across modes', () => {
  const baseMiner = { binding: { addr: 'bc1qminer', donation_bps: 25 } };
  const baseSession = { npub: 'npub1miner', address: false };

  const fedMainnet = app.buildAuditorToml({
    hub: {
      chain: 'mainnet',
      mode: 'federated',
      npub: 'npub1hub',
      relays: ['wss://relay.example'],
      p2pool_api: 'https://hub.example/node',
      donation_bps: 50,
    },
    session: baseSession,
    miner: baseMiner,
    origin: 'https://hub.example',
  });
  assert(fedMainnet.includes('rpc_url = "http://127.0.0.1:8332"'));
  assert(fedMainnet.includes('rpc_cookie = "~/.bitcoin/.cookie"'));
  assert(fedMainnet.includes('p2pool_api = "https://hub.example/node"'));
  assert(!fedMainnet.includes('127.0.0.1:46884'));

  const fedBitcoin = app.buildAuditorToml({
    hub: {
      chain: 'bitcoin',
      mode: 'federated',
      npub: 'npub1hub',
      relays: [],
      p2pool_api: null,
      donation_bps: 0,
    },
    session: { npub: 'bc1qminer', address: true },
    miner: { binding: null },
    origin: 'http://127.0.0.1:8080',
  });
  assert(fedBitcoin.includes('rpc_url = "http://127.0.0.1:8332"'));
  assert(fedBitcoin.includes('rpc_cookie = "~/.bitcoin/.cookie"'));
  assert(fedBitcoin.includes('# p2pool_api = '));
  assert(!/^p2pool_api\s*=/m.test(fedBitcoin));
  assert(!fedBitcoin.includes('127.0.0.1:46884'));

  const standalone = app.buildAuditorToml({
    hub: {
      chain: 'testnet4',
      mode: 'standalone',
      npub: 'npub1hub',
      relays: [],
      p2pool_api: 'https://ignored.example/node',
      donation_bps: 0,
    },
    session: baseSession,
    miner: baseMiner,
    origin: 'http://127.0.0.1:8080',
  });
  assert(standalone.includes('rpc_url = "http://127.0.0.1:48332"'));
  assert(standalone.includes('rpc_cookie = "~/.bitcoin/testnet4/.cookie"'));
  assert(!standalone.includes('p2pool_api'));

  const signet = app.buildAuditorToml({
    hub: {
      chain: 'signet',
      mode: 'standalone',
      npub: 'npub1hub',
      relays: [],
      donation_bps: 0,
    },
    session: baseSession,
    miner: baseMiner,
    origin: 'http://127.0.0.1:8080',
  });
  assert(signet.includes('rpc_url = "http://127.0.0.1:38332"'));
  assert(signet.includes('rpc_cookie = "~/.bitcoin/signet/.cookie"'));

  const regtest = app.buildAuditorToml({
    hub: {
      chain: 'regtest',
      mode: 'standalone',
      npub: 'npub1hub',
      relays: [],
      donation_bps: 0,
    },
    session: baseSession,
    miner: baseMiner,
    origin: 'http://127.0.0.1:8080',
  });
  assert(regtest.includes('rpc_url = "http://127.0.0.1:18443"'));
  assert(regtest.includes('rpc_cookie = "~/.bitcoin/regtest/.cookie"'));
});

test('buildAuditorToml TOML-escapes hub-supplied strings safely', () => {
  const toml = app.buildAuditorToml({
    hub: {
      chain: 'signet"\n[evil]\nx="1',
      mode: 'federated',
      npub: 'npub1"\\test',
      relays: ['wss://r"\n[x]'],
      p2pool_api: 'https://hub.example/node"\n[evil]\nx="1',
      donation_bps: 0,
    },
    session: { npub: 'npub1miner', address: false },
    miner: { binding: { addr: 'tb1q"\\x', donation_bps: 0 } },
    origin: 'https://hub.example',
  });
  assert(!toml.includes('\n[evil]'));
  assert(toml.includes('p2pool_api = "https://hub.example/node\\"\\n[evil]\\nx=\\"1"'));
  assert(toml.includes('chain = "signet\\"\\n[evil]\\nx=\\"1"'));
});

test('deepEqual catches nested clock mismatches and extra keys on Rule 3 headers', () => {
  const header = {
    hub_npub: 'aa'.repeat(32),
    path: 'federation',
    snapshot_seq: 42,
    scale_gen: 0,
    d_at_snapshot: '18446744073709551616',
    total_stored: '1000',
    leaf_count: 2,
    tree_root: 'bb'.repeat(32),
    donation_bps_committed: 0,
    taken_at_ms: 1700000000000,
    version: 2,
    clock: {
      q_work: '1000',
      alpha_fp: '18446744073709551615',
      work_carry: '500',
      cum_work_quanta: '12',
    },
  };
  const same = JSON.parse(JSON.stringify(header));
  assert.strictEqual(app.deepEqual(header, same), true);

  const badClockField = JSON.parse(JSON.stringify(header));
  badClockField.clock.work_carry = '501';
  assert.strictEqual(app.deepEqual(header, badClockField), false);

  const extraTopKey = JSON.parse(JSON.stringify(header));
  extraTopKey.extra = 'tampered';
  assert.strictEqual(app.deepEqual(header, extraTopKey), false);

  const extraClockKey = JSON.parse(JSON.stringify(header));
  extraClockKey.clock.extra = '1';
  assert.strictEqual(app.deepEqual(header, extraClockKey), false);

  const missingClock = JSON.parse(JSON.stringify(header));
  delete missingClock.clock;
  assert.strictEqual(app.deepEqual(header, missingClock), false);

  assert.strictEqual(app.deepEqual(header, null), false);
  assert.strictEqual(app.deepEqual(header, { ...header, clock: '[object Object]' }), false);
});

test('receiptProblem enforces PoW target and flags malformed or unmet local_target', () => {
  const fs = require('fs');
  const path = require('path');
  const HB = require('./hb.js');
  const fx = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'v1', 'receipts-pow.json'), 'utf8'));
  for (const row of fx.receipts) {
    const hex = row.body_hex + row.sig;
    const rc = HB.decodeReceipt(HB.unhex(hex));
    const item = {
      seq: 1,
      hex,
      share_hash: rc.share_hash,
      stored_score_after: rc.stored_score_after,
      snapshot_seq: rc.snapshot_seq,
    };
    const problem = app.receiptProblem(item, rc.hub_npub, rc.miner_npub);
    if (row.meets_local_target === true) {
      assert.strictEqual(problem, null, row.why);
    } else if (row.meets_local_target === null) {
      assert.strictEqual(problem, 'malformed local_target', row.why);
    } else {
      assert.strictEqual(problem, 'share_hash does not meet local_target', row.why);
    }
  }
});

console.log(`passed ${n} tests`);
