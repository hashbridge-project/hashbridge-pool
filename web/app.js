// HashBridge miner web UI (Phase plan 1.13, spec §8 "Dashboard").
// Reads the hub API, verifies every signed envelope with hb.js before use, and
// signs NIP-98 requests for /miner/{npub} with a NIP-07 extension or an
// in-memory nsec.
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

  // ---- session (nothing secret is ever written to storage) ----

  let hub = null; // GET /hub body, from a verified envelope
  let session = null; // { npub, pk, signer: 'nip07'|'nsec'|'public', sk? }
  const verified = { ok: 0, bad: 0 };

  const store = {
    get(k, d) {
      try {
        const v = localStorage.getItem('hb.' + k);
        return v === null ? d : v;
      } catch (e) {
        return d;
      }
    },
    set(k, v) {
      try {
        localStorage.setItem('hb.' + k, v);
      } catch (e) {
        /* storage blocked: settings just don't persist */
      }
    },
  };

  // ---- API ----

  class ApiError extends Error {
    constructor(status, code, message) {
      super(message);
      this.status = status;
      this.code = code;
    }
  }

  async function nip98(url) {
    const tmpl = HB.nip98Template(url, 'GET', Math.floor(Date.now() / 1000));
    let ev;
    if (session.signer === 'nip07') {
      ev = await window.nostr.signEvent(tmpl);
      if (!ev || ev.pubkey !== session.pk) throw new Error('the extension signed with a different key');
    } else {
      ev = HB.signEvent(session.sk, tmpl);
    }
    if (!HB.verifyEvent(ev)) throw new Error('the NIP-98 event does not verify');
    return HB.nip98Header(ev);
  }

  // Below the hub's per-client limit (20 a second by default), so the audit page's
  // many checks never trip it by themselves; a refusal (429) is waited out and retried.
  const pace = HB.pacer(8);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /** GET a signed endpoint; throws unless the envelope verifies against the pinned hub key. */
  async function api(path, { auth = false } = {}) {
    // A private page names the hub in its signed query, so this page signs one token
    // whatever address the hub is reached at, and only this hub takes it.
    if (auth && hub) path = HB.forHub(path, hub.pubkey);
    let res;
    for (let attempt = 0; ; attempt++) {
      await pace();
      const headers = {};
      if (auth) headers.Authorization = await nip98(location.origin + path);
      res = await fetch(path, { headers, cache: 'no-store' });
      if (res.status !== 429 || attempt >= 4) break;
      await sleep(1000 * Math.min(10, Number(res.headers.get('Retry-After')) || 1));
    }
    const text = await res.text();
    if (!res.ok) {
      let code = 'http_' + res.status;
      let msg = text;
      try {
        const e = JSON.parse(text).error;
        code = e.code;
        msg = e.message;
      } catch (e) {
        /* not a JSON error body */
      }
      throw new ApiError(res.status, code, msg);
    }
    const v = HB.verifyEnvelope(text);
    const expect = hub ? hub.pubkey : v.envelope && v.envelope.hub_npub;
    if (!v.ok || v.envelope.hub_npub !== expect) {
      verified.bad++;
      badge();
      throw new Error(`${path}: ${v.ok ? 'signed by a different key than this hub' : v.reason}`);
    }
    verified.ok++;
    badge();
    return { body: v.body, signedAt: v.envelope.signed_at_ms };
  }

  async function fetchTextWithTimeout(url, timeoutMs = 8000) {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const res = await fetch(url, { cache: 'no-store', signal: ctrl ? ctrl.signal : undefined });
      const text = await res.text();
      if (!res.ok) throw new ApiError(res.status, 'http_' + res.status, text || `HTTP ${res.status}`);
      return text;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /** GET /hub on any origin and verify its BIP-340 envelope and pubkey/npub match. */
  async function fetchVerifiedHub(origin) {
    const text = await fetchTextWithTimeout(origin + '/hub');
    const v = HB.verifyEnvelope(text);
    if (!v.ok) throw new Error(v.reason || 'bad envelope signature');
    if (v.envelope.hub_npub !== v.body.pubkey) throw new Error('envelope signer disagrees with /hub pubkey');
    if (v.body.pubkey !== HB.hex(HB.parsePubkey(v.body.npub))) throw new Error('/hub npub and pubkey disagree');
    verified.ok++;
    badge();
    return { body: v.body, signedAt: v.envelope.signed_at_ms };
  }

  /** GET /health (plain JSON today, or signed envelope if wrapped). */
  async function fetchHealth(origin, expectPubkey) {
    const text = await fetchTextWithTimeout(origin + '/health');
    const data = JSON.parse(text);
    if (data && typeof data === 'object' && data.body && data.sig && data.hub_npub && data.signed_at_ms != null) {
      const v = HB.verifyEnvelope(text);
      if (!v.ok || (expectPubkey && v.envelope.hub_npub !== expectPubkey)) {
        verified.bad++;
        badge();
        throw new Error(v.ok ? '/health signed by a different key' : v.reason);
      }
      verified.ok++;
      badge();
      return v.body;
    }
    return data;
  }

  function badge() {
    const b = $('verify-badge');
    if (verified.bad) {
      b.className = 'badge bad';
      b.textContent = `${verified.bad} envelope${verified.bad > 1 ? 's' : ''} failed verification`;
    } else {
      b.className = 'badge ok';
      b.textContent = `✓ ${verified.ok} signed response${verified.ok === 1 ? '' : 's'} verified`;
    }
  }

  function banner(msg, kind) {
    const b = $('banner');
    b.hidden = !msg;
    b.className = 'banner' + (kind ? ' ' + kind : '');
    b.textContent = msg || '';
  }

  // ---- hub ----

  async function loadHub() {
    const { body } = await api('/hub');
    if (body.pubkey !== HB.hex(HB.parsePubkey(body.npub))) throw new Error('/hub npub and pubkey disagree');
    // Trust on first use: a changed hub key is followed only through its signed
    // rotation chain (kind 1382), and said out loud either way.
    const pinKey = 'pin.' + location.origin;
    const pinned = store.get(pinKey, null);
    if (pinned && pinned !== body.pubkey) {
      const { body: chain } = await api('/key/rotations');
      const was = `was ${pinned.slice(0, 12)}…, now ${body.pubkey.slice(0, 12)}…`;
      if (HB.keyChainEnd(pinned, chain.rotations) === body.pubkey) {
        store.set(pinKey, body.pubkey);
        banner(
          `This hub rotated its signing key since your last visit (${was}). Each step is signed by the ` +
            'old key and the new one. Check the operator announced it: a stolen key could do this too.',
          'warn',
        );
      } else {
        banner(
          `This hub's signing key changed since your last visit (${was}), with no signed rotation ` +
            'from the key you knew. Do not trust these pages.',
        );
      }
    } else if (!pinned) {
      store.set(pinKey, body.pubkey);
    }
    hub = body;
    const s = $('hub-strip');
    s.hidden = false;
    s.innerHTML = [
      ['hub', `<span class="mono" title="${esc(hub.npub)}">${esc(short(hub.npub, 14))}</span>`],
      ['chain', esc(hub.chain)],
      ['mode', esc(hub.mode)],
      ['payout mode', esc(hub.payout_mode)],
      ['fee', bps(hub.fee_bps)],
      ['donation default', bps(hub.donation_bps)],
      ['distribution', `${Number(hub.distribution.interval_days) > 0 ? `every ${esc(hub.distribution.interval_days)} d or ` : ''}≥ ${sats(hub.distribution.min_sats)}`],
      ['template', `${esc(hub.template_policy.node)} (${esc(hub.template_source)})`],
      ...(HB.upstreamPool(hub.upstream) ? [['upstream pool', esc(HB.upstreamPool(hub.upstream))]] : []),
      ...autoToday(hub),
      ['version', esc(hub.software_version)],
    ]
      .map(([k, v]) => `<span>${k} <b>${v}</b></span>`)
      .join('');
  }

  // split=auto today (TDR 06 §5.4): the federation fraction f the hub computed
  // from yesterday's share chain, and the upstream share auto workers mine
  // (1 − f), or the floor while today's value is pending. GET /split/auto
  // lists each day's value with its inputs.
  function autoToday(h) {
    const a = h.split && h.split.auto;
    if (!a || !a.available || !a.today) return [];
    const t = a.today;
    const up = bps(t.upstream_bps);
    const v =
      t.status === 'computed'
        ? `federation ${bps(t.f_bps)}, upstream ${up}`
        : `upstream ${up} (${t.status === 'pending' ? 'floor, pending' : 'floor, no terms'})`;
    return [['split=auto today', `<span title="E target ${esc(a.target_blocks_per_month)} blocks / 30 d, floor ${bps(a.floor_bps)}">${v}</span>`]];
  }

  // ---- formatting ----

  const short = (s, n = 10) => (s && s.length > n + 4 ? s.slice(0, n) + '…' + s.slice(-4) : s || '');
  const bps = (b) => `${(Number(b) / 100).toFixed(2)}%`;
  const num = (n) => Number(n).toLocaleString();
  const sats = (n) => `${Number(n).toLocaleString()} sat`;
  const diff = (d) => (Number(d) >= 1000 ? num(Math.round(d)) : Number(d).toPrecision(3));
  // A binding without its own rate uses the hub default (spec §7).
  const donation = (b) => (b && b.donation_bps != null ? bps(b.donation_bps) : `${bps(hub.donation_bps)} (hub default)`);

  function hashrate(h) {
    const u = ['H/s', 'kH/s', 'MH/s', 'GH/s', 'TH/s', 'PH/s', 'EH/s', 'ZH/s'];
    let i = 0;
    h = Number(h);
    while (h >= 1000 && i < u.length - 1) {
      h /= 1000;
      i++;
    }
    return `${h.toFixed(h < 10 ? 2 : 1)} ${u[i]}`;
  }

  function duration(secs) {
    if (!isFinite(secs)) return '∞';
    const units = [
      ['year', 365.25 * 86400],
      ['day', 86400],
      ['h', 3600],
      ['min', 60],
      ['s', 1],
    ];
    for (const [name, s] of units) {
      if (secs >= s || name === 's') {
        const v = secs / s;
        const t = v >= 10 ? Math.round(v).toLocaleString() : v.toFixed(1);
        return name === 'year' || name === 'day' ? `${t} ${name}${t === '1.0' ? '' : 's'}` : `${t} ${name}`;
      }
    }
  }

  function ago(ms) {
    if (!ms) return 'never';
    const s = (Date.now() - ms) / 1000;
    return s < 1 ? 'just now' : `${duration(s)} ago`;
  }

  const time = (ms) => (ms ? new Date(ms).toLocaleString() : '—');
  const pill = (state, text) => `<span class="pill ${state}">${esc(text || state)}</span>`;
  const stat = (k, v, s) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div>${s ? `<div class="s">${s}</div>` : ''}</div>`;
  const table = (head, rows, empty) =>
    rows.length
      ? `<div class="table-wrap"><table><thead><tr>${head.map((h) => (h.startsWith('#') ? `<th class="num">${h.slice(1)}</th>` : `<th>${h}</th>`)).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
      : `<p class="muted">${empty}</p>`;

  // ---- login ----

  function showLogin(err) {
    session = null;
    $('nav').hidden = true;
    $('logout').hidden = true;
    $('refresh').hidden = true;
    $('fed-link').hidden = false;
    $('fed-link').classList.remove('active');
    $('signin-link').hidden = true;
    $('who').textContent = '';
    $('page').hidden = true;
    $('login').hidden = false;
    const e = $('login-error');
    e.hidden = !err;
    e.textContent = err || '';
  }

  async function login(s) {
    session = s;
    try {
      await loadMiner(true);
    } catch (e) {
      const msg =
        e.status === 401
          ? s.signer === 'public'
            ? 'This miner page is not public. Sign in with the miner key.'
            : `The hub rejected the signed request: ${e.message}`
          : e.message;
      showLogin(msg);
      return;
    }
    $('login').hidden = true;
    $('nav').hidden = false;
    $('fed-link').hidden = true;
    $('signin-link').hidden = true;
    $('logout').hidden = false;
    $('refresh').hidden = false;
    $('who').textContent = short(session.npub, 12) + (session.signer === 'public' ? ' (public view)' : '');
    $('who').title = session.npub;
    if (!/^#\/(workers|earnings|audit|payouts|federation)/.test(location.hash)) location.hash = '#/workers';
    else route();
  }

  /** A page anyone can read: a miner that mines as its address, or one that opted in. */
  async function viewPublic(who) {
    try {
      if (HB.looksLikeAddress(who)) {
        const { hrp, script } = HB.addressToScript(who);
        const want = hub.chain === 'mainnet' ? 'bc' : hub.chain === 'regtest' ? 'bcrt' : 'tb';
        if (hrp !== want) throw new Error(`${who.trim()} is not a ${hub.chain} address`);
        await login({ npub: who.trim(), pk: HB.hex(HB.addressMinerId(script)), signer: 'public', address: true });
      } else {
        const pk = HB.hex(HB.parsePubkey(who));
        await login({ npub: HB.npubEncode(HB.unhex(pk)), pk, signer: 'public' });
      }
    } catch (e) {
      showLogin(e.message);
    }
  }

  function setupLogin() {
    const status = $('nip07-status');
    const btn = $('login-nip07');
    const detect = () => {
      if (window.nostr && typeof window.nostr.signEvent === 'function') {
        status.textContent = 'Extension found. It will ask you to sign one kind-27235 event per page load.';
        btn.disabled = false;
        return true;
      }
      return false;
    };
    // Extensions inject window.nostr shortly after load.
    if (!detect()) {
      setTimeout(() => {
        if (!detect()) status.textContent = 'No NIP-07 extension found (nos2x, Alby, …). Use the nsec option below instead.';
      }, 800);
    }
    btn.onclick = async () => {
      try {
        const pk = await window.nostr.getPublicKey();
        HB.parsePubkey(pk);
        await login({ npub: HB.npubEncode(HB.unhex(pk)), pk, signer: 'nip07' });
      } catch (e) {
        showLogin(e.message || String(e));
      }
    };
    $('login-nsec-form').onsubmit = async (ev) => {
      ev.preventDefault();
      const input = $('nsec');
      let sk;
      try {
        sk = HB.parseSecret(input.value);
      } catch (e) {
        showLogin('That is not a valid nsec or hex secret key.');
        return;
      } finally {
        input.value = '';
      }
      const pk = HB.hex(HB.pubFromSecret(sk));
      await login({ npub: HB.npubEncode(HB.unhex(pk)), pk, signer: 'nsec', sk });
    };
    $('login-public-form').onsubmit = (ev) => {
      ev.preventDefault();
      viewPublic($('npub').value);
    };
    $('logout').onclick = () => {
      if (session && session.sk) session.sk.fill(0);
      cache.miner = null;
      showLogin();
    };
    $('refresh').onclick = () => {
      cache.miner = null;
      route();
    };
  }

  // ---- data ----

  const cache = { miner: null, at: 0 };

  async function loadMiner(force) {
    if (!force && cache.miner && Date.now() - cache.at < 15000) return cache.miner;
    const { body } = await api(`/miner/${session.npub}`, { auth: session.signer !== 'public' });
    // Bech32 only: an address miner's id is a hash, not a point on the curve.
    if (HB.hex(HB.bech32Decode(body.npub, 'npub')) !== session.pk) throw new Error('/miner returned a different miner');
    cache.miner = body;
    cache.at = Date.now();
    return body;
  }

  // ---- pages ----

  // A worker's split (TDR 06 §5.3): what its password asked for, while it is
  // connected, and the upstream share of the work it did today.
  function splitCell(w) {
    if (w.split == null) return '<span class="muted">—</span>';
    const pct = (Number(w.split_upstream_bps) / 100).toString();
    return w.split === 'auto' ? `auto (${esc(pct)}% up)` : `${esc(w.split)}% up`;
  }

  function todayCell(w) {
    const t = w.work_today || {};
    const fed = Number(t.federation || 0);
    const up = Number(t.upstream || 0);
    if (fed + up === 0) return '<span class="muted">—</span>';
    // Work units are share difficulty × 65536.
    const title = `federation ${diff(fed / 65536)}, upstream ${diff(up / 65536)} (difficulty)`;
    return `<span title="${esc(title)}">${((100 * up) / (fed + up)).toFixed(2)}% up</span>`;
  }

  function pageWorkers(m) {
    const ws = m.workers.slice().sort((a, b) => a.name.localeCompare(b.name));
    const online = ws.filter((w) => w.online).length;
    const sum = (k) => ws.reduce((n, w) => n + Number(w[k] || 0), 0);
    const best = ws.reduce((n, w) => Math.max(n, Number(w.best_share_diff || 0)), 0);
    const rows = ws.map(
      (w) => `<tr>
        <td><span class="dot ${w.online ? 'on' : 'off'}"></span><span class="mono">${esc(m.alias || short(session.npub, 10))}.${esc(w.name || '(default)')}</span></td>
        <td>${w.online ? '<span class="ok">online</span>' : '<span class="bad">offline</span>'}</td>
        <td>${esc(w.path || '')}</td>
        <td>${splitCell(w)}</td>
        <td class="num">${todayCell(w)}</td>
        <td title="${esc(time(w.last_share_ms))}">${esc(ago(w.last_share_ms))}</td>
        <td class="num">${hashrate(w.hashrate_5m)}</td>
        <td class="num">${hashrate(w.hashrate_1h)}</td>
        <td class="num">${hashrate(w.hashrate_24h)}</td>
        <td class="num">${num(w.accepted)}</td>
        <td class="num">${num(w.stale)}</td>
        <td class="num">${num(w.rejected)}</td>
        <td class="num">${diff(w.best_share_diff)}</td>
      </tr>`,
    );
    return `
      ${m.warning ? `<div class="card warn"><b>⚠ ${esc(m.warning)}</b> Bind one with <code>hb-miner init</code>.</div>` : ''}
      <div class="stats">
        ${stat('Workers online', `${online} / ${ws.length}`, 'share within 2× expected interval, ≤ 10 min')}
        ${stat('Hashrate, 1 h', hashrate(sum('hashrate_1h')), 'estimate from accepted share difficulty')}
        ${stat('Hashrate, 24 h', hashrate(sum('hashrate_24h')), 'estimate')}
        ${stat('Accepted', num(sum('accepted')), `${num(sum('stale'))} stale · ${num(sum('rejected'))} rejected`)}
        ${stat('Best share', diff(best), 'difficulty')}
      </div>
      <div class="card">
        <h2>Workers</h2>
        ${table(['Worker', 'Status', 'Path', 'Split', '#Today', 'Last share', '#5 m', '#1 h', '#24 h', '#Accepted', '#Stale', '#Rejected', '#Best share'], rows, 'No workers have submitted shares yet. Point a miner at the stratum URL as <code>' + esc(m.npub) + '.worker</code>.')}
        <p class="note">Hashrates are estimates from accepted share difficulty over each window, the standard pool method (spec §8). <b>Path</b> is the path the worker mines now; on a split port it moves between the federation and upstream paths so that its accepted work since 00:00 UTC (<b>Today</b>) follows its <b>Split</b>, the upstream share its password asked for (<code>split=</code>, <code>path=</code>, or the hub's default for <code>x</code>).</p>
      </div>`;
  }

  const UNITS = { 'TH/s': 1e12, 'PH/s': 1e15, 'EH/s': 1e18 };

  function readHashInput(id, def, unit) {
    const v = Number(store.get(id, def));
    return { v: v > 0 ? v : Number(def), unit: store.get(id + '.unit', unit) };
  }

  function nextPayout(m) {
    const fed = readHashInput('hfed', '100', 'PH/s');
    const net = readHashInput('hnet', '900', 'EH/s');
    const Hfed = fed.v * UNITS[fed.unit];
    const Hnet = net.v * UNITS[net.unit];
    const blocksPerDay = (144 * Hfed) / Hnet; // spec §2, constraint 2
    const tBlock = (600 * Hnet) / Hfed;
    const tMature = Number(hub.coinbase_maturity) * 600;
    const interval = Number(hub.distribution.interval_days) * 86400;
    const mine = m.workers.reduce((n, w) => n + Number(w.hashrate_1h || 0), 0);
    const tShare = mine > 0 ? (10 * Hfed) / mine : Infinity; // spec §2, constraint 1
    const pAtLeastOne = (days) => 1 - Math.exp(-blocksPerDay * days);
    const led = m.ledgers.federation;
    const hasScore = BigInt(led.stored_score) > 0n;
    const pending = Number(m.balance.pending_sats);
    const opt = (sel) => Object.keys(UNITS).map((u) => `<option${u === sel ? ' selected' : ''}>${u}</option>`).join('');
    return `
      <div class="card">
        <h2>Expected time to next payout</h2>
        <div class="inputs">
          <label>Federation hashrate<span><input id="hfed" type="number" min="0" step="any" value="${esc(fed.v)}"> <select id="hfed.unit">${opt(fed.unit)}</select></span></label>
          <label>Network hashrate<span><input id="hnet" type="number" min="0" step="any" value="${esc(net.v)}"> <select id="hnet.unit">${opt(net.unit)}</select></span></label>
        </div>
        <div class="formula">
          <span class="big">${hasScore ? '≈ ' + duration(tBlock + tMature) : '—'}</span>
          <span>${
            hasScore
              ? `expected wait for the next federation block (${duration(tBlock)}) plus coinbase maturity (${esc(hub.coinbase_maturity)} blocks ≈ ${duration(tMature)}); ${interval > 0 ? `the hub then sends the batch within ${duration(interval)}, or sooner once your balance reaches ${sats(hub.distribution.min_sats)}` : `the hub then pays in its next batch once your balance reaches ${sats(hub.distribution.min_sats)}`}.`
              : 'You have no score in the current window, so the next block pays you nothing. Submit shares to earn a slice.'
          }</span>
        </div>
        <h3>Block-finding variance</h3>
        <div class="table-wrap"><table>
          <tr><td>Expected federation blocks per day</td><td class="num">${blocksPerDay.toPrecision(3)}</td><td class="muted">144 × H<sub>fed</sub> / H<sub>network</sub></td></tr>
          <tr><td>Mean time between federation blocks</td><td class="num">${duration(tBlock)}</td><td class="muted">600 s × H<sub>network</sub> / H<sub>fed</sub></td></tr>
          <tr><td>Chance of at least one block in 1 / 7 / 30 days</td><td class="num">${[1, 7, 30].map((d) => (100 * pAtLeastOne(d)).toFixed(1) + '%').join(' / ')}</td><td class="muted">1 − e<sup>−rate × t</sup></td></tr>
          <tr><td>If you self-hosted: one federation share every</td><td class="num">${duration(tShare)}</td><td class="muted">10 s × H<sub>fed</sub> / m, m = your 1 h hashrate (${hashrate(mine)})</td></tr>
        </table></div>
        ${pending > 0 ? `<p class="note">You already have <b>${sats(pending)}</b> pending from blocks found; it goes out in the next distribution batch.</p>` : ''}
        <p class="note">Mode A pays only when a block is found, so this page shows the expected wait and its odds, not a sats-per-day figure: a smoothed daily income would imply FPPS, which this pool does not offer (spec §7, "Variance presentation"). The hub API does not publish live federation hashrate yet, so enter it from the sharechain or Grafana; the values are remembered in this browser.</p>
      </div>`;
  }

  function pageEarnings(m) {
    const led = m.ledgers.federation;
    const ppm = Number(led.share_of_hub_ppm);
    const blocks = m.balance.by_block.map(
      (b) => `<tr><td class="mono" title="${esc(b.block_hash)}">${esc(short(b.block_hash, 16))}</td><td>${esc(b.path)}</td><td class="num">${sats(b.sats)}</td><td>${b.matured ? '<span class="ok">matured</span>' : '<span class="warn">immature</span>'}</td></tr>`,
    );
    return `
      <div class="stats">
        ${stat('Stored score', `<span class="mono">${esc(num(led.stored_score))}</span>`, `scale generation ${esc(led.scale_gen)}`)}
        ${stat('Real score', `<span class="mono">${esc(num(led.real_score))}</span>`, 'stored × D (Q64.64)')}
        ${stat('Slice of the next hub-share', `${(ppm / 1e4).toFixed(4)}%`, `score / total = ${num(ppm)} ppm`)}
        ${stat('Pending balance', sats(m.balance.pending_sats), 'awaiting the next distribution')}
        ${stat('Latest snapshot', `#${esc(led.snapshot_seq)}`, 'committed in the coinbase before jobs go out')}
      </div>
      ${nextPayout(m)}
      <div class="grid2">
        <div class="card">
          <h2>Credited per paid block</h2>
          ${table(['Block', 'Path', '#Amount', 'State'], blocks, 'No paid blocks yet.')}
        </div>
        <div class="card">
          <h2>Upstream path</h2>
          ${m.ledgers.upstream ? `<pre>${esc(JSON.stringify(m.ledgers.upstream, null, 2))}</pre>` : '<p class="muted">This hub has no upstream (Stage 0) path; all your work earns on the federation path.</p>'}
          <p class="muted">Payout history is on the <a href="#/payouts">Payouts</a> page.</p>
        </div>
      </div>`;
  }

  function wireEarnings() {
    for (const id of ['hfed', 'hnet']) {
      for (const el of [$(id), $(id + '.unit')]) {
        el.onchange = () => {
          store.set(id, $(id).value);
          store.set(id + '.unit', $(id + '.unit').value);
          render(pageEarnings, wireEarnings);
        };
      }
    }
  }

  async function checkReceipts(m) {
    const all = [];
    let since = 0;
    for (let page = 0; page < 10; page++) {
      const { body } = await api(`/receipts/${session.npub}?since=${since}&limit=1000`);
      all.push(...body.receipts);
      if (body.next == null) break;
      since = body.next;
    }
    let good = 0;
    const problems = [];
    for (const r of all) {
      try {
        const rc = HB.decodeReceipt(HB.unhex(r.hex));
        const why =
          rc.hub_npub !== hub.pubkey
            ? 'issued by another hub'
            : rc.miner_npub !== session.pk
              ? 'credits another miner'
              : rc.share_hash !== r.share_hash || rc.stored_score_after !== r.stored_score_after || rc.snapshot_seq !== r.snapshot_seq
                ? 'JSON fields disagree with the signed bytes'
                : !HB.schnorrVerify(HB.unhex(hub.pubkey), rc.digest, rc.sig)
                  ? 'bad signature'
                  : null;
        if (why) problems.push(`receipt ${r.seq}: ${why}`);
        else good++;
      } catch (e) {
        problems.push(`receipt ${r.seq}: ${e.message}`);
      }
    }
    const accepted = m.workers.reduce((n, w) => n + Number(w.accepted || 0), 0);
    return { total: all.length, good, problems, accepted };
  }

  /** Rules 3 and 4 for snapshot `seq`; `rate` is the miner's donation rate. */
  async function checkSnapshot(seq, rate) {
    const out = { seq, rule3: 'na', rule4: 'na', notes: [] };
    let led;
    try {
      led = (await api(`/ledger/${seq}`)).body;
    } catch (e) {
      out.notes.push(e.status === 410 ? 'pruned by the hub' : e.message);
      return out;
    }
    const hb = HB.unhex(led.header_hex);
    const header = HB.decodeHeader(hb);
    out.header = header;
    out.referencedBy = led.referenced_by;
    const fieldsMatch = Object.keys(header).every((k) => String(header[k]) === String(led.header[k]));
    const rootOk = HB.hex(HB.hubLedgerRoot(hb)) === led.hub_ledger_root;
    const ours = header.hub_npub === hub.pubkey && header.snapshot_seq === seq;
    out.rule3 = rootOk && fieldsMatch && ours ? 'pass' : 'fail';
    if (!rootOk) out.notes.push('TaggedHash(root, header) ≠ hub_ledger_root');
    if (!fieldsMatch) out.notes.push('header JSON disagrees with header_hex');
    if (!ours) out.notes.push('header names another hub or sequence');
    if (!led.referenced_by) out.notes.push('not yet committed in a hub-share');
    try {
      const p = (await api(`/proof/${seq}/${session.npub}`)).body;
      const leafBytes = HB.unhex(p.leaf_hex);
      const leaf = HB.decodeLeaf(leafBytes, header.version);
      out.leaf = leaf;
      const reaches = HB.merkleVerify(HB.leafHash(leafBytes), p.path, HB.unhex(header.tree_root));
      const sameHeader = p.header_hex === led.header_hex && p.tree_root === header.tree_root;
      const mine = leaf.miner_npub === session.pk;
      out.rule4 = reaches && sameHeader && mine ? 'pass' : 'fail';
      if (!reaches) out.notes.push('Merkle path does not reach header.tree_root');
      if (!sameHeader) out.notes.push('/proof and /ledger serve different headers');
      if (!mine) out.notes.push('leaf belongs to another miner');
      // Version 2 commits your donation rate in the leaf (amendment 15).
      if (leaf.donation_bps != null && leaf.donation_bps !== rate) {
        out.notes.push(`leaf commits a donation rate of ${leaf.donation_bps} bps, yours is ${rate}`);
      }
    } catch (e) {
      if (e.status === 404) out.notes.push('no leaf for you in this snapshot');
      // A busy hub proves nothing either way: the check is not run, not failed.
      else if (e.status === 429) out.notes.push('the hub was busy (429): refresh to check again');
      else {
        out.rule4 = 'fail';
        out.notes.push(e.message);
      }
    }
    return out;
  }

  const minerRate = (m) => (m.binding && m.binding.donation_bps != null ? m.binding.donation_bps : hub.donation_bps);

  async function pageAudit(m) {
    const n = Math.max(1, Math.min(50, Number(store.get('audit.n', '5'))));
    const latest = Number(m.ledgers.federation.snapshot_seq);
    const seqs = [];
    for (let s = latest; s >= 0 && seqs.length < n; s--) seqs.push(s);
    const [rc, snaps] = await Promise.all([checkReceipts(m), Promise.all(seqs.map((s) => checkSnapshot(s, minerRate(m))))]);
    const rows = snaps.map(
      (s) => `<tr>
        <td class="num">#${s.seq}</td>
        <td>${pill(s.rule3, s.rule3 === 'na' ? 'n/a' : s.rule3)}</td>
        <td>${pill(s.rule4, s.rule4 === 'na' ? 'n/a' : s.rule4)}</td>
        <td class="num mono">${s.leaf ? esc(num(s.leaf.stored_score)) : '—'}</td>
        <td class="num mono">${s.header ? esc(num(s.header.total_stored)) : '—'}</td>
        <td class="num">${s.header ? esc(s.header.leaf_count) : '—'}</td>
        <td class="mono">${s.referencedBy ? `<span class="trunc" title="${esc(s.referencedBy)}">${esc(s.referencedBy)}</span>` : '—'}</td>
        <td class="muted">${s.header ? esc(time(s.header.taken_at_ms)) : ''}${s.notes.length ? '<br>' + s.notes.map(esc).join('<br>') : ''}</td>
      </tr>`,
    );
    const hubRules = Object.entries(m.audit.rules || {});
    const parityGap = rc.accepted - rc.total;
    const payTo = m.binding && m.binding.addr ? m.binding.addr : '…';
    // The hub's values are quoted as TOML strings: a relay or chain name it sends
    // cannot add a line to the config a miner copies.
    const q = HB.tomlString;
    const identity = session.address
      ? `payout_address = ${q(session.npub)}`
      : `npub = ${q(session.npub)}
nsec_file = "~/.hashbridge/miner.nsec"
payout_address = ${q(payTo)}
donation_bps = ${Math.trunc(Number(minerRate(m))) || 0}`;
    const relays = (hub.relays || []).map(q).join(', ');
    const auditorToml = `[miner]
${identity}
chain = ${q(hub.chain)}

[hub]
api_base = ${q(location.origin)}
hub_npub = ${q(hub.npub)}

[sources]
relays = [${relays}]

# Your own node; or, with none, [sources.esplora] url = "https://…/api"
[sources.bitcoind]
rpc_url = "http://127.0.0.1:38332"
rpc_cookie = "~/.bitcoin/signet/.cookie"
from_height = 0    # the block you started mining at
p2pool_api = "http://127.0.0.1:46884"    # a HashBridge node, for federated blocks`;
    return `
      <div class="stats">
        ${stat('Envelopes verified', `${verified.ok}`, verified.bad ? `<span class="bad">${verified.bad} failed</span>` : 'none failed this session')}
        ${stat('Receipts verified', `${rc.good} / ${rc.total}`, rc.problems.length ? `<span class="bad">${rc.problems.length} problems</span>` : 'hub signature on every receipt')}
        ${stat('Receipt parity', parityGap <= 0 ? '<span class="ok">ok</span>' : `<span class="warn">${num(parityGap)} missing</span>`, `${num(rc.total)} receipts held vs ${num(rc.accepted)} shares accepted`)}
        ${stat('Hub-side auditor', m.audit.last_run_ms ? esc(ago(m.audit.last_run_ms)) : 'not reported', hubRules.length ? hubRules.map(([k, v]) => `rule ${esc(k)}: ${esc(v)}`).join(' · ') : 'run your own below')}
      </div>
      <div class="card">
        <h2>Snapshot checks in this browser (audit rules 3 and 4)</h2>
        <div class="inputs"><label>Snapshots to check<input id="audit-n" type="number" min="1" max="50" value="${n}"></label></div>
        ${table(['#Snapshot', 'Rule 3', 'Rule 4', '#Your leaf score', '#Total stored', '#Leaves', 'Committed in hub-share', 'Taken · notes'], rows, 'No snapshots yet.')}
        <p class="note"><b>Rule 3</b> here checks <code>TaggedHash("hubledger/root", header) = hub_ledger_root</code> and that the header bytes match what the hub reports. <b>Rule 4</b> checks your leaf's Merkle path reaches <code>header.tree_root</code>. Comparing the root with the coinbase commitment on the sharechain, and rules 1, 2 and 5, need the sharechain and the chain: run the auditor for those.</p>
        ${rc.problems.length ? `<h3>Receipt problems</h3><pre>${esc(rc.problems.slice(0, 50).join('\n'))}</pre>` : ''}
        ${parityGap > 0 ? `<p class="note warn">Fewer receipts than accepted shares. Some may have aged out of the hub's ${esc(hub.receipts_retention_days)}-day retention; a persistent gap means the hub is withholding receipts (spec §10).</p>` : ''}
      </div>
      <div class="card">
        <h2>Full audit: the <code>auditor</code> CLI</h2>
        <p>The auditor runs all ten rules against independent sources (sharechain, chain, relays), keeps your receipts, and publishes kind-1381 evidence when a rule fails. Save this as <code>auditor.toml</code>:</p>
        <pre>${esc(auditorToml)}</pre>
        <pre>auditor -c auditor.toml run --accepted ${rc.accepted}
auditor -c auditor.toml watch --interval 60
auditor -c auditor.toml evidence</pre>
        <p class="muted">The auditor ships in the hub image (<code>/usr/local/bin/auditor</code>) and builds with <code>cargo build -p auditor</code>. Relays for evidence: ${(hub.relays || []).map((r) => `<code>${esc(r)}</code>`).join(' ') || 'none published'}.</p>
      </div>`;
  }

  function wireAudit() {
    $('audit-n').onchange = () => {
      store.set('audit.n', $('audit-n').value);
      route();
    };
  }

  async function pagePayouts(m) {
    const windows = await Promise.all(
      m.balance.by_block.map((b) =>
        api(`/window/${b.block_hash}`)
          .then((r) => r.body)
          .catch((e) => ({ block_hash: b.block_hash, error: e.message })),
      ),
    );
    const pays = m.payouts.map(
      (p) => `<tr><td class="mono"><span class="trunc" title="${esc(p.txid)}">${esc(p.txid)}</span></td><td class="num">${esc(p.vout)}</td><td class="num">${sats(p.sats)}</td><td>${p.confirmed_height == null ? '<span class="warn">unconfirmed</span>' : 'height ' + esc(p.confirmed_height)}</td></tr>`,
    );
    const wrows = windows.map((w) => {
      const mineSats = (m.balance.by_block.find((b) => b.block_hash === w.block_hash) || {}).sats;
      return w.error
        ? `<tr><td class="mono">${esc(short(w.block_hash, 16))}</td><td colspan="5" class="bad">${esc(w.error)}</td></tr>`
        : `<tr><td class="mono" title="${esc(w.block_hash)}">${esc(short(w.block_hash, 16))}</td><td class="num">${esc(w.height)}</td><td class="num">${sats(w.total_sats)}</td><td class="num">${sats(w.donation_sats)}</td><td class="num">${esc(w.shares.length)}</td><td class="num">${sats(mineSats)}</td></tr>`;
    });
    const b = m.binding;
    const bind = b
      ? `<table>
          <tr><td>Address</td><td class="mono">${esc(b.addr || '—')}</td></tr>
          <tr><td>Script</td><td class="mono wrap">${esc(b.script)}</td></tr>
          <tr><td>Donation</td><td>${donation(b)}</td></tr>
          <tr><td>Effective from block</td><td>${esc(b.effective_block)}</td></tr>
          <tr><td>Binding event</td><td class="mono"><span class="trunc" title="${esc(b.event_id)}">${esc(b.event_id)}</span></td></tr>
          ${b.pending ? `<tr><td class="warn">Pending change</td><td class="mono">${esc(b.pending.addr || b.pending.script)} from block ${esc(b.pending.effective_block)}</td></tr>` : ''}
        </table>`
      : `<p class="bad">${esc(m.warning || 'No payout binding.')}</p>`;
    return `
      <div class="grid2">
        <div class="card"><h2>Payout binding</h2>${bind}</div>
        <div class="card">
          <h2>Distribution policy</h2>
          <table>
            <tr><td>Payout mode</td><td>${esc(hub.payout_mode)} (direct, batched by the hub)</td></tr>
            <tr><td>Batch interval</td><td>${Number(hub.distribution.interval_days) > 0 ? `every ${esc(hub.distribution.interval_days)} days, or once a balance reaches ${sats(hub.distribution.min_sats)}` : `as soon as a balance reaches ${sats(hub.distribution.min_sats)}`}</td></tr>
            <tr><td>Dust carried forward below</td><td>${sats(hub.distribution.dust_sats)}</td></tr>
            <tr><td>Coinbase maturity</td><td>${esc(hub.coinbase_maturity)} blocks</td></tr>
            <tr><td>Hub fee</td><td>${bps(hub.fee_bps)}</td></tr>
            <tr><td>Pending now</td><td><b>${sats(m.balance.pending_sats)}</b></td></tr>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>Payout history</h2>
        ${table(['Transaction', '#Output', '#Amount', 'Confirmation'], pays, 'No distributions to you yet.')}
      </div>
      <div class="card">
        <h2>Blocks that paid this hub</h2>
        ${table(['Block', '#Height', '#Hub paid', '#Donation', '#Hub-shares', '#Your due'], wrows, 'No blocks have paid you yet.')}
        <p class="note">Each row is the hub's signed <code>/window</code> record of what the block paid it per hub-share. Your due is split by the snapshot each hub-share committed (audit rule 5); the auditor checks it against the coinbase.</p>
      </div>`;
  }

  // ---- public federation status ----

  const isFederationHash = (h) => /^#\/federation(?:\?.*)?$/.test(h || '');

  async function loadPeerHub(origin) {
    const out = { origin, ok: null, chain: null, mode: null, federation_id: null, height: null, reachable: null, npub: null, error: null };
    try {
      const { body } = await fetchVerifiedHub(origin);
      out.chain = body.chain;
      out.mode = body.mode;
      out.federation_id = body.federation_id || null;
      out.npub = body.npub;
      try {
        const health = await fetchHealth(origin, body.pubkey);
        out.ok = Boolean(health.ok);
        out.height = health.bitcoind && typeof health.bitcoind.height === 'number' ? health.bitcoind.height : null;
        out.reachable = health.bitcoind ? Boolean(health.bitcoind.reachable) : null;
      } catch (he) {
        out.error = `/health: ${he.message}`;
      }
    } catch (e) {
      out.error = e.message || String(e);
    }
    return out;
  }

  async function pageFederation() {
    await loadHub();
    const [healthRes, autoRes] = await Promise.all([
      fetchHealth(location.origin, hub.pubkey)
        .then((data) => ({ data, error: null }))
        .catch((e) => ({ data: null, error: e.message })),
      api('/split/auto')
        .then((r) => ({ data: r.body, error: null }))
        .catch((e) => ({ data: null, error: e.status === 404 ? null : e.message, status: e.status })),
    ]);
    const health = healthRes.data;
    const auto = autoRes.data;

    const rawPeers = HB.extractPeersQuery(location.hash, location.search) || store.get('fed.peers', '');
    const parsedPeers = HB.parsePeerOrigins(rawPeers);
    const peerOrigins = parsedPeers.origins.filter((o) => o !== location.origin);
    const peerResults = await Promise.all(peerOrigins.map(loadPeerHub));

    const localSummary = {
      origin: location.origin,
      ok: health ? Boolean(health.ok) : null,
      chain: hub.chain,
      mode: hub.mode,
      federation_id: hub.federation_id || null,
      height: health && health.bitcoind && typeof health.bitcoind.height === 'number' ? health.bitcoind.height : null,
      reachable: health && health.bitcoind ? Boolean(health.bitcoind.reachable) : null,
      npub: hub.npub,
      error: healthRes.error,
    };
    const cmp = HB.compareFederationPeers(localSummary, peerResults);

    const sc = (health && health.sidecar) || {};
    const bc = (health && health.bitcoind) || {};
    const upHealth = health && health.upstream;
    const upPools =
      hub.upstream && Array.isArray(hub.upstream.pools)
        ? hub.upstream.pools.map((p) => `${p.name} (${p.label}${p.name === hub.upstream.active_pool ? ', active' : ''})`).join(', ')
        : 'none';
    const relaysList = (hub.relays || []).length
      ? hub.relays.map((r) => `<code>${esc(r)}</code>`).join(' ')
      : '<span class="muted">none</span>';

    const autoToday = (auto && auto.today) || (hub.split && hub.split.auto && hub.split.auto.today);
    const autoSummary = autoToday
      ? `${autoToday.f_bps != null ? bps(autoToday.f_bps) : 'floor'} fed / ${bps(autoToday.upstream_bps)} up`
      : 'n/a';
    const autoRows =
      auto && Array.isArray(auto.days)
        ? auto.days
            .slice()
            .sort((a, b) => Number(b.day) - Number(a.day))
            .slice(0, 14)
            .map(
              (d) => `<tr>
                <td class="mono">${esc(d.label || d.day)}</td>
                <td class="num">${bps(d.f_bps)}</td>
                <td class="num">${bps(d.upstream_bps)}</td>
                <td class="num">${num(d.shares)}</td>
                <td class="num">${num(d.left_out)}</td>
                <td class="num">${(Number(d.expected_milli) / 1000).toFixed(2)}</td>
              </tr>`,
            )
        : [];

    const alerts = (health && Array.isArray(health.alerts) ? health.alerts : []).map(
      (a) => `<li>${esc(typeof a === 'string' ? a : JSON.stringify(a))}</li>`,
    );

    const peerRows = [localSummary, ...peerResults].map((p, idx) => {
      const sigPill = p.error && !p.chain ? pill('fail', 'unverified') : pill('pass', 'verified');
      const healthPill = p.ok == null ? pill('na', 'unknown') : p.ok ? pill('pass', 'ok') : pill('fail', 'degraded');
      const note = idx === 0 ? 'this hub' + (p.error ? ` (${p.error})` : '') : p.error || 'ok';
      return `<tr>
        <td class="mono">${esc(p.origin)}</td>
        <td>${sigPill}</td>
        <td>${esc(p.chain || '—')}</td>
        <td class="mono">${p.federation_id ? `<span class="trunc" title="${esc(p.federation_id)}">${esc(short(p.federation_id, 12))}</span>` : '<span class="muted">none</span>'}</td>
        <td>${esc(p.mode || '—')}</td>
        <td class="num">${p.height != null ? esc(num(p.height)) : '—'}</td>
        <td>${healthPill}</td>
        <td class="muted">${esc(note)}</td>
      </tr>`;
    });

    const agreePills =
      peerResults.length > 0
        ? `<div class="agree-bar">
            ${pill(cmp.chainAgree ? 'pass' : 'fail', `chain: ${cmp.chainAgree ? 'agree' : 'disagree'}`)}
            ${pill(cmp.federationAgree ? 'pass' : 'fail', `federation_id: ${cmp.federationAgree ? 'agree' : 'disagree'}`)}
            ${pill(
              cmp.heightSpread == null ? 'na' : cmp.heightAgree ? 'pass' : cmp.heightSpread <= 1 ? 'warn' : 'fail',
              cmp.heightSpread == null
                ? 'bitcoind height: n/a'
                : cmp.heightAgree
                  ? `bitcoind height: agree (${num(cmp.minHeight)})`
                  : `bitcoind height: spread ${cmp.heightSpread} (${num(cmp.minHeight)}..${num(cmp.maxHeight)})`,
            )}
          </div>`
        : '';

    return `
      <div class="stats">
        ${stat('Hub health', health ? (health.ok ? '<span class="ok">ok</span>' : '<span class="bad">degraded</span>') : '<span class="bad">unreachable</span>', healthRes.error ? esc(healthRes.error) : `uptime ${duration((health.uptime_ms || 0) / 1000)}`)}
        ${stat('Mode', esc(hub.mode), sc.configured ? (sc.standalone_fallback ? '<span class="warn">standalone fallback</span>' : 'sidecar connected') : 'standalone')}
        ${stat('Bitcoind height', bc.height != null ? esc(num(bc.height)) : '—', bc.reachable ? `read ${duration((bc.read_ms_ago || 0) / 1000)} ago` : '<span class="bad">unreachable</span>')}
        ${stat('split=auto today', esc(autoSummary), autoToday ? esc(autoToday.status) : 'not enabled')}
        ${stat('Last hub-share', health && health.last_hub_share_ms ? esc(ago(health.last_hub_share_ms)) : 'never', health && health.last_snapshot_ms ? `snapshot ${esc(ago(health.last_snapshot_ms))}` : 'no snapshot yet')}
      </div>

      <div class="grid2">
        <div class="card">
          <h2>Hub &amp; federation identity (signed <code>/hub</code>)</h2>
          <table>
            <tr><td>Chain</td><td><b>${esc(hub.chain)}</b></td></tr>
            <tr><td>Hub npub</td><td class="mono wrap">${esc(hub.npub)}</td></tr>
            <tr><td>Federation ID</td><td class="mono wrap">${hub.federation_id ? esc(hub.federation_id) : '<span class="muted">none (standalone)</span>'}</td></tr>
            <tr><td>Genesis share hash</td><td class="mono wrap">${hub.genesis_share_hash ? esc(hub.genesis_share_hash) : '<span class="muted">—</span>'}</td></tr>
            <tr><td>Fee / donation</td><td>${bps(hub.fee_bps)} fee · ${bps(hub.donation_bps)} default donation</td></tr>
            <tr><td>Payout script</td><td class="mono wrap">${esc(hub.payout_script || '—')}</td></tr>
            <tr><td>Relays</td><td>${relaysList}</td></tr>
            <tr><td>Upstream pools</td><td>${esc(upPools)}</td></tr>
          </table>
        </div>

        <div class="card">
          <h2>Live health &amp; sidecar (<code>/health</code>)</h2>
          ${
            health
              ? `<table>
                  <tr><td>Status</td><td>${health.ok ? '<span class="ok">ok</span>' : '<span class="bad">not ok</span>'}</td></tr>
                  <tr><td>Bitcoind</td><td>${bc.reachable ? '<span class="ok">reachable</span>' : '<span class="bad">unreachable</span>'} · height ${bc.height != null ? esc(num(bc.height)) : '—'} · read ${esc(duration((bc.read_ms_ago || 0) / 1000))} ago</td></tr>
                  <tr><td>Sidecar node</td><td>${sc.configured ? (sc.standalone_fallback ? '<span class="warn">standalone fallback</span>' : '<span class="ok">connected</span>') : 'not configured'}${sc.missed_refreshes ? ` · ${esc(sc.missed_refreshes)} missed refreshes` : ''}</td></tr>
                  <tr><td>Last snapshot</td><td>${health.last_snapshot_ms ? `${esc(ago(health.last_snapshot_ms))} (${esc(time(health.last_snapshot_ms))})` : 'never'}</td></tr>
                  <tr><td>Last hub-share</td><td>${health.last_hub_share_ms ? `${esc(ago(health.last_hub_share_ms))} (${esc(time(health.last_hub_share_ms))})` : 'never'}</td></tr>
                  <tr><td>Upstream link</td><td>${upHealth ? `${esc(upHealth.link)}${upHealth.outage ? ` · <span class="warn">outage since ${esc(time(upHealth.outage.since_ms))} (${esc(upHealth.outage.reason)})</span>` : ''}` : '<span class="muted">not configured</span>'}</td></tr>
                  ${health.distribution ? `<tr><td class="warn">Distribution failing</td><td class="bad">since ${esc(time(health.distribution.failing_since_ms))}: ${esc(health.distribution.reason)}</td></tr>` : ''}
                </table>
                ${alerts.length ? `<h3>Recent alerts</h3><ul>${alerts.join('')}</ul>` : '<p class="muted">No active alerts.</p>'}`
              : `<p class="error">${esc(healthRes.error || 'Could not load /health')}</p>`
          }
        </div>
      </div>

      <div class="card">
        <h2><code>split=auto</code> status (signed <code>/split/auto</code>)</h2>
        ${
          auto
            ? `<p>Today (${esc(auto.today && auto.today.day)}): <b>${autoToday && autoToday.f_bps != null ? bps(autoToday.f_bps) : 'floor'}</b> federation / <b>${bps(autoToday.upstream_bps)}</b> upstream (${esc(autoToday.status)}). Target <b>${esc(auto.params.target_blocks_per_month)}</b> blocks / 30 d, floor <b>${bps(auto.params.floor_bps)}</b>.</p>
               ${table(['UTC day', '#Federation', '#Upstream', '#Shares', '#Left out', '#Expected blocks/mo'], autoRows, 'No completed UTC days computed yet.')}`
            : `<p class="muted">${autoRes.error ? esc(autoRes.error) : 'split=auto is not enabled on this hub (requires [upstream], [sidecar] api_url, and a split Stratum port).'}</p>`
        }
      </div>

      <div class="card">
        <h2>Compare peer hubs</h2>
        <p class="muted">Query other hubs on the same federation directly from this browser (via <code>?peers=https://hub2.example,https://hub3.example</code> or below). Each peer's <code>/hub</code> BIP-340 envelope signature is checked locally.</p>
        <form id="fed-peers-form" autocomplete="off">
          <input id="fed-peers" type="text" placeholder="https://hub2.example, https://hub3.example" value="${esc(rawPeers)}" spellcheck="false">
          <button type="submit">Compare</button>
          <button id="fed-peers-clear" type="button" class="ghost">Clear</button>
        </form>
        ${parsedPeers.invalid.length ? `<p class="error">Ignored invalid peer URL(s) (must be http:// or https:// origins without credentials): ${esc(parsedPeers.invalid.join(', '))}</p>` : ''}
        ${agreePills}
        ${table(['Hub origin', 'Envelope', 'Chain', 'Federation ID', 'Mode', '#Bitcoind height', 'Health', 'Notes'], peerRows, 'No hubs.')}
        <p class="note">Cross-origin peer queries in a browser require the peer hub's proxy to allow CORS (and when opened from a hub's built-in <code>/ui/</code>, CSP <code>connect-src</code> restricts cross-origin fetches unless served behind a shared origin or relaxed proxy).</p>
      </div>`;
  }

  function wireFederation() {
    const form = $('fed-peers-form');
    const clear = $('fed-peers-clear');
    if (form) {
      form.onsubmit = (ev) => {
        ev.preventDefault();
        const val = ($('fed-peers').value || '').trim();
        store.set('fed.peers', val);
        const nextHash = val ? `#/federation?peers=${encodeURIComponent(val)}` : '#/federation';
        if (location.hash !== nextHash) location.hash = nextHash;
        else route();
      };
    }
    if (clear) {
      clear.onclick = () => {
        store.set('fed.peers', '');
        if (location.hash !== '#/federation') location.hash = '#/federation';
        else route();
      };
    }
  }

  // ---- router ----

  const PAGES = {
    workers: [pageWorkers],
    earnings: [pageEarnings, wireEarnings],
    audit: [pageAudit, wireAudit],
    payouts: [pagePayouts],
    federation: [pageFederation, wireFederation, true],
  };

  let renderSeq = 0;

  async function render(page, wire, publicView) {
    const mySeq = ++renderSeq;
    const el = $('page');
    el.hidden = false;
    try {
      const html = publicView ? await page() : await page(await loadMiner(false));
      if (mySeq !== renderSeq) return;
      el.innerHTML = html;
      if (wire) wire();
    } catch (e) {
      if (mySeq !== renderSeq) return;
      if (e.status === 401 && !publicView) {
        showLogin(`Session rejected by the hub: ${e.message}`);
        return;
      }
      el.innerHTML = `<div class="card"><p class="error">${esc(e.message)}</p></div>`;
    }
  }

  function route() {
    if (isFederationHash(location.hash)) {
      $('login').hidden = true;
      $('refresh').hidden = false;
      if (session) {
        $('nav').hidden = false;
        $('logout').hidden = false;
        $('fed-link').hidden = true;
        $('signin-link').hidden = true;
        for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('active', a.getAttribute('href') === '#/federation');
      } else {
        $('nav').hidden = true;
        $('logout').hidden = true;
        $('fed-link').hidden = false;
        $('fed-link').classList.add('active');
        $('signin-link').hidden = false;
      }
      $('page').hidden = false;
      $('page').innerHTML = '<div class="card muted">Loading and verifying…</div>';
      render(pageFederation, wireFederation, true);
      return;
    }
    if (!session) {
      showLogin();
      return;
    }
    $('fed-link').hidden = true;
    $('fed-link').classList.remove('active');
    $('signin-link').hidden = true;
    const name = (location.hash.match(/^#\/(\w+)/) || [])[1] || 'workers';
    const [page, wire, publicView] = PAGES[name] || PAGES.workers;
    for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('active', a.getAttribute('href') === '#/' + name);
    $('page').innerHTML = '<div class="card muted">Loading and verifying…</div>';
    render(page, wire, Boolean(publicView));
  }

  window.addEventListener('hashchange', route);

  // ---- boot ----

  async function boot() {
    const g = store.get('grafana', '');
    if (g && /^https?:\/\//.test(g)) $('grafana-link').innerHTML = ` Aggregate pool panels: <a href="${esc(g)}" rel="noopener">Grafana</a>.`;
    setupLogin();
    try {
      await loadHub();
    } catch (e) {
      banner(`Cannot load a verified /hub: ${e.message}`);
      $('login').hidden = true;
      return;
    }
    if (isFederationHash(location.hash)) {
      route();
      return;
    }
    // A link to one miner's page: #/miner/<address or npub>.
    const link = /^#\/miner\/([^/?]+)$/.exec(location.hash);
    if (link) {
      location.hash = '#/workers';
      await viewPublic(decodeURIComponent(link[1]));
      return;
    }
    showLogin();
  }

  boot();
})();
