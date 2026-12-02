// Isolated login-free Federation status and cross-hub peer comparator (/ui/federation.html).
// Has no nsec/NIP-07 session state; served with connect-src 'self' https: http: so it
// can verify signed /hub envelopes and unauthenticated /health across peer hubs.
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

  let hub = null;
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
        /* storage blocked */
      }
    },
  };

  function badge() {
    const b = $('verify-badge');
    if (verified.bad) {
      b.className = 'badge bad';
      b.textContent = `${verified.bad} envelope${verified.bad > 1 ? 's' : ''} failed verification`;
    } else {
      b.className = 'badge ok';
      b.textContent = `✓ ${verified.ok} signed envelope${verified.ok === 1 ? '' : 's'} verified`;
    }
  }

  function banner(msg, kind) {
    const b = $('banner');
    b.hidden = !msg;
    b.className = 'banner' + (kind ? ' ' + kind : '');
    b.textContent = msg || '';
  }

  const short = (s, n = 10) => (s && s.length > n + 4 ? s.slice(0, n) + '…' + s.slice(-4) : s || '');
  const bps = (b) => `${(Number(b) / 100).toFixed(2)}%`;
  const num = (n) => Number(n).toLocaleString();
  const sats = (n) => `${Number(n).toLocaleString()} sat`;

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

  async function fetchTextWithTimeout(url, timeoutMs = 8000) {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const res = await fetch(url, { cache: 'no-store', signal: ctrl ? ctrl.signal : undefined });
      const text = await res.text();
      if (!res.ok) {
        const err = new Error(text || `HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
      return text;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /** Fetch and verify a BIP-340 signed envelope (`countLocalBad` only on the local hub). */
  async function fetchSigned(origin, path, expectPubkey, countLocalBad) {
    const text = await fetchTextWithTimeout(origin + path);
    const v = HB.verifyEnvelope(text);
    if (!v.ok || !v.body || typeof v.body !== 'object' || (expectPubkey && v.envelope.hub_npub !== expectPubkey)) {
      if (countLocalBad) {
        verified.bad++;
        badge();
      }
      throw new Error(v.ok ? `${path}: signed by a different key` : `${path}: ${v.reason}`);
    }
    verified.ok++;
    badge();
    return { body: v.body, signedAt: v.envelope.signed_at_ms, pubkey: v.envelope.hub_npub };
  }

  async function fetchVerifiedHub(origin, countLocalBad) {
    const r = await fetchSigned(origin, '/hub', null, countLocalBad);
    if (r.pubkey !== r.body.pubkey || r.body.pubkey !== HB.hex(HB.parsePubkey(r.body.npub))) {
      if (countLocalBad) {
        verified.bad++;
        badge();
      }
      throw new Error('/hub npub and pubkey disagree');
    }
    return r;
  }

  /** Unauthenticated runtime health JSON; never increments BIP-340 verified counts. */
  async function fetchPlainHealth(origin) {
    const text = await fetchTextWithTimeout(origin + '/health');
    const data = JSON.parse(text);
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error('/health returned invalid JSON object');
    }
    return data;
  }

  function renderStrip(h) {
    const s = $('hub-strip');
    s.hidden = false;
    s.innerHTML = [
      ['hub', `<span class="mono" title="${esc(h.npub)}">${esc(short(h.npub, 14))}</span>`],
      ['chain', esc(h.chain)],
      ['mode', esc(h.mode)],
      ['fee', bps(h.fee_bps)],
      ['donation default', bps(h.donation_bps)],
      ['version', esc(h.software_version)],
    ]
      .map(([k, v]) => `<span>${k} <b>${v}</b></span>`)
      .join('');
  }

  async function loadPeerHub(origin) {
    const out = { origin, ok: null, chain: null, mode: null, federation_id: null, height: null, reachable: null, npub: null, error: null };
    try {
      const { body } = await fetchVerifiedHub(origin, false);
      out.chain = body.chain;
      out.mode = body.mode;
      out.federation_id = body.federation_id || null;
      out.npub = body.npub;
      try {
        const health = await fetchPlainHealth(origin);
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

  async function render() {
    $('page').innerHTML = '<div class="card muted">Loading and verifying…</div>';
    try {
      const { body: h } = await fetchVerifiedHub(location.origin, true);
      hub = h;
      banner('');
      renderStrip(hub);
    } catch (e) {
      banner(`Cannot load a verified /hub: ${e.message}`);
      $('page').innerHTML = `<div class="card"><p class="error">${esc(e.message)}</p></div>`;
      return;
    }

    const [healthRes, autoRes] = await Promise.all([
      fetchPlainHealth(location.origin)
        .then((data) => ({ data, error: null }))
        .catch((e) => ({ data: null, error: e.message })),
      fetchSigned(location.origin, '/split/auto', hub.pubkey, true)
        .then((r) => ({ data: r.body, error: null }))
        .catch((e) => ({ data: null, error: e.status === 404 ? null : e.message, status: e.status })),
    ]);

    const health = healthRes.data && typeof healthRes.data === 'object' ? healthRes.data : null;
    const auto = autoRes.data && typeof autoRes.data === 'object' ? autoRes.data : null;

    const rawPeers = HB.extractPeersQuery(location.hash, location.search) || store.get('fed.peers', '');
    const parsedPeers = HB.parsePeerOrigins(rawPeers);
    const peerOrigins = parsedPeers.origins.filter((o) => o !== location.origin);
    const peerResults = await Promise.all(peerOrigins.map(loadPeerHub));

    const sc = (health && health.sidecar && typeof health.sidecar === 'object') ? health.sidecar : {};
    const bc = (health && health.bitcoind && typeof health.bitcoind === 'object') ? health.bitcoind : {};
    const localSummary = {
      origin: location.origin,
      ok: health ? Boolean(health.ok) : null,
      chain: hub.chain,
      mode: hub.mode,
      federation_id: hub.federation_id || null,
      height: typeof bc.height === 'number' ? bc.height : null,
      reachable: typeof bc.reachable === 'boolean' ? bc.reachable : null,
      npub: hub.npub,
      error: healthRes.error,
    };
    const cmp = HB.compareFederationPeers(localSummary, peerResults);

    const upHealth = health && health.upstream && typeof health.upstream === 'object' ? health.upstream : null;
    const upPools =
      hub.upstream && Array.isArray(hub.upstream.pools)
        ? hub.upstream.pools.map((p) => `${p.name} (${p.label}${p.name === hub.upstream.active_pool ? ', active' : ''})`).join(', ')
        : 'none';
    const relaysList = Array.isArray(hub.relays) && hub.relays.length
      ? hub.relays.map((r) => `<code>${esc(r)}</code>`).join(' ')
      : '<span class="muted">none</span>';

    const autoToday = (auto && auto.today) || (hub.split && hub.split.auto && hub.split.auto.today) || null;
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
      const sigPill = p.error && !p.chain ? pill('fail', 'unverified') : pill('pass', 'BIP-340 ok');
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

    $('page').innerHTML = `
      <div class="stats">
        ${stat('Runtime health', health ? (health.ok ? '<span class="ok">ok</span>' : '<span class="bad">degraded</span>') : '<span class="bad">unreachable</span>', healthRes.error ? esc(healthRes.error) : `unauthenticated · uptime ${duration(Number(health.uptime_ms || 0) / 1000)}`)}
        ${stat('Mode', esc(hub.mode), sc.configured ? (sc.standalone_fallback ? '<span class="warn">standalone fallback</span>' : 'sidecar connected') : 'standalone')}
        ${stat('Bitcoind height', bc.height != null ? esc(num(bc.height)) : '—', bc.reachable ? `read ${duration(Number(bc.read_ms_ago || 0) / 1000)} ago` : '<span class="bad">unreachable</span>')}
        ${stat('split=auto today', esc(autoSummary), autoToday ? esc(autoToday.status) : 'not enabled')}
        ${stat('Last hub-share', health && health.last_hub_share_ms ? esc(ago(health.last_hub_share_ms)) : 'never', health && health.last_snapshot_ms ? `snapshot ${esc(ago(health.last_snapshot_ms))}` : 'no snapshot yet')}
      </div>

      <div class="grid2">
        <div class="card">
          <h2>Hub &amp; federation identity (BIP-340 signed <code>/hub</code>)</h2>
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
          <h2>Runtime health &amp; sidecar (unauthenticated <code>/health</code>)</h2>
          ${
            health
              ? `<table>
                  <tr><td>Status</td><td>${health.ok ? '<span class="ok">ok</span>' : '<span class="bad">not ok</span>'} <span class="muted">(unauthenticated runtime health)</span></td></tr>
                  <tr><td>Bitcoind</td><td>${bc.reachable ? '<span class="ok">reachable</span>' : '<span class="bad">unreachable</span>'} · height ${bc.height != null ? esc(num(bc.height)) : '—'} · read ${esc(duration(Number(bc.read_ms_ago || 0) / 1000))} ago</td></tr>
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
        <h2><code>split=auto</code> status (BIP-340 signed <code>/split/auto</code>)</h2>
        ${
          auto && auto.today && auto.params
            ? `<p>Today (${esc(auto.today.day)}): <b>${autoToday && autoToday.f_bps != null ? bps(autoToday.f_bps) : 'floor'}</b> federation / <b>${bps(autoToday.upstream_bps)}</b> upstream (${esc(autoToday.status)}). Target <b>${esc(auto.params.target_blocks_per_month)}</b> blocks / 30 d, floor <b>${bps(auto.params.floor_bps)}</b>.</p>
               ${table(['UTC day', '#Federation', '#Upstream', '#Shares', '#Left out', '#Expected blocks/mo'], autoRows, 'No completed UTC days computed yet.')}`
            : `<p class="muted">${autoRes.error ? esc(autoRes.error) : 'split=auto is not enabled on this hub (requires [upstream], [sidecar] api_url, and a split Stratum port).'}</p>`
        }
      </div>

      <div class="card">
        <h2>Compare peer hubs</h2>
        <p class="muted">Query other hubs on the same federation directly from this isolated page (via <code>?peers=https://hub2.example,https://hub3.example</code> or below). Each peer's <code>/hub</code> BIP-340 envelope signature is verified locally; <code>/health</code> is unauthenticated runtime health.</p>
        <form id="fed-peers-form" autocomplete="off">
          <input id="fed-peers" type="text" placeholder="https://hub2.example, https://hub3.example" value="${esc(rawPeers)}" spellcheck="false">
          <button type="submit">Compare</button>
          <button id="fed-peers-clear" type="button" class="ghost">Clear</button>
        </form>
        ${parsedPeers.invalid.length ? `<p class="error">Ignored invalid peer URL(s) (must be http:// or https:// origins without credentials): ${esc(parsedPeers.invalid.join(', '))}</p>` : ''}
        ${agreePills}
        ${table(['Hub origin', '/hub signature', 'Chain', 'Federation ID', 'Mode', '#Bitcoind height', 'Runtime health', 'Notes'], peerRows, 'No hubs.')}
      </div>`;

    const form = $('fed-peers-form');
    const clear = $('fed-peers-clear');
    if (form) {
      form.onsubmit = (ev) => {
        ev.preventDefault();
        const val = ($('fed-peers').value || '').trim();
        store.set('fed.peers', val);
        const url = new URL(location.href);
        if (val) url.searchParams.set('peers', val);
        else url.searchParams.delete('peers');
        url.hash = '';
        history.replaceState(null, '', url.pathname + url.search);
        render();
      };
    }
    if (clear) {
      clear.onclick = () => {
        store.set('fed.peers', '');
        const url = new URL(location.href);
        url.searchParams.delete('peers');
        url.hash = '';
        history.replaceState(null, '', url.pathname + url.search);
        render();
      };
    }
  }

  $('refresh').onclick = render;
  window.addEventListener('hashchange', render);
  render();
})();
