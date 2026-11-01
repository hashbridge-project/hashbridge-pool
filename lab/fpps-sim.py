#!/usr/bin/env python3
"""fpps-sim: the lab's FPPS pool, on top of SRI's pool_sv2 (TDR 06 §5.5, §5.7, §6).

Lab only. SRI's pool keeps no payout accounting: its monitoring API reports
each channel's cumulative accepted work and nothing else. This turns it into
an FPPS pool. Every period (a UTC day by default) it pays each account the
FPPS value of the work the pool accepted from it, from the `pool` wallet on
pool-bitcoind (the wallet the pool's coinbases pay), in one transaction per
period, and writes one JSON statement per account and period. Stdlib only.

    python3 -I lab/fpps-sim.py --self-test      tests with a fake pool and a mocked RPC
    lab/fpps-up.sh                              the loop, compose service fpps-sim (profile sv2)
    lab/fpps-up.sh --once [flags]               settle one period, then exit

Flags have environment defaults (FPPS_*); the RPC password comes only from
RPCPASS. `--help` lists them.

ACCOUNTS. An account is a channel's user_identity up to its first ".", as
pools read "account.worker" (SRI's translator appends ".translator-proxy").
The payout map is a JSON object {"<account>": "<address>"} (lab/sv2/
fpps-accounts.json, 0600), re-read at each settlement. Accounts without an
address, and amounts below --min-payout-sats, are carried to the next period.

WORK. The pool reports share_work_sum per channel: an f64 sum of each accepted
share's job target difficulty (rust-bitcoin's Target::difficulty_float, i.e.
T_1 / target with T_1 = 0xFFFF * 2^208, the difficulty-1 target). This tool
counts work in w, hubledger's share_weight unit: 2^-16 of a difficulty-1
share, so a share at difficulty d weighs d * 2^16 and one unit is about 2^16
hashes (difficulty 1 is about 2^32 hashes). Per channel and poll,
w_cum = floor(share_work_sum * 2^16), taking the f64's exact binary value
(Fraction), and the period's w is the sum of w_cum's increases between polls.
The floors telescope: polling more often neither loses nor adds work.

Counters. The pool keeps counters per channel. A channel seen for the first
time is credited its whole counter (it opened since the last poll, or this
tool just started). A channel whose counters went down, or whose identity
changed, was replaced: its new counter is credited whole and the account's
channel_resets counts it. A pool restart (the start time from
/api/v1/global uptime_secs moves forward by more than 60 s) restarts every
counter from zero; the period's pool_restarts counts it. Work a channel did
after the last poll before it closed, or before a pool restart, is lost: poll
often (--poll-secs, default 30; the pool caches its API for 15 s).

RATE (hb-fpps-1, TDR 06 §5.7), integers only:

    R  = floor( sum_b (subsidy_b + totalfee_b) / n )   blocks b with header time in [start, end)
    T  = min_b target(bits_b)                          the period's hardest target
    V  = floor( w * T * R * (10^4 - pool_fee_bps) / (2^16 * T_1 * 10^4) )   sats

w * T / (2^16 * T_1) is the expected number of blocks. subsidy and totalfee
come from getblockstats; where it fails, the subsidy from the height and no
fees (fees_from "subsidy_only" or "partial"). A period with no blocks takes the
previous period's R and T (source "previous"); with no previous period, the
tip block's (source "tip"). Blocks are found by header time: heights whose
median time past is at least start - 2 h, up to the first whose median time
past reaches end, filtered by header time.

PERIODS. Periods are [k * P, (k + 1) * P) in Unix time, so UTC days for the
default P = 86400; P must divide a day or be a whole number of days. The work
of every poll goes to the period open at that poll. A period closes at the
first poll after its end (after downtime its end is the last boundary, so it
spans several periods), and is settled --settle-delay-secs later (default
120 s, for blocks with header time in the period to arrive).

PAYMENT. One transaction per period from the wallet, one output per payout
address: `send` with add_to_wallet=false builds and signs it, the state file
records it (txid and hex) with the period's statements, then it is broadcast
and the statements are written. A crash at any point re-broadcasts the same
transaction or, before it was recorded, builds one that was never broadcast,
so no period is paid twice. Insufficient funds carries every amount to the
next period. --include-unsafe spends unconfirmed funding from other wallets
(the lab signet has no blocks while no miner runs). `send`, not `sendmany`:
sendmany adds the transaction to the wallet as it signs, so a crash before
the state is saved would lose track of it, and it cannot include unsafe inputs.

STATEMENTS. <statements>/<account>/<period start, YYYYMMDDTHHMMSSZ>.json, one
per account with work, shares or a carried balance in the period, written
once (0644). Fields:

    format             "hb-fpps-sim-statement/1"
    method             "hb-fpps-1"
    account            user_identity up to its first "."
    period_start, period_end, period_start_utc, period_end_utc    [start, end), Unix s
    observed_until     the last poll credited to the period (null if none)
    work               w (int), w_unit, difficulty_sum (display only),
                       shares_accepted, shares_rejected, shares_rejected_by_reason,
                       channel_resets, identities {user_identity: {w, shares_accepted,
                       shares_rejected}}
    pool_restarts      pool restarts seen during the period
    rate               source ("period" | "previous" | "tip"), blocks, first_height,
                       last_height, subsidy_sats, fees_sats, fees_from,
                       reward_per_block_sats (R), bits and target (T),
                       difficulty (display only), pool_fee_bps, rate_period_start
                       (the period R and T come from)
    fpps_sats          V for the period's work
    carried_in_sats, paid_sats, carried_out_sats    carried_out = carried_in + fpps - paid
    payment            null, or {txid, vout, address, output_sats, fee_rate_sat_vb};
                       output_sats exceeds paid_sats when accounts share an address
    status             "paid", "carried" or "zero"
    reason             why nothing was paid, or null
    written_at         Unix s

STATE. --state (lab/sv2/fpps-state/state.json, 0600, with a .lock beside it):
the channels' last counters, the open period, closed periods awaiting
settlement, the pending payment, carried balances, the last R and T, and the
settled periods. Delete it only together with the pool's counters in mind:
a fresh state credits the open channels' whole counters again.
"""

import argparse
import base64
import json
import math
import os
import signal
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal
from fractions import Fraction

STATEMENT_FORMAT = "hb-fpps-sim-statement/1"
STATE_FORMAT = "hb-fpps-sim-state/1"
METHOD = "hb-fpps-1"
T1 = 0xFFFF << 208  # difficulty-1 target
W_PER_DIFF1 = 1 << 16  # w units in a difficulty-1 share (hubledger share_weight)
BPS = 10_000
COIN = 100_000_000
HALVING = 210_000
DAY = 86_400
FUTURE_SLACK = 7_200  # a header time may run 2 h ahead of the median time past
RESTART_SLACK = 60  # jitter tolerated in the pool's start time (its API is cached)
PAGE = 100  # the monitoring API's page size cap
RPC_BATCH = 500
SETTLED_KEPT = 5_000


# ---------------------------------------------------------------- arithmetic


def from_compact(bits):
    """Bitcoin's compact nBits to a target (as hubledger::target::from_compact)."""
    exp = bits >> 24
    mant = bits & 0x007F_FFFF
    if bits & 0x0080_0000:
        return 0
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def work_units(share_work_sum):
    """The pool's f64 work (difficulty units) in w units: floor(exact value * 2^16)."""
    f = Fraction(share_work_sum)  # the f64's exact binary value
    if f < 0:
        raise ValueError(f"negative share_work_sum {share_work_sum!r}")
    return math.floor(f * W_PER_DIFF1)


def fpps_sats(w, target, reward, pool_fee_bps):
    """V = floor(w * T * R * (10^4 - fee) / (2^16 * T_1 * 10^4)), exact."""
    return (w * target * reward * (BPS - pool_fee_bps)) // (W_PER_DIFF1 * T1 * BPS)


def subsidy_at(height):
    halvings = height // HALVING
    return 0 if halvings >= 64 else (50 * COIN) >> halvings


def btc(sats):
    """Satoshis as an exact BTC decimal string, for RPC amounts."""
    return f"{sats // COIN}.{sats % COIN:08d}"


def sats_of(value):
    """An RPC amount (parsed as Decimal) in satoshis, exactly."""
    q = Decimal(value) * COIN
    if q != q.to_integral_value():
        raise ValueError(f"amount {value} is not a whole number of satoshis")
    return int(q)


def account_of(user_identity):
    head = user_identity.split(".", 1)[0]
    return head or user_identity


def utc(ts):
    return None if ts is None else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def stamp(ts):
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(ts))


def safe_name(name):
    ok = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
    out = "".join(c if c in ok else "%{:02X}".format(ord(c)) for c in name)
    return "%2E" + out[1:] if out.startswith(".") else (out or "%00")


def write_json(path, obj, mode):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- I/O


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


class InsufficientFunds(Exception):
    pass


class Rpc:
    """Bitcoin Core JSON-RPC 2.0 over HTTP basic auth. Amounts parse as Decimal."""

    def __init__(self, url, user, password, wallet, timeout=120):
        self.url = url.rstrip("/")
        self.wallet = wallet
        self.timeout = timeout
        self._auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def _post(self, wallet, payload):
        path = f"/wallet/{urllib.parse.quote(self.wallet)}" if wallet else "/"
        req = urllib.request.Request(
            self.url + path,
            data=json.dumps(payload).encode(),
            headers={"Authorization": self._auth, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            body = e.read()
            if not body:
                raise RpcError(-1, f"HTTP {e.code} from the node") from None
        return json.loads(body, parse_float=Decimal)

    @staticmethod
    def _result(o):
        if o.get("error"):
            return RpcError(o["error"].get("code"), o["error"].get("message"))
        return o["result"]

    def call(self, method, params=None, wallet=False):
        out = self._post(wallet, {"jsonrpc": "2.0", "id": 0, "method": method,
                                  "params": [] if params is None else params})
        r = self._result(out)
        if isinstance(r, RpcError):
            raise r
        return r

    def batch(self, calls, wallet=False):
        """[(method, params)] -> results in order; a failed call yields its RpcError."""
        results = []
        for i in range(0, len(calls), RPC_BATCH):
            chunk = calls[i:i + RPC_BATCH]
            out = self._post(wallet, [{"jsonrpc": "2.0", "id": j, "method": m, "params": p}
                                      for j, (m, p) in enumerate(chunk)])
            if isinstance(out, dict):  # a whole-batch error
                raise self._result(out) if out.get("error") else RpcError(-1, "bad batch reply")
            by_id = {o["id"]: o for o in out}
            results.extend(self._result(by_id[j]) for j in range(len(chunk)))
        return results


class NotFound(Exception):
    pass


def http_get_json(base, timeout=30):
    def fetch(path):
        try:
            with urllib.request.urlopen(base.rstrip("/") + path, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound(path) from None
            raise
    return fetch


class Monitor:
    """SRI pool_sv2's monitoring API (v0.8.0): /api/v1/global, /clients, /clients/{id}/channels."""

    def __init__(self, fetch):
        self.fetch = fetch

    def _paged(self, path, lists, totals):
        got = {k: {} for k in lists}
        offset = 0
        while True:
            page = self.fetch(f"{path}?offset={offset}&limit={PAGE}")
            n = 0
            for k in lists:
                items = page.get(k) or []
                n = max(n, len(items))
                for it in items:
                    got[k].setdefault(it.get("channel_id", it.get("client_id")), it)
            total = sum(int(page.get(t) or 0) for t in totals)
            if n == 0 or sum(len(v) for v in got.values()) >= total:
                return {k: list(v.values()) for k, v in got.items()}
            offset += n

    def snapshot(self, now):
        g = self.fetch("/api/v1/global")
        started = int(now) - int(g["uptime_secs"])
        channels = []
        for c in self._paged("/api/v1/clients", ["items"], ["total"])["items"]:
            cid = c["client_id"]
            try:
                chans = self._paged(f"/api/v1/clients/{cid}/channels",
                                    ["extended_channels", "standard_channels"],
                                    ["total_extended", "total_standard"])
            except NotFound:  # disconnected since the list
                continue
            for kind, items in chans.items():
                for ch in items:
                    channels.append({
                        "key": f"{cid}/{kind[0]}{ch['channel_id']}",
                        "user_identity": str(ch.get("user_identity") or ""),
                        "share_work_sum": float(ch.get("share_work_sum") or 0.0),
                        "shares_accepted": int(ch.get("shares_accepted") or 0),
                        "shares_rejected": int(ch.get("shares_rejected") or 0),
                        "shares_rejected_by_reason": {
                            str(k): int(v) for k, v in (ch.get("shares_rejected_by_reason") or {}).items()},
                    })
        return {"pool_started": started, "channels": channels}


def load_accounts(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        m = json.load(f)
    if not isinstance(m, dict) or not all(isinstance(k, str) and isinstance(v, str) and v
                                          for k, v in m.items()):
        raise ValueError(f"{path}: want a JSON object {{\"<account>\": \"<address>\"}}")
    return m


# ---------------------------------------------------------------- the simulator


def new_account():
    return {"w": 0, "shares_accepted": 0, "shares_rejected": 0, "rejected_by_reason": {},
            "channel_resets": 0, "identities": {}}


def new_period(start):
    return {"start": start, "end": None, "accounts": {}, "pool_restarts": 0, "polls": 0,
            "observed_until": None}


class _Crash(Exception):
    """Self-test only: stop between recording a payment and broadcasting it."""


class Sim:
    def __init__(self, cfg, monitor, rpc, log=None):
        self.cfg = cfg
        self.monitor = monitor
        self.rpc = rpc
        self.log = log or (lambda m: print(f"{utc(int(time.time()))} fpps-sim: {m}", flush=True))
        self.crash_after_pending = False
        self.state = self._load()

    # state

    def _load(self):
        p = self.cfg.state
        if not os.path.exists(p):
            return {"format": STATE_FORMAT, "period_secs": self.cfg.period_secs, "pool_started": None,
                    "channels": {}, "open": None, "closed": [], "pending": None, "balances": {},
                    "last_rate": None, "settled": []}
        with open(p) as f:
            s = json.load(f)
        if s.get("format") != STATE_FORMAT:
            raise SystemExit(f"fpps-sim: {p} is not a {STATE_FORMAT} state file")
        if s["period_secs"] != self.cfg.period_secs:
            raise SystemExit(f"fpps-sim: {p} has {s['period_secs']} s periods, not {self.cfg.period_secs}: "
                             "use that period, or another --state")
        return s

    def save(self):
        write_json(self.cfg.state, self.state, 0o600)

    def align(self, t):
        return t - t % self.cfg.period_secs

    # one pass

    def step(self, now):
        """Resume a pending payment, poll the pool, close and settle due periods.
        Returns the number of periods settled."""
        settled = 0
        if self.state["pending"] is not None:
            self.finish_pending(now)
            settled += 1
        try:
            self.poll(now)
        except (OSError, ValueError, KeyError, NotFound) as e:
            self.log(f"poll failed: {e}")
        self.close_due(now)
        return settled + self.settle_due(now)

    def poll(self, now):
        snap = self.monitor.snapshot(now)
        st = self.state
        if st["open"] is None:
            st["open"] = new_period(self.align(now))
        per = st["open"]
        prev_all = st["channels"]
        if st["pool_started"] is not None and snap["pool_started"] > st["pool_started"] + RESTART_SLACK:
            self.log(f"pool restarted at {utc(snap['pool_started'])}: its counters start again from zero")
            per["pool_restarts"] += 1
            prev_all = {}
        seen = {}
        for ch in snap["channels"]:
            uid = ch["user_identity"]
            cur = {"user_identity": uid, "w": work_units(ch["share_work_sum"]),
                   "accepted": ch["shares_accepted"], "rejected": ch["shares_rejected"],
                   "by_reason": ch["shares_rejected_by_reason"]}
            prev = prev_all.get(ch["key"])
            reset = prev is not None and (
                prev["user_identity"] != uid or cur["w"] < prev["w"]
                or cur["accepted"] < prev["accepted"] or cur["rejected"] < prev["rejected"])
            base = prev if prev is not None and not reset else \
                {"w": 0, "accepted": 0, "rejected": 0, "by_reason": {}}
            a = per["accounts"].setdefault(account_of(uid), new_account())
            if reset:
                a["channel_resets"] += 1
            dw = cur["w"] - base["w"]
            da = cur["accepted"] - base["accepted"]
            dr = cur["rejected"] - base["rejected"]
            a["w"] += dw
            a["shares_accepted"] += da
            a["shares_rejected"] += dr
            for r, n in cur["by_reason"].items():
                d = n - base["by_reason"].get(r, 0)
                if d > 0:
                    a["rejected_by_reason"][r] = a["rejected_by_reason"].get(r, 0) + d
            ident = a["identities"].setdefault(uid, {"w": 0, "shares_accepted": 0, "shares_rejected": 0})
            ident["w"] += dw
            ident["shares_accepted"] += da
            ident["shares_rejected"] += dr
            seen[ch["key"]] = cur
        st["channels"] = seen
        st["pool_started"] = snap["pool_started"]
        per["polls"] += 1
        per["observed_until"] = now
        self.save()

    def close_due(self, now):
        st = self.state
        if st["open"] is not None and self.align(now) > st["open"]["start"]:
            per = st["open"]
            per["end"] = self.align(now)
            st["closed"].append(per)
            st["open"] = new_period(per["end"])
            self.log(f"closed period {utc(per['start'])} .. {utc(per['end'])} "
                     f"({len(per['accounts'])} accounts, {per['polls']} polls)")
            self.save()

    def settle_due(self, now):
        n = 0
        st = self.state
        while st["closed"] and now >= st["closed"][0]["end"] + self.cfg.settle_delay_secs:
            per = st["closed"][0]
            if any(s["start"] == per["start"] for s in st["settled"]):
                self.log(f"period {utc(per['start'])} already settled; dropping it")
                st["closed"].pop(0)
                self.save()
                continue
            self.settle(per, now)
            n += 1
        return n

    # settlement

    def chain_rate(self, start, end):
        rpc = self.rpc
        tip = int(rpc.call("getblockcount"))
        cache = {}

        def header(h):
            if h not in cache:
                cache[h] = rpc.call("getblockheader", [rpc.call("getblockhash", [h])])
            return cache[h]

        def first(pred):  # smallest height in [0, tip] with pred (monotone), else tip + 1
            lo, hi = 0, tip + 1
            while lo < hi:
                mid = (lo + hi) // 2
                if pred(header(mid)):
                    hi = mid
                else:
                    lo = mid + 1
            return lo

        h_lo = first(lambda x: int(x["mediantime"]) >= start - FUTURE_SLACK)
        h_hi = min(first(lambda x: int(x["mediantime"]) >= end), tip)
        blocks = []
        if h_lo <= h_hi:
            heights = list(range(h_lo, h_hi + 1))
            hashes = rpc.batch([("getblockhash", [h]) for h in heights])
            headers = rpc.batch([("getblockheader", [bh]) for bh in hashes])
            for hd in headers:
                if isinstance(hd, RpcError):
                    raise hd
                if start <= int(hd["time"]) < end:
                    blocks.append(hd)
        source = "period"
        if not blocks:
            if self.state["last_rate"] is not None:
                r = dict(self.state["last_rate"])
                r.update(source="previous", blocks=0, first_height=None, last_height=None,
                         subsidy_sats=0, fees_sats=0, fees_from=None)
                return r
            blocks = [header(tip)]
            source = "tip"
        stats = rpc.batch([("getblockstats", [hd["hash"], ["subsidy", "totalfee"]]) for hd in blocks])
        subsidy = fees = 0
        failed = 0
        for hd, s in zip(blocks, stats):
            if isinstance(s, RpcError):
                failed += 1
                subsidy += subsidy_at(int(hd["height"]))
            else:
                subsidy += int(s["subsidy"])
                fees += int(s["totalfee"])
        hardest = min(blocks, key=lambda hd: from_compact(int(hd["bits"], 16)))
        target = from_compact(int(hardest["bits"], 16))
        return {
            "source": source,
            "blocks": len(blocks),
            "first_height": int(blocks[0]["height"]),
            "last_height": int(blocks[-1]["height"]),
            "subsidy_sats": subsidy,
            "fees_sats": fees,
            "fees_from": "getblockstats" if not failed else ("subsidy_only" if failed == len(blocks) else "partial"),
            "reward_per_block_sats": (subsidy + fees) // len(blocks),
            "bits": f"{int(hardest['bits'], 16):08x}",
            "target": f"{target:064x}",
            "difficulty": f"{float(Fraction(T1, target)):.8f}",
            "rate_period_start": start,
        }

    def build_payment(self, outputs):
        """outputs {address: sats} -> (hex, txid, {address: vout}), not broadcast."""
        params = {"outputs": [{a: btc(s)} for a, s in sorted(outputs.items())],
                  "fee_rate": str(self.cfg.fee_rate),
                  "options": {"add_to_wallet": False, "include_unsafe": bool(self.cfg.include_unsafe)}}
        try:
            res = self.rpc.call("send", params, wallet=True)
        except RpcError as e:
            if e.code == -6 or "insufficient funds" in str(e.message).lower():
                raise InsufficientFunds(e.message) from None
            raise
        if not res.get("complete") or not res.get("hex"):
            raise RpcError(-1, "the wallet did not return a complete signed transaction")
        tx = self.rpc.call("decoderawtransaction", [res["hex"]])
        vouts = {}
        for o in tx["vout"]:
            a = o.get("scriptPubKey", {}).get("address")
            if a in outputs and a not in vouts and sats_of(o["value"]) == outputs[a]:
                vouts[a] = int(o["n"])
        if set(vouts) != set(outputs):
            raise RpcError(-1, "the signed transaction does not pay the planned outputs")
        return res["hex"], tx["txid"], vouts

    def settle(self, per, now):
        cfg, st = self.cfg, self.state
        accounts = load_accounts(cfg.accounts)
        rate = self.chain_rate(per["start"], per["end"])
        target = from_compact(int(rate["bits"], 16))
        reward = rate["reward_per_block_sats"]
        names = set(st["balances"])
        for acct, a in per["accounts"].items():
            if a["w"] or a["shares_accepted"] or a["shares_rejected"]:
                names.add(acct)
        rows, outputs = [], {}
        for acct in sorted(names):
            a = per["accounts"].get(acct) or new_account()
            v = fpps_sats(a["w"], target, reward, cfg.pool_fee_bps)
            cin = st["balances"].get(acct, 0)
            due = cin + v
            addr = accounts.get(acct)
            reason = None
            if due and not addr:
                reason = "no payout address for this account"
            elif due and due < cfg.min_payout_sats:
                reason = f"below the minimum payout ({cfg.min_payout_sats} sats)"
            elif due:
                outputs[addr] = outputs.get(addr, 0) + due
            rows.append([acct, a, v, cin, due, addr, reason])
        txid = hexstr = None
        vouts = {}
        if outputs:
            try:
                hexstr, txid, vouts = self.build_payment(outputs)
            except InsufficientFunds as e:
                self.log(f"pool wallet cannot pay {btc(sum(outputs.values()))} BTC ({e}): carried")
                for r in rows:
                    if r[6] is None and r[4]:
                        r[6] = f"pool wallet: {e}"
                outputs = {}
        statements, balances = [], {}
        for acct, a, v, cin, due, addr, reason in rows:
            paid = due if due and reason is None else 0
            if due - paid:
                balances[acct] = due - paid
            statements.append({
                "format": STATEMENT_FORMAT,
                "method": METHOD,
                "account": acct,
                "period_start": per["start"],
                "period_end": per["end"],
                "period_start_utc": utc(per["start"]),
                "period_end_utc": utc(per["end"]),
                "observed_until": per["observed_until"],
                "work": {
                    "w": a["w"],
                    "w_unit": "2^-16 difficulty-1 shares (hubledger share_weight)",
                    "difficulty_sum": f"{a['w'] / W_PER_DIFF1:.8f}",
                    "shares_accepted": a["shares_accepted"],
                    "shares_rejected": a["shares_rejected"],
                    "shares_rejected_by_reason": a["rejected_by_reason"],
                    "channel_resets": a["channel_resets"],
                    "identities": a["identities"],
                },
                "pool_restarts": per["pool_restarts"],
                "rate": dict(rate, pool_fee_bps=cfg.pool_fee_bps),
                "fpps_sats": v,
                "carried_in_sats": cin,
                "paid_sats": paid,
                "carried_out_sats": due - paid,
                "payment": None if not paid else {
                    "txid": txid, "vout": vouts[addr], "address": addr,
                    "output_sats": outputs[addr], "fee_rate_sat_vb": str(cfg.fee_rate)},
                "status": "paid" if paid else ("carried" if due else "zero"),
                "reason": reason,
                "written_at": now,
            })
        last_rate = st["last_rate"] if rate["source"] == "previous" else \
            {k: rate[k] for k in ("reward_per_block_sats", "bits", "target", "difficulty", "rate_period_start")}
        st["pending"] = {"start": per["start"], "end": per["end"], "txid": txid, "hex": hexstr,
                         "statements": statements, "balances": balances, "last_rate": last_rate}
        st["closed"].pop(0)
        self.save()
        if self.crash_after_pending:
            raise _Crash()
        self.finish_pending(now)

    def broadcast(self, txid, hexstr):
        try:
            tx = self.rpc.call("gettransaction", [txid], wallet=True)
        except RpcError as e:
            if e.code != -5:  # -5: not a wallet transaction yet
                raise
        else:
            if int(tx.get("confirmations", 0)) >= 0:
                return  # in the mempool or the chain already
            raise RpcError(-1, f"payment {txid} conflicts with the chain: settle it by hand")
        self.rpc.call("sendrawtransaction", [hexstr])

    def finish_pending(self, now):
        st = self.state
        p = st["pending"]
        if p["txid"]:
            self.broadcast(p["txid"], p["hex"])
        for s in p["statements"]:
            path = os.path.join(self.cfg.statements, safe_name(s["account"]), stamp(p["start"]) + ".json")
            write_json(path, s, 0o644)
        st["balances"] = p["balances"]
        st["last_rate"] = p["last_rate"]
        st["settled"] = (st["settled"] + [{"start": p["start"], "end": p["end"], "txid": p["txid"]}])[-SETTLED_KEPT:]
        st["pending"] = None
        self.save()
        paid = sum(s["paid_sats"] for s in p["statements"])
        self.log(f"settled {utc(p['start'])} .. {utc(p['end'])}: {len(p['statements'])} statements, "
                 f"paid {btc(paid)} BTC" + (f" in {p['txid']}" if p["txid"] else "")
                 + (f", carried {btc(sum(p['balances'].values()))} BTC" if p["balances"] else ""))
        for s in p["statements"]:
            self.log(f"  {s['account']}: w {s['work']['w']} ({s['work']['shares_accepted']} shares), "
                     f"R {s['rate']['reward_per_block_sats']} ({s['rate']['source']}), "
                     f"difficulty {s['rate']['difficulty']}, fpps {s['fpps_sats']}, paid {s['paid_sats']}, "
                     f"carried {s['carried_out_sats']}" + (f" ({s['reason']})" if s["reason"] else ""))

    # the loop

    def run(self, once):
        while True:
            now = int(time.time())
            try:
                n = self.step(now)
            except (RpcError, OSError, ValueError) as e:
                if once:
                    raise SystemExit(f"fpps-sim: {e}")
                self.log(f"settlement failed, retrying: {e}")
                n = 0
            if once and n:
                return
            wake = min(now + self.cfg.poll_secs, self.align(now) + self.cfg.period_secs + 1)
            if self.state["closed"]:
                wake = min(wake, self.state["closed"][0]["end"] + self.cfg.settle_delay_secs)
            time.sleep(max(1, wake - time.time()))


# ---------------------------------------------------------------- self-test


class FakePool:
    """The monitoring API's JSON, paged two items at a time to exercise paging."""

    def __init__(self):
        self.started = 0
        self.clients = {}  # client_id -> [channel dicts]
        self.now = 0

    def fetch(self, path):
        base, _, q = path.partition("?")
        args = dict(kv.split("=") for kv in q.split("&")) if q else {}
        off, lim = int(args.get("offset", 0)), min(int(args.get("limit", 25)), 2)
        if base == "/api/v1/global":
            return {"sv2_clients": {}, "uptime_secs": self.now - self.started}
        if base == "/api/v1/clients":
            ids = sorted(self.clients)
            return {"offset": off, "limit": lim, "total": len(ids),
                    "items": [{"client_id": i} for i in ids[off:off + lim]]}
        parts = base.split("/")
        cid = int(parts[4])
        if cid not in self.clients:
            raise NotFound(path)
        ch = self.clients[cid]
        return {"client_id": cid, "offset": off, "limit": lim, "total_extended": len(ch), "total_standard": 0,
                "extended_channels": ch[off:off + lim], "standard_channels": []}


def chan(cid, uid, work, acc, rej=0, reasons=None):
    return {"channel_id": cid, "user_identity": uid, "share_work_sum": work, "shares_accepted": acc,
            "shares_rejected": rej, "shares_rejected_by_reason": reasons or {}}


class FakeRpc:
    def __init__(self):
        self.blocks = []
        self.balance = 1_000 * COIN
        self.sends = 0
        self.broadcasts = []
        self.known = set()
        self.nonce = 0

    def add_block(self, t, bits, fee=0, subsidy=50 * COIN):
        h = len(self.blocks)
        times = [b["time"] for b in self.blocks[max(0, h - 10):]] + [t]
        self.blocks.append({"height": h, "hash": f"{h:064x}", "time": t, "bits": f"{bits:08x}",
                            "mediantime": sorted(times)[len(times) // 2], "subsidy": subsidy, "totalfee": fee})

    def _block(self, ref):
        return self.blocks[int(ref, 16)] if isinstance(ref, str) else self.blocks[ref]

    def call(self, method, params=None, wallet=False):
        p = params if params is not None else []
        if method == "getblockcount":
            return len(self.blocks) - 1
        if method == "getblockhash":
            return self.blocks[p[0]]["hash"]
        if method == "getblockheader":
            b = self._block(p[0])
            return {k: b[k] for k in ("height", "hash", "time", "mediantime", "bits")}
        if method == "getblockstats":
            b = self._block(p[0])
            return {k: b[k] for k in p[1]}
        if method == "send":
            outs = [(a, sats_of(Decimal(v))) for o in p["outputs"] for a, v in o.items()]
            total = sum(s for _, s in outs)
            if total + 200 > self.balance:
                raise RpcError(-6, "Insufficient funds")
            self.sends += 1
            self.nonce += 1
            tx = {"nonce": self.nonce, "outs": outs + [("change", self.balance - total - 200)]}
            return {"complete": True, "hex": json.dumps(tx).encode().hex()}
        if method == "decoderawtransaction":
            import hashlib
            tx = json.loads(bytes.fromhex(p[0]))
            return {"txid": hashlib.sha256(p[0].encode()).hexdigest(),
                    "vout": [{"n": i, "value": Decimal(s) / COIN, "scriptPubKey": {"address": a}}
                             for i, (a, s) in enumerate(tx["outs"])]}
        if method == "sendrawtransaction":
            txid = self.call("decoderawtransaction", [p[0]])["txid"]
            self.broadcasts.append(txid)
            self.known.add(txid)
            tx = json.loads(bytes.fromhex(p[0]))
            self.balance = tx["outs"][-1][1]
            return txid
        if method == "gettransaction":
            if p[0] in self.known:
                return {"txid": p[0], "confirmations": 0}
            raise RpcError(-5, "Invalid or non-wallet transaction id")
        raise RpcError(-32601, f"Method not found: {method}")

    def batch(self, calls, wallet=False):
        out = []
        for m, p in calls:
            try:
                out.append(self.call(m, p, wallet))
            except RpcError as e:
                out.append(e)
        return out


def self_test():
    import shutil
    checks = 0

    def check(cond, what):
        nonlocal checks
        if not cond:
            raise AssertionError(what)
        checks += 1

    # arithmetic
    check(from_compact(0x1D00FFFF) == T1, "diff-1 bits")
    check(from_compact(0x1C3FFFC0) == T1 // 4, "difficulty 4 bits")
    check(from_compact(0x1C7FFF80) == T1 // 2, "difficulty 2 bits")
    check(work_units(10.0) == 655_360, "w of 10.0")
    check(work_units(0.0023282711422289992) == 152, "w of one lab share")  # 152.58...
    check(work_units(0.0046565422844579984) == 305, "w of two lab shares, floored once")
    check(work_units(0.0) == 0, "w of 0")
    R = (2 * 50 * COIN + 1000 + 1001) // 2
    check(R == 5_000_001_000, "R floors the mean")
    check(fpps_sats(655_360, T1 // 4, R, 200) == 12_250_002_450, "V: 10 diff-1 at difficulty 4, 2% fee")
    check(fpps_sats(655_360, T1 // 4, R, 0) == 12_500_002_500, "V without fee")
    check(fpps_sats(1, T1, 50 * COIN, 0) == 76_293, "V of one w unit at difficulty 1")  # 5e9 / 65536
    check(subsidy_at(209_999) == 50 * COIN and subsidy_at(210_000) == 25 * COIN, "halving")
    check(btc(12_250_002_450) == "122.50002450" and btc(5) == "0.00000005", "btc strings")
    check(sats_of(Decimal("0.00012345")) == 12_345, "sats_of")
    check(account_of("hub1.translator-proxy") == "hub1" and account_of("bob") == "bob", "accounts")
    check(safe_name("a/b") == "a%2Fb" and safe_name("..") == "%2E.", "safe names")

    tmp = tempfile.mkdtemp(prefix="fpps-selftest-")
    try:
        accounts_path = os.path.join(tmp, "accounts.json")
        write_json(accounts_path, {"hub1": "addr-hub1", "alice": "addr-alice"}, 0o600)
        cfg = argparse.Namespace(
            period_secs=300, poll_secs=30, settle_delay_secs=0, pool_fee_bps=200,
            min_payout_sats=100_000, fee_rate=Decimal("2"), include_unsafe=False,
            accounts=accounts_path, statements=os.path.join(tmp, "statements"),
            state=os.path.join(tmp, "state", "state.json"))
        pool, rpc = FakePool(), FakeRpc()
        for h in range(10):
            rpc.add_block(h * 60, 0x1D00FFFF)
        rpc.add_block(650, 0x1C3FFFC0, fee=1000)  # in [600, 900): difficulty 4
        rpc.add_block(700, 0x1C7FFF80, fee=1001)  # in [600, 900): difficulty 2
        logs = []
        mk = lambda: Sim(cfg, Monitor(pool.fetch), rpc, log=logs.append)  # noqa: E731

        def at(sim, t):
            pool.now = t
            return sim.step(t)

        sim = mk()
        # period [600, 900): first sight credits whole counters; 5 clients page 2 at a time
        pool.clients = {13: [chan(2, "hub1.translator-proxy", 4.0, 4)],
                        14: [chan(1, "bob.rig", 1.0, 10, 1, {"stale-share": 1})],
                        15: [chan(1, "alice.x", 1 / 65536, 1)], 16: [], 17: []}
        at(sim, 610)
        acc = sim.state["open"]["accounts"]
        check(sim.state["open"]["start"] == 600, "open period aligned")
        check(acc["hub1"]["w"] == 262_144 and acc["bob"]["w"] == 65_536 and acc["alice"]["w"] == 1,
              "first sight credits the whole counter")
        check(acc["bob"]["rejected_by_reason"] == {"stale-share": 1}, "rejects by reason")
        # deltas
        pool.clients[13] = [chan(2, "hub1.translator-proxy", 10.0, 10)]
        at(sim, 700)
        check(acc["hub1"]["w"] == 655_360 and acc["hub1"]["shares_accepted"] == 10, "delta credited")
        at(sim, 730)
        check(acc["hub1"]["w"] == 655_360, "no change, no credit")
        # pool restart: uptime restarts, client ids reused, counters from zero
        pool.started = 750
        pool.clients = {1: [chan(1, "hub1.translator-proxy", 0.5, 1)]}
        at(sim, 760)
        acc = sim.state["open"]["accounts"]
        check(acc["hub1"]["w"] == 655_360 + 32_768, "restart: new counter credited whole")
        check(sim.state["open"]["pool_restarts"] == 1, "restart counted")
        # a channel whose counter went down without a restart: replaced
        pool.clients = {1: [chan(1, "hub1.translator-proxy", 0.25, 2)]}
        at(sim, 800)
        check(acc["hub1"]["w"] == 704_512 and acc["hub1"]["channel_resets"] == 1, "reset channel")
        # close at 905 and settle (delay 0), crashing after the payment is recorded
        sim.crash_after_pending = True
        try:
            at(sim, 905)
            check(False, "crash expected")
        except _Crash:
            pass
        check(rpc.sends == 1 and rpc.broadcasts == [], "built, recorded, not broadcast")
        pending_copy = os.path.join(tmp, "pending-state.json")
        shutil.copy(cfg.state, pending_copy)
        sim = mk()  # restart: resumes the pending payment
        check(at(sim, 906) == 1, "resumed settlement counts")
        check(rpc.sends == 1 and len(rpc.broadcasts) == 1, "broadcast once after the crash")
        txid1 = rpc.broadcasts[0]
        hub_v = math.floor(Fraction(704_512, 65_536) / 4 * R * Fraction(9_800, 10_000))
        with open(os.path.join(cfg.statements, "hub1", stamp(600) + ".json")) as f:
            s_hub = json.load(f)
        check(s_hub["fpps_sats"] == hub_v == 13_168_752_633, "hub1 fpps")
        check(s_hub["status"] == "paid" and s_hub["paid_sats"] == hub_v and s_hub["payment"]["txid"] == txid1
              and s_hub["payment"]["vout"] == 0, "hub1 paid")
        check(s_hub["rate"]["source"] == "period" and s_hub["rate"]["blocks"] == 2
              and s_hub["rate"]["reward_per_block_sats"] == R and s_hub["rate"]["bits"] == "1c3fffc0"
              and s_hub["rate"]["fees_sats"] == 2001 and s_hub["rate"]["pool_fee_bps"] == 200,
              "rate: blocks in the period, hardest target, floored mean")
        check(s_hub["work"]["w"] == 704_512 and s_hub["pool_restarts"] == 1
              and s_hub["work"]["channel_resets"] == 1, "hub1 work")
        with open(os.path.join(cfg.statements, "bob", stamp(600) + ".json")) as f:
            s_bob = json.load(f)
        check(s_bob["fpps_sats"] == 1_225_000_245 and s_bob["status"] == "carried"
              and s_bob["carried_out_sats"] == 1_225_000_245 and s_bob["payment"] is None, "bob carried")
        with open(os.path.join(cfg.statements, "alice", stamp(600) + ".json")) as f:
            s_alice = json.load(f)
        check(s_alice["fpps_sats"] == 18_692 and s_alice["status"] == "carried"
              and "minimum" in s_alice["reason"], "alice below the minimum")
        # idempotence: the same pass again, a fresh process, and the crash state replayed
        check(at(sim, 907) == 0 and at(mk(), 908) == 0, "nothing left to settle")
        shutil.copy(pending_copy, cfg.state)
        check(at(mk(), 909) == 1, "replayed pending state settles")
        check(rpc.sends == 1 and rpc.broadcasts == [txid1], "a replayed payment is not sent again")
        # period [900, 1200): no blocks (previous R and T); bob gets an address and is paid with his balance
        write_json(accounts_path, {"hub1": "addr-hub1", "alice": "addr-alice", "bob": "addr-bob"}, 0o600)
        sim = mk()
        pool.clients = {2: [chan(1, "bob.rig", 0.5, 5)]}
        at(sim, 1000)
        at(sim, 1205)
        with open(os.path.join(cfg.statements, "bob", stamp(900) + ".json")) as f:
            s_bob = json.load(f)
        check(s_bob["rate"]["source"] == "previous" and s_bob["rate"]["reward_per_block_sats"] == R
              and s_bob["rate"]["bits"] == "1c3fffc0", "no blocks: previous R and T")
        check(s_bob["fpps_sats"] == 612_500_122 and s_bob["carried_in_sats"] == 1_225_000_245
              and s_bob["paid_sats"] == 1_837_500_367 and s_bob["status"] == "paid", "bob paid with carry")
        check(not os.path.exists(os.path.join(cfg.statements, "hub1", stamp(900) + ".json")),
              "no statement without activity")
        with open(os.path.join(cfg.statements, "alice", stamp(900) + ".json")) as f:
            s_alice = json.load(f)
        check(s_alice["carried_in_sats"] == 18_692 and s_alice["carried_out_sats"] == 18_692, "alice carried on")
        check(rpc.sends == 2 and len(rpc.broadcasts) == 2, "one transaction per period")
        # period [1200, 1500): a difficulty-1 block; the wallet is short, so everything is carried
        rpc.add_block(1250, 0x1D00FFFF)
        rpc.balance = 1_000
        pool.clients = {2: [chan(1, "bob.rig", 1.5, 9)]}
        at(sim, 1300)
        at(sim, 1505)
        with open(os.path.join(cfg.statements, "bob", stamp(1200) + ".json")) as f:
            s_bob = json.load(f)
        check(s_bob["fpps_sats"] == 4_900_000_000 and s_bob["status"] == "carried"
              and "Insufficient funds" in s_bob["reason"] and s_bob["rate"]["source"] == "period", "insufficient")
        check(rpc.sends == 2, "nothing sent without funds")
        # period [1500, 1800): funded again; the carried balance is paid with no new work
        rpc.balance = 1_000 * COIN
        at(sim, 1805)
        with open(os.path.join(cfg.statements, "bob", stamp(1500) + ".json")) as f:
            s_bob = json.load(f)
        check(s_bob["paid_sats"] == 4_900_000_000 and s_bob["fpps_sats"] == 0
              and s_bob["rate"]["source"] == "previous" and s_bob["rate"]["bits"] == "1d00ffff", "carry paid")
        # downtime: the next pass after three boundaries closes one long period
        pool.clients = {2: [chan(1, "bob.rig", 1.75, 10)]}
        at(sim, 2750)
        check(sim.state["settled"][-1]["start"] == 1800 and sim.state["settled"][-1]["end"] == 2700,
              "a period after downtime spans to the last boundary")
        # a fresh state with no blocks and no previous rate: the tip block's
        cfg2 = argparse.Namespace(**dict(vars(cfg), state=os.path.join(tmp, "state2", "state.json"),
                                         statements=os.path.join(tmp, "statements2")))
        sim2 = Sim(cfg2, Monitor(pool.fetch), rpc, log=logs.append)
        at(sim2, 3010)
        at(sim2, 3305)
        with open(os.path.join(cfg2.statements, "bob", stamp(3000) + ".json")) as f:
            s_tip = json.load(f)
        check(s_tip["rate"]["source"] == "tip" and s_tip["rate"]["last_height"] == 12
              and s_tip["rate"]["bits"] == "1d00ffff", "fresh state, no blocks: the tip")
        # the state's period is fixed
        try:
            Sim(argparse.Namespace(**dict(vars(cfg), period_secs=600)), Monitor(pool.fetch), rpc)
            check(False, "period mismatch must fail")
        except SystemExit:
            checks += 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"fpps-sim self-test: {checks} checks passed")


# ---------------------------------------------------------------- main


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    env = os.environ.get
    p = argparse.ArgumentParser(
        description="The lab's FPPS pool on SRI pool_sv2's monitoring API (TDR 06). See the header.")
    p.add_argument("--self-test", action="store_true", help="run the tests (no network) and exit")
    p.add_argument("--once", action="store_true", help="exit after settling one period")
    p.add_argument("--monitor-url", default=env("FPPS_MONITOR_URL", "http://sv2-pool:9090"))
    p.add_argument("--rpc-url", default=env("FPPS_RPC_URL", "http://pool-bitcoind:38332"))
    p.add_argument("--rpc-user", default=env("FPPS_RPC_USER", "hb"), help="password: env RPCPASS")
    p.add_argument("--wallet", default=env("FPPS_WALLET", "pool"))
    p.add_argument("--period-secs", type=int, default=int(env("FPPS_PERIOD_SECS", DAY)),
                   help="settlement period, aligned to Unix time (86400: UTC days)")
    p.add_argument("--poll-secs", type=int, default=int(env("FPPS_POLL_SECS", 30)))
    p.add_argument("--settle-delay-secs", type=int, default=int(env("FPPS_SETTLE_DELAY_SECS", 120)))
    p.add_argument("--pool-fee-bps", type=int, default=int(env("FPPS_POOL_FEE_BPS", 200)))
    p.add_argument("--min-payout-sats", type=int, default=int(env("FPPS_MIN_PAYOUT_SATS", 10_000)))
    p.add_argument("--fee-rate", type=Decimal, default=Decimal(env("FPPS_FEE_RATE", "2")),
                   help="payment fee rate, sat/vB")
    p.add_argument("--include-unsafe", action="store_true",
                   default=env("FPPS_INCLUDE_UNSAFE", "0") not in ("", "0", "false", "no"),
                   help="spend unconfirmed outputs from other wallets")
    p.add_argument("--accounts", default=env("FPPS_ACCOUNTS", os.path.join(here, "sv2", "fpps-accounts.json")))
    p.add_argument("--statements", default=env("FPPS_STATEMENTS", os.path.join(here, "sv2", "statements")))
    p.add_argument("--state", default=env("FPPS_STATE", os.path.join(here, "sv2", "fpps-state", "state.json")))
    a = p.parse_args(argv)
    if a.self_test:
        self_test()
        return
    P = a.period_secs
    if P <= 0 or (DAY % P and P % DAY):
        p.error("--period-secs must divide 86400 or be a multiple of it")
    if not 0 <= a.pool_fee_bps <= BPS:
        p.error("--pool-fee-bps must be 0..10000")
    if a.poll_secs <= 0 or a.settle_delay_secs < 0 or a.min_payout_sats < 0 or a.fee_rate <= 0:
        p.error("bad --poll-secs, --settle-delay-secs, --min-payout-sats or --fee-rate")
    password = env("RPCPASS")
    if not password:
        p.error("set RPCPASS (the RPC password) in the environment")
    os.makedirs(os.path.dirname(os.path.abspath(a.state)), exist_ok=True)
    lock = None
    try:
        import fcntl
        lock = open(a.state + ".lock", "a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit(f"fpps-sim: another fpps-sim holds {a.state}.lock") from None
    except ImportError:
        pass
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    load_accounts(a.accounts)  # fail early on a malformed map
    sim = Sim(a, Monitor(http_get_json(a.monitor_url)), Rpc(a.rpc_url, a.rpc_user, password, a.wallet))
    sim.log(f"period {P} s, pool fee {a.pool_fee_bps} bps, poll {a.poll_secs} s, "
            f"wallet {a.wallet}{' (unsafe inputs allowed)' if a.include_unsafe else ''}"
            + (", once" if a.once else ""))
    sim.run(a.once)


if __name__ == "__main__":
    main()
