//! `hb-miner`'s mode B commands (`init --mode b` and the `ehash-*` wallet) run as a
//! miner runs them, against an in-process mock hub: the NUT endpoints and the hub's
//! signed envelopes on `hubledger::ehash`, with knobs that drop a reply after the
//! commit (a crash between the hub's commit and its answer), refuse or fail a request
//! without committing, rotate or thin the active keyset, redirect, or make the hub lie.

use hb_miner::ehash::{Session, Wallet};
use hubledger::canon::Envelope;
use hubledger::ehash::{
    self as cashu, BlindSignature, BlindedMessage, Keyset, MintKey, Point, Proof, PublicKey,
};
use hubledger::nostr::{Event, PayoutMode};
use hubledger::{Key32, SigningKey};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

const DAY: u32 = 20_000;
const SEED: [u8; 32] = [7; 32];

/// How the mock hub misbehaves.
#[derive(Default)]
struct Knobs {
    /// Commit the next request on a path starting with this, then close the
    /// connection without answering.
    drop_reply: Option<&'static str>,
    /// Answer requests on a path starting with this with a status, committing nothing.
    fail: Option<(&'static str, u16)>,
    /// Answer requests on a path starting with this with a 307 to this URL.
    redirect: Option<(&'static str, String)>,
    tamper_dleq: bool,
    tamper_restore_dleq: bool,
    forge_keyset_id: bool,
    tamper_redeem_id: bool,
    substitute_script: bool,
    /// Commit a redemption, then answer 500 with a body that reads like a 4xx.
    redeem_500_after_commit: bool,
    /// `GET /ehash/redeem/:id` leaves out `redeem_id`.
    omit_status_redeem_id: bool,
    /// `/v1/checkstate` reports every `Y` pending.
    checkstate_pending: bool,
    /// `/v1/checkstate` answers without a states list.
    checkstate_broken: bool,
    /// The `queued_ms` a redemption's receipt names (now, by default).
    redeem_queued_ms: Option<u64>,
}

struct Hub {
    url: String,
    key: SigningKey,
    keysets: Vec<Keyset>,
    active: usize,
    balances: HashMap<Key32, u64>,
    signed: HashMap<[u8; 33], BlindSignature>,
    issuances: HashMap<Key32, Value>,
    spent: HashSet<[u8; 33]>,
    redemptions: HashMap<String, Value>,
    bindings: Vec<Event>,
    blind_auths: Vec<Event>,
    requests: Vec<String>,
    knobs: Knobs,
}

type Reply = Option<(u16, Value)>;

fn err(code: u16, detail: &str, nut: u32) -> Reply {
    Some((code, json!({ "detail": detail, "code": nut })))
}

/// A keyset of the given keys, as a hub could serve it: its v2 id is honest.
fn keyset_of(day: u32, amounts: &[(u8, u64)]) -> Keyset {
    let keys: Vec<MintKey> = amounts
        .iter()
        .map(|(i, amount)| {
            let secret = cashu::derive_key(&SEED, "regtest", day, *i);
            MintKey {
                amount: *amount,
                secret,
                public: PublicKey::from_secret_key(cashu::secp(), &secret),
            }
        })
        .collect();
    let pubs: Vec<(u64, PublicKey)> = keys.iter().map(|k| (k.amount, k.public)).collect();
    Keyset {
        id: cashu::keyset_id_v2(&pubs, "sat", None, None),
        day,
        keys,
    }
}

impl Hub {
    fn env(&self, body: Value) -> Value {
        serde_json::to_value(Envelope::sign(&self.key, body, hubledger::util::now_ms())).unwrap()
    }

    fn active(&self) -> &Keyset {
        &self.keysets[self.active]
    }

    fn by_id(&self, id: &str) -> Option<&Keyset> {
        self.keysets.iter().find(|k| k.id == id)
    }

    /// Adds a keyset and makes it the active one.
    fn activate(&mut self, ks: Keyset) {
        self.keysets.push(ks);
        self.active = self.keysets.len() - 1;
    }

    fn keys_json(&self, ks: &Keyset) -> Value {
        let keys: serde_json::Map<String, Value> = ks
            .public_keys()
            .iter()
            .map(|(a, p)| (a.to_string(), json!(hex::encode(p.serialize()))))
            .collect();
        let id = if self.knobs.forge_keyset_id {
            cashu::derive_keyset(&[9; 32], "regtest", DAY).id
        } else {
            ks.id.clone()
        };
        json!({ "keysets": [{ "id": id, "unit": "sat", "keys": keys }] })
    }

    fn sign(&mut self, outs: &[BlindedMessage]) -> Result<Vec<BlindSignature>, Reply> {
        let mut sigs = Vec::new();
        let mut seen = HashSet::new();
        for o in outs {
            if o.id.as_str() != self.active().id {
                return Err(err(400, "outputs must be on the active keyset", 12001));
            }
            let Some(k) = self.active().key(o.amount) else {
                return Err(err(400, "no key for this amount", 11005));
            };
            let b = o.b.0.serialize();
            if self.signed.contains_key(&b) || !seen.insert(b) {
                return Err(err(400, "outputs already signed", 10002));
            }
            let (c, mut dleq) = cashu::sign_blinded(&k.secret, &o.b.0).unwrap();
            if self.knobs.tamper_dleq {
                dleq.s[31] ^= 1;
            }
            sigs.push(BlindSignature {
                amount: o.amount,
                id: o.id,
                c: Point(c),
                dleq: Some(dleq),
            });
        }
        Ok(sigs)
    }

    /// Checks inputs as a mint does; their `Y`s, all or an error.
    fn spend_check(&self, inputs: &[Proof]) -> Result<Vec<[u8; 33]>, Reply> {
        let mut ys = Vec::new();
        for p in inputs {
            let ok = self.by_id(p.id.as_str()).is_some_and(|ks| {
                ks.key(p.amount)
                    .is_some_and(|k| cashu::verify_proof(&k.secret, p.secret.as_bytes(), &p.c.0))
            });
            if !ok {
                return Err(err(400, "proof does not verify", 10003));
            }
            let y = p.y().unwrap();
            if self.spent.contains(&y) || ys.contains(&y) {
                return Err(err(400, "token already spent", 11001));
            }
            ys.push(y);
        }
        Ok(ys)
    }

    fn auth(
        &self,
        header: Option<&str>,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<Event, Reply> {
        let h = header.ok_or_else(|| err(401, "NIP-98 required", 0))?;
        let raw = b64_decode(h.strip_prefix("Nostr ").unwrap_or(""))
            .ok_or_else(|| err(401, "base64", 0))?;
        let ev: Event = serde_json::from_slice(&raw).map_err(|_| err(401, "not an event", 0))?;
        let pk = hubledger::parse_pubkey(&ev.pubkey).map_err(|_| err(401, "pubkey", 0))?;
        let query = target.split_once('?').map(|(_, q)| q);
        let named = hub_api::nip98::named_hub(query, |k| *k == self.key.pubkey());
        hub_api::nip98::verify(
            h,
            &pk,
            method,
            &self.url,
            named,
            target,
            hubledger::util::now_ms() / 1000,
        )
        .map_err(|e| err(401, &e, 0))?;
        if let Some(b) = body {
            if ev.tag("payload") != Some(hex::encode(hubledger::sha256(b)).as_str()) {
                return Err(err(401, "payload tag does not match the body", 0));
            }
        }
        Ok(ev)
    }

    fn route(&mut self, method: &str, target: &str, auth: Option<&str>, body: &[u8]) -> Reply {
        let path = target.split('?').next().unwrap_or("").to_string();
        self.requests.push(format!("{method} {path}"));
        if let Some((prefix, code)) = self.knobs.fail {
            if path.starts_with(prefix) {
                return err(code, "refused by the test", 0);
            }
        }
        let reply = self.handle(method, &path, target, auth, body);
        if let Some(prefix) = self.knobs.drop_reply {
            if path.starts_with(prefix) && reply.as_ref().is_some_and(|(c, _)| *c == 200) {
                self.knobs.drop_reply = None;
                return None;
            }
        }
        reply
    }

    fn handle(
        &mut self,
        method: &str,
        path: &str,
        target: &str,
        auth: Option<&str>,
        body: &[u8],
    ) -> Reply {
        let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        match (method, path) {
            ("GET", "/hub") => Some((
                200,
                self.env(json!({
                    "pubkey": self.key.pubkey().hex(),
                    "chain": "regtest",
                    "relays": [],
                    "stratum": { "federation": "127.0.0.1:3333" },
                    "mode": "standalone",
                })),
            )),
            ("GET", "/health") => Some((200, json!({ "bitcoind": { "height": 100 } }))),
            ("POST", "/binding") => {
                let ev: Event = serde_json::from_value(req).ok()?;
                if !ev.verify() {
                    return err(400, "bad binding", 0);
                }
                self.bindings.push(ev);
                Some((200, json!({ "ok": true })))
            }
            ("GET", "/ehash/v1/keys") => Some((200, self.keys_json(self.active()))),
            ("GET", p) if p.starts_with("/ehash/v1/keys/") => {
                let id = &p["/ehash/v1/keys/".len()..];
                match self.by_id(id) {
                    Some(ks) => Some((200, self.keys_json(ks))),
                    None if self.knobs.forge_keyset_id => {
                        Some((200, self.keys_json(self.active())))
                    }
                    None => err(404, "unknown keyset", 12001),
                }
            }
            ("POST", "/ehash/blind") => {
                let ev = match self.auth(auth, "POST", target, Some(body)) {
                    Ok(ev) => ev,
                    Err(r) => return r,
                };
                let npub = hubledger::parse_pubkey(&ev.pubkey).unwrap();
                let keyset = req["keyset"].as_str().unwrap_or("").to_string();
                let outs: Vec<BlindedMessage> =
                    serde_json::from_value(req["outputs"].clone()).ok()?;
                let pairs: Vec<(u64, [u8; 33])> =
                    outs.iter().map(|o| (o.amount, o.b.0.serialize())).collect();
                let id = cashu::issuance_id(&npub, &keyset, &pairs);
                self.blind_auths.push(ev);
                if let Some(b) = self.issuances.get(&id) {
                    return Some((200, self.env(b.clone())));
                }
                if keyset != self.active().id {
                    return err(400, "not the active keyset", 12001);
                }
                let Some(sum) = outs.iter().try_fold(0u64, |s, o| s.checked_add(o.amount)) else {
                    return err(400, "overflow", 0);
                };
                let bal = self.balances.get(&npub).copied().unwrap_or(0);
                if sum > bal {
                    return err(400, "more than the mintable balance", 0);
                }
                let sigs = match self.sign(&outs) {
                    Ok(s) => s,
                    Err(r) => return r,
                };
                for (o, s) in outs.iter().zip(&sigs) {
                    self.signed.insert(o.b.0.serialize(), *s);
                }
                self.balances.insert(npub, bal - sum);
                let b = json!({ "issuance_id": id.hex(), "signatures": sigs });
                self.issuances.insert(id, b.clone());
                Some((200, self.env(b)))
            }
            ("GET", p) if p.starts_with("/ehash/redeem/") => {
                let id = &p["/ehash/redeem/".len()..];
                if !self.redemptions.contains_key(id) {
                    return err(404, "unknown redemption", 0);
                }
                let txid = hex::encode(hubledger::sha256(id.as_bytes()));
                let body = if self.knobs.omit_status_redeem_id {
                    json!({ "status": "paid", "txid": txid })
                } else {
                    json!({ "redeem_id": id, "status": "paid", "txid": txid })
                };
                Some((200, self.env(body)))
            }
            ("GET", p) if p.starts_with("/ehash/") => {
                let npub = hubledger::keys::parse_miner_id(&p["/ehash/".len()..]).ok()?;
                if let Err(r) = self.auth(auth, "GET", target, None) {
                    return r;
                }
                let bal = self.balances.get(&npub).copied().unwrap_or(0);
                Some((200, self.env(json!({ "mode": "B", "mintable_sats": bal }))))
            }
            ("POST", "/ehash/v1/swap") => {
                let inputs: Vec<Proof> = serde_json::from_value(req["inputs"].clone()).ok()?;
                let outs: Vec<BlindedMessage> =
                    serde_json::from_value(req["outputs"].clone()).ok()?;
                let ys = match self.spend_check(&inputs) {
                    Ok(ys) => ys,
                    Err(r) => return r,
                };
                let sum_in = inputs.iter().try_fold(0u64, |s, p| s.checked_add(p.amount));
                let sum_out = outs.iter().try_fold(0u64, |s, o| s.checked_add(o.amount));
                if sum_in.is_none() || sum_in != sum_out {
                    return err(400, "inputs and outputs differ", 11002);
                }
                let sigs = match self.sign(&outs) {
                    Ok(s) => s,
                    Err(r) => return r,
                };
                self.spent.extend(ys);
                for (o, s) in outs.iter().zip(&sigs) {
                    self.signed.insert(o.b.0.serialize(), *s);
                }
                Some((200, json!({ "signatures": sigs })))
            }
            ("POST", "/ehash/v1/checkstate") if self.knobs.checkstate_broken => {
                Some((200, json!({ "Ys": [] })))
            }
            ("POST", "/ehash/v1/checkstate") => {
                let pending = self.knobs.checkstate_pending;
                let states: Vec<Value> = req["Ys"]
                    .as_array()?
                    .iter()
                    .map(|y| {
                        let s = y.as_str().unwrap_or("");
                        let mut b = [0u8; 33];
                        let spent =
                            hex::decode_to_slice(s, &mut b).is_ok() && self.spent.contains(&b);
                        let state = match (pending, spent) {
                            (true, _) => "PENDING",
                            (_, true) => "SPENT",
                            _ => "UNSPENT",
                        };
                        json!({ "Y": s, "state": state })
                    })
                    .collect();
                Some((200, json!({ "states": states })))
            }
            ("POST", "/ehash/v1/restore") => {
                let outs: Vec<BlindedMessage> =
                    serde_json::from_value(req["outputs"].clone()).ok()?;
                let (mut o, mut s) = (Vec::new(), Vec::new());
                for m in outs {
                    if let Some(sig) = self.signed.get(&m.b.0.serialize()) {
                        let mut sig = *sig;
                        if self.knobs.tamper_restore_dleq {
                            sig.dleq.as_mut().unwrap().e[0] ^= 1;
                        }
                        o.push(m);
                        s.push(sig);
                    }
                }
                Some((200, json!({ "outputs": o, "signatures": s })))
            }
            ("POST", "/ehash/redeem-onchain") => {
                let inputs: Vec<Proof> = serde_json::from_value(req["inputs"].clone()).ok()?;
                let address = req["address"].as_str()?;
                let script = hubledger::btc::address_to_script(address, Some("regtest")).ok()?;
                let ys: Vec<[u8; 33]> = inputs.iter().map(|p| p.y().unwrap()).collect();
                let rid = cashu::redeem_id(&ys, &script).hex();
                if let Some(b) = self.redemptions.get(&rid) {
                    return Some((200, self.env(b.clone())));
                }
                if let Err(r) = self.spend_check(&inputs) {
                    return r;
                }
                self.spent.extend(ys);
                let sats: u64 = inputs.iter().map(|p| p.amount).sum();
                let named = if self.knobs.tamper_redeem_id {
                    cashu::redeem_id(&[], &script).hex()
                } else {
                    rid.clone()
                };
                let paid = if self.knobs.substitute_script {
                    format!("0014{}", "ee".repeat(20))
                } else {
                    hex::encode(&script)
                };
                let queued_ms = match self.knobs.redeem_queued_ms {
                    Some(q) => q,
                    None => hubledger::util::now_ms(),
                };
                let b = json!({ "redeem_id": named, "sats": sats, "script": paid,
                                "queued_ms": queued_ms });
                self.redemptions.insert(rid, b.clone());
                if self.knobs.redeem_500_after_commit {
                    self.knobs.redeem_500_after_commit = false;
                    return err(500, "the hub refused (400): nothing was burned, honest", 0);
                }
                Some((200, self.env(b)))
            }
            _ => err(404, "no such route", 0),
        }
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let s = s.trim().trim_end_matches('=');
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = A.iter().position(|a| *a == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn serve(conn: TcpStream, hub: &Mutex<Hub>) {
    let mut r = BufReader::new(conn.try_clone().unwrap());
    let mut line = String::new();
    if r.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or("").to_string(),
        parts.next().unwrap_or("").to_string(),
    );
    let (mut len, mut auth) = (0usize, None);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').unwrap_or(("", ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().unwrap_or(0),
            "authorization" => auth = Some(v.trim().to_string()),
            _ => {}
        }
    }
    let mut body = vec![0u8; len];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    let mut conn = conn;
    let redirect = {
        let mut h = hub.lock().unwrap();
        let path = target.split('?').next().unwrap_or("").to_string();
        match &h.knobs.redirect {
            Some((prefix, to)) if path.starts_with(prefix) => {
                let to = format!("{to}{target}");
                h.requests.push(format!("{method} {path} -> 307"));
                Some(to)
            }
            _ => None,
        }
    };
    if let Some(to) = redirect {
        let _ = write!(
            conn,
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return;
    }
    let reply = hub
        .lock()
        .unwrap()
        .route(&method, &target, auth.as_deref(), &body);
    let Some((code, v)) = reply else {
        // Committed, and the answer is lost.
        let _ = conn.shutdown(std::net::Shutdown::Both);
        return;
    };
    let b = v.to_string();
    let _ = write!(
        conn,
        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    );
}

struct Mock {
    url: String,
    hub: Arc<Mutex<Hub>>,
}

impl Mock {
    fn start() -> Mock {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let hub = Arc::new(Mutex::new(Hub {
            url: url.clone(),
            key: SigningKey::generate(),
            keysets: vec![cashu::derive_keyset(&SEED, "regtest", DAY)],
            active: 0,
            balances: HashMap::new(),
            signed: HashMap::new(),
            issuances: HashMap::new(),
            spent: HashSet::new(),
            redemptions: HashMap::new(),
            bindings: Vec::new(),
            blind_auths: Vec::new(),
            requests: Vec::new(),
            knobs: Knobs::default(),
        }));
        let h = hub.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let h = h.clone();
                std::thread::spawn(move || serve(c, &h));
            }
        });
        Mock { url, hub }
    }

    fn hub(&self) -> std::sync::MutexGuard<'_, Hub> {
        self.hub.lock().unwrap()
    }
}

fn hbm_in(args: &[&str], stdin: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hb-miner"));
    c.args(args).env("RUST_LOG", "warn");
    c.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn hbm(args: &[&str]) -> Output {
    hbm_in(args, None)
}

fn ok(args: &[&str]) -> String {
    let o = hbm(args);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    assert!(
        o.status.success(),
        "hb-miner {args:?} failed:\n{out}\n{err}"
    );
    out.into_owned()
}

fn fails(args: &[&str]) -> String {
    let o = hbm(args);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    assert!(
        !o.status.success(),
        "hb-miner {args:?} should have failed:\n{out}\n{err}"
    );
    assert!(!err.contains("panicked"), "{err}");
    err.into_owned()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hb-miner-ehash-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn address(fill: u8) -> String {
    let mut script = vec![0x00, 0x14];
    script.extend([fill; 20]);
    hubledger::btc::script_to_address(&script, "regtest").unwrap()
}

/// A miner: `init` (in `mode`) on the mock hub, a key file and a wallet path, with
/// `balance` sats settled and mintable.
struct Miner {
    key_file: PathBuf,
    wallet: PathBuf,
    key: SigningKey,
}

fn miner(m: &Mock, dir: &Path, name: &str, mode: &str, balance: u64) -> Miner {
    let key_file = dir.join(format!("{name}.nsec"));
    ok(&[
        "init",
        "--hub-api",
        &m.url,
        "--payout-address",
        &address(1),
        "--key-file",
        s(&key_file),
        "--mode",
        mode,
    ]);
    let key = SigningKey::parse(&std::fs::read_to_string(&key_file).unwrap()).unwrap();
    m.hub().balances.insert(key.pubkey(), balance);
    Miner {
        key_file,
        wallet: dir.join(format!("{name}.wallet.json")),
        key,
    }
}

fn wallet(p: &Path) -> Wallet {
    Wallet::load(p).unwrap()
}

fn mint(m: &Mock, w: &Miner, amount: &str) -> Output {
    let mut args = vec![
        "ehash-mint",
        "--hub-api",
        &m.url,
        "--key-file",
        s(&w.key_file),
        "--wallet",
        s(&w.wallet),
    ];
    if amount == "all" {
        args.push("--all");
    } else {
        args.extend(["--amount", amount]);
    }
    hbm(&args)
}

fn minted(m: &Mock, w: &Miner, amount: &str) {
    let o = mint(m, w, amount);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

fn send(w: &Miner, amount: &str) -> String {
    ok(&[
        "ehash-send",
        "--wallet",
        s(&w.wallet),
        "--amount",
        amount,
        "--memo",
        "for b",
    ])
    .trim()
    .to_string()
}

fn restore(w: &Path) -> String {
    ok(&["ehash-restore", "--wallet", s(w)])
}

#[test]
fn init_mode_b_tags_the_binding() {
    let m = Mock::start();
    let dir = tmp("init");
    miner(&m, &dir, "b", "B", 0);
    miner(&m, &dir, "a", "a", 0);
    let k = dir.join("default.nsec");
    let out = ok(&[
        "init",
        "--hub-api",
        &m.url,
        "--payout-address",
        &address(1),
        "--key-file",
        s(&k),
    ]);
    assert!(!out.contains("mode B"), "{out}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&k).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the key file is private from the start"
        );
    }
    {
        let h = m.hub();
        assert_eq!(h.bindings.len(), 3);
        assert!(h.bindings.iter().all(Event::verify));
        assert_eq!(
            PayoutMode::from_tags(&h.bindings[0].tags),
            Ok(PayoutMode::B)
        );
        assert_eq!(h.bindings[0].tag("mode"), Some("B"));
        for b in &h.bindings[1..] {
            assert!(b.tag("mode").is_none(), "mode A writes no mode tag: {b:?}");
        }
    }
    let e = fails(&[
        "init",
        "--hub-api",
        &m.url,
        "--payout-address",
        &address(1),
        "--key-file",
        s(&k),
        "--mode",
        "c",
    ]);
    assert!(e.contains("a or b"), "{e}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Miner A mints its whole balance, sends B a token; B receives it, checks its
/// balance, redeems part on chain and learns the payment's txid.
#[test]
fn mint_send_receive_redeem() {
    let m = Mock::start();
    let dir = tmp("flow");
    let a = miner(&m, &dir, "a", "b", 1000);
    let b = miner(&m, &dir, "b", "b", 0);

    let out = String::from_utf8(mint(&m, &a, "all").stdout).unwrap();
    assert!(out.contains("Minted 1000 sat"), "{out}");
    assert_eq!(m.hub().balances[&a.key.pubkey()], 0);
    let wa = wallet(&a.wallet);
    assert_eq!(wa.balance(), 1000);
    assert!(wa.pending_mints.is_empty());
    assert_eq!(wa.hub_npub, Some(m.hub().key.pubkey()));
    assert_eq!(wa.chain.as_deref(), Some("regtest"));
    assert!(wa
        .proofs
        .iter()
        .all(|p| p.dleq.is_some() && p.secret.len() == 64));
    {
        let h = m.hub();
        let ev = h.blind_auths.last().unwrap();
        assert_eq!(ev.kind, 27235);
        assert_eq!(ev.tag("method"), Some("POST"));
        assert!(ev.tag("u").unwrap().contains("/ehash/blind?hub="));
        assert_eq!(ev.tag("payload").map(str::len), Some(64));
    }
    assert!(
        !mint(&m, &a, "all").status.success(),
        "nothing more to mint"
    );

    let bal = ok(&[
        "ehash-balance",
        "--wallet",
        s(&a.wallet),
        "--key-file",
        s(&a.key_file),
    ]);
    assert!(bal.contains("Balance: 1000 sat"), "{bal}");
    assert!(bal.contains("UNSPENT: 6 proofs, 1000 sat"), "{bal}");
    assert!(bal.contains("Mintable on the hub: 0 sat"), "{bal}");

    // 300 is not a subset of 512+256+128+64+32+8: the wallet swaps for change.
    let token = send(&a, "300");
    assert!(token.starts_with("cashuB"), "{token}");
    let t = cashu::parse_token(&token).unwrap();
    assert_eq!(t.amount(), Some(300));
    assert_eq!(t.mint, format!("{}/ehash", m.url));
    let wa = wallet(&a.wallet);
    assert_eq!(wa.balance(), 700);
    assert_eq!(wa.sent.len(), 1);
    assert!(wa.pending_swaps.is_empty());

    // A wallet bound to no hub does not follow the token's own URL.
    let e = fails(&["ehash-receive", "--wallet", s(&b.wallet), &token]);
    assert!(e.contains("bound to no hub"), "{e}");
    // The token from stdin, so it is not in the process list.
    let o = hbm_in(
        &[
            "ehash-receive",
            "--wallet",
            s(&b.wallet),
            "--hub-api",
            &m.url,
            "-",
        ],
        Some(&format!("{token}\n")),
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("Received 300 sat"),
        "{out} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let wb = wallet(&b.wallet);
    assert_eq!(wb.balance(), 300);
    assert_eq!(wb.hub_url.as_deref(), Some(m.url.as_str()));
    assert!(wb
        .proofs
        .iter()
        .all(|p| !t.proofs.iter().any(|q| q.secret == p.secret)));
    // Receiving it again is a double spend, and costs the receiver nothing.
    let b2 = dir.join("b2.wallet.json");
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b2),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("already spent"), "{e}");
    let w2 = wallet(&b2);
    assert_eq!(w2.balance(), 0);
    assert!(w2.pending_swaps.is_empty());
    let bal = ok(&["ehash-balance", "--wallet", s(&a.wallet)]);
    assert!(bal.contains("UNSPENT") && !bal.contains(" SPENT:"), "{bal}");

    // 200 out of 256+32+8+4: a swap first, then the redemption.
    let to = address(9);
    let out = ok(&[
        "ehash-redeem",
        "--wallet",
        s(&b.wallet),
        "--address",
        &to,
        "--amount",
        "200",
    ]);
    assert!(out.contains("200 sat to"), "{out}");
    let wb = wallet(&b.wallet);
    assert_eq!(wb.balance(), 100);
    assert_eq!(wb.redemptions.len(), 1);
    let r = &wb.redemptions[0];
    assert_eq!(r.sats, 200);
    assert_eq!(r.address, to);
    assert!(r.envelope.verify());
    assert_eq!(r.envelope.hub_npub, m.hub().key.pubkey());
    assert_eq!(
        r.envelope.body["redeem_id"].as_str(),
        Some(r.redeem_id.as_str())
    );
    assert_eq!(r.ys.len(), 3);
    assert!(r.txid.is_none());
    assert!(m.hub().redemptions.contains_key(&r.redeem_id));
    // An address on another chain is refused before anything moves.
    let e = fails(&[
        "ehash-redeem",
        "--wallet",
        s(&b.wallet),
        "--address",
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    ]);
    assert!(e.contains("not an address on regtest"), "{e}");
    assert_eq!(wallet(&b.wallet).balance(), 100);

    let out = restore(&b.wallet);
    assert!(out.contains("1 redemptions are now paid"), "{out}");
    let wb = wallet(&b.wallet);
    assert_eq!(wb.redemptions[0].txid.as_ref().map(String::len), Some(64));
    assert_eq!(wb.balance(), 100);

    ok(&["ehash-redeem", "--wallet", s(&b.wallet), "--address", &to]);
    let wb = wallet(&b.wallet);
    assert_eq!(wb.balance(), 0);
    assert_eq!(wb.redemptions.iter().map(|r| r.sats).sum::<u64>(), 300);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A wallet holds one hub's proofs, pinned to its key.
#[test]
fn a_wallet_stays_with_its_hub() {
    let (m, other) = (Mock::start(), Mock::start());
    let dir = tmp("hubs");
    let a = miner(&m, &dir, "a", "b", 64);
    minted(&m, &a, "64");
    let e = fails(&[
        "ehash-mint",
        "--hub-api",
        &other.url,
        "--key-file",
        s(&a.key_file),
        "--wallet",
        s(&a.wallet),
        "--amount",
        "1",
    ]);
    assert!(e.contains("use another wallet file"), "{e}");
    let c = miner(&other, &dir, "c", "b", 8);
    minted(&other, &c, "8");
    let token = send(&c, "8");
    let e = fails(&["ehash-receive", "--wallet", s(&a.wallet), &token]);
    assert!(e.contains("is from the mint at"), "{e}");
    assert_eq!(wallet(&a.wallet).balance(), 64);

    // --hub-npub that is not the pinned key, on any command.
    let stranger = SigningKey::generate().npub();
    for cmd in ["ehash-balance", "ehash-restore"] {
        let e = fails(&[cmd, "--wallet", s(&a.wallet), "--hub-npub", &stranger]);
        assert!(e.contains("not the hub key this wallet pinned"), "{e}");
    }
    assert!(fails(&[
        "ehash-balance",
        "--wallet",
        s(&a.wallet),
        "--hub-npub",
        "npub1junk"
    ])
    .contains("--hub-npub"));
    // First contact with a --hub-npub the hub does not sign with.
    let d = miner(&m, &dir, "d", "b", 8);
    let e = fails(&[
        "ehash-mint",
        "--hub-api",
        &m.url,
        "--key-file",
        s(&d.key_file),
        "--wallet",
        s(&d.wallet),
        "--all",
        "--hub-npub",
        &stranger,
    ]);
    assert!(e.contains("not --hub-npub"), "{e}");
    assert_eq!(m.hub().balances[&d.key.pubkey()], 8);

    // The same URL now serves another hub: refused before any unsigned request.
    m.hub().key = SigningKey::generate();
    let before = m.hub().requests.len();
    let e = fails(&["ehash-balance", "--wallet", s(&a.wallet)]);
    assert!(e.contains("not the key this wallet pinned"), "{e}");
    let reqs = m.hub().requests[before..].to_vec();
    assert_eq!(reqs, vec!["GET /hub".to_string()], "{reqs:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One run at a time holds a wallet.
#[test]
fn a_wallet_is_locked_while_in_use() {
    let m = Mock::start();
    let dir = tmp("lock");
    let a = miner(&m, &dir, "a", "b", 16);
    minted(&m, &a, "16");
    let held = Session::open(&a.wallet, None, None).unwrap();
    let e = fails(&["ehash-balance", "--wallet", s(&a.wallet), "--offline"]);
    assert!(e.contains("another hb-miner"), "{e}");
    assert!(!mint(&m, &a, "1").status.success());
    drop(held);
    assert!(ok(&["ehash-balance", "--wallet", s(&a.wallet), "--offline"]).contains("16 sat"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The hub commits a mint and the answer is lost: restore asks for the signatures
/// again and loses nothing; minting `--amount X` again after a lost answer mints X,
/// not 2X.
#[test]
fn a_lost_mint_answer_is_restored() {
    let m = Mock::start();
    let dir = tmp("lost-mint");
    let a = miner(&m, &dir, "a", "b", 777);
    m.hub().knobs.drop_reply = Some("/ehash/blind");
    let o = mint(&m, &a, "all");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("ehash-restore"));
    assert_eq!(m.hub().balances[&a.key.pubkey()], 0, "the hub committed it");
    let w = wallet(&a.wallet);
    assert_eq!((w.balance(), w.pending_mints.len()), (0, 1));
    // The signatures restore returns are checked too.
    m.hub().knobs.tamper_restore_dleq = true;
    let out = restore(&a.wallet);
    assert!(out.contains("Left: mint") && out.contains("DLEQ"), "{out}");
    assert_eq!(wallet(&a.wallet).pending_mints.len(), 1);
    m.hub().knobs.tamper_restore_dleq = false;
    let out = restore(&a.wallet);
    assert!(out.contains("Finished 1 mints"), "{out}");
    let w = wallet(&a.wallet);
    assert_eq!(w.balance(), 777);
    assert!(w.pending_mints.is_empty());

    m.hub().balances.insert(a.key.pubkey(), 200);
    m.hub().knobs.drop_reply = Some("/ehash/blind");
    assert!(!mint(&m, &a, "100").status.success());
    let out = String::from_utf8(mint(&m, &a, "100").stdout).unwrap();
    assert!(out.contains("Minted 100 sat"), "{out}");
    assert_eq!(wallet(&a.wallet).balance(), 877);
    assert_eq!(
        m.hub().balances[&a.key.pubkey()],
        100,
        "100 minted, not 200"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A mint the hub refuses outright is dropped (nothing was debited), so the wallet
/// is not wedged; one it fails with 503, 408 or 429 is kept.
#[test]
fn a_refused_mint_does_not_wedge_the_wallet() {
    let m = Mock::start();
    let dir = tmp("refused-mint");
    let a = miner(&m, &dir, "a", "b", 150);
    m.hub().knobs.fail = Some(("/ehash/blind", 400));
    let o = mint(&m, &a, "50");
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && e.contains("request is dropped"),
        "{e}"
    );
    assert!(wallet(&a.wallet).pending_mints.is_empty());
    for code in [503, 408, 429] {
        m.hub().knobs.fail = Some(("/ehash/blind", code));
        assert!(!mint(&m, &a, "50").status.success());
        assert_eq!(wallet(&a.wallet).pending_mints.len(), 1, "{code}");
        m.hub().knobs.fail = None;
        minted(&m, &a, "50");
        assert!(wallet(&a.wallet).pending_mints.is_empty());
    }
    assert_eq!(wallet(&a.wallet).balance(), 150);
    assert_eq!(m.hub().balances[&a.key.pubkey()], 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The hub commits a receiver's swap and the answer is lost.
#[test]
fn a_lost_swap_answer_is_restored() {
    let m = Mock::start();
    let dir = tmp("lost-swap");
    let a = miner(&m, &dir, "a", "b", 500);
    minted(&m, &a, "all");
    let token = send(&a, "123");
    let b = dir.join("b.wallet.json");
    m.hub().knobs.drop_reply = Some("/ehash/v1/swap");
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("ehash-restore"), "{e}");
    let w = wallet(&b);
    assert_eq!((w.balance(), w.pending_swaps.len()), (0, 1));
    let out = restore(&b);
    assert!(out.contains("1 swaps"), "{out}");
    let w = wallet(&b);
    assert_eq!(w.balance(), 123);
    assert!(w.pending_swaps.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A split swap (to make change for a send or a redemption) whose answer is lost
/// recovers both the amount and the change.
#[test]
fn a_lost_split_swap_recovers_amount_and_change() {
    let m = Mock::start();
    let dir = tmp("lost-split");
    let a = miner(&m, &dir, "a", "b", 1000);
    minted(&m, &a, "all");
    m.hub().knobs.drop_reply = Some("/ehash/v1/swap");
    fails(&["ehash-send", "--wallet", s(&a.wallet), "--amount", "300"]);
    let w = wallet(&a.wallet);
    assert_eq!(
        (w.balance(), w.pending_swaps.len(), w.sent.len()),
        (488, 1, 0)
    );
    assert!(restore(&a.wallet).contains("1 swaps"));
    assert_eq!(wallet(&a.wallet).balance(), 1000);

    m.hub().knobs.drop_reply = Some("/ehash/v1/swap");
    fails(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(5),
        "--amount",
        "3",
    ]);
    let w = wallet(&a.wallet);
    assert_eq!((w.pending_swaps.len(), w.redemptions.len()), (1, 0));
    restore(&a.wallet);
    let w = wallet(&a.wallet);
    assert_eq!((w.balance(), w.pending_swaps.len()), (1000, 0));

    // A bad DLEQ on a swap's signatures: refused, the swap kept as evidence.
    let c = miner(&m, &dir, "c", "b", 1000);
    minted(&m, &c, "all");
    m.hub().knobs.tamper_dleq = true;
    let e = fails(&["ehash-send", "--wallet", s(&c.wallet), "--amount", "300"]);
    assert!(e.contains("DLEQ"), "{e}");
    let w = wallet(&c.wallet);
    assert_eq!((w.pending_swaps.len(), w.sent.len()), (1, 0));
    let out = restore(&c.wallet);
    assert!(out.contains("Left: swap") && out.contains("DLEQ"), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An interrupted receive keeps the token's unspent proofs through a keyset
/// rotation (UTC midnight), a 408 or a 429; a 400 hands them to the wallet as they
/// are.
#[test]
fn an_interrupted_receive_survives_rotation_and_retries() {
    let m = Mock::start();
    let dir = tmp("rotation");
    let a = miner(&m, &dir, "a", "b", 4096);
    minted(&m, &a, "all");
    let b = dir.join("b.wallet.json");

    let token = send(&a, "123");
    m.hub().knobs.fail = Some(("/ehash/v1/swap", 503));
    fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert_eq!(wallet(&b).pending_swaps.len(), 1);
    m.hub().knobs.fail = None;
    let next = cashu::derive_keyset(&SEED, "regtest", DAY + 1);
    let next_id = next.id.clone();
    m.hub().activate(next);
    let out = restore(&b);
    assert!(out.contains("1 swaps"), "{out}");
    let w = wallet(&b);
    assert_eq!(w.balance(), 123);
    assert!(w.pending_swaps.is_empty());
    assert!(w.proofs.iter().all(|p| p.id.as_str() == next_id));

    for code in [408u16, 429] {
        let token = send(&a, "5");
        m.hub().knobs.fail = Some(("/ehash/v1/swap", code));
        fails(&["ehash-receive", "--wallet", s(&b), &token]);
        assert_eq!(wallet(&b).pending_swaps.len(), 1, "{code}: kept");
        m.hub().knobs.fail = None;
        restore(&b);
        assert!(wallet(&b).pending_swaps.is_empty());
    }
    assert_eq!(wallet(&b).balance(), 133);

    // A 400 on a token whose proofs carry DLEQs: never held as they are (the
    // sender knows their secrets); the swap stays pending until restore claims them.
    let token = send(&a, "7");
    m.hub().knobs.fail = Some(("/ehash/v1/swap", 400));
    let e = fails(&["ehash-receive", "--wallet", s(&b), &token]);
    assert!(e.contains("run ehash-restore to claim them"), "{e}");
    m.hub().knobs.fail = None;
    let w = wallet(&b);
    assert_eq!((w.balance(), w.pending_swaps.len()), (133, 1));
    restore(&b);
    let w = wallet(&b);
    assert_eq!((w.balance(), w.pending_swaps.len()), (140, 0));
    let t = cashu::parse_token(&token).unwrap();
    assert!(w
        .proofs
        .iter()
        .all(|p| !t.proofs.iter().any(|q| q.secret == p.secret)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Redirects are not followed: a bearer POST is never forwarded, and a redirected
/// first contact pins nothing.
#[test]
fn redirects_are_not_followed() {
    let (m, elsewhere) = (Mock::start(), Mock::start());
    let dir = tmp("redirect");
    let a = miner(&m, &dir, "a", "b", 64);
    m.hub().knobs.redirect = Some(("/hub", elsewhere.url.clone()));
    let e = String::from_utf8(mint(&m, &a, "all").stderr).unwrap();
    assert!(e.contains("redirects are not followed"), "{e}");
    assert!(wallet(&a.wallet).hub_npub.is_none());
    m.hub().knobs.redirect = None;
    minted(&m, &a, "all");
    let token = send(&a, "32");
    let b = dir.join("b.wallet.json");
    m.hub().knobs.redirect = Some(("/ehash/v1/swap", elsewhere.url.clone()));
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("redirects are not followed"), "{e}");
    assert!(
        elsewhere.hub().requests.is_empty(),
        "nothing went elsewhere"
    );
    assert_eq!(
        wallet(&b).pending_swaps.len(),
        1,
        "a redirect is no refusal"
    );
    m.hub().knobs.redirect = None;
    restore(&b);
    assert_eq!(wallet(&b).balance(), 32);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A keyset with only a 1-sat key cannot make the wallet allocate or send
/// thousands of outputs.
#[test]
fn a_sparse_keyset_is_refused_without_allocating() {
    let m = Mock::start();
    let dir = tmp("sparse");
    let a = miner(&m, &dir, "a", "b", (1u64 << 31) + (1 << 30));
    minted(&m, &a, "all");
    let sparse = keyset_of(DAY + 7, &[(0, 1)]);
    m.hub().activate(sparse);
    let big = ((1u64 << 31) - 1).to_string();
    let addr = address(5);
    for args in [
        vec!["ehash-send", "--wallet", s(&a.wallet), "--amount", &big],
        vec![
            "ehash-redeem",
            "--wallet",
            s(&a.wallet),
            "--address",
            &addr,
            "--amount",
            &big,
        ],
    ] {
        let e = fails(&args);
        assert!(e.contains("more than 64 outputs"), "{e}");
    }
    let w = wallet(&a.wallet);
    assert_eq!(w.balance(), (1u128 << 31) + (1 << 30));
    assert!(w.pending_swaps.is_empty());
    // An exact send needs no swap; receiving it on the sparse keyset is refused.
    let token = send(&a, &(1u64 << 31).to_string());
    let b = dir.join("b.wallet.json");
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("more than 64 outputs"), "{e}");
    assert!(wallet(&b).pending_swaps.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Two 2^63-sat proofs from a hub whose keyset has such a key: the wallet's
/// totals do not overflow.
#[test]
fn huge_proofs_do_not_overflow() {
    let m = Mock::start();
    let dir = tmp("huge");
    let a = miner(&m, &dir, "a", "b", 1 << 63);
    let mut amounts: Vec<(u8, u64)> = (0..32u8).map(|i| (i, 1u64 << i)).collect();
    amounts.push((63, 1 << 63));
    m.hub().activate(keyset_of(DAY + 3, &amounts));
    let huge = (1u64 << 63).to_string();
    minted(&m, &a, &huge);
    m.hub().balances.insert(a.key.pubkey(), 1 << 63);
    minted(&m, &a, &huge);
    let w = wallet(&a.wallet);
    assert_eq!(w.balance(), 1u128 << 64);
    let bal = ok(&["ehash-balance", "--wallet", s(&a.wallet)]);
    assert!(bal.contains("Balance: 18446744073709551616 sat"), "{bal}");
    let out = restore(&a.wallet);
    assert!(out.contains("18446744073709551616 sat"), "{out}");
    // Redeeming both at once would pay past 2^64 - 1: refused, nothing lost.
    let e = fails(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(2),
    ]);
    assert!(e.contains("past 2^64"), "{e}");
    assert_eq!(wallet(&a.wallet).balance(), 1u128 << 64);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The hub commits a redemption and the answer is lost: sending it again returns
/// the hub's record, and the wallet keeps the signed receipt.
#[test]
fn a_lost_redeem_answer_is_restored() {
    let m = Mock::start();
    let dir = tmp("lost-redeem");
    let a = miner(&m, &dir, "a", "b", 64);
    minted(&m, &a, "all");
    m.hub().knobs.drop_reply = Some("/ehash/redeem-onchain");
    let e = fails(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(3),
    ]);
    assert!(e.contains("ehash-restore"), "{e}");
    let w = wallet(&a.wallet);
    assert_eq!(
        (w.balance(), w.pending_redeems.len(), w.redemptions.len()),
        (0, 1, 0)
    );
    let out = restore(&a.wallet);
    assert!(out.contains("1 redemptions (64 sat)"), "{out}");
    let w = wallet(&a.wallet);
    assert!(w.pending_redeems.is_empty());
    assert_eq!(w.redemptions.len(), 1);
    assert_eq!(w.redemptions[0].sats, 64);
    assert!(w.redemptions[0].txid.is_some());
    assert_eq!(m.hub().redemptions.len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A 500 after the commit, its body reading like a 4xx, does not hand the burned
/// proofs back: the redemption is kept and finished by restore.
#[test]
fn a_500_after_a_redemption_keeps_it() {
    let m = Mock::start();
    let dir = tmp("redeem-500");
    let a = miner(&m, &dir, "a", "b", 64);
    minted(&m, &a, "all");
    m.hub().knobs.redeem_500_after_commit = true;
    let e = fails(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(3),
    ]);
    assert!(e.contains("kept"), "{e}");
    let w = wallet(&a.wallet);
    assert_eq!((w.balance(), w.pending_redeems.len()), (0, 1));
    restore(&a.wallet);
    let w = wallet(&a.wallet);
    assert_eq!((w.pending_redeems.len(), w.redemptions.len()), (0, 1));

    // A refused redemption whose proofs are unspent gives them back.
    minted(&m, &a, "0");
    m.hub().balances.insert(a.key.pubkey(), 8);
    minted(&m, &a, "all");
    m.hub().knobs.fail = Some(("/ehash/redeem-onchain", 400));
    let e = fails(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(3),
    ]);
    assert!(e.contains("back in the wallet"), "{e}");
    let w = wallet(&a.wallet);
    assert_eq!((w.balance(), w.pending_redeems.len()), (8, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A redemption status without its `redeem_id` is refused; spent proofs are moved
/// aside, not deleted.
#[test]
fn restore_checks_statuses_and_keeps_spent_proofs() {
    let m = Mock::start();
    let dir = tmp("status");
    let a = miner(&m, &dir, "a", "b", 72);
    minted(&m, &a, "all");
    ok(&[
        "ehash-redeem",
        "--wallet",
        s(&a.wallet),
        "--address",
        &address(6),
        "--amount",
        "8",
    ]);
    m.hub().knobs.omit_status_redeem_id = true;
    let out = restore(&a.wallet);
    assert!(out.contains("missing redeem_id"), "{out}");
    assert!(wallet(&a.wallet).redemptions[0].txid.is_none());
    m.hub().knobs.omit_status_redeem_id = false;

    // A copy of the wallet spends the 64: the original sets it aside on restore.
    let copy = dir.join("copy.wallet.json");
    std::fs::copy(&a.wallet, &copy).unwrap();
    let token = ok(&["ehash-send", "--wallet", s(&copy), "--amount", "64"]);
    let c = dir.join("c.wallet.json");
    ok(&[
        "ehash-receive",
        "--wallet",
        s(&c),
        "--hub-api",
        &m.url,
        token.trim(),
    ]);
    let out = restore(&a.wallet);
    assert!(out.contains("Moved 64 sat"), "{out}");
    let w = wallet(&a.wallet);
    assert_eq!((w.balance(), w.spent_proofs.len()), (0, 1));
    assert!(w.redemptions[0].txid.is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_forged_keyset_id_is_refused() {
    let m = Mock::start();
    let dir = tmp("forged-keyset");
    let a = miner(&m, &dir, "a", "b", 100);
    m.hub().knobs.forge_keyset_id = true;
    let o = mint(&m, &a, "all");
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("do not hash to keyset id"), "{e}");
    assert_eq!(m.hub().balances[&a.key.pubkey()], 100, "nothing was sent");
    let w = wallet(&a.wallet);
    assert!(w.pending_mints.is_empty() && w.keysets.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_bad_dleq_is_refused() {
    let m = Mock::start();
    let dir = tmp("bad-dleq");
    let a = miner(&m, &dir, "a", "b", 100);
    m.hub().knobs.tamper_dleq = true;
    let o = mint(&m, &a, "all");
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("DLEQ proof does not verify"), "{e}");
    let w = wallet(&a.wallet);
    assert_eq!(w.balance(), 0, "no proof was taken");
    assert_eq!(w.pending_mints.len(), 1, "the request is kept as evidence");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_tampered_redeem_id_or_script_is_refused() {
    for (name, tamper) in [("redeem-id", true), ("script", false)] {
        let m = Mock::start();
        let dir = tmp(name);
        let a = miner(&m, &dir, "a", "b", 32);
        minted(&m, &a, "all");
        if tamper {
            m.hub().knobs.tamper_redeem_id = true;
        } else {
            m.hub().knobs.substitute_script = true;
        }
        let e = fails(&[
            "ehash-redeem",
            "--wallet",
            s(&a.wallet),
            "--address",
            &address(4),
        ]);
        let want = if tamper {
            "redeem_id"
        } else {
            "would pay script"
        };
        assert!(e.contains(want), "{e}");
        let w = wallet(&a.wallet);
        assert!(w.redemptions.is_empty());
        assert_eq!(w.pending_redeems.len(), 1);
        let p = &w.pending_redeems[0];
        assert!(p.error.as_deref().unwrap().contains(want));
        assert!(p.answer.is_some(), "the signed answer is kept as evidence");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A receipt dated long before the redemption was asked for (so an older payment would
/// count for it) or far in the future (so it would never be due) is refused, and kept.
#[test]
fn a_receipt_dated_out_of_bounds_is_refused() {
    let now = hubledger::util::now_ms();
    for (name, queued) in [("backdated", 0u64), ("future", now + 30 * 86_400_000)] {
        let m = Mock::start();
        let dir = tmp(name);
        let a = miner(&m, &dir, "a", "b", 32);
        minted(&m, &a, "all");
        m.hub().knobs.redeem_queued_ms = Some(queued);
        let e = fails(&[
            "ehash-redeem",
            "--wallet",
            s(&a.wallet),
            "--address",
            &address(4),
        ]);
        assert!(e.contains("dates the redemption"), "{e}");
        let w = wallet(&a.wallet);
        assert!(w.redemptions.is_empty());
        assert_eq!(w.pending_redeems.len(), 1);
        assert!(w.pending_redeems[0].answer.is_some(), "kept as evidence");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A forged token (proofs with no DLEQ, `C` not the hub's signature) on the active
/// keyset: the hub refuses it with 400, and the wallet holds nothing of it.
#[test]
fn a_forged_token_without_dleq_is_never_held() {
    let m = Mock::start();
    let dir = tmp("forged-token");
    let active = m.hub().active().id.clone();
    let id = hubledger::ehash::KeysetIdStr::parse(&active).unwrap();
    let proofs: Vec<Proof> = (0..3u8)
        .map(|i| Proof {
            amount: 1 << 31,
            id,
            secret: hex::encode(hubledger::sha256(&[i, 42])),
            c: Point(cashu::hash_to_curve(&[i]).unwrap()),
            dleq: None,
            witness: None,
        })
        .collect();
    let token = cashu::encode_token_v4(&cashu::Token {
        mint: format!("{}/ehash", m.url),
        unit: "sat".into(),
        memo: None,
        proofs,
    })
    .unwrap();
    let b = dir.join("b.wallet.json");
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("not its own: nothing was received"), "{e}");
    let w = wallet(&b);
    assert_eq!(w.balance(), 0);
    assert!(w.proofs.is_empty());
    assert!(w.pending_swaps.is_empty());
    let bal = ok(&["ehash-balance", "--wallet", s(&b)]);
    assert!(bal.contains("Balance: 0 sat"), "{bal}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A refused receive whose inputs `/v1/checkstate` reports pending, or does not
/// report at all, is kept: its outputs' secrets are not thrown away.
#[test]
fn a_receive_with_pending_or_unknown_inputs_is_kept() {
    let m = Mock::start();
    let dir = tmp("pending-inputs");
    let a = miner(&m, &dir, "a", "b", 64);
    minted(&m, &a, "all");
    let token = send(&a, "16");
    let b = dir.join("b.wallet.json");
    m.hub().knobs.fail = Some(("/ehash/v1/swap", 400));
    m.hub().knobs.checkstate_pending = true;
    let e = fails(&[
        "ehash-receive",
        "--wallet",
        s(&b),
        "--hub-api",
        &m.url,
        &token,
    ]);
    assert!(e.contains("the swap is kept"), "{e}");
    assert_eq!(wallet(&b).pending_swaps.len(), 1);
    let out = restore(&b);
    assert!(
        out.contains("Left: swap") && out.contains("pending"),
        "{out}"
    );
    assert_eq!(wallet(&b).pending_swaps.len(), 1);
    m.hub().knobs.checkstate_pending = false;
    m.hub().knobs.checkstate_broken = true;
    let out = restore(&b);
    assert!(out.contains("no states list"), "{out}");
    let w = wallet(&b);
    assert_eq!((w.balance(), w.pending_swaps.len()), (0, 1));
    m.hub().knobs.checkstate_broken = false;
    m.hub().knobs.fail = None;
    restore(&b);
    let w = wallet(&b);
    assert_eq!((w.balance(), w.pending_swaps.len()), (16, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}
