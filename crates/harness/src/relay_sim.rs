//! A small NIP-01 relay for tests: stores events, answers `REQ` with what matches
//! and then with what arrives, and keeps one addressable event per kind, author
//! and `d` tag, as a real relay does.

use hubledger::nostr::Event;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tungstenite::{Message, WebSocket};

#[derive(Default)]
pub struct RelayLog {
    /// Everything accepted, oldest first; a replaced addressable event stays
    /// in `history` only.
    pub events: Vec<Event>,
    pub history: Vec<Event>,
}

#[derive(Clone)]
pub struct SimRelay {
    pub url: String,
    pub log: Arc<Mutex<RelayLog>>,
}

impl SimRelay {
    pub fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", l.local_addr().unwrap());
        let log = Arc::new(Mutex::new(RelayLog::default()));
        let shared = log.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let log = shared.clone();
                std::thread::spawn(move || {
                    let _ = serve(s, log);
                });
            }
        });
        Self { url, log }
    }

    pub fn events_of_kind(&self, kind: u32) -> Vec<Event> {
        let g = self.log.lock().unwrap();
        g.events
            .iter()
            .filter(|e| e.kind == kind)
            .cloned()
            .collect()
    }
}

fn matches(f: &Value, e: &Event) -> bool {
    let has = |k: &str, want: String| match f[k].as_array() {
        Some(a) => a.iter().any(|v| v.as_str() == Some(want.as_str())),
        None => true,
    };
    if let Some(a) = f["kinds"].as_array() {
        if !a.iter().any(|v| v.as_u64() == Some(e.kind as u64)) {
            return false;
        }
    }
    if !has("authors", e.pubkey.clone()) || !has("ids", e.id.clone()) {
        return false;
    }
    if f["since"].as_u64().is_some_and(|s| e.created_at < s) {
        return false;
    }
    for name in ["d", "e"] {
        if let Some(wanted) = f[format!("#{name}")].as_array() {
            let tag = e.tag(name).unwrap_or("");
            if !wanted.iter().any(|v| v.as_str() == Some(tag)) {
                return false;
            }
        }
    }
    true
}

fn serve(s: TcpStream, log: Arc<Mutex<RelayLog>>) -> anyhow::Result<()> {
    s.set_read_timeout(Some(Duration::from_millis(25)))?;
    let mut ws: WebSocket<TcpStream> = tungstenite::accept(s)?;
    let mut subs: HashMap<String, Value> = HashMap::new();
    let mut seen = log.lock().unwrap().history.len();
    loop {
        // What arrived since: to every open subscription it matches.
        let fresh: Vec<Event> = {
            let g = log.lock().unwrap();
            let out = g.history[seen..].to_vec();
            seen = g.history.len();
            out
        };
        for e in &fresh {
            for (sub, f) in &subs {
                if matches(f, e) {
                    ws.send(Message::text(json!(["EVENT", sub, e]).to_string()))?;
                }
            }
        }
        let text = match ws.read() {
            Ok(Message::Text(t)) => t.to_string(),
            Ok(Message::Close(_)) => return Ok(()),
            Ok(_) => continue,
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        match v[0].as_str() {
            Some("EVENT") => {
                let Ok(ev) = serde_json::from_value::<Event>(v[1].clone()) else {
                    continue;
                };
                let ok = ev.verify();
                if ok {
                    let mut g = log.lock().unwrap();
                    if (30000..40000).contains(&ev.kind) {
                        let d = ev.tag("d").map(str::to_string);
                        g.events.retain(|o| {
                            !(o.kind == ev.kind
                                && o.pubkey == ev.pubkey
                                && o.tag("d").map(str::to_string) == d)
                        });
                    }
                    g.events.push(ev.clone());
                    g.history.push(ev.clone());
                }
                let why = if ok { "" } else { "invalid: bad signature" };
                ws.send(Message::text(json!(["OK", ev.id, ok, why]).to_string()))?;
            }
            Some("REQ") => {
                let Some(sub) = v[1].as_str().map(str::to_string) else {
                    continue;
                };
                let filter = v[2].clone();
                let stored: Vec<Event> = {
                    let g = log.lock().unwrap();
                    seen = g.history.len();
                    g.events
                        .iter()
                        .filter(|e| matches(&filter, e))
                        .cloned()
                        .collect()
                };
                for e in stored {
                    ws.send(Message::text(json!(["EVENT", sub, e]).to_string()))?;
                }
                ws.send(Message::text(json!(["EOSE", sub]).to_string()))?;
                subs.insert(sub, filter);
            }
            Some("CLOSE") => {
                if let Some(sub) = v[1].as_str() {
                    subs.remove(sub);
                }
            }
            _ => {}
        }
    }
}
