//! A NIP-01 relay client (Reference schemas, "Relay policy"; Phase plan 1.4), and the
//! loop that keeps a hub's events on one relay.
//!
//! `RelayConn` is one websocket, blocking, shared with the auditor and `hb-miner`.
//! `run` holds one per relay in `[identity] relays` on its own thread: it publishes
//! what `Engine::relay_batch` says the relay has not taken yet, and applies the
//! payout bindings (kind 38380) the relay holds for this hub, the same as
//! `POST /binding`. A relay that is down costs nothing but its own thread's retries:
//! the hub never waits on one, and its cursor picks up where the relay left off.

use crate::engine::{Engine, RelayBatch};
use anyhow::{anyhow, bail, Context, Result};
use hubledger::nostr::{kinds, Event};
use serde_json::{json, Value};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the hub's loop listens before it looks for new events to publish.
const POLL: Duration = Duration::from_secs(2);
const BATCH: usize = 50;
/// The largest message read from a relay.
const MAX_MESSAGE: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMsg {
    Event {
        sub: String,
        event: Box<Event>,
    },
    Ok {
        id: String,
        accepted: bool,
        message: String,
    },
    Eose {
        sub: String,
    },
    Closed {
        sub: String,
        message: String,
    },
    Notice(String),
}

/// A NIP-01 relay message, or `None` for what the protocol lets a relay add later.
pub fn parse_relay_msg(text: &str) -> Option<RelayMsg> {
    let v: Value = serde_json::from_str(text).ok()?;
    let a = v.as_array()?;
    let s = |i: usize| a.get(i).and_then(Value::as_str).map(str::to_string);
    match a.first()?.as_str()? {
        "EVENT" => Some(RelayMsg::Event {
            sub: s(1)?,
            event: Box::new(serde_json::from_value(a.get(2)?.clone()).ok()?),
        }),
        "OK" => Some(RelayMsg::Ok {
            id: s(1)?,
            accepted: a.get(2)?.as_bool()?,
            message: s(3).unwrap_or_default(),
        }),
        "EOSE" => Some(RelayMsg::Eose { sub: s(1)? }),
        "CLOSED" => Some(RelayMsg::Closed {
            sub: s(1)?,
            message: s(2).unwrap_or_default(),
        }),
        "NOTICE" => Some(RelayMsg::Notice(s(1)?)),
        _ => None,
    }
}

/// What a relay said to an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    Accepted,
    /// `rate-limited:` (NIP-01): the event is fine, ask again later.
    RateLimited(String),
    Rejected(String),
}

pub struct RelayConn {
    ws: WebSocket<MaybeTlsStream<TcpStream>>,
    url: String,
}

impl RelayConn {
    pub fn connect(url: &str) -> Result<Self> {
        let parsed: tungstenite::http::Uri = url.parse().with_context(|| format!("relay {url}"))?;
        let host = parsed
            .host()
            .ok_or_else(|| anyhow!("relay {url}: no host"))?;
        let port = parsed.port_u16().unwrap_or(match parsed.scheme_str() {
            Some("wss") => 443,
            _ => 80,
        });
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
            .with_context(|| format!("relay {url}"))?
            .next()
            .ok_or_else(|| anyhow!("relay {url}: no address"))?;
        let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .with_context(|| format!("relay {url}"))?;
        tcp.set_read_timeout(Some(CONNECT_TIMEOUT))?;
        tcp.set_write_timeout(Some(CONNECT_TIMEOUT))?;
        // Relays take events of 64 to 512 KB at most; tungstenite would buffer 64 MiB.
        let config = tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE))
            .max_frame_size(Some(MAX_MESSAGE));
        let (ws, _) = tungstenite::client_tls_with_config(url, tcp, Some(config), None)
            .map_err(|e| anyhow!("relay {url}: websocket: {e}"))?;
        Ok(Self {
            ws,
            url: url.to_string(),
        })
    }

    fn send(&mut self, v: &Value) -> Result<()> {
        self.ws
            .send(Message::text(v.to_string()))
            .with_context(|| format!("relay {}", self.url))
    }

    /// The next message within `wait`; `None` when the wait ends first.
    pub fn next(&mut self, wait: Duration) -> Result<Option<RelayMsg>> {
        let timeout = Some(wait.max(Duration::from_millis(1)));
        match self.ws.get_ref() {
            MaybeTlsStream::Plain(s) => s.set_read_timeout(timeout)?,
            MaybeTlsStream::Rustls(s) => s.get_ref().set_read_timeout(timeout)?,
            _ => bail!("relay {}: unexpected stream", self.url),
        }
        let msg = match self.ws.read() {
            Ok(m) => m,
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None)
            }
            Err(e) => return Err(anyhow!("relay {}: {e}", self.url)),
        };
        match msg {
            Message::Text(t) => Ok(parse_relay_msg(t.as_str())),
            Message::Close(_) => bail!("relay {} closed the connection", self.url),
            _ => Ok(None),
        }
    }

    pub fn subscribe(&mut self, sub: &str, filter: &Value) -> Result<()> {
        self.send(&json!(["REQ", sub, filter]))
    }

    pub fn unsubscribe(&mut self, sub: &str) -> Result<()> {
        self.send(&json!(["CLOSE", sub]))
    }

    /// Publish and wait for the relay's `OK`. Other traffic in between is handed
    /// to `other`, so a live subscription loses nothing.
    pub fn publish_with(
        &mut self,
        ev: &Event,
        other: &mut dyn FnMut(RelayMsg),
    ) -> Result<Published> {
        self.send(&json!(["EVENT", ev]))?;
        let end = Instant::now() + ANSWER_TIMEOUT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("relay {}: no OK for event {}", self.url, ev.id);
            }
            match self.next(left)? {
                Some(RelayMsg::Ok {
                    id,
                    accepted,
                    message,
                }) if id == ev.id => {
                    return Ok(if accepted {
                        Published::Accepted
                    } else if message.starts_with("rate-limited") {
                        Published::RateLimited(message)
                    } else if message.starts_with("duplicate") {
                        Published::Accepted
                    } else {
                        Published::Rejected(message)
                    });
                }
                Some(m) => other(m),
                None => {}
            }
        }
    }

    pub fn publish(&mut self, ev: &Event) -> Result<Published> {
        self.publish_with(ev, &mut |_| {})
    }

    /// Every stored event matching `filter`, up to the relay's end-of-stored-events.
    pub fn query(&mut self, filter: &Value) -> Result<Vec<Event>> {
        const SUB: &str = "q";
        self.subscribe(SUB, filter)?;
        let mut out = Vec::new();
        let end = Instant::now() + ANSWER_TIMEOUT * 4;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("relay {}: no end of stored events", self.url);
            }
            match self.next(left)? {
                Some(RelayMsg::Event { sub, event }) if sub == SUB => out.push(*event),
                Some(RelayMsg::Eose { sub }) if sub == SUB => break,
                Some(RelayMsg::Closed { sub, message }) if sub == SUB => {
                    bail!("relay {} refused the query: {message}", self.url)
                }
                _ => {}
            }
        }
        self.unsubscribe(SUB)?;
        Ok(out)
    }
}

/// Publish to several relays, for a one-off event (evidence, a binding). Returns
/// how many took it, and logs the rest: a relay being down is no reason to fail.
pub fn publish_all(urls: &[String], ev: &Event) -> usize {
    let mut took = 0;
    for url in urls {
        let res = RelayConn::connect(url).and_then(|mut c| c.publish(ev));
        match res {
            Ok(Published::Accepted) => took += 1,
            Ok(other) => tracing::warn!(relay = %url, event = %ev.id, "relay refused: {other:?}"),
            Err(e) => tracing::warn!(relay = %url, event = %ev.id, "relay: {e:#}"),
        }
    }
    took
}

/// Keep this hub's events on the relay at `url`, for as long as the process runs.
pub fn run(engine: Arc<Mutex<Engine>>, url: String) {
    let mut wait = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let res = RelayConn::connect(&url).and_then(|c| {
            engine.lock().unwrap().relay_connected(&url, true);
            tracing::info!(relay = %url, "relay connected");
            session(&engine, &url, c)
        });
        engine.lock().unwrap().relay_connected(&url, false);
        if let Err(e) = res {
            tracing::warn!(relay = %url, "relay: {e:#}");
        }
        if started.elapsed() > Duration::from_secs(60) {
            wait = Duration::from_secs(1);
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(Duration::from_secs(120));
    }
}

fn session(engine: &Arc<Mutex<Engine>>, url: &str, mut conn: RelayConn) -> Result<()> {
    probe(engine, url, &mut conn);
    let filter = engine.lock().unwrap().relay_binding_filter(url);
    conn.subscribe("bindings", &filter)?;
    loop {
        let batch: RelayBatch = engine.lock().unwrap().relay_batch(url, BATCH);
        let mut held = Vec::new();
        let mut published = 0;
        let mut limited = None;
        for ev in &batch.events {
            match conn.publish_with(ev, &mut |m| held.push(m))? {
                Published::Accepted => published += 1,
                Published::RateLimited(m) => {
                    limited = Some(m);
                    break;
                }
                Published::Rejected(m) => {
                    tracing::warn!(relay = %url, event = %ev.id, kind = ev.kind, "relay rejected: {m}");
                    engine.lock().unwrap().relay_rejected();
                }
            }
        }
        for m in held {
            take_binding(engine, url, m);
        }
        {
            let mut e = engine.lock().unwrap();
            e.relay_published(published);
            // A rate-limited batch keeps its cursor: the relay is asked again.
            if limited.is_none() {
                e.relay_advance(url, &batch.next);
            }
        }
        if let Some(m) = limited {
            tracing::info!(relay = %url, "relay asks to slow down: {m}");
            std::thread::sleep(Duration::from_secs(30));
        }
        // With a backlog, go straight on; otherwise listen for a while.
        if batch.events.len() < BATCH {
            let end = Instant::now() + POLL;
            loop {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                if let Some(m) = conn.next(left)? {
                    take_binding(engine, url, m);
                }
            }
        }
    }
}

/// Before anything is published: does the relay hold a snapshot this hub signed that its
/// database never made (B9)? A relay that does not answer holds nothing up for long.
fn probe(engine: &Arc<Mutex<Engine>>, url: &str, conn: &mut RelayConn) {
    let filter = engine.lock().unwrap().snapshot_probe();
    let found = conn.query(&filter);
    let mut e = engine.lock().unwrap();
    match found {
        Ok(events) => events.iter().for_each(|ev| e.snapshot_event_seen(ev)),
        Err(err) => tracing::warn!(relay = %url, "asking for this hub's snapshots: {err:#}"),
    }
    e.relay_probed(url);
}

fn take_binding(engine: &Arc<Mutex<Engine>>, url: &str, msg: RelayMsg) {
    match msg {
        RelayMsg::Event { event, .. } if event.kind == kinds::PAYOUT_BINDING => {
            if let Err(e) = engine.lock().unwrap().apply_relay_binding(url, &event) {
                tracing::debug!(relay = %url, event = %event.id, "binding not applied: {e}");
            }
        }
        RelayMsg::Notice(n) => tracing::debug!(relay = %url, "relay notice: {n}"),
        RelayMsg::Closed { sub, message } => {
            tracing::warn!(relay = %url, %sub, "relay closed a subscription: {message}")
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_what_relays_send() {
        assert_eq!(
            parse_relay_msg(r#"["OK","ab",false,"rate-limited: slow down"]"#),
            Some(RelayMsg::Ok {
                id: "ab".into(),
                accepted: false,
                message: "rate-limited: slow down".into()
            })
        );
        assert_eq!(
            parse_relay_msg(r#"["EOSE","q"]"#),
            Some(RelayMsg::Eose { sub: "q".into() })
        );
        assert_eq!(
            parse_relay_msg(r#"["NOTICE","hello"]"#),
            Some(RelayMsg::Notice("hello".into()))
        );
        assert_eq!(
            parse_relay_msg(r#"["CLOSED","q","auth-required: no"]"#),
            Some(RelayMsg::Closed {
                sub: "q".into(),
                message: "auth-required: no".into()
            })
        );
        // Later protocol additions and junk are not errors.
        assert_eq!(parse_relay_msg(r#"["AUTH","challenge"]"#), None);
        assert_eq!(parse_relay_msg("not json"), None);
    }

    #[test]
    fn parses_an_event_message() {
        let key = hubledger::SigningKey::generate();
        let ev = Event::new_signed(&key, 1, vec![], "x".into(), 1);
        let text = serde_json::to_string(&json!(["EVENT", "s", ev])).unwrap();
        match parse_relay_msg(&text) {
            Some(RelayMsg::Event { sub, event }) => {
                assert_eq!(sub, "s");
                assert!(event.verify());
            }
            other => panic!("{other:?}"),
        }
    }
}
