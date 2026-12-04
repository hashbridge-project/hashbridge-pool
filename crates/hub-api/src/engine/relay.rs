//! What a hub publishes to its relays (Reference schemas, "Nostr event schemas"), so
//! proofs outlive the hub and a miner can compare what it serves against what it
//! said: the announcement (38382), the snapshot headers (38381: every upstream
//! snapshot, whose only record is the hub's signature, and every federation
//! snapshot a hub-share referenced), rescales (1380), the upstream terms (1383) and
//! key rotations (1382).
//!
//! Each relay has its own cursor in `hub_meta`, so one that was down catches up.
//! Publishing an event twice is harmless: relays key them by id or `d` tag. The
//! bindings taken from a relay have a cursor per relay too.

use super::{Engine, Path};
use hubledger::keys::parse_pubkey;
use hubledger::nostr::{kinds, tag, Event};
use hubledger::types::{Rescale, SnapshotHeader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

/// How long an unreferenced federation snapshot may still gain a hub-share before
/// the cursor passes it.
const REFERENCE_GRACE_MS: u64 = 10 * 60 * 1000;
/// An announcement is repeated this often, since relays may drop old events.
const ANNOUNCE_EVERY_SECS: u64 = 24 * 3600;
/// A reconnect asks a relay for bindings from this long before the newest it gave: one
/// dated a little earlier by a slow clock, or published late, is not skipped. Those
/// already applied are refused again, cheaply.
const RELAY_BINDINGS_MARGIN_SECS: u64 = 24 * 3600;

/// How far one relay has got.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayCursor {
    pub federation_seq: u32,
    pub upstream_seq: u32,
    pub federation_rescales: usize,
    pub upstream_rescales: usize,
    pub terms: usize,
    pub rotations: usize,
    /// The last announcement's tags, as sent, and when.
    pub announced: String,
    pub announced_at: u64,
}

/// Events to publish, in order, and the cursor once the relay has them.
#[derive(Debug, Clone, Default)]
pub struct RelayBatch {
    pub events: Vec<Event>,
    pub next: RelayCursor,
}

/// Counters for `/metrics`.
#[derive(Debug, Default)]
pub struct RelayStats {
    pub connected: HashSet<String>,
    pub published: u64,
    pub rejected: u64,
    pub bindings: u64,
}

impl Engine {
    /// The events `url` has not taken yet, oldest first, at most about `max`.
    pub fn relay_batch(&self, url: &str, max: usize) -> RelayBatch {
        let mut next = self.store.relay_cursor(url).unwrap_or_else(|e| {
            tracing::error!(relay = %url, "reading the relay cursor: {e:#}");
            RelayCursor::default()
        });
        let mut events = Vec::new();

        let now_s = self.now() / 1000;
        let tags = self.announcement_tags();
        let shown = serde_json::to_string(&tags).unwrap_or_default();
        if shown != next.announced || now_s >= next.announced_at + ANNOUNCE_EVERY_SECS {
            events.push(Event::new_signed(
                &self.key,
                kinds::HUB_ANNOUNCEMENT,
                tags,
                String::new(),
                now_s,
            ));
            next.announced = shown;
            next.announced_at = now_s;
        }

        if let Ok(pairs) = self.store.key_rotations() {
            for (rotation, confirmation) in pairs.iter().skip(next.rotations) {
                events.push(rotation.clone());
                events.push(confirmation.clone());
                next.rotations += 1;
            }
        }

        if let Ok(terms) = self.store.terms() {
            for ev in terms.iter().skip(next.terms) {
                events.push(ev.clone());
                next.terms += 1;
            }
        }

        for path in [Path::Federation, Path::Upstream] {
            let rescales = &self.state.path(path).rescales;
            let done = match path {
                Path::Federation => &mut next.federation_rescales,
                Path::Upstream => &mut next.upstream_rescales,
            };
            for r in rescales.iter().skip(*done) {
                events.push(rescale_event(&self.key, r, now_s));
                *done += 1;
            }
        }

        let room = max.saturating_sub(events.len()).max(1);
        self.relay_headers(Path::Upstream, room, &mut events, &mut next.upstream_seq);
        let room = max.saturating_sub(events.len()).max(1);
        self.relay_headers(
            Path::Federation,
            room,
            &mut events,
            &mut next.federation_seq,
        );
        RelayBatch { events, next }
    }

    fn relay_headers(&self, path: Path, room: usize, events: &mut Vec<Event>, seq: &mut u32) {
        let rows = self
            .store
            .snapshot_headers(path, *seq, room)
            .unwrap_or_else(|e| {
                tracing::error!("reading {} snapshots: {e:#}", path.as_str());
                vec![]
            });
        let now = self.now();
        for (h, by) in rows {
            if path == Path::Federation && by.is_none() {
                // It may still gain a hub-share: stop here until the grace is over.
                if now.saturating_sub(h.taken_at_ms) < REFERENCE_GRACE_MS {
                    break;
                }
            } else {
                events.push(self.relay_header_event(&h, by));
            }
            *seq = h.snapshot_seq;
        }
    }

    /// A snapshot's event as relays get it. `equivocate_header` (a harness cheat)
    /// tells them a different ledger from the one the API serves.
    fn relay_header_event(&self, h: &SnapshotHeader, by: Option<hubledger::Key32>) -> Event {
        if self.cfg.cheats.equivocate_header {
            let mut other = h.clone();
            other.tree_root.0[0] ^= 0xff;
            return self.snapshot_event(&other, by);
        }
        self.snapshot_event(h, by)
    }

    fn announcement_tags(&self) -> Vec<Vec<String>> {
        let body = self.hub_body();
        let s = |k: &str| body[k].as_str().unwrap_or("").to_string();
        let mut tags = vec![
            tag("d", "hub"),
            tag("api", self.cfg.api.public_base_url.clone()),
            tag("fee_bps", body["fee_bps"].to_string()),
            tag("donation_bps", body["donation_bps"].to_string()),
            tag("project_address", s("project_address")),
            tag("payout_mode", s("payout_mode")),
            tag("federation_id", s("federation_id")),
            tag("chain", self.cfg.network.chain.clone()),
            tag("version", env!("CARGO_PKG_VERSION")),
        ];
        if let Some(stratum) = body["stratum"].as_object() {
            for (path, url) in stratum {
                if let Some(url) = url.as_str() {
                    tags.push(vec!["stratum".into(), path.clone(), url.to_string()]);
                }
            }
        }
        if let Some(pk) = &self.sv2_authority_pubkey {
            let mut has_sv2 = false;
            for s in self.cfg.stratum.iter().filter(|s| s.protocol == "sv2") {
                has_sv2 = true;
                tags.push(vec![
                    "sv2_listen".into(),
                    s.path.clone(),
                    s.listen.clone(),
                    pk.clone(),
                ]);
            }
            if has_sv2 {
                tags.push(tag("sv2", pk.clone()));
            }
        }
        for r in &self.cfg.identity.relays {
            tags.push(tag("relay", r.clone()));
        }
        tags
    }

    /// The bindings the relay at `url` holds for this hub: those naming it, and `any`,
    /// from a little before the newest it has given the hub. Never from later than now:
    /// a binding is refused if dated ahead of the hub's clock, but a cursor written
    /// before that rule may be.
    pub fn relay_binding_filter(&self, url: &str) -> Value {
        let now_s = self.now() / 1000;
        let since = self
            .store
            .relay_bindings_since(url)
            .unwrap_or(0)
            .min(now_s)
            .saturating_sub(RELAY_BINDINGS_MARGIN_SECS);
        let mut d = vec!["any".to_string()];
        for k in self.store.keys().all() {
            d.push(k.hex());
            d.push(hubledger::keys::npub_encode(&k));
        }
        json!({
            "kinds": [kinds::PAYOUT_BINDING],
            "#d": d,
            "since": since,
        })
    }

    /// A binding from the relay at `url`. The same checks as `POST /binding`.
    pub fn apply_relay_binding(&mut self, url: &str, ev: &Event) -> Result<(), String> {
        parse_pubkey(&ev.pubkey).map_err(|e| e.to_string())?;
        self.apply_binding(ev)?;
        self.relay_stats.bindings += 1;
        let at = ev.created_at.min(self.now() / 1000);
        if let Err(e) = self.store.put_relay_bindings_since(url, at) {
            tracing::error!(relay = %url, "recording the binding time: {e:#}");
        }
        Ok(())
    }

    pub fn relay_advance(&mut self, url: &str, next: &RelayCursor) {
        if let Err(e) = self.store.put_relay_cursor(url, next) {
            tracing::error!(relay = %url, "writing the relay cursor: {e:#}");
        }
    }

    pub fn relay_connected(&mut self, url: &str, up: bool) {
        if up {
            self.relay_stats.connected.insert(url.to_string());
        } else {
            self.relay_stats.connected.remove(url);
        }
    }

    pub fn relay_published(&mut self, n: u64) {
        self.relay_stats.published += n;
    }

    pub fn relay_rejected(&mut self) {
        self.relay_stats.rejected += 1;
    }

    pub(super) fn relay_metrics(&self) -> String {
        let s = &self.relay_stats;
        format!(
            "# TYPE hb_relays_configured gauge\nhb_relays_configured {}\n\
             # TYPE hb_relays_connected gauge\nhb_relays_connected {}\n\
             # TYPE hb_relay_events_published_total counter\nhb_relay_events_published_total {}\n\
             # TYPE hb_relay_events_rejected_total counter\nhb_relay_events_rejected_total {}\n\
             # TYPE hb_relay_bindings_total counter\nhb_relay_bindings_total {}\n",
            self.cfg.identity.relays.len(),
            s.connected.len(),
            s.published,
            s.rejected,
            s.bindings,
        )
    }
}

/// Kind 1380: the canonical signed `Rescale`, its fields duplicated in tags.
fn rescale_event(key: &hubledger::SigningKey, r: &Rescale, now_s: u64) -> Event {
    Event::new_signed(
        key,
        kinds::RESCALE,
        vec![
            tag("path", r.path.as_str()),
            tag("scale_gen_old", r.scale_gen_old.to_string()),
            tag("scale_gen_new", r.scale_gen_new.to_string()),
            tag("factor_fp", r.factor_fp.to_string()),
            tag("at_seq", r.at_snapshot_seq.to_string()),
        ],
        hex::encode(r.to_bytes()),
        now_s,
    )
}
