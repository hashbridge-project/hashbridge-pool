//! Bounds on payout bindings (kind 38380), which anyone may send, over `POST /binding`
//! or through a relay: how big one is and how far ahead it is dated, how often one key
//! rebinds, how many keys that never mined hold one and for how long, and how long an
//! alias its miner gave up stays theirs.
//!
//! A key with credited work (a score on either path, a ledger account or a committed
//! payout script) keeps its binding for good. One without is a key that has bound
//! and not mined yet, as `hb-miner init` does first: at most
//! [`MAX_UNWORKED_BINDINGS`] such keys hold one at a time, each for
//! [`UNWORKED_BINDING_MS`] after its last binding. With that many, a new one takes
//! the place of the one bound longest ago by the hub's clock, which is dropped: a
//! host that keeps the room full by rebinding fresh keys cannot keep a new miner
//! out, and a miner whose binding was dropped binds again (once it has mined, its
//! binding stays).

use super::{Engine, DAY_MS, HOUR_MS};
use crate::state::BindingState;
use hubledger::nostr::Event;
use hubledger::types::Path;
use hubledger::util::Key32;
use std::collections::{BTreeSet, HashMap};

/// The most a binding event may take as JSON. A full one is under 1,000 bytes.
pub const MAX_BINDING_BYTES: usize = 4096;
/// The most tags a binding may carry: it has eight kinds.
const MAX_BINDING_TAGS: usize = 16;
/// How far past the hub's clock a binding may be dated. A binding from the future
/// would hold off its miner's next one until then.
pub const BINDING_FUTURE_SECS: u64 = 600;
/// Bindings one key may have applied in an hour. A relay catching up brings at most
/// two per key (one naming the hub, one `any`).
pub const BINDINGS_PER_HOUR: u32 = 6;
/// Keys with no credited work that may hold a binding at once.
pub const MAX_UNWORKED_BINDINGS: usize = 5_000;
/// How long such a key keeps its binding after its last one.
pub const UNWORKED_BINDING_MS: u64 = 30 * DAY_MS;
/// How long an alias a miner gave up stays its own: its rigs that still use it go on
/// crediting it, and no one else can take it, until then.
pub const ALIAS_HOLD_MS: u64 = 30 * DAY_MS;
/// Bindings a sweep drops in one tick: each is a write under the engine's lock.
const SWEEP_BATCH: usize = 50;

#[derive(Debug, Default)]
pub struct BindingGuard {
    /// Per key, the hour its bindings are counted in and how many it has had.
    recent: HashMap<Key32, (u64, u32)>,
    /// Keys with a binding and, when last looked, no credited work.
    unworked: BTreeSet<Key32>,
    /// Aliases their miners gave up, and when.
    released: HashMap<String, u64>,
    next_sweep_ms: u64,
    /// When `unworked` was last looked through for keys that have mined since.
    recount_ms: u64,
}

impl Engine {
    /// The checks on a binding that need neither its signature nor the hub's state.
    pub(super) fn binding_shape(&self, ev: &Event) -> Result<(), String> {
        if ev.tags.len() > MAX_BINDING_TAGS {
            return Err(format!("a binding has at most {MAX_BINDING_TAGS} tags"));
        }
        let size = serde_json::to_vec(ev)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if size > MAX_BINDING_BYTES {
            return Err(format!("a binding is at most {MAX_BINDING_BYTES} bytes"));
        }
        // Reference schemas: its content is empty, everything is in its tags.
        if !ev.content.is_empty() {
            return Err("a binding's content must be empty".into());
        }
        if ev.created_at > self.now() / 1000 + BINDING_FUTURE_SECS {
            return Err("binding is dated in the future".into());
        }
        Ok(())
    }

    /// Whether the miner has had work credited: a score on either path, a ledger
    /// account, or a payout script a paid snapshot committed.
    pub(super) fn has_work(&self, npub: &Key32) -> bool {
        [Path::Federation, Path::Upstream].iter().any(|p| {
            self.state.path(*p).ledger.stored(npub) > 0
                || self.state.balances.contains_key(&(*npub, *p))
        }) || self.state.pay_scripts.contains_key(npub)
    }

    /// Whether `npub` may have another binding applied: how often it has. Checked
    /// before the signature, so it changes nothing.
    pub(super) fn binding_allowed(&mut self, npub: &Key32) -> Result<(), String> {
        let now = self.now();
        if let Some((hour, n)) = self.bind.recent.get(npub) {
            if *hour == now / HOUR_MS && *n >= BINDINGS_PER_HOUR {
                return Err(format!(
                    "at most {BINDINGS_PER_HOUR} bindings an hour for one key: try again later"
                ));
            }
        }
        Ok(())
    }

    /// Count a binding applied for `npub`. A key that has not mined is one more
    /// holding a binding; past [`MAX_UNWORKED_BINDINGS`], the one bound longest ago
    /// makes room.
    pub(super) fn binding_applied(&mut self, npub: &Key32) {
        let now = self.now();
        let hour = now / HOUR_MS;
        let e = self.bind.recent.entry(*npub).or_insert((hour, 0));
        if e.0 != hour {
            *e = (hour, 0);
        }
        e.1 += 1;
        if self.bind.recent.len() > 10_000 {
            self.bind.recent.retain(|_, v| v.0 == hour);
        }
        if self.has_work(npub) {
            return;
        }
        self.bind.unworked.insert(*npub);
        if self.bind.unworked.len() <= MAX_UNWORKED_BINDINGS {
            return;
        }
        // Some may have mined since: looked at once a minute at most, since a flood of
        // new keys would otherwise have every one of them walk the lot.
        if now >= self.bind.recount_ms + 60_000 {
            self.bind.recount_ms = now;
            let worked: Vec<Key32> = self
                .bind
                .unworked
                .iter()
                .filter(|k| self.has_work(k) || !self.state.bindings.contains_key(k))
                .copied()
                .collect();
            for k in worked {
                self.bind.unworked.remove(&k);
            }
        }
        while self.bind.unworked.len() > MAX_UNWORKED_BINDINGS {
            // Bound longest ago by the hub's clock (`last_seen_ms` is when it bound,
            // for a key that has not mined): a binding's own date is the sender's.
            let last_bound = |k: &Key32| self.state.miners.get(k).map_or(0, |m| m.last_seen_ms);
            let Some(oldest) = self
                .bind
                .unworked
                .iter()
                .filter(|k| *k != npub)
                .min_by_key(|k| (last_bound(k), **k))
                .copied()
            else {
                return;
            };
            self.bind.unworked.remove(&oldest);
            if !self.drop_unworked(&oldest) {
                return;
            }
        }
    }

    /// Drop the binding of `npub`, a key that has not mined, with its miner row and
    /// aliases. False when the store failed (and the hub stopped).
    fn drop_unworked(&mut self, npub: &Key32) -> bool {
        if let Err(e) = self.store.delete_binding(npub) {
            self.storage_failed("binding expiry", e);
            return false;
        }
        self.state.bindings.remove(npub);
        self.state.miners.remove(npub);
        self.state.aliases.retain(|a, owner| {
            let mine = owner == npub;
            if mine {
                self.bind.released.remove(a);
            }
            !mine
        });
        self.bind.recent.remove(npub);
        true
    }

    /// `npub` gives up `alias`: it stays the miner's for [`ALIAS_HOLD_MS`].
    pub(super) fn release_alias(&mut self, alias: &str) {
        let now = self.now();
        self.bind.released.entry(alias.to_string()).or_insert(now);
    }

    /// `npub` takes `alias` back, or anew.
    pub(super) fn claim_alias(&mut self, alias: &str) {
        self.bind.released.remove(alias);
    }

    /// After a restart: an alias a miner holds but does not use was given up, so it is
    /// held from now; and the keys with a binding and no work.
    pub(super) fn load_binding_guard(&mut self) {
        let now = self.now();
        for (alias, owner) in &self.state.aliases {
            let current = self
                .state
                .miners
                .get(owner)
                .and_then(|m| m.alias.as_deref());
            if current != Some(alias.as_str()) {
                self.bind.released.insert(alias.clone(), now);
            }
        }
        self.bind.unworked = self
            .state
            .bindings
            .keys()
            .filter(|k| !self.has_work(k))
            .copied()
            .collect();
        self.bind.next_sweep_ms = now + HOUR_MS;
    }

    /// Hourly: drop the bindings of keys that have not mined within
    /// [`UNWORKED_BINDING_MS`] of their last binding, and free the aliases held past
    /// [`ALIAS_HOLD_MS`]. [`SWEEP_BATCH`] at a time, tick after tick until done, so the
    /// engine's lock is never held for long.
    pub(super) fn sweep_bindings(&mut self) {
        let now = self.now();
        if now < self.bind.next_sweep_ms || self.storage_error.is_some() {
            return;
        }
        self.bind.next_sweep_ms = now + HOUR_MS;
        let mut unworked = BTreeSet::new();
        let mut stale = Vec::new();
        for (npub, st) in &self.state.bindings {
            if self.has_work(npub) {
                continue;
            }
            let last_ms = self
                .state
                .miners
                .get(npub)
                .map(|m| m.last_seen_ms)
                .unwrap_or_else(|| newest_created_ms(st));
            if now.saturating_sub(last_ms) >= UNWORKED_BINDING_MS {
                stale.push(*npub);
            }
            unworked.insert(*npub);
        }
        if stale.len() > SWEEP_BATCH {
            stale.truncate(SWEEP_BATCH);
            self.bind.next_sweep_ms = now;
        }
        if !stale.is_empty() {
            tracing::info!(
                n = stale.len(),
                "dropping the bindings of keys that never mined"
            );
        }
        for npub in &stale {
            unworked.remove(npub);
        }
        self.bind.unworked = unworked;
        for npub in stale {
            if !self.drop_unworked(&npub) {
                return;
            }
        }
        let freed: Vec<String> = self
            .bind
            .released
            .iter()
            .filter(|(_, at)| now.saturating_sub(**at) >= ALIAS_HOLD_MS)
            .map(|(a, _)| a.clone())
            .collect();
        for alias in freed {
            self.bind.released.remove(&alias);
            let Some(owner) = self.state.aliases.get(&alias).copied() else {
                continue;
            };
            let current = self
                .state
                .miners
                .get(&owner)
                .and_then(|m| m.alias.as_deref());
            if current == Some(alias.as_str()) {
                continue;
            }
            if let Err(e) = self.store.delete_alias(&alias) {
                self.storage_failed("alias release", e);
                return;
            }
            self.state.aliases.remove(&alias);
        }
    }

    /// Keys holding a binding that had, when last looked, no credited work.
    pub fn unworked_bindings(&self) -> usize {
        self.bind.unworked.len()
    }
}

fn newest_created_ms(st: &BindingState) -> u64 {
    st.pending
        .as_ref()
        .or(st.active.as_ref())
        .map_or(0, |b| b.created_at.saturating_mul(1000))
}
