//! A node the hub must not mine on or pay by: one that cannot follow the federation's share
//! chain (B6, ADR-0007 §4), or that was built with other rules than the federation's.
//!
//! A HashBridge node can meet a fork heavier than its own chain that it cannot take, for
//! want of data it no longer holds. Its work then extends a branch the rest of the
//! federation has left, and nobody would pay it. The node says so in two ways, which mean
//! the same: `unresolvable_heavier_fork` as the `reason` of its `GET /health`
//! ([`crate::node_health`]), and at the start of an IPC `Error` ([`crate::node_link`]).
//!
//! A node of another ruleset can have the federation's genesis, which commits the start time
//! and the floor and no more. What it says in `/health` of the rules it was built with is
//! held to the hub's parameter file.
//!
//! From then on the hub serves standalone jobs, which pay its own payout script, and
//! declares the snapshots they pay (`/federation/fallbacks`), as it does with no node at
//! all. It takes no work from the node, and decides no federated block from its share
//! chain. That lasts until the node says it is well, however long the operator takes to
//! resync or rebuild it (`docs/operator.md`), and `/health` says so all the while.
//!
//! The watcher that pays federated blocks reads the node outside the engine's lock, so it
//! can hold a decision made before the hub learned any of this. Each decision carries the
//! view of the share chain it was made in ([`Engine::node_view`]), a view ends when the hub
//! leaves the node, and a payout made in one that has ended is not entered.

use super::Engine;
use fed_sidecar::network::BuiltRules;
use fed_sidecar::node_ipc::UNRESOLVABLE_FORK;
use serde_json::{json, Value};

/// As much of what the node says as is kept.
const DETAIL_CHARS: usize = 200;

#[derive(Debug, Clone)]
pub(super) struct NodeFork {
    since_ms: u64,
    /// When the node last said so.
    said_ms: u64,
    /// The link has come up again since then: the first template whose root can only have
    /// been sent on the new one.
    relinked: Option<u64>,
    alert: String,
}

/// A node that was built with other rules than the federation's.
#[derive(Debug, Clone)]
pub(super) struct OtherRules {
    since_ms: u64,
    reason: String,
    alert: String,
}

/// The hub has left the node's share chain since this was decided from it, so it is not
/// entered: the watcher decides the block again once the hub is back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleView;

impl std::fmt::Display for StaleView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the hub left the node's share chain while a block was being decided from it"
        )
    }
}

impl std::error::Error for StaleView {}

impl Engine {
    /// Whether the node says it cannot follow the federation's share chain.
    pub fn node_forked(&self) -> bool {
        self.node_fork.is_some()
    }

    /// Whether the node's share chain is no longer one to mine on and to pay by.
    pub fn node_refused(&self) -> bool {
        self.node_fork.is_some() || self.node_rules.is_some()
    }

    /// The hub's view of the node's share chain, `None` while it is refused. It is another
    /// one after each time it was, however short.
    pub fn node_view(&self) -> Option<u64> {
        (!self.node_refused()).then_some(self.node_view)
    }

    /// The view a payout was decided in is still the hub's. Asked under the lock that
    /// enters it.
    pub fn check_view(&self, view: Option<u64>) -> Result<(), StaleView> {
        match view.is_none() || view == self.node_view() {
            true => Ok(()),
            false => Err(StaleView),
        }
    }

    /// The node says it cannot follow a heavier fork: `detail` is its own words.
    pub fn node_fork_seen(&mut self, detail: &str) {
        let now = self.now();
        if let Some(f) = &mut self.node_fork {
            f.said_ms = now;
            f.relinked = None;
            return;
        }
        let detail: String = detail.chars().take(DETAIL_CHARS).collect();
        let alert = format!(
            "the node cannot follow a heavier fork of the share chain ({detail}): mining \
             standalone until it is resynced (docs/operator.md, never delete hub.db)"
        );
        self.alert(alert.clone());
        self.node_fork = Some(NodeFork {
            since_ms: now,
            said_ms: now,
            relinked: None,
            alert,
        });
        self.leave_node();
    }

    /// The rules the node says it was built with, at each answer of its `/health`.
    pub fn node_rules_said(&mut self, built: &BuiltRules) {
        let Err(reason) = built.check(&self.limits()) else {
            if self.node_rules.take().is_some() {
                self.node_root_ms = 0;
                self.alert("the node keeps the federation's rules now: back to its work".into());
            }
            return;
        };
        if self.node_rules.as_ref().is_some_and(|r| r.reason == reason) {
            return;
        }
        let alert = format!(
            "the node was built with other rules than the federation's ({reason}): mining \
             standalone until it is built with the parameter file's (docs/operator.md)"
        );
        self.alert(alert.clone());
        let since_ms = match &self.node_rules {
            Some(r) => r.since_ms,
            None => self.now(),
        };
        self.node_rules = Some(OtherRules {
            since_ms,
            reason,
            alert,
        });
        self.leave_node();
    }

    fn leave_node(&mut self) {
        self.node_view += 1;
        self.node_has_work = false;
        self.standalone_fallback = true;
        // The driver's next pass builds a standalone job, whose snapshot opens a fallback
        // that gives this reason.
        self.fallback_over();
        self.force_refresh = true;
    }

    /// The node answered a `GET /health` sent at `asked_ms` that it is well. An answer to
    /// a question older than the node's last word on the fork says nothing.
    pub fn node_well(&mut self, asked_ms: u64) {
        if self
            .node_fork
            .as_ref()
            .is_some_and(|f| asked_ms > f.said_ms)
        {
            self.node_fork_over();
        }
    }

    /// The link came up again. Without the node's read API there is no `/health` to ask,
    /// and work on a new link is what says the node is well.
    pub(super) fn node_fork_relinked(&mut self) {
        let next = self.state.next_template_id;
        if let Some(f) = &mut self.node_fork {
            f.relinked = Some(next);
        }
    }

    /// Whether work the node sent, which commits the root of template `template_id`, may be
    /// served. It says the node is well again only where there is no `/health` to ask, and
    /// only once it answers a root sent on a link made since the node last named the fork.
    pub(super) fn node_work_taken(&self, template_id: u64) -> bool {
        let answers_new_link = |f: &NodeFork| {
            self.cfg.sidecar.api_url.is_none()
                && f.relinked.is_some_and(|first| template_id >= first)
        };
        self.node_rules.is_none() && self.node_fork.as_ref().is_none_or(answers_new_link)
    }

    /// The node follows the share chain again, if it did not.
    pub(super) fn node_fork_over(&mut self) {
        if self.node_fork.take().is_none() {
            return;
        }
        // Ask for work at once: none it sent before was taken.
        self.node_root_ms = 0;
        self.alert("the node follows the share chain again: back to its work".into());
    }

    /// Why the hub mines standalone, as `/federation/fallbacks` gives it.
    pub(super) fn fallback_reason(&self) -> &'static str {
        // The fork's name comes first: auditors and dashboards look for it.
        const FORKED: &str =
            "unresolvable_heavier_fork: the node cannot follow a heavier fork of the share chain";
        debug_assert!(FORKED.starts_with(UNRESOLVABLE_FORK));
        match (self.node_configured(), self.node_live) {
            _ if self.node_forked() => FORKED,
            _ if self.node_rules.is_some() => {
                "the node was built with other rules than the federation's"
            }
            (true, true) => "the node has sent no work",
            (true, false) => "no link to the node",
            (false, _) => "the sidecar is down",
        }
    }

    /// The alerts that stand for as long as what they say does.
    pub(super) fn node_alerts(&self) -> Vec<&str> {
        let fork = self.node_fork.as_ref().map(|f| f.alert.as_str());
        let rules = self.node_rules.as_ref().map(|r| r.alert.as_str());
        fork.into_iter().chain(rules).collect()
    }

    pub(super) fn node_fork_json(&self) -> Value {
        json!(self.node_fork.as_ref().map(|f| json!({
            "reason": UNRESOLVABLE_FORK,
            "since_ms": f.since_ms,
        })))
    }

    pub(super) fn node_rules_json(&self) -> Value {
        json!(self.node_rules.as_ref().map(|r| json!({
            "reason": r.reason,
            "since_ms": r.since_ms,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::super::split_auto::test_engine;
    use super::super::*;
    use super::*;
    use fed_sidecar::p2pool::Attribution;
    use fed_sidecar::payee::Limits;

    const DAY: u64 = 20_400 * DAY_MS;

    /// A hub with a node and no read API to ask how it is.
    fn linked() -> Engine {
        let mut e = test_engine(Clock::starting_at(DAY), Default::default());
        e.cfg.sidecar.node_url = Some("127.0.0.1:1".into());
        e.cfg.sidecar.api_url = None;
        e.node_set_target(from_compact(0x207f_ffff));
        e
    }

    /// The node's work on the root the hub sent for snapshot `seq`.
    fn work(seq: u32, root: &Key32) -> NodeNotify {
        let mut coinb2 = vec![36];
        coinb2.extend_from_slice(ROOT_TAG);
        coinb2.extend_from_slice(&root.0);
        NodeNotify {
            job_id: "1".into(),
            prevhash: "02".repeat(32),
            coinb1: "00".repeat(40),
            coinb2: hex::encode(coinb2),
            branch: vec![],
            version: "20000000".into(),
            nbits: "207fffff".into(),
            ntime: "00000001".into(),
            clean: true,
            snapshot_seq: seq,
        }
    }

    fn root(e: &mut Engine) -> NodeNotify {
        let (seq, root) = e.node_root_due().unwrap().expect("a root is due");
        work(seq, &root)
    }

    /// Without `/health` it is work that says the node is well, and only work the hub can
    /// serve, on a root it sent since the node came back: an answer it could not read, or
    /// one to the old link, ended the fork before the work was looked at.
    #[test]
    fn only_work_on_the_new_link_ends_a_fork() {
        let mut e = linked();
        e.node_link_up();
        let old = root(&mut e);
        assert!(e.node_job(&old, &[0; 4]).unwrap().is_some());
        e.node_fork_seen("unresolvable_heavier_fork: 12 shares behind");
        assert!(
            e.node_job(&old, &[0; 4]).unwrap().is_none(),
            "the same link"
        );

        e.node_down("it said so");
        e.node_link_up();
        assert!(e.node_forked(), "a link is not work");
        assert!(e.node_job(&old, &[0; 4]).unwrap().is_none(), "an old root");
        let new = root(&mut e);
        let bad = [
            NodeNotify {
                ntime: "soon".into(),
                ..new.clone()
            },
            NodeNotify {
                coinb2: "00".into(),
                ..new.clone()
            },
            NodeNotify {
                snapshot_seq: new.snapshot_seq + 1,
                ..new.clone()
            },
        ];
        for n in &bad {
            assert!(e.node_job(n, &[0; 4]).is_err());
            assert!(e.node_forked() && e.standalone_fallback, "{n:?}");
        }
        // Said again on the new link: that link's roots are the old ones now.
        e.node_fork_seen("unresolvable_heavier_fork");
        assert!(e.node_job(&new, &[0; 4]).unwrap().is_none());

        e.node_link_up();
        e.node_root_ms = 0;
        let new = root(&mut e);
        assert!(e.node_job(&new, &[0; 4]).unwrap().is_some());
        assert!(!e.node_forked() && !e.standalone_fallback);

        // Where there is `/health` to ask, no work ends it.
        e.cfg.sidecar.api_url = Some("127.0.0.1:1".into());
        e.node_fork_seen("unresolvable_heavier_fork");
        e.node_link_up();
        e.node_root_ms = 0;
        let new = root(&mut e);
        assert!(e.node_job(&new, &[0; 4]).unwrap().is_none());
        e.node_well(e.now() + 1);
        assert!(e.node_job(&new, &[0; 4]).unwrap().is_some());
    }

    /// A payout is entered in the view of the share chain it was decided in, or not at all:
    /// the watcher decides outside the engine's lock, and between a check and the entry the
    /// node could say its chain is a lost one.
    #[test]
    fn a_payout_decided_before_a_fork_is_not_entered_after() {
        let mut e = linked();
        let [a, b, block, other] = [1, 2, 3, 4].map(|n| Key32([n; 32]));
        for share_hash in [a, b] {
            e.store
                .put_hub_share(&HubShareRow {
                    share_hash,
                    snapshot_seq: 1,
                    height: 1,
                    sent_ms: 1,
                    accepted: Some(true),
                    reason: None,
                    block: false,
                })
                .unwrap();
        }
        let pays = |share| Attribution {
            hub_sats: 1_000,
            parts: vec![(share, 1_000)],
            listed_paid: Default::default(),
            fold: Default::default(),
        };
        let paid = |e: &Engine, block: &Key32| -> Vec<Key32> {
            let rows = e.store.payout_shares(block).unwrap();
            rows.iter().map(|r| r.share_hash).collect()
        };
        let split = |e: &mut Engine, mut s: PayoutSplit| {
            while e.payout_step(&mut s, 1) {}
            s
        };

        let view = e.node_view().unwrap();
        let s = e.start_node_payout(view, block, 9, &pays(a)).unwrap();
        let s = split(&mut e, s.unwrap());
        e.finish_payout(s).unwrap();
        assert_eq!(paid(&e, &block), [a]);

        // Both halfway when the node says it.
        let first = e.start_node_payout(view, other, 10, &pays(a)).unwrap();
        let first = split(&mut e, first.unwrap());
        let again = e.start_reattribution(view, block, 9, &pays(b)).unwrap();
        let again = split(&mut e, again.unwrap());
        e.node_fork_seen("unresolvable_heavier_fork");
        assert_eq!(e.node_view(), None);
        assert_eq!(
            e.start_node_payout(view, other, 10, &pays(a)).err(),
            Some(StaleView)
        );
        assert_eq!(e.finish_payout(first), Err(StaleView));
        // One that came and went is no less a fork.
        e.node_well(e.now() + 1);
        assert!(e.node_view().is_some_and(|now| now != view));
        assert_eq!(e.finish_reattribution(again), Err(StaleView));
        assert_eq!(
            e.start_reattribution(view, block, 9, &pays(b)).err(),
            Some(StaleView)
        );
        assert!(!e.window_paid(&other));
        assert_eq!(paid(&e, &block), [a]);

        // Decided again in the new view, it is.
        let view = e.node_view().unwrap();
        let s = e.start_reattribution(view, block, 9, &pays(b)).unwrap();
        let s = split(&mut e, s.unwrap());
        e.finish_reattribution(s).unwrap();
        assert_eq!(paid(&e, &block), [b]);
    }

    /// A standalone job on a federated hub pays a snapshot the hub has declared, and work
    /// from the node ends the declaration: neither job is served once that write failed.
    #[test]
    fn no_job_is_issued_when_its_fallback_is_not_on_disk() {
        let lose = |e: &Engine| {
            let conn = e.store.conn();
            conn.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE federation_fallbacks;")
                .unwrap();
        };
        let mut e = linked();
        lose(&e);
        assert!(e.refresh().unwrap_err().to_string().contains("hub stopped"));
        assert!(e.jobs.is_empty(), "a job whose snapshot is not declared");
        assert!(e.storage_error.is_some());

        let mut e = linked();
        e.refresh().unwrap().expect("a standalone job");
        e.node_link_up();
        let n = root(&mut e);
        lose(&e);
        assert!(e
            .node_job(&n, &[0; 4])
            .unwrap_err()
            .to_string()
            .contains("hub stopped"));
        assert!(e.jobs.values().all(|j| j.node.is_none()));
        assert!(e.standalone_fallback && !e.node_has_work);
        assert!(e.refresh().is_err());
    }

    #[test]
    fn a_node_of_other_rules_is_refused_until_it_is_built_again() {
        let built = |l: Limits| BuiltRules {
            ruleset_version: Some(l.ruleset_version.into()),
            max_payees: Some(l.max_payees as u64),
            max_uncles: Some(l.max_uncles as u64),
        };
        let mut e = linked();
        let chain = e.cfg.network.chain.clone();
        let (ours, other) = (Limits::for_chain(&chain), Limits::legacy(&chain));
        e.node_link_up();
        let n = root(&mut e);
        for fits in [BuiltRules::default(), built(ours)] {
            e.node_rules_said(&fits);
            assert!(!e.node_refused());
        }
        e.node_job(&n, &[0; 4]).unwrap().unwrap();

        let (view, alerts) = (e.node_view(), e.alerts.len());
        e.node_rules_said(&built(other));
        e.node_rules_said(&built(other));
        assert_eq!(e.alerts.len(), alerts + 1, "{:?}", e.alerts);
        assert!(e.node_refused() && !e.node_forked() && e.standalone_fallback);
        assert_eq!(e.node_view(), None);
        // Neither a new link, nor work, nor being well makes it the federation's.
        e.node_link_up();
        e.node_root_ms = 0;
        let n = root(&mut e);
        assert!(e.node_job(&n, &[0; 4]).unwrap().is_none());
        e.node_well(e.now() + 1);
        assert!(e.node_refused());

        e.node_rules_said(&built(ours));
        assert!(e.node_view().is_some() && e.node_view() != view);
        assert!(e.node_job(&n, &[0; 4]).unwrap().is_some());
    }
}
