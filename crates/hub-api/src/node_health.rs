//! Asks the HashBridge node whether it follows the federation's share chain (B6), and by
//! which rules.
//!
//! `GET /health` on the node's read API answers `{"ok": bool, "reason": string | null}`,
//! with status 200 or 503, and beside them the `ruleset_version`, `max_payees` and
//! `max_uncles` it was built with. Rules that are not the parameter file's take the hub off
//! the node's work until it is built again
//! ([`Engine::node_rules_said`](crate::Engine::node_rules_said)). The reason `unresolvable_heavier_fork` takes the hub off the
//! node's work ([`Engine::node_fork_seen`](crate::Engine::node_fork_seen)), and `ok` puts
//! it back. A node from before that answers a plain `OK`.

use crate::fedwatch::FedWatchCfg;
use crate::p2pool_api::{Health, NodeApi};
use crate::SharedEngine;
use fed_sidecar::node_ipc::UNRESOLVABLE_FORK;
use fed_sidecar::payee::LEGACY_RULESET;
use std::sync::Arc;
use std::time::Duration;

/// Ask every `cfg.poll_ms` until the process ends, the first time at once: a hub that
/// restarts beside such a node should not mine for it.
pub async fn run(engine: SharedEngine, cfg: FedWatchCfg) {
    let chain = engine.lock().unwrap().cfg.network.chain.clone();
    let (user, password) = (cfg.api_user.as_deref(), cfg.api_password.as_deref());
    let api = Arc::new(NodeApi::new(&cfg.api_url, user, password, &chain));
    let mut every = tokio::time::interval(Duration::from_millis(cfg.poll_ms.max(100)));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut said = String::new();
    loop {
        every.tick().await;
        let (e, api) = (engine.clone(), api.clone());
        let trouble = tokio::task::spawn_blocking(move || {
            let asked_ms = e.lock().unwrap().now();
            let (health, rules) = match api.health() {
                Ok(answer) => answer,
                Err(e) => return format!("{e:#}"),
            };
            let mut e = e.lock().unwrap();
            e.node_rules_said(&rules);
            let chain = e.limits().ruleset_version;
            match health {
                Health::Well => {
                    e.node_well(asked_ms);
                    match rules.said() || chain == LEGACY_RULESET {
                        true => String::new(),
                        false => format!(
                            "the node does not say which ruleset it was built with: the hub cannot \
                             tell that it is the federation's, {chain}"
                        ),
                    }
                }
                Health::Unwell(why) if why.starts_with(UNRESOLVABLE_FORK) => {
                    e.node_fork_seen(&why);
                    String::new()
                }
                Health::Unwell(why) => format!("the node says it is not well: {why}"),
                Health::Unknown => "the node's read API has no /health".into(),
            }
        })
        .await
        .unwrap_or_else(|e| format!("asking the node how it is: {e}"));
        // Once for each thing it says, not at every poll.
        if trouble != said {
            if !trouble.is_empty() {
                tracing::warn!("node health: {trouble}");
            }
            said = trouble;
        }
    }
}
