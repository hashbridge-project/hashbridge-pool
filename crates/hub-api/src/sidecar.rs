//! Engine side of the sidecar IPC.

use fed_sidecar::federation::Federation;
use fed_sidecar::ipc::{self, Msg};
use hubledger::Key32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub trait SidecarLink: Send + Sync {
    /// Request/response (TemplateUpdate -> CoinbaseSpec, HubShareFound -> HubShareAck).
    fn request(&self, msg: Msg) -> anyhow::Result<Msg>;
    /// Unsolicited sidecar -> engine messages (SnapshotReferenced, WindowPayout, PeerBlockFound).
    fn poll(&self) -> Vec<Msg>;
}

/// A sidecar in the same process (devnet, tests). Every message is encoded and
/// decoded through the real IPC framing. `set_down(true)` simulates an outage.
pub struct InProcessLink {
    fed: Arc<Mutex<Federation>>,
    hub: Key32,
    next_id: AtomicU64,
    down: AtomicBool,
}

impl InProcessLink {
    pub fn new(fed: Arc<Mutex<Federation>>, hub: Key32, payout_script: Vec<u8>) -> Self {
        fed.lock().unwrap().register_hub(hub, payout_script);
        Self {
            fed,
            hub,
            next_id: AtomicU64::new(1),
            down: AtomicBool::new(false),
        }
    }

    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

impl SidecarLink for InProcessLink {
    fn request(&self, msg: Msg) -> anyhow::Result<Msg> {
        if self.down.load(Ordering::SeqCst) {
            anyhow::bail!("sidecar unreachable");
        }
        let id = self.id();
        let msg = ipc::round_trip(id, msg)?;
        let reply = self.fed.lock().unwrap().handle(self.hub, msg);
        Ok(ipc::round_trip(id, reply)?)
    }

    fn poll(&self) -> Vec<Msg> {
        if self.down.load(Ordering::SeqCst) {
            return vec![];
        }
        let msgs = self.fed.lock().unwrap().drain(&self.hub);
        msgs.into_iter()
            .filter_map(|m| ipc::round_trip(self.id(), m).ok())
            .collect()
    }
}
