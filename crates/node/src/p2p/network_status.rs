use std::sync::{Arc, RwLock};
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct PeerStatus {
    pub peer_id: String,
    pub address: Option<String>,
    pub outbound: Option<bool>,
    pub authenticated: bool,
    pub finalized_height: Option<u64>,
    pub advertised_history_floor: Option<u64>,
    pub connected_at: Option<Instant>,
}

/// Last public swarm report. Defaults to an inactive swarm and no peers.
#[derive(Clone, Debug, Default)]
pub struct NetworkStatus {
    pub swarm_running: bool,
    pub peers: Vec<PeerStatus>,
}

#[derive(Clone, Default)]
pub(crate) struct NetworkStatusCell(Arc<RwLock<Arc<NetworkStatus>>>);

impl NetworkStatusCell {
    pub(crate) fn load(&self) -> Arc<NetworkStatus> {
        self.0
            .read()
            .map(|status| Arc::clone(&status))
            .unwrap_or_default()
    }

    pub(crate) fn store(&self, status: NetworkStatus) {
        if let Ok(mut slot) = self.0.write() {
            *slot = Arc::new(status);
        }
    }
}
