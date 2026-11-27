use libp2p::{core::ConnectedPoint, swarm::ConnectionId};
use std::collections::HashSet;

/// Bounds unaccountable inbound relay circuits and keeps direct slots available.
pub(super) struct RelayCircuitQuota {
    maximum: usize,
    active: HashSet<ConnectionId>,
}

impl RelayCircuitQuota {
    pub(super) fn for_inbound_capacity(capacity: u32) -> Self {
        Self {
            maximum: (capacity as usize) / 2,
            active: HashSet::new(),
        }
    }

    pub(super) fn admit(&mut self, connection_id: ConnectionId, endpoint: &ConnectedPoint) -> bool {
        if !endpoint.is_listener() || !endpoint.is_relayed() {
            return true;
        }
        if self.active.len() >= self.maximum {
            return false;
        }
        self.active.insert(connection_id)
    }

    pub(super) fn release(&mut self, connection_id: ConnectionId) {
        self.active.remove(&connection_id);
    }
}

#[cfg(test)]
#[path = "../tests/relay/relay_admission.rs"]
mod tests;
