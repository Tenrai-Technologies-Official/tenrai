use crate::p2p::{
    handshake::{Expectation, IdentityGate},
    node_auth::NodeIdentityId,
};
use libp2p::PeerId;
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_PROVEN: usize = 4_096;
const CONFLICT_WINDOW: Duration = Duration::from_secs(60);

/// Configured peers have to prove their pinned identity; others prove whichever they hold, and
/// the runner picks that up once the connection is established.
pub(crate) struct PublicGate {
    pinned: HashMap<PeerId, NodeIdentityId>,
    proven: Mutex<Proven>,
}

#[derive(Default)]
struct Proven {
    identities: HashMap<PeerId, (NodeIdentityId, Instant)>,
    order: VecDeque<PeerId>,
}

impl PublicGate {
    pub(crate) fn new(pinned: HashMap<PeerId, NodeIdentityId>) -> Self {
        Self {
            pinned,
            proven: Mutex::new(Proven::default()),
        }
    }

    pub(super) fn identity(&self, peer: &PeerId) -> Option<NodeIdentityId> {
        self.proven
            .lock()
            .ok()?
            .identities
            .get(peer)
            .map(|(identity, _)| *identity)
    }
}

impl IdentityGate for PublicGate {
    fn expect(&self, peer: &PeerId) -> Expectation {
        self.pinned
            .get(peer)
            .map_or(Expectation::Anyone, |identity| {
                Expectation::Exactly(*identity)
            })
    }

    /// Two connections that claim one peer ID but prove different identities cannot both win.
    fn admit(&self, peer: PeerId, identity: NodeIdentityId) -> bool {
        let Ok(mut proven) = self.proven.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some((known, at)) = proven.identities.get(&peer)
            && *known != identity
            && now.saturating_duration_since(*at) < CONFLICT_WINDOW
        {
            return false;
        }
        if proven.identities.insert(peer, (identity, now)).is_none() {
            proven.order.push_back(peer);
        }
        while proven.identities.len() > MAX_PROVEN {
            let Some(oldest) = proven.order.pop_front() else {
                break;
            };
            proven.identities.remove(&oldest);
        }
        if proven.order.len() > 2 * MAX_PROVEN {
            let Proven { identities, order } = &mut *proven;
            order.retain(|peer| identities.contains_key(peer));
        }
        true
    }
}

#[cfg(test)]
#[path = "tests/discovery/identity_gate.rs"]
mod tests;
