use crate::p2p::node_auth::NodeIdentityId;
use libp2p::{Multiaddr, PeerId};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RelayHint {
    pub(crate) peer: PeerId,
    pub(crate) identity: NodeIdentityId,
    /// Without the peer ID.
    pub(crate) address: Multiaddr,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct OverlayHints {
    pub(crate) relays: Vec<RelayHint>,
    /// Confirmed by AutoNAT.
    pub(crate) public_address: Option<Multiaddr>,
}

#[derive(Clone)]
pub(crate) struct OverlayHintsCell(Arc<watch::Sender<OverlayHints>>);

impl Default for OverlayHintsCell {
    fn default() -> Self {
        Self(Arc::new(watch::channel(OverlayHints::default()).0))
    }
}

impl OverlayHintsCell {
    pub(crate) fn publish(&self, hints: OverlayHints) {
        self.0.send_if_modified(|current| {
            let changed = *current != hints;
            *current = hints;
            changed
        });
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<OverlayHints> {
        self.0.subscribe()
    }
}
