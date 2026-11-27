use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

/// A peer whose oldest open request has waited this long while it sent nothing is taken for
/// gone. The transport notices a peer that died without a goodbye only after its idle timeout,
/// and an open request only after its own timeout, both many cut intervals later.
const SILENT_PEER: Duration = Duration::from_secs(3);

/// When each peer last sent anything, and the peers that left requests unanswered too long.
/// A silent peer gets no new requests and is no sync source until it is heard again.
#[derive(Default)]
pub(super) struct SilentPeers {
    heard: HashMap<PeerId, Instant>,
    silent: HashSet<PeerId>,
}

impl SilentPeers {
    /// Anything that came from `peer`. `true` when it was silent until now.
    pub(super) fn heard(&mut self, peer: PeerId, now: Instant) -> bool {
        self.heard.insert(peer, now);
        self.silent.remove(&peer)
    }

    /// `true` when `peer` turns silent now: its oldest open request went out at `asked`, at
    /// least [`SILENT_PEER`] ago, and nothing came from it since.
    pub(super) fn turns_silent(
        &mut self,
        peer: PeerId,
        asked: Option<Instant>,
        now: Instant,
    ) -> bool {
        let Some(asked) = asked else {
            return false;
        };
        if now.saturating_duration_since(asked) < SILENT_PEER
            || self.heard.get(&peer).is_some_and(|heard| *heard >= asked)
        {
            return false;
        }
        self.silent.insert(peer)
    }

    pub(super) fn is_silent(&self, peer: &PeerId) -> bool {
        self.silent.contains(peer)
    }

    pub(super) fn forget(&mut self, peer: &PeerId) {
        self.heard.remove(peer);
        self.silent.remove(peer);
    }
}

#[cfg(test)]
#[path = "tests/discovery/silence.rs"]
mod tests;
