use super::authority::ValidatorOverlayAuthority;
use crate::p2p::{
    handshake::{Expectation, IdentityGate},
    node_auth::NodeIdentityId,
};
use libp2p::PeerId;
use std::{collections::HashMap, sync::RwLock};

/// Members with their registered identity, and relays, which only carry circuits.
#[derive(Default)]
pub(crate) struct CommitteeGate {
    authority: RwLock<Option<ValidatorOverlayAuthority>>,
    relays: RwLock<HashMap<PeerId, Option<NodeIdentityId>>>,
}

impl CommitteeGate {
    pub(super) fn set(&self, authority: Option<ValidatorOverlayAuthority>) {
        if let Ok(mut current) = self.authority.write() {
            *current = authority;
        }
    }

    /// `None` where the public swarm has not proven the relay's identity.
    pub(super) fn set_relays(&self, relays: HashMap<PeerId, Option<NodeIdentityId>>) {
        if let Ok(mut current) = self.relays.write() {
            *current = relays;
        }
    }
}

impl IdentityGate for CommitteeGate {
    fn expect(&self, peer: &PeerId) -> Expectation {
        let member = self.authority.read().ok().and_then(|authority| {
            authority
                .as_ref()?
                .endpoint(peer)
                .map(|member| Expectation::Exactly(member.node_identity()))
        });
        member
            .or_else(|| {
                self.relays
                    .read()
                    .ok()?
                    .get(peer)
                    .map(|identity| match identity {
                        Some(identity) => Expectation::Exactly(*identity),
                        None => Expectation::Anyone,
                    })
            })
            .unwrap_or(Expectation::Refuse)
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}
