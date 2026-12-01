use crate::p2p::node_auth::{NODE_ID_BYTES, NodeIdentityId};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, CommitteeError, ValidatorOverlayEndpoint, ValidatorOverlayHost,
    ValidatorOverlayRoute, ValidatorOverlayTransport,
};
use thiserror::Error;

/// Immutable overlay membership reconstructed from the certified successor committee.
#[derive(Clone, Debug)]
pub(crate) struct ValidatorOverlayAuthority {
    validator_set_id: Hash384,
    members_root: Hash384,
    members: Vec<ValidatorOverlayMember>,
    peers: HashMap<PeerId, usize>,
    committee: Arc<ActiveCommittee>,
}

#[derive(Clone, Debug)]
pub(crate) struct ValidatorOverlayMember {
    validator_id: Hash384,
    peer_id: PeerId,
    node_identity: NodeIdentityId,
    addresses: Vec<Multiaddr>,
}

impl ValidatorOverlayAuthority {
    pub(crate) fn from_committee(committee: &ActiveCommittee) -> Result<Self, AuthorityError> {
        let members_root = committee
            .members_root()
            .map_err(AuthorityError::Committee)?;
        let mut peer_ids = HashSet::with_capacity(committee.active().len());
        let mut node_identities = HashSet::with_capacity(committee.active().len());
        let mut peers = HashMap::with_capacity(committee.active().len());
        let mut members = Vec::with_capacity(committee.active().len());

        for validator in committee.active() {
            let member =
                ValidatorOverlayMember::from_endpoint(validator.validator_id, &validator.endpoint)?;
            if !peer_ids.insert(member.peer_id) {
                return Err(AuthorityError::DuplicatePeer);
            }
            if !node_identities.insert(member.node_identity) {
                return Err(AuthorityError::DuplicateNodeIdentity);
            }
            let index = members.len();
            let previous = peers.insert(member.peer_id, index);
            debug_assert!(previous.is_none(), "duplicate endpoint peer was rejected");
            members.push(member);
        }

        Ok(Self {
            validator_set_id: committee.validator_set_id(),
            members_root,
            members,
            peers,
            committee: Arc::new(committee.clone()),
        })
    }

    pub(crate) fn committee(&self) -> &ActiveCommittee {
        &self.committee
    }

    pub(crate) fn index_of(&self, peer_id: &PeerId) -> Option<usize> {
        self.peers.get(peer_id).copied()
    }

    /// The overlay peer of the member at this committee index.
    pub(crate) fn peer_of(&self, index: u32) -> Option<PeerId> {
        self.members
            .get(usize::try_from(index).ok()?)
            .map(|member| member.peer_id)
    }

    pub(crate) fn members(&self) -> &[ValidatorOverlayMember] {
        &self.members
    }

    pub(crate) const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub(crate) const fn members_root(&self) -> Hash384 {
        self.members_root
    }

    pub(crate) fn endpoint(&self, peer_id: &PeerId) -> Option<&ValidatorOverlayMember> {
        self.peers
            .get(peer_id)
            .and_then(|index| self.members.get(*index))
    }

    pub(super) fn retains_session(&self, successor: &Self, peer: &PeerId) -> bool {
        self.index_of(peer)
            .zip(successor.index_of(peer))
            .is_some_and(|(current, next)| {
                let current = &self.committee.active()[current];
                let next = &successor.committee.active()[next];
                current.validator_id == next.validator_id
                    && current.consensus_public_key == next.consensus_public_key
                    && current.endpoint == next.endpoint
            })
    }

    pub(crate) fn local_validator(
        &self,
        peer_id: &PeerId,
        node_identity: NodeIdentityId,
    ) -> Option<Hash384> {
        self.endpoint(peer_id)
            .filter(|member| member.node_identity == node_identity)
            .map(ValidatorOverlayMember::validator_id)
    }
}

impl ValidatorOverlayMember {
    fn from_endpoint(
        validator_id: Hash384,
        endpoint: &ValidatorOverlayEndpoint,
    ) -> Result<Self, AuthorityError> {
        let node_bytes: [u8; NODE_ID_BYTES] = endpoint
            .node_auth_identity()
            .try_into()
            .map_err(|_| AuthorityError::NodeIdentity)?;
        let peer_id = PeerId::from_bytes(endpoint.peer_id()).map_err(|_| AuthorityError::PeerId)?;
        if peer_id.to_bytes() != endpoint.peer_id() {
            return Err(AuthorityError::PeerId);
        }
        let addresses = endpoint
            .routes()
            .iter()
            .map(|route| route_to_multiaddr(route, &peer_id))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            validator_id,
            peer_id,
            node_identity: NodeIdentityId::from_bytes(node_bytes),
            addresses,
        })
    }

    pub(crate) const fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    pub(crate) const fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    pub(crate) const fn node_identity(&self) -> NodeIdentityId {
        self.node_identity
    }

    pub(crate) fn addresses(&self) -> &[Multiaddr] {
        &self.addresses
    }
}

fn route_to_multiaddr(
    route: &ValidatorOverlayRoute,
    peer_id: &PeerId,
) -> Result<Multiaddr, AuthorityError> {
    let mut address = Multiaddr::empty();
    match route.host() {
        ValidatorOverlayHost::Ipv4(bytes) => address.push(Protocol::Ip4(Ipv4Addr::from(*bytes))),
        ValidatorOverlayHost::Ipv6(bytes) => address.push(Protocol::Ip6(Ipv6Addr::from(*bytes))),
        ValidatorOverlayHost::Dns(name) => address.push(Protocol::Dns(name.as_str().into())),
    }
    match route.transport() {
        ValidatorOverlayTransport::Tcp => address.push(Protocol::Tcp(route.port())),
        ValidatorOverlayTransport::Quic => {
            address.push(Protocol::Udp(route.port()));
            address.push(Protocol::QuicV1);
        }
    }
    address.push(Protocol::P2p(*peer_id));
    Ok(address)
}

#[derive(Debug, Error)]
pub(crate) enum AuthorityError {
    #[error("validator endpoint node-auth identity is invalid")]
    NodeIdentity,
    #[error("validator endpoint transport peer ID is invalid")]
    PeerId,
    #[error("validator endpoints reuse one transport peer identity")]
    DuplicatePeer,
    #[error("validator endpoints reuse one ML-DSA node identity")]
    DuplicateNodeIdentity,
    #[error("the committee endpoint commitment cannot be reconstructed")]
    Committee(#[source] CommitteeError),
}

#[cfg(test)]
#[path = "tests/authority.rs"]
mod tests;
