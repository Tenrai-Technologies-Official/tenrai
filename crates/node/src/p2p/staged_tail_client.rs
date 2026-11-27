mod behaviour;
mod runner;

use super::{
    P2P_WIRE_VERSION,
    bootstrap_sync::MAX_BOOTSTRAP_PEERS,
    handshake::PinnedPeers,
    invalid_data,
    node_auth::NodeIdentityId,
    swarm::SwarmPeer,
    wire::{Hello, MAX_CUTS, MAX_PRIVATE_FETCH_IDS, MAX_WORK_IDS, PeerMessage, PrivateItem},
};
use crate::StorageCapability;
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use libp2p::{PeerId, request_response};
use std::{
    collections::{HashMap, HashSet},
    io,
    time::Instant,
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::{RuleSchedule, RulesAnnouncement, RulesRelation, tsp2::cut_items::Tsp2ItemId};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

const MAX_STAGED_TAIL_COMMANDS: usize = 4;
const MAX_STAGED_TAIL_PEERS: usize = MAX_BOOTSTRAP_PEERS;
const MAX_STAGED_TAIL_ADDRESSES_PER_PEER: usize = 8;
// These values are part of the sync rejection wire format.
const REJECT_BUSY: u8 = 3;
const REJECT_UNAVAILABLE: u8 = 4;

/// The remote status needed before a staged recovery requests certified data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TailHello {
    pub(crate) chain_id: Hash384,
    pub(crate) height: u64,
    pub(crate) tip: Hash384,
    pub(crate) history_floor: u64,
    pub(crate) storage: StorageCapability,
    pub(crate) rules: RulesAnnouncement,
}

impl TailHello {
    pub(crate) const fn new(
        chain_id: Hash384,
        height: u64,
        tip: Hash384,
        history_floor: u64,
        storage: StorageCapability,
        rules: RulesAnnouncement,
    ) -> Self {
        Self {
            chain_id,
            height,
            tip,
            history_floor,
            storage,
            rules,
        }
    }

    fn into_wire(self) -> Hello {
        Hello {
            version: P2P_WIRE_VERSION,
            chain_id: self.chain_id,
            height: self.height,
            tip: self.tip,
            history_floor: self.history_floor,
            storage: self.storage,
            catching_up: false,
            rules: self.rules,
        }
    }

    fn from_wire(value: Hello) -> Self {
        Self {
            chain_id: value.chain_id,
            height: value.height,
            tip: value.tip,
            history_floor: value.history_floor,
            storage: value.storage,
            rules: value.rules,
        }
    }

    fn validate_for(
        self,
        chain_id: Hash384,
        genesis_id: Hash384,
        rules: RuleSchedule,
    ) -> io::Result<()> {
        if self.chain_id != chain_id {
            return Err(invalid_data("staged tail status belongs to another chain"));
        }
        if !self.into_wire().has_consistent_history_capability() {
            return Err(invalid_data(
                "staged tail status has an inconsistent history capability",
            ));
        }
        match rules.relation(genesis_id, self.rules) {
            RulesRelation::Same | RulesRelation::Behind => Ok(()),
            RulesRelation::Ahead => Err(invalid_data(
                "staged tail peer requires rules this release does not know",
            )),
            RulesRelation::Conflicting => Err(invalid_data(
                "staged tail peer follows conflicting chain rules",
            )),
        }
    }
}

/// Outcome returned by the isolated certified-tail transport.
#[derive(Debug)]
pub(crate) enum TailResponse {
    Hello(TailHello),
    Cuts(Vec<CutAnnouncement>),
    Work(Vec<RawWorkPayload>),
    PrivateItems(Vec<(Tsp2ItemId, Vec<u8>)>),
}

/// Local transport outcome; consensus validation stays with the recovery caller.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum StagedTailError {
    #[error("staged tail peer is busy")]
    Busy,
    #[error("staged tail request was rejected")]
    Rejected,
    #[error("staged tail peer is unavailable")]
    Unavailable,
    #[error("staged tail peer violated the sync protocol")]
    Protocol,
}

/// Outbound-only, pinned-peer client for the certified tail after a snapshot.
#[derive(Clone)]
pub(crate) struct StagedTailClient {
    commands: mpsc::Sender<Command>,
}

pub(super) struct Command {
    pub(super) peer: PeerId,
    pub(super) request: TailRequest,
    pub(super) reply: oneshot::Sender<Result<TailResponse, StagedTailError>>,
}

#[derive(Clone)]
pub(super) enum TailRequest {
    Hello,
    Cuts {
        from_height: u64,
        from_cut_id: Hash384,
        maximum: u16,
    },
    Work {
        ids: Vec<Hash384>,
    },
    PrivateItems {
        ids: Vec<Tsp2ItemId>,
    },
}

pub(super) struct PendingRequest {
    pub(super) peer: PeerId,
    pub(super) request: TailRequest,
    pub(super) reply: oneshot::Sender<Result<TailResponse, StagedTailError>>,
    pub(super) request_id: Option<request_response::OutboundRequestId>,
    pub(super) deadline: Instant,
}

#[derive(Clone)]
pub(super) struct TailPeer {
    pub(super) identity: NodeIdentityId,
    pub(super) addresses: Vec<libp2p::Multiaddr>,
}

pub(super) struct Session {
    pub(super) peer: PeerId,
    remote: Option<TailHello>,
}

impl Session {
    pub(super) const fn new(peer: PeerId) -> Self {
        Self { peer, remote: None }
    }

    pub(super) const fn ready(&self) -> bool {
        self.remote.is_some()
    }

    pub(super) fn accept_hello(
        &mut self,
        chain_id: Hash384,
        genesis_id: Hash384,
        rules: RuleSchedule,
        hello: TailHello,
    ) -> Result<(), StagedTailError> {
        hello
            .validate_for(chain_id, genesis_id, rules)
            .map_err(|_| StagedTailError::Protocol)?;
        self.remote = Some(hello);
        Ok(())
    }
}

impl TailRequest {
    pub(super) fn requires_status(&self) -> bool {
        !matches!(self, Self::Hello)
    }

    pub(super) fn into_wire(self, local_hello: TailHello) -> PeerMessage {
        match self {
            Self::Hello => PeerMessage::Hello(local_hello.into_wire()),
            Self::Cuts {
                from_height,
                from_cut_id,
                maximum,
            } => PeerMessage::GetCuts {
                from_height,
                from_cut_id,
                maximum,
            },
            Self::Work { ids } => PeerMessage::GetWork { ids },
            Self::PrivateItems { ids } => PeerMessage::GetPrivateItems { ids },
        }
    }

    pub(super) fn accept_response(
        &self,
        response: PeerMessage,
    ) -> Result<TailResponse, StagedTailError> {
        match (self, response) {
            (_, PeerMessage::Reject(REJECT_BUSY)) => Err(StagedTailError::Busy),
            (_, PeerMessage::Reject(REJECT_UNAVAILABLE)) => Err(StagedTailError::Unavailable),
            (_, PeerMessage::Reject(_)) => Err(StagedTailError::Rejected),
            (Self::Hello, PeerMessage::Hello(hello)) => {
                if hello.version != P2P_WIRE_VERSION {
                    return Err(StagedTailError::Protocol);
                }
                Ok(TailResponse::Hello(TailHello::from_wire(hello)))
            }
            (
                Self::Cuts {
                    from_height,
                    from_cut_id,
                    maximum,
                },
                PeerMessage::Cuts { cuts },
            ) => {
                validate_cut_range(*from_height, *from_cut_id, *maximum, &cuts)?;
                Ok(TailResponse::Cuts(cuts))
            }
            (Self::Work { ids }, PeerMessage::Work(work)) => {
                validate_work_response(ids, &work)?;
                Ok(TailResponse::Work(work))
            }
            (Self::PrivateItems { ids }, PeerMessage::PrivateItems(items)) => {
                validate_private_items(ids, &items)?;
                Ok(TailResponse::PrivateItems(
                    items
                        .into_iter()
                        .map(|item| (item.id, item.bytes))
                        .collect(),
                ))
            }
            _ => Err(StagedTailError::Protocol),
        }
    }

    fn validate(&self) -> Result<(), StagedTailError> {
        match self {
            Self::Hello => Ok(()),
            Self::Cuts { maximum, .. } if *maximum == 0 || *maximum > MAX_CUTS => {
                Err(StagedTailError::Rejected)
            }
            Self::Cuts { .. } => Ok(()),
            Self::Work { ids }
                if ids.is_empty()
                    || ids.len() > MAX_WORK_IDS
                    || ids.contains(&Hash384::ZERO)
                    || has_duplicate_ids(ids) =>
            {
                Err(StagedTailError::Rejected)
            }
            Self::Work { .. } => Ok(()),
            Self::PrivateItems { ids }
                if ids.is_empty()
                    || ids.len() > MAX_PRIVATE_FETCH_IDS
                    || has_duplicate_ids(ids) =>
            {
                Err(StagedTailError::Rejected)
            }
            Self::PrivateItems { .. } => Ok(()),
        }
    }
}

impl StagedTailClient {
    /// Starts an isolated client on the current Tokio runtime.
    pub(crate) fn spawn(
        chain_id: Hash384,
        genesis_id: Hash384,
        rules: RuleSchedule,
        local_hello: TailHello,
        host_key: libp2p::identity::Keypair,
        node_identity: MlDsa65KeygenSeed,
        peers: Vec<SwarmPeer>,
    ) -> io::Result<Self> {
        local_hello.validate_for(chain_id, genesis_id, rules)?;
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| io::Error::other("staged tail client requires a Tokio runtime"))?;
        let runner = runner::Runner::new(
            chain_id,
            genesis_id,
            rules,
            local_hello,
            host_key,
            node_identity,
            peers,
        )?;
        let (commands, receiver) = mpsc::channel(MAX_STAGED_TAIL_COMMANDS);
        runtime.spawn(async move {
            if let Err(error) = runner.run(receiver).await {
                debug!(%error, "staged tail client stopped");
            }
        });
        Ok(Self { commands })
    }

    pub(crate) async fn hello(&self, peer: PeerId) -> Result<TailHello, StagedTailError> {
        let TailResponse::Hello(hello) = self.request(peer, TailRequest::Hello).await? else {
            return Err(StagedTailError::Protocol);
        };
        Ok(hello)
    }

    pub(crate) async fn cuts(
        &self,
        peer: PeerId,
        from_height: u64,
        from_cut_id: Hash384,
        maximum: u16,
    ) -> Result<Vec<CutAnnouncement>, StagedTailError> {
        let TailResponse::Cuts(cuts) = self
            .request(
                peer,
                TailRequest::Cuts {
                    from_height,
                    from_cut_id,
                    maximum,
                },
            )
            .await?
        else {
            return Err(StagedTailError::Protocol);
        };
        Ok(cuts)
    }

    pub(crate) async fn work(
        &self,
        peer: PeerId,
        ids: Vec<Hash384>,
    ) -> Result<Vec<RawWorkPayload>, StagedTailError> {
        let TailResponse::Work(work) = self.request(peer, TailRequest::Work { ids }).await? else {
            return Err(StagedTailError::Protocol);
        };
        Ok(work)
    }

    /// The items `ids` of executed cuts as `peer` keeps them; it may answer fewer than asked.
    pub(crate) async fn private_items(
        &self,
        peer: PeerId,
        ids: Vec<Tsp2ItemId>,
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, StagedTailError> {
        let TailResponse::PrivateItems(items) = self
            .request(peer, TailRequest::PrivateItems { ids })
            .await?
        else {
            return Err(StagedTailError::Protocol);
        };
        Ok(items)
    }

    async fn request(
        &self,
        peer: PeerId,
        request: TailRequest,
    ) -> Result<TailResponse, StagedTailError> {
        request.validate()?;
        let (reply, response) = oneshot::channel();
        match self.commands.try_send(Command {
            peer,
            request,
            reply,
        }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return Err(StagedTailError::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(StagedTailError::Unavailable),
        }
        response.await.unwrap_or(Err(StagedTailError::Unavailable))
    }
}

/// Only the configured peers get through, each with its configured identity.
pub(super) fn pinned(peers: &HashMap<PeerId, TailPeer>) -> PinnedPeers {
    PinnedPeers::new(
        peers
            .iter()
            .map(|(peer, configured)| (*peer, configured.identity))
            .collect(),
    )
}

pub(super) fn configured_peers(
    local_peer: PeerId,
    local_identity: NodeIdentityId,
    peers: Vec<SwarmPeer>,
) -> io::Result<HashMap<PeerId, TailPeer>> {
    if peers.is_empty() {
        return Err(invalid_data(
            "staged tail client requires at least one configured peer",
        ));
    }
    if peers.len() > MAX_STAGED_TAIL_PEERS {
        return Err(invalid_data("staged tail client peer limit exceeded"));
    }
    let mut peer_ids = HashSet::new();
    let mut identities = HashSet::new();
    let mut configured = HashMap::with_capacity(peers.len());
    for peer in peers {
        if peer.peer_id == local_peer || peer.node_identity == local_identity {
            return Err(invalid_data(
                "staged tail client cannot dial its own identity",
            ));
        }
        if peer.addresses.is_empty() || peer.addresses.len() > MAX_STAGED_TAIL_ADDRESSES_PER_PEER {
            return Err(invalid_data(
                "staged tail peer has an invalid dial address set",
            ));
        }
        let mut addresses = HashSet::new();
        if !peer
            .addresses
            .iter()
            .all(|address| addresses.insert(address))
        {
            return Err(invalid_data(
                "staged tail peer dial addresses must be unique",
            ));
        }
        if !peer_ids.insert(peer.peer_id) || !identities.insert(peer.node_identity) {
            return Err(invalid_data("staged tail peer identities must be unique"));
        }
        configured.insert(
            peer.peer_id,
            TailPeer {
                identity: peer.node_identity,
                addresses: peer.addresses,
            },
        );
    }
    Ok(configured)
}

fn has_duplicate_ids<T: Copy + Eq + std::hash::Hash>(ids: &[T]) -> bool {
    let mut unique = HashSet::with_capacity(ids.len());
    ids.iter().any(|id| !unique.insert(*id))
}

fn validate_cut_range(
    from_height: u64,
    from_cut_id: Hash384,
    maximum: u16,
    cuts: &[CutAnnouncement],
) -> Result<(), StagedTailError> {
    if cuts.len() > usize::from(maximum) {
        return Err(StagedTailError::Protocol);
    }
    let mut expected_height = from_height;
    let mut expected_previous = from_cut_id;
    for cut in cuts {
        let commitment = cut.candidate.commitment();
        if commitment.height() != expected_height
            || commitment.previous_cut_id() != expected_previous
        {
            return Err(StagedTailError::Protocol);
        }
        expected_height = expected_height
            .checked_add(1)
            .ok_or(StagedTailError::Protocol)?;
        expected_previous = cut.candidate.id();
    }
    Ok(())
}

fn validate_private_items(
    requested: &[Tsp2ItemId],
    items: &[PrivateItem],
) -> Result<(), StagedTailError> {
    let mut answered = HashSet::with_capacity(items.len());
    if items
        .iter()
        .any(|item| !requested.contains(&item.id) || !answered.insert(item.id))
    {
        return Err(StagedTailError::Protocol);
    }
    Ok(())
}

fn validate_work_response(
    requested: &[Hash384],
    work: &[RawWorkPayload],
) -> Result<(), StagedTailError> {
    if work.len() > requested.len() {
        return Err(StagedTailError::Protocol);
    }
    let mut answered = HashSet::with_capacity(work.len());
    for item in work {
        let id = item.header.block_id();
        if !requested.contains(&id) || !answered.insert(id) {
            return Err(StagedTailError::Protocol);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/bootstrap/staged_tail_client.rs"]
mod tests;

#[cfg(test)]
mod owned_test;
