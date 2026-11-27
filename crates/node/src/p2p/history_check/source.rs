use super::super::{
    host::NodeHost,
    staged_tail_client::{StagedTailClient, StagedTailError, TailHello},
    swarm::SwarmPeer,
    wire,
};
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use libp2p::PeerId;
use rand_core::{OsRng, RngCore};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, GenesisDescriptor, RuleSchedule, tsp2::cut_items::Tsp2ItemId};

pub(super) const MAX_CUTS: u16 = wire::MAX_CUTS;
const REFUSED_FOR: Duration = Duration::from_secs(600);
const UNAVAILABLE_FOR: Duration = Duration::from_secs(30);
const BUSY_FOR: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SourceError {
    /// The replay holds every cut the source has.
    Caught,
    /// No source can serve this history now.
    Unavailable,
    /// What a source sent failed the checks.
    Invalid,
}

/// Where the cuts up to the snapshot come from. Nothing a source says is trusted: the replay
/// checks every cut and body as a sync does.
pub(super) trait Below: Send {
    /// Certified cuts after `head`, and who sent them.
    fn cuts(
        &mut self,
        history: &NodeHost,
        head: FinalizedHead,
        maximum: u16,
    ) -> impl Future<Output = Result<(PeerId, Vec<CutAnnouncement>), SourceError>> + Send;

    /// The bodies `ids` from the one that sent their cut.
    fn work(
        &mut self,
        from: PeerId,
        ids: &[Hash384],
    ) -> impl Future<Output = Result<BTreeMap<Hash384, RawWorkPayload>, SourceError>> + Send;

    /// The private items `ids` from the one that sent their cut.
    fn private_items(
        &mut self,
        from: PeerId,
        ids: &[Tsp2ItemId],
    ) -> impl Future<Output = Result<Vec<(Tsp2ItemId, Vec<u8>)>, SourceError>> + Send;

    /// Leaves out a source whose data failed the checks for a while.
    fn refuse(&mut self, from: PeerId);
}

/// Peers that serve history, each through a client of its own with an identity of its own, so
/// the check never shares a session with the live swarm.
pub(super) struct PeerSources {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    peers: Vec<PeerSource>,
    next: usize,
}

struct PeerSource {
    peer: SwarmPeer,
    client: Option<StagedTailClient>,
    usable_at: Instant,
}

impl PeerSources {
    pub(super) fn new(
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        peers: Vec<SwarmPeer>,
    ) -> Self {
        let now = Instant::now();
        Self {
            genesis,
            rules,
            peers: peers
                .into_iter()
                .map(|peer| PeerSource {
                    peer,
                    client: None,
                    usable_at: now,
                })
                .collect(),
            next: 0,
        }
    }
}

impl Below for PeerSources {
    /// The certified cuts after `head` from the next peer that holds them.
    async fn cuts(
        &mut self,
        history: &NodeHost,
        head: FinalizedHead,
        maximum: u16,
    ) -> Result<(PeerId, Vec<CutAnnouncement>), SourceError> {
        let from_height = head.height().saturating_add(1);
        for _ in 0..self.peers.len() {
            let index = self.next % self.peers.len();
            self.next = self.next.wrapping_add(1);
            let (genesis, rules) = (self.genesis, self.rules);
            let source = &mut self.peers[index];
            let now = Instant::now();
            if source.usable_at > now {
                continue;
            }
            let peer = source.peer.peer_id;
            let Some(client) = source.client(history, genesis, rules) else {
                source.usable_at = now + UNAVAILABLE_FOR;
                continue;
            };
            let hello = match client.hello(peer).await {
                Ok(hello) => hello,
                Err(error) => {
                    source.failed(error);
                    continue;
                }
            };
            if hello.history_floor > head.height() || hello.height <= head.height() {
                source.usable_at = now + UNAVAILABLE_FOR;
                continue;
            }
            match client.cuts(peer, from_height, head.cut_id(), maximum).await {
                Ok(cuts) if !cuts.is_empty() => return Ok((peer, cuts)),
                Ok(_) => source.usable_at = now + UNAVAILABLE_FOR,
                Err(error) => source.failed(error),
            }
        }
        Err(SourceError::Unavailable)
    }

    /// The bodies a cut still needs, from the peer that served the cut.
    async fn work(
        &mut self,
        peer: PeerId,
        ids: &[Hash384],
    ) -> Result<BTreeMap<Hash384, RawWorkPayload>, SourceError> {
        let source = self
            .peers
            .iter_mut()
            .find(|source| source.peer.peer_id == peer)
            .ok_or(SourceError::Unavailable)?;
        let client = source.client.clone().ok_or(SourceError::Unavailable)?;
        let mut bodies = BTreeMap::new();
        for chunk in ids.chunks(wire::MAX_WORK_IDS) {
            let answered = match client.work(peer, chunk.to_vec()).await {
                Ok(answered) => answered,
                Err(error) => {
                    source.failed(error);
                    return Err(SourceError::Unavailable);
                }
            };
            for body in answered {
                bodies.insert(body.header.block_id(), body);
            }
        }
        if ids.iter().any(|id| !bodies.contains_key(id)) {
            source.usable_at = Instant::now() + UNAVAILABLE_FOR;
            return Err(SourceError::Unavailable);
        }
        Ok(bodies)
    }

    /// The private items a cut runs, from the peer that served the cut; an answer may hold
    /// fewer than asked, and the rest is asked again.
    async fn private_items(
        &mut self,
        peer: PeerId,
        ids: &[Tsp2ItemId],
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, SourceError> {
        let source = self
            .peers
            .iter_mut()
            .find(|source| source.peer.peer_id == peer)
            .ok_or(SourceError::Unavailable)?;
        let client = source.client.clone().ok_or(SourceError::Unavailable)?;
        let mut items = Vec::with_capacity(ids.len());
        let mut open = ids.to_vec();
        while !open.is_empty() {
            let asked = open
                .iter()
                .copied()
                .take(wire::MAX_PRIVATE_FETCH_IDS)
                .collect();
            let answered = match client.private_items(peer, asked).await {
                Ok(answered) if !answered.is_empty() => answered,
                Ok(_) => {
                    source.usable_at = Instant::now() + UNAVAILABLE_FOR;
                    return Err(SourceError::Unavailable);
                }
                Err(error) => {
                    source.failed(error);
                    return Err(SourceError::Unavailable);
                }
            };
            open.retain(|id| !answered.iter().any(|(held, _)| held == id));
            items.extend(answered);
        }
        Ok(items)
    }

    fn refuse(&mut self, peer: PeerId) {
        if let Some(source) = self
            .peers
            .iter_mut()
            .find(|source| source.peer.peer_id == peer)
        {
            source.client = None;
            source.usable_at = Instant::now() + REFUSED_FOR;
        }
    }
}

impl PeerSource {
    fn client(
        &mut self,
        history: &NodeHost,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Option<StagedTailClient> {
        if self.client.is_none() {
            let hello = local_hello(history)?;
            let mut seed = [0_u8; 32];
            OsRng.try_fill_bytes(&mut seed).ok()?;
            self.client = StagedTailClient::spawn(
                genesis.chain_id(),
                genesis.genesis_id(),
                rules,
                hello,
                libp2p::identity::Keypair::generate_ed25519(),
                MlDsa65KeygenSeed::from_bytes(seed),
                vec![self.peer.clone()],
            )
            .ok();
        }
        self.client.clone()
    }

    fn failed(&mut self, error: StagedTailError) {
        let now = Instant::now();
        match error {
            StagedTailError::Busy => self.usable_at = now + BUSY_FOR,
            StagedTailError::Unavailable => {
                self.client = None;
                self.usable_at = now + UNAVAILABLE_FOR;
            }
            StagedTailError::Rejected | StagedTailError::Protocol => {
                self.client = None;
                self.usable_at = now + REFUSED_FOR;
            }
        }
    }
}

fn local_hello(history: &NodeHost) -> Option<TailHello> {
    let head = history.head().ok()?;
    Some(TailHello::new(
        history.chain_id().ok()?,
        head.height(),
        head.cut_id(),
        history.sync_history_anchor_floor().ok()?,
        history.storage_capability(),
        history.rules_announcement(),
    ))
}

/// The cuts and bodies the live store already holds after the snapshot.
pub(super) struct LiveSource {
    live: NodeHost,
}

impl LiveSource {
    pub(super) const fn new(live: NodeHost) -> Self {
        Self { live }
    }

    pub(super) async fn cuts(
        &self,
        head: FinalizedHead,
        maximum: u16,
    ) -> Result<Vec<CutAnnouncement>, SourceError> {
        let live = self.live.clone();
        let from_height = head.height().saturating_add(1);
        let cuts =
            tokio::task::spawn_blocking(move || live.cuts_from(from_height, usize::from(maximum)))
                .await
                .map_err(|_| SourceError::Unavailable)?
                .map_err(|_| SourceError::Unavailable)?;
        if cuts.is_empty() {
            return Err(SourceError::Caught);
        }
        let mut expected = (from_height, head.cut_id());
        for cut in &cuts {
            let commitment = cut.candidate.commitment();
            if (commitment.height(), commitment.previous_cut_id()) != expected {
                return Err(SourceError::Invalid);
            }
            expected = (commitment.height().saturating_add(1), cut.candidate.id());
        }
        Ok(cuts)
    }

    pub(super) async fn work(
        &self,
        ids: &[Hash384],
    ) -> Result<BTreeMap<Hash384, RawWorkPayload>, SourceError> {
        let live = self.live.clone();
        let ids = ids.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut bodies = BTreeMap::new();
            for id in ids {
                let body = live
                    .work(id)
                    .map_err(|_| SourceError::Unavailable)?
                    .ok_or(SourceError::Unavailable)?;
                if body.header.block_id() != id {
                    return Err(SourceError::Invalid);
                }
                bodies.insert(id, body);
            }
            Ok(bodies)
        })
        .await
        .map_err(|_| SourceError::Unavailable)?
    }

    /// The private items of the live store's cuts, as it ran them.
    pub(super) async fn private_items(
        &self,
        ids: &[Tsp2ItemId],
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, SourceError> {
        let live = self.live.clone();
        let asked = ids.to_vec();
        let items = tokio::task::spawn_blocking(move || live.private_items(&asked, usize::MAX))
            .await
            .map_err(|_| SourceError::Unavailable)?
            .map_err(|_| SourceError::Unavailable)?;
        if ids
            .iter()
            .any(|id| !items.iter().any(|(held, _)| held == id))
        {
            return Err(SourceError::Unavailable);
        }
        Ok(items)
    }
}
