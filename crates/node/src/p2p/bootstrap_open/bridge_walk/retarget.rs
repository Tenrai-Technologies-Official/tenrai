use super::*;
use libp2p::PeerId;
use std::{collections::BTreeMap, time::Instant};
use tenrai_primitives::Hash384;

const MAX_REJECTED_TARGET_PEERS: usize = 192;
const REJECTED_RETRY: Duration = Duration::from_secs(15 * 60);

pub(super) struct BridgeDiscovery {
    pub(super) walk: BridgeWalk,
    pub(super) walked: WalkedBridges,
}

pub(super) struct RetargetState {
    pub(super) discovery: Option<BridgeDiscovery>,
    offers: BTreeMap<PeerId, PeerBootstrapTarget>,
    rejected: VecDeque<(PeerId, Hash384, Instant)>,
    retries: u32,
    resume_hint: Option<Hash384>,
    verified_resume_target: bool,
    verified_package_failed: bool,
    peers: usize,
    /// The largest committee `memory` covers.
    members: u64,
    // Kept last: all target/committee/genesis clones drop before their physical admission.
    memory: Option<tenrai_traidag_storage::BootstrapMetadataReservation>,
}

impl RetargetState {
    pub(super) fn new(
        store: &RecoveryStore<'_>,
        peers: usize,
    ) -> Result<Self, PeerBootstrapOpenError> {
        let members = members_of(store.genesis.bundle().committee_members().len())?;
        let bytes = retained_context_bytes(store, peers, members)?;
        let memory = tenrai_traidag_storage::BootstrapMetadataReservation::try_reserve(bytes)
            .map_err(io::Error::other)?;
        Ok(Self {
            discovery: None,
            offers: BTreeMap::new(),
            rejected: VecDeque::new(),
            retries: 0,
            resume_hint:
                crate::p2p::bootstrap_client::BootstrapResumeStage::checkpoint_with_local_segments(
                    store.data_dir,
                )
                .map_err(io::Error::other)?,
            verified_resume_target: false,
            verified_package_failed: false,
            peers,
            members,
            memory: Some(memory),
        })
    }

    /// Admits the committees of a verified bridge before any target keeps them. What a chain
    /// may seat at most is many times what it does seat, so the reservation follows the walk.
    pub(super) fn cover(
        &mut self,
        store: &RecoveryStore<'_>,
        committees: &[ActiveCommittee],
    ) -> Result<(), PeerBootstrapOpenError> {
        let widest = committees
            .iter()
            .map(|committee| committee.active().len())
            .max()
            .unwrap_or(0);
        let members = members_of(widest)?;
        if members <= self.members {
            return Ok(());
        }
        let bytes = retained_context_bytes(store, self.peers, members)?;
        if let Some(memory) = &mut self.memory {
            memory.resize(bytes).map_err(io::Error::other)?;
        }
        self.members = members;
        Ok(())
    }

    pub(super) fn observe_verified_target(
        &mut self,
        target: &PeerBootstrapTarget,
        minimum: Option<u64>,
    ) {
        self.verified_resume_target |= minimum
            .is_none_or(|height| target.snapshot_head().height() > height)
            && self.resume_hint == Some(target.checkpoint_id());
    }

    pub(super) const fn resumes_verified_target(&self) -> bool {
        self.verified_resume_target
    }

    pub(super) const fn has_failed_verified_package(&self) -> bool {
        self.verified_package_failed
    }

    pub(super) fn eligible(&self, target: Hash384, peers: &[PeerId], now: Instant) -> Vec<PeerId> {
        peers
            .iter()
            .copied()
            .filter(|peer| {
                !self.rejected.iter().any(|(bad_peer, bad_target, when)| {
                    bad_peer == peer
                        && *bad_target == target
                        && now.saturating_duration_since(*when) < REJECTED_RETRY
                })
            })
            .collect()
    }

    pub(super) fn reject(&mut self, target: Hash384, peers: &[PeerId], now: Instant) {
        // Retarget only after a complete package for a verified bridge fails a peer check.
        // An unavailable package or local resource error keeps the current target.
        self.verified_package_failed = true;
        self.rejected
            .retain(|(_, _, when)| now.saturating_duration_since(*when) < REJECTED_RETRY);
        for peer in peers {
            self.rejected
                .retain(|(old_peer, old_target, _)| old_peer != peer || *old_target != target);
            while self.rejected.len() >= MAX_REJECTED_TARGET_PEERS {
                self.rejected.pop_front();
            }
            self.rejected.push_back((*peer, target, now));
        }
    }

    pub(super) fn remember(&mut self, target: PeerBootstrapTarget, providers: &[PeerId]) {
        for provider in providers {
            if self.offers.contains_key(provider) || self.offers.len() < MAX_PINNED_SNAPSHOT_PEERS {
                self.offers.insert(*provider, target.clone());
            }
        }
    }

    pub(super) fn extend(&self, targets: &mut Vec<PeerBootstrapTarget>) {
        for target in self.offers.values() {
            if !targets
                .iter()
                .any(|old| old.snapshot_head() == target.snapshot_head())
            {
                targets.push(target.clone());
            }
        }
        targets.sort_unstable_by_key(|target| std::cmp::Reverse(target.snapshot_head().height()));
    }

    pub(super) fn delay(&mut self) -> Duration {
        let seconds = 1_u64 << self.retries.min(5);
        self.retries = self.retries.saturating_add(1);
        Duration::from_secs(seconds.min(30))
    }
}

fn members_of(count: usize) -> io::Result<u64> {
    u64::try_from(count).map_err(|_| {
        io::Error::other(tenrai_traidag_storage::BootstrapMetadataAdmissionError::Overflow)
    })
}

/// What the targets of one recovery hold when no committee they name seats more than `members`.
fn retained_context_bytes(
    store: &RecoveryStore<'_>,
    peers: usize,
    members: u64,
) -> Result<u64, io::Error> {
    use tenrai_traidag_storage::BootstrapMetadataAdmissionError as Memory;
    if peers == 0 || peers > MAX_PINNED_SNAPSHOT_PEERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid retained bootstrap peer count",
        ));
    }
    let overflow = || io::Error::other(Memory::Overflow);
    let mut genesis = 16_384_u64;
    for (_, bytes) in store.genesis.nodes().iter() {
        genesis = genesis
            .checked_add(u64::try_from(bytes.len()).map_err(|_| overflow())?)
            .and_then(|bytes| bytes.checked_add(128))
            .ok_or_else(overflow)?;
    }
    for (_, bytes) in store.genesis.bundle().epoch_state_nodes() {
        genesis = genesis
            .checked_add(u64::try_from(bytes.len()).map_err(|_| overflow())?)
            .and_then(|bytes| bytes.checked_add(128))
            .ok_or_else(overflow)?;
    }
    // Includes inline ML-DSA keys, endpoint DNS/routes, Vec headers and allocation margins.
    const MEMBER_BYTES: u64 = 8_192;
    const _: () = assert!(
        size_of::<tenrai_traidag::ActiveValidator>()
            + 2 * tenrai_wire::MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES
            + 512
            <= MEMBER_BYTES as usize
    );
    let genesis_members = members_of(store.genesis.bundle().committee_members().len())?;
    genesis = genesis
        .checked_add(
            genesis_members
                .checked_mul(MEMBER_BYTES * 4)
                .ok_or_else(overflow)?,
        )
        .and_then(|bytes| bytes.checked_mul(4))
        .ok_or_else(overflow)?;
    let committee_bytes = members
        .checked_mul(MEMBER_BYTES)
        .and_then(|bytes| bytes.checked_mul(KEPT_BRIDGE_COMMITTEES as u64))
        .ok_or_else(overflow)?;
    // The remembered and the recorded target of each configured peer, plus the working targets
    // of the walk and the download. Copies of one target share its genesis and committees.
    genesis
        .checked_add(committee_bytes)
        .and_then(|bytes| bytes.checked_mul((2 * peers + KEPT_BRIDGE_TARGETS + 16) as u64))
        .and_then(|bytes| bytes.checked_add(8 << 20))
        .ok_or_else(overflow)
}

#[cfg(test)]
#[path = "retarget_tests.rs"]
mod tests;
