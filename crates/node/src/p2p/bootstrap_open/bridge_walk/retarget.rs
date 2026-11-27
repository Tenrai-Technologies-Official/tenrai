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
    // Kept last: all target/committee/genesis clones drop before their physical admission.
    _memory: Option<tenrai_traidag_storage::BootstrapMetadataReservation>,
}

impl RetargetState {
    pub(super) fn new(
        store: &RecoveryStore<'_>,
        peers: usize,
    ) -> Result<Self, PeerBootstrapOpenError> {
        let bytes = retained_context_bytes(store, peers)?;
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
            _memory: Some(memory),
        })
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

fn retained_context_bytes(store: &RecoveryStore<'_>, peers: usize) -> Result<u64, io::Error> {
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
    let genesis_members =
        u64::try_from(store.genesis.bundle().committee_members().len()).map_err(|_| overflow())?;
    genesis = genesis
        .checked_add(
            genesis_members
                .checked_mul(MEMBER_BYTES * 4)
                .ok_or_else(overflow)?,
        )
        .and_then(|bytes| bytes.checked_mul(4))
        .ok_or_else(overflow)?;
    let maximum_members = u64::from(store.rules.widest_committee_limits().max_active_validators);
    let committee_bytes = maximum_members
        .checked_mul(MEMBER_BYTES)
        .and_then(|bytes| bytes.checked_mul(KEPT_BRIDGE_COMMITTEES as u64))
        .ok_or_else(overflow)?;
    // One target per configured peer plus the walk/returned/controller working copies.
    genesis
        .checked_add(committee_bytes)
        .and_then(|bytes| bytes.checked_mul((peers + KEPT_BRIDGE_TARGETS + 16) as u64))
        .and_then(|bytes| bytes.checked_mul(8))
        .and_then(|bytes| bytes.checked_add(8 << 20))
        .ok_or_else(overflow)
}

#[cfg(test)]
#[path = "retarget_tests.rs"]
mod tests;
