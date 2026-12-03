use super::{
    host::{HostError, NodeHost, is_peer_misconduct},
    staged_tail_client::{StagedTailClient, StagedTailError},
    wire::{MAX_CUTS, MAX_PRIVATE_FETCH_IDS, MAX_WORK_IDS},
};
use crate::chain::{
    bootstrap::{ChainStoreError, SnapshotRecoveryActivation},
    follow::{CutAnnouncement, RawWorkPayload},
    private_stage::PrivateItemAdmission,
    recovery_journal::RecoveryTarget,
};
use libp2p::PeerId;
use std::{collections::HashSet, time::Duration};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, tsp2::cut_items::Tsp2ItemId};
use thiserror::Error;
use tokio::time;
use tracing::debug;

mod private_items;
mod requests;

use private_items::request_private_items;
use requests::{
    classify_request_failure, peer_can_serve_target, prefix_availability, request_complete_work,
    request_exact_cut_batch,
};

const MAX_CERTIFIED_PREFIX_CUTS: u64 = MAX_CUTS as u64;
const BUSY_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// Pinned inputs for one frozen certified tail.
#[derive(Clone, Copy)]
struct FrozenTail {
    chain_id: Hash384,
    anchor_height: u64,
    target: RecoveryTarget,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PrefixAvailability {
    Anchor,
    Ahead(u16),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum InstallOutcome {
    Installed,
    Retry,
}

enum PeerProbe<T> {
    Ready(T),
    Busy,
    Unavailable,
    Skip,
}

enum RequestFailure {
    Busy,
    Unavailable,
    Skip,
}

enum BusyRetryOutcome {
    Retry,
    NoBusyPeers,
    StillBusy,
    StillUnavailable,
}

struct BusyPeerRetry {
    candidates: Vec<PeerId>,
    round: usize,
}

impl BusyPeerRetry {
    fn new(peers: &[PeerId]) -> Self {
        Self {
            candidates: peers.to_vec(),
            round: 0,
        }
    }

    fn candidates(&self) -> &[PeerId] {
        &self.candidates
    }

    /// Retries busy and disconnected peers with bounded backoff.
    async fn retry(&mut self, busy: Vec<PeerId>, unavailable: Vec<PeerId>) -> BusyRetryOutcome {
        if busy.is_empty() && unavailable.is_empty() {
            return BusyRetryOutcome::NoBusyPeers;
        }
        let Some(delay) = busy_retry_delay(self.round) else {
            return if busy.is_empty() {
                BusyRetryOutcome::StillUnavailable
            } else {
                BusyRetryOutcome::StillBusy
            };
        };
        self.round += 1;
        time::sleep(delay).await;
        self.candidates = busy.into_iter().chain(unavailable).collect();
        BusyRetryOutcome::Retry
    }
}

/// Replays a bounded certified tail into an inactive snapshot slot.
#[derive(Debug, Error)]
pub(crate) enum StagedTailRecoveryError {
    #[error("staged tail recovery needs at least one pinned peer")]
    NoPeers,
    #[error("staged tail recovery peers must be unique")]
    DuplicatePeer,
    #[error("no pinned peer can bridge the recovered snapshot anchor")]
    NoBridgePeer,
    #[error("the usable pinned snapshot-tail peers are busy")]
    Busy,
    #[error("the pinned snapshot-tail peers could not be reached")]
    Unavailable,
    #[error("the recovered chain is ahead of its frozen tail target")]
    LocalHeadBeyondTarget,
    #[error("the recovered chain does not match its frozen tail target")]
    TargetMismatch,
    #[error("the certified recovery target exceeds one bounded snapshot prefix")]
    TargetBeyondPrefix,
    #[error(transparent)]
    Activation(#[from] ChainStoreError),
    #[error(transparent)]
    Host(#[from] HostError),
}

impl StagedTailRecoveryError {
    /// A retry can replay the tail from the same verified snapshot.
    pub(crate) const fn is_transient(&self) -> bool {
        matches!(self, Self::Busy | Self::Unavailable)
    }
}

/// Replays the fixed prefix before slot activation.
pub(crate) async fn recover_staged_tail(
    client: &StagedTailClient,
    peers: &[PeerId],
    node: &NodeHost,
    activation: &mut SnapshotRecoveryActivation,
) -> Result<RecoveryTarget, StagedTailRecoveryError> {
    require_ordered_peers(peers)?;

    let snapshot_anchor = activation.anchor_target()?;
    let chain_id = node.chain_id()?;
    let mut unusable = HashSet::with_capacity(peers.len());
    let (target, maximum_span) = match activation.target() {
        Ok(target) => {
            let maximum_span = activation.maximum_tail_span(target, MAX_CERTIFIED_PREFIX_CUTS)?;
            validate_prefix_target(snapshot_anchor, target, maximum_span)?;
            replay_fixed_target(
                client,
                peers,
                node,
                snapshot_anchor,
                maximum_span,
                FrozenTail {
                    chain_id,
                    anchor_height: node.head()?.height(),
                    target,
                },
                &mut unusable,
            )
            .await?;
            (target, maximum_span)
        }
        Err(ChainStoreError::SnapshotRecoveryTargetMismatch) => {
            let local_head = node.head()?;
            validate_prefix_target(
                snapshot_anchor,
                RecoveryTarget::from_head(local_head),
                MAX_CERTIFIED_PREFIX_CUTS,
            )?;
            let target = if RecoveryTarget::from_head(local_head) == snapshot_anchor {
                let head = install_certified_prefix(
                    client,
                    peers,
                    node,
                    chain_id,
                    local_head,
                    &mut unusable,
                )
                .await?;
                RecoveryTarget::from_head(head)
            } else {
                RecoveryTarget::from_head(local_head)
            };
            activation.begin_catch_up(target)?;
            (target, MAX_CERTIFIED_PREFIX_CUTS)
        }
        Err(error) => return Err(error.into()),
    };

    validate_prefix_target(snapshot_anchor, target, maximum_span)?;
    Ok(target)
}

/// Installs at most one bounded, certified range before the target is persisted.
async fn install_certified_prefix(
    client: &StagedTailClient,
    peers: &[PeerId],
    node: &NodeHost,
    chain_id: Hash384,
    head: FinalizedHead,
    unusable: &mut HashSet<PeerId>,
) -> Result<FinalizedHead, StagedTailRecoveryError> {
    let mut anchor_confirmed = false;
    let mut retry = BusyPeerRetry::new(peers);
    loop {
        let (mut busy, mut unavailable) = (Vec::new(), Vec::new());
        for peer in retry.candidates() {
            if unusable.contains(peer) {
                continue;
            }
            let availability =
                match prefix_availability(client, peer, chain_id, head, unusable).await {
                    PeerProbe::Ready(availability) => availability,
                    PeerProbe::Busy => {
                        busy.push(*peer);
                        continue;
                    }
                    PeerProbe::Unavailable => {
                        unavailable.push(*peer);
                        continue;
                    }
                    PeerProbe::Skip => continue,
                };
            let PrefixAvailability::Ahead(maximum) = availability else {
                anchor_confirmed = true;
                continue;
            };

            let from_height = head
                .height()
                .checked_add(1)
                .ok_or(StagedTailRecoveryError::TargetMismatch)?;
            let cuts = match client
                .cuts(*peer, from_height, head.cut_id(), maximum)
                .await
            {
                Ok(cuts) => cuts,
                Err(error) => match classify_request_failure("cuts", error, peer, unusable) {
                    RequestFailure::Busy => {
                        busy.push(*peer);
                        continue;
                    }
                    RequestFailure::Unavailable => {
                        unavailable.push(*peer);
                        continue;
                    }
                    RequestFailure::Skip => continue,
                },
            };
            if !is_complete_prefix_batch(&cuts, head, maximum) {
                debug!(
                    peer = %peer,
                    from_height,
                    maximum,
                    sent = cuts.len(),
                    "staged tail peer sent an incomplete prefix"
                );
                unusable.insert(*peer);
                continue;
            }

            let before = node.head()?;
            for cut in cuts {
                if install_cut(client, peers, node, peer, cut, unusable).await?
                    == InstallOutcome::Retry
                {
                    let current = node.head()?;
                    if current != before {
                        return Ok(current);
                    }
                    break;
                }
            }
            let current = node.head()?;
            if current != before {
                return Ok(current);
            }
        }

        if anchor_confirmed {
            break;
        }
        match retry.retry(busy, unavailable).await {
            BusyRetryOutcome::Retry => {}
            BusyRetryOutcome::NoBusyPeers => break,
            BusyRetryOutcome::StillBusy => return Err(StagedTailRecoveryError::Busy),
            BusyRetryOutcome::StillUnavailable => {
                return Err(StagedTailRecoveryError::Unavailable);
            }
        }
    }

    anchor_confirmed
        .then_some(head)
        .ok_or(StagedTailRecoveryError::NoBridgePeer)
}

async fn replay_fixed_target(
    client: &StagedTailClient,
    peers: &[PeerId],
    node: &NodeHost,
    snapshot_anchor: RecoveryTarget,
    maximum_span: u64,
    frozen: FrozenTail,
    unusable: &mut HashSet<PeerId>,
) -> Result<(), StagedTailRecoveryError> {
    let mut head = node.head()?;
    validate_prefix_target(
        snapshot_anchor,
        RecoveryTarget::from_head(head),
        maximum_span,
    )?;
    if head.height() > frozen.target.height() {
        return Err(StagedTailRecoveryError::LocalHeadBeyondTarget);
    }
    if head.height() == frozen.target.height() {
        return (head.cut_id() == frozen.target.cut_id())
            .then_some(())
            .ok_or(StagedTailRecoveryError::TargetMismatch);
    }

    while head.height() < frozen.target.height() {
        let remaining = frozen
            .target
            .height()
            .checked_sub(head.height())
            .ok_or(StagedTailRecoveryError::LocalHeadBeyondTarget)?;
        let maximum = u16::try_from(remaining.min(MAX_CERTIFIED_PREFIX_CUTS))
            .map_err(|_| StagedTailRecoveryError::TargetBeyondPrefix)?;
        let request_tail = FrozenTail {
            anchor_height: head.height(),
            ..frozen
        };
        let Some((peer, cuts)) =
            request_exact_cut_batch(client, peers, request_tail, head, maximum, unusable).await?
        else {
            return Err(StagedTailRecoveryError::NoBridgePeer);
        };

        let before = head;
        for cut in cuts {
            if install_cut(client, peers, node, &peer, cut, unusable).await?
                == InstallOutcome::Retry
            {
                break;
            }
        }
        head = node.head()?;
        if head == before && !unusable.contains(&peer) {
            unusable.insert(peer);
        }
    }

    (head.cut_id() == frozen.target.cut_id())
        .then_some(())
        .ok_or(StagedTailRecoveryError::TargetMismatch)
}

async fn install_cut(
    client: &StagedTailClient,
    peers: &[PeerId],
    node: &NodeHost,
    cut_peer: &PeerId,
    cut: CutAnnouncement,
    unusable: &mut HashSet<PeerId>,
) -> Result<InstallOutcome, StagedTailRecoveryError> {
    let candidate = cut.candidate;
    let candidate_id = candidate.id();
    let height = candidate.commitment().height();
    let missing = match node.missing_work(&cut) {
        Ok(missing) => missing,
        Err(error) if is_peer_misconduct(&error) => {
            debug!(peer = %cut_peer, height, %error, "staged tail cut failed its checks");
            unusable.insert(*cut_peer);
            return Ok(InstallOutcome::Retry);
        }
        Err(error) => return Err(error.into()),
    };
    let local_head = node.head()?;
    let frozen = FrozenTail {
        chain_id: node.chain_id()?,
        anchor_height: local_head.height(),
        target: RecoveryTarget::from_head(local_head),
    };
    for ids in missing.chunks(MAX_WORK_IDS) {
        let (work_peer, work) = request_complete_work(client, peers, frozen, ids, unusable).await?;
        for raw in work {
            if let Err(error) = node.submit_sync_work(candidate_id, raw.header, raw.body, height) {
                if is_peer_misconduct(&error) {
                    debug!(peer = %work_peer, height, %error, "staged tail work failed its checks");
                    unusable.insert(work_peer);
                    return Ok(InstallOutcome::Retry);
                }
                return Err(error.into());
            }
        }
    }
    match node.missing_work(&cut) {
        Ok(remaining) if remaining.is_empty() => {}
        Ok(remaining) => {
            debug!(
                peer = %cut_peer,
                height,
                remaining = remaining.len(),
                "staged tail cut still lacks work"
            );
            unusable.insert(*cut_peer);
            return Ok(InstallOutcome::Retry);
        }
        Err(error) if is_peer_misconduct(&error) => {
            debug!(peer = %cut_peer, height, %error, "staged tail cut failed its checks");
            unusable.insert(*cut_peer);
            return Ok(InstallOutcome::Retry);
        }
        Err(error) => return Err(error.into()),
    }

    // Verify recovered items through the live relay's admission path.
    let items = cut.private.ids().collect::<Vec<_>>();
    if !items.is_empty() {
        let (item_peer, answered) =
            request_private_items(client, peers, frozen, &items, unusable).await?;
        for (id, bytes) in answered {
            match node.admit_private_item(id, &bytes) {
                Ok(PrivateItemAdmission::Invalid) => {
                    debug!(
                        peer = %item_peer,
                        height,
                        ?id,
                        "staged tail private item failed its checks"
                    );
                    unusable.insert(item_peer);
                    return Ok(InstallOutcome::Retry);
                }
                Ok(admission) => {
                    debug!(
                        peer = %item_peer,
                        height,
                        ?id,
                        ?admission,
                        "staged tail private item taken"
                    );
                }
                Err(error) if is_peer_misconduct(&error) => {
                    debug!(
                        peer = %item_peer,
                        height,
                        %error,
                        "staged tail private item failed its checks"
                    );
                    unusable.insert(item_peer);
                    return Ok(InstallOutcome::Retry);
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    let expected = FinalizedHead::from_candidate(candidate);
    match node.submit_cut(cut) {
        Ok(_) => {}
        Err(error) if is_peer_misconduct(&error) => {
            debug!(peer = %cut_peer, height, %error, "staged tail cut failed its replay");
            unusable.insert(*cut_peer);
            return Ok(InstallOutcome::Retry);
        }
        Err(error) => return Err(error.into()),
    }
    (node.head()? == expected)
        .then_some(InstallOutcome::Installed)
        .ok_or(StagedTailRecoveryError::TargetMismatch)
}

fn busy_retry_delay(round: usize) -> Option<Duration> {
    BUSY_RETRY_DELAYS.get(round).copied()
}

fn validate_prefix_target(
    anchor: RecoveryTarget,
    target: RecoveryTarget,
    maximum_span: u64,
) -> Result<(), StagedTailRecoveryError> {
    if target.height() < anchor.height()
        || (target.height() == anchor.height() && target.cut_id() != anchor.cut_id())
    {
        return Err(StagedTailRecoveryError::TargetMismatch);
    }
    let span = target
        .height()
        .checked_sub(anchor.height())
        .ok_or(StagedTailRecoveryError::TargetMismatch)?;
    (span <= maximum_span)
        .then_some(())
        .ok_or(StagedTailRecoveryError::TargetBeyondPrefix)
}

fn prefix_request_maximum(local_height: u64, remote_height: u64) -> Option<u16> {
    let span = remote_height.checked_sub(local_height)?;
    let bounded = span.min(MAX_CERTIFIED_PREFIX_CUTS);
    u16::try_from(bounded).ok().filter(|maximum| *maximum != 0)
}

fn is_complete_prefix_batch(cuts: &[CutAnnouncement], head: FinalizedHead, maximum: u16) -> bool {
    if cuts.len() != usize::from(maximum) || cuts.is_empty() {
        return false;
    }
    let mut expected_height = match head.height().checked_add(1) {
        Some(height) => height,
        None => return false,
    };
    let mut expected_previous = head.cut_id();
    for cut in cuts {
        let commitment = cut.candidate.commitment();
        if commitment.height() != expected_height
            || commitment.previous_cut_id() != expected_previous
        {
            return false;
        }
        expected_height = match expected_height.checked_add(1) {
            Some(height) => height,
            None => return false,
        };
        expected_previous = cut.candidate.id();
    }
    true
}

fn is_complete_target_batch(
    cuts: &[CutAnnouncement],
    head: FinalizedHead,
    target: RecoveryTarget,
    maximum: u16,
) -> bool {
    if !is_complete_prefix_batch(cuts, head, maximum) {
        return false;
    }
    cuts.last().is_some_and(|cut| {
        let height = cut.candidate.commitment().height();
        height < target.height()
            || (height == target.height() && cut.candidate.id() == target.cut_id())
    })
}

fn work_covers(requested: &[Hash384], work: &[RawWorkPayload]) -> bool {
    if requested.len() != work.len() {
        return false;
    }
    let answered = work
        .iter()
        .map(|raw| raw.header.block_id())
        .collect::<HashSet<_>>();
    answered.len() == requested.len() && requested.iter().all(|id| answered.contains(id))
}

fn require_ordered_peers(peers: &[PeerId]) -> Result<(), StagedTailRecoveryError> {
    if peers.is_empty() {
        return Err(StagedTailRecoveryError::NoPeers);
    }
    let mut unique = HashSet::with_capacity(peers.len());
    peers
        .iter()
        .all(|peer| unique.insert(*peer))
        .then_some(())
        .ok_or(StagedTailRecoveryError::DuplicatePeer)
}

#[cfg(test)]
#[path = "tests/bootstrap/staged_tail_recovery.rs"]
mod tests;
