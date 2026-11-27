use super::{
    BusyPeerRetry, BusyRetryOutcome, FrozenTail, PeerProbe, PrefixAvailability, RequestFailure,
    StagedTailRecoveryError, is_complete_target_batch, prefix_request_maximum, work_covers,
};
use crate::{
    chain::follow::{CutAnnouncement, RawWorkPayload},
    p2p::staged_tail_client::{StagedTailClient, StagedTailError},
};
use libp2p::PeerId;
use std::collections::HashSet;
use tenrai_primitives::Hash384;
use tenrai_traidag::FinalizedHead;
use tracing::debug;

pub(super) async fn request_exact_cut_batch(
    client: &StagedTailClient,
    peers: &[PeerId],
    frozen: FrozenTail,
    head: FinalizedHead,
    maximum: u16,
    unusable: &mut HashSet<PeerId>,
) -> Result<Option<(PeerId, Vec<CutAnnouncement>)>, StagedTailRecoveryError> {
    let mut retry = BusyPeerRetry::new(peers);
    loop {
        let (mut busy, mut unavailable) = (Vec::new(), Vec::new());
        for peer in retry.candidates() {
            if unusable.contains(peer) {
                continue;
            }
            match peer_can_serve_target(client, peer, frozen, unusable).await {
                PeerProbe::Ready(()) => {}
                PeerProbe::Busy => {
                    busy.push(*peer);
                    continue;
                }
                PeerProbe::Unavailable => {
                    unavailable.push(*peer);
                    continue;
                }
                PeerProbe::Skip => continue,
            }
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
            if is_complete_target_batch(&cuts, head, frozen.target, maximum) {
                return Ok(Some((*peer, cuts)));
            }
            debug!(
                peer = %peer,
                maximum,
                sent = cuts.len(),
                "staged tail peer sent cuts that miss the target"
            );
            unusable.insert(*peer);
        }

        match retry.retry(busy, unavailable).await {
            BusyRetryOutcome::Retry => {}
            BusyRetryOutcome::NoBusyPeers => return Ok(None),
            BusyRetryOutcome::StillBusy => return Err(StagedTailRecoveryError::Busy),
            BusyRetryOutcome::StillUnavailable => {
                return Err(StagedTailRecoveryError::Unavailable);
            }
        }
    }
}

pub(super) async fn request_complete_work(
    client: &StagedTailClient,
    peers: &[PeerId],
    frozen: FrozenTail,
    ids: &[Hash384],
    unusable: &mut HashSet<PeerId>,
) -> Result<(PeerId, Vec<RawWorkPayload>), StagedTailRecoveryError> {
    let mut retry = BusyPeerRetry::new(peers);
    loop {
        let (mut busy, mut unavailable) = (Vec::new(), Vec::new());
        for peer in retry.candidates() {
            if unusable.contains(peer) {
                continue;
            }
            match peer_can_serve_target(client, peer, frozen, unusable).await {
                PeerProbe::Ready(()) => {}
                PeerProbe::Busy => {
                    busy.push(*peer);
                    continue;
                }
                PeerProbe::Unavailable => {
                    unavailable.push(*peer);
                    continue;
                }
                PeerProbe::Skip => continue,
            }
            let work = match client.work(*peer, ids.to_vec()).await {
                Ok(work) => work,
                Err(error) => match classify_request_failure("work", error, peer, unusable) {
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
            if work_covers(ids, &work) {
                return Ok((*peer, work));
            }
            debug!(
                peer = %peer,
                asked = ids.len(),
                sent = work.len(),
                "staged tail peer sent incomplete work"
            );
            unusable.insert(*peer);
        }

        match retry.retry(busy, unavailable).await {
            BusyRetryOutcome::Retry => {}
            BusyRetryOutcome::NoBusyPeers => return Err(StagedTailRecoveryError::NoBridgePeer),
            BusyRetryOutcome::StillBusy => return Err(StagedTailRecoveryError::Busy),
            BusyRetryOutcome::StillUnavailable => {
                return Err(StagedTailRecoveryError::Unavailable);
            }
        }
    }
}

pub(super) async fn prefix_availability(
    client: &StagedTailClient,
    peer: &PeerId,
    chain_id: Hash384,
    head: FinalizedHead,
    unusable: &mut HashSet<PeerId>,
) -> PeerProbe<PrefixAvailability> {
    let hello = match client.hello(*peer).await {
        Ok(hello) => hello,
        Err(error) => {
            return match classify_request_failure("hello", error, peer, unusable) {
                RequestFailure::Busy => PeerProbe::Busy,
                RequestFailure::Unavailable => PeerProbe::Unavailable,
                RequestFailure::Skip => PeerProbe::Skip,
            };
        }
    };
    if hello.chain_id != chain_id {
        unusable.insert(*peer);
        return PeerProbe::Skip;
    }
    if hello.history_floor > head.height() || hello.height < head.height() {
        debug!(
            peer = %peer,
            floor = hello.history_floor,
            height = hello.height,
            head = head.height(),
            "staged tail peer cannot bridge this head"
        );
        return PeerProbe::Skip;
    }
    if hello.height == head.height() {
        if hello.tip == head.cut_id() {
            return PeerProbe::Ready(PrefixAvailability::Anchor);
        }
        unusable.insert(*peer);
        return PeerProbe::Skip;
    }
    match prefix_request_maximum(head.height(), hello.height) {
        Some(maximum) => PeerProbe::Ready(PrefixAvailability::Ahead(maximum)),
        None => PeerProbe::Skip,
    }
}

pub(super) async fn peer_can_serve_target(
    client: &StagedTailClient,
    peer: &PeerId,
    frozen: FrozenTail,
    unusable: &mut HashSet<PeerId>,
) -> PeerProbe<()> {
    let hello = match client.hello(*peer).await {
        Ok(hello) => hello,
        Err(error) => {
            return match classify_request_failure("hello", error, peer, unusable) {
                RequestFailure::Busy => PeerProbe::Busy,
                RequestFailure::Unavailable => PeerProbe::Unavailable,
                RequestFailure::Skip => PeerProbe::Skip,
            };
        }
    };
    if hello.chain_id != frozen.chain_id {
        unusable.insert(*peer);
        return PeerProbe::Skip;
    }
    if hello.history_floor > frozen.anchor_height || hello.height < frozen.target.height() {
        debug!(
            peer = %peer,
            floor = hello.history_floor,
            height = hello.height,
            target = frozen.target.height(),
            "staged tail peer cannot serve the tail"
        );
        return PeerProbe::Skip;
    }
    if hello.height == frozen.target.height() && hello.tip != frozen.target.cut_id() {
        unusable.insert(*peer);
        return PeerProbe::Skip;
    }
    PeerProbe::Ready(())
}

pub(super) fn classify_request_failure(
    request: &'static str,
    error: StagedTailError,
    peer: &PeerId,
    unusable: &mut HashSet<PeerId>,
) -> RequestFailure {
    debug!(peer = %peer, request, %error, "staged tail request failed");
    match error {
        StagedTailError::Busy => RequestFailure::Busy,
        StagedTailError::Protocol | StagedTailError::Rejected => {
            unusable.insert(*peer);
            RequestFailure::Skip
        }
        StagedTailError::Unavailable => RequestFailure::Unavailable,
    }
}
