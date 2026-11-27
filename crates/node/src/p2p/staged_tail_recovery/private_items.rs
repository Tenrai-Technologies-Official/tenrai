use super::*;

/// Every item of `ids` from one peer that can serve the tail.
pub(super) async fn request_private_items(
    client: &StagedTailClient,
    peers: &[PeerId],
    frozen: FrozenTail,
    ids: &[Tsp2ItemId],
    unusable: &mut HashSet<PeerId>,
) -> Result<(PeerId, Vec<(Tsp2ItemId, Vec<u8>)>), StagedTailRecoveryError> {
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
            match private_items_of(client, peer, ids).await {
                Ok(Some(items)) => return Ok((*peer, items)),
                // A peer that lacks some of them did nothing wrong.
                Ok(None) => {
                    debug!(
                        peer = %peer,
                        asked = ids.len(),
                        "staged tail peer lacks private items of the cut"
                    );
                }
                Err(error) => {
                    match classify_request_failure("private items", error, peer, unusable) {
                        RequestFailure::Busy => busy.push(*peer),
                        RequestFailure::Unavailable => unavailable.push(*peer),
                        RequestFailure::Skip => {}
                    }
                }
            }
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

/// The items `ids` as `peer` keeps them, `None` once an answer brings none of those still open. An
/// answer may hold fewer than asked, and the rest is asked again.
async fn private_items_of(
    client: &StagedTailClient,
    peer: &PeerId,
    ids: &[Tsp2ItemId],
) -> Result<Option<Vec<(Tsp2ItemId, Vec<u8>)>>, StagedTailError> {
    let mut items = Vec::with_capacity(ids.len());
    let mut open = ids.to_vec();
    while !open.is_empty() {
        let asked = open.iter().copied().take(MAX_PRIVATE_FETCH_IDS).collect();
        let answered = client.private_items(*peer, asked).await?;
        if answered.is_empty() {
            return Ok(None);
        }
        open.retain(|id| !answered.iter().any(|(held, _)| held == id));
        items.extend(answered);
    }
    Ok(Some(items))
}
