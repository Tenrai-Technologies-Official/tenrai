use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_rounds(
    store: &RecoveryStore<'_>,
    peers: &[SwarmPeer],
    target_policy: SnapshotRecoveryTargetPolicy,
    trust: RecoveryTrust,
    intent: SnapshotRecoveryIntent,
    monitor: &DiskPressureMonitor,
    session: crate::chain::bootstrap::ChainStoreSession,
) -> Result<Option<PeerSnapshotStage>, PeerBootstrapOpenError> {
    let retarget = RetargetState::new(store, peers.len())?;
    let mut client = PinnedBootstrapTransport::spawn(store, peers)?;
    let result = attempt_rounds(
        store,
        peers,
        target_policy,
        trust,
        intent,
        monitor,
        session,
        &client,
        retarget,
    )
    .await;
    client.close().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn attempt_rounds(
    store: &RecoveryStore<'_>,
    peers: &[SwarmPeer],
    target_policy: SnapshotRecoveryTargetPolicy,
    trust: RecoveryTrust,
    intent: SnapshotRecoveryIntent,
    monitor: &DiskPressureMonitor,
    mut session: crate::chain::bootstrap::ChainStoreSession,
    client: &PinnedBootstrapTransport,
    retarget: RetargetState,
) -> Result<Option<PeerSnapshotStage>, PeerBootstrapOpenError> {
    let mut segment_budget = RecoverySegmentBudget::new(monitor.clone())
        .map_err(|error| PeerBootstrapOpenError::Download(PeerBootstrapError::Admission(error)))?;
    let mut retarget = retarget;
    let all_peer_ids = peers.iter().map(|peer| peer.peer_id).collect::<Vec<_>>();
    loop {
        let mut last_download_error = None;
        let mut only_no_offer = true;
        let mut saw_no_newer_snapshot = false;
        for peer_set in peers.chunks(MAX_BOOTSTRAP_PEERS) {
            require_snapshot_download_disk_headroom(monitor)
                .await
                .map_err(PeerBootstrapOpenError::Transport)?;
            let bootstrap =
                PeerBootstrapOpen::new(trust, peer_set.to_vec()).map_err(io::Error::other)?;
            match stage_from_pinned_peer_bootstrap(
                store,
                session,
                bootstrap,
                &mut segment_budget,
                intent.minimum_snapshot_height(),
                target_policy,
                &mut retarget,
                client,
                &all_peer_ids,
            )
            .await
            {
                Ok(staged) => return Ok(Some(PeerSnapshotStage::Staged(staged))),
                Err(PeerBootstrapOpenError::Download(error @ PeerBootstrapError::Admission(_))) => {
                    return Err(PeerBootstrapOpenError::Download(error));
                }
                Err(PeerBootstrapOpenError::Download(error @ PeerBootstrapError::NoOffer)) => {
                    last_download_error = Some(error);
                    session = store
                        .begin_session()
                        .map_err(PeerBootstrapOpenError::Chain)?;
                    require_snapshot_recovery_target(&session, target_policy)
                        .map_err(PeerBootstrapOpenError::Chain)?;
                }
                // An automatic start without any snapshot on offer opens the local store as usual.
                Err(PeerBootstrapOpenError::NoNewerSnapshot) if intent.allows_absence() => {
                    saw_no_newer_snapshot = true;
                    session = store
                        .begin_session()
                        .map_err(PeerBootstrapOpenError::Chain)?;
                    require_snapshot_recovery_target(&session, target_policy)
                        .map_err(PeerBootstrapOpenError::Chain)?;
                }
                Err(PeerBootstrapOpenError::Download(error))
                    if bridge_target_allows_checkpoint_package_fallback(&error) =>
                {
                    only_no_offer = false;
                    last_download_error = Some(error);
                    session = store
                        .begin_session()
                        .map_err(PeerBootstrapOpenError::Chain)?;
                    require_snapshot_recovery_target(&session, target_policy)
                        .map_err(PeerBootstrapOpenError::Chain)?;
                }
                Err(error) => return Err(error),
            }
        }
        if segment_budget.has_verified_progress()
            || retarget.resumes_verified_target()
            || retarget.has_failed_verified_package()
        {
            require_snapshot_download_disk_headroom(monitor)
                .await
                .map_err(PeerBootstrapOpenError::Transport)?;
            let delay = retarget.delay();
            debug!(
                ?delay,
                "snapshot source rotated; rediscovering verified targets"
            );
            tokio::time::sleep(delay).await;
            continue;
        }
        if intent.allows_absence() && saw_no_newer_snapshot && last_download_error.is_none() {
            return Ok(None);
        }
        let error = last_download_error.ok_or_else(|| {
            PeerBootstrapOpenError::Transport(io::Error::other(
                "peer snapshot bootstrap did not complete a download attempt",
            ))
        })?;
        if intent.allows_absence() && only_no_offer && matches!(error, PeerBootstrapError::NoOffer)
        {
            return Ok(None);
        }
        return Err(PeerBootstrapOpenError::Download(error));
    }
}
