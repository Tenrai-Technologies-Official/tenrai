use super::*;
use std::time::Instant;

/// Stages one verified target while preserving the reusable bridge walk and rejected-source set.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_from_pinned_peer_bootstrap(
    store: &RecoveryStore<'_>,
    mut session: crate::chain::bootstrap::ChainStoreSession,
    bootstrap: PeerBootstrapOpen,
    segment_budget: &mut RecoverySegmentBudget,
    minimum_snapshot_height: Option<u64>,
    target_policy: SnapshotRecoveryTargetPolicy,
    retarget: &mut RetargetState,
    client: &PinnedBootstrapTransport,
    all_peer_ids: &[libp2p::PeerId],
) -> Result<crate::chain::bootstrap::StagedSnapshotRecovery, PeerBootstrapOpenError> {
    let PeerBootstrapOpen { trust, peers } = bootstrap;
    if let Some(checkpoint) = trust.checkpoint {
        require_checkpoint_matches(store.rules, &store.genesis, checkpoint)?;
    }
    let peer_ids = peers.iter().map(|peer| peer.peer_id).collect::<Vec<_>>();
    let bridge_source = match (trust.checkpoint, trust.compiled_genesis_source) {
        (Some(checkpoint), _) => SnapshotBridgeSource::Checkpoint(checkpoint),
        (None, Some(source)) => source,
        (None, None) => return Err(PeerBootstrapOpenError::CheckpointRequired),
    };
    let mut targets = recover_snapshot_bridge_targets(
        client,
        all_peer_ids,
        store,
        bridge_source,
        &trust,
        segment_budget,
        retarget,
    )
    .await?;
    if allows_compiled_checkpoint_fallback(target_policy)
        && let Some(checkpoint) = trust.checkpoint
        && minimum_snapshot_height.is_none_or(|minimum| checkpoint.head().height() > minimum)
        && !targets
            .iter()
            .any(|target| target.snapshot_head() == checkpoint.head())
    {
        targets.push(PeerBootstrapTarget::new(
            store.rules,
            store.genesis.clone(),
            checkpoint,
            trust.package_limits,
            trust.semantic_limits,
        ));
    }
    let mut last_error = None;
    for target in &targets {
        retarget.observe_verified_target(target, minimum_snapshot_height);
    }
    for target in targets.into_iter().filter(|target| {
        minimum_snapshot_height.is_none_or(|minimum| target.snapshot_head().height() > minimum)
    }) {
        let height = target.snapshot_head().height();
        let target_id = target.snapshot_head().cut_id();
        let eligible = retarget.eligible(target_id, &peer_ids, Instant::now());
        if eligible.is_empty() {
            last_error = Some(PeerBootstrapError::NoOffer.into());
            continue;
        }
        match PeerBootstrapController::new(target.clone())
            .download_resumable_with_segment_admission(
                client,
                &eligible,
                store.data_dir,
                segment_budget,
            )
            .await
        {
            Ok(found) => {
                segment_budget
                    .admit_import(found.physical_bytes())
                    .map_err(|_| {
                        PeerBootstrapOpenError::Transport(std::io::Error::other(
                            "insufficient free disk space for snapshot import",
                        ))
                    })?;
                let providers = found.source_peers().to_vec();
                let walked = retarget
                    .discovery
                    .as_ref()
                    .ok_or(PeerBootstrapOpenError::BridgeProgress)?
                    .walked
                    .for_install()?;
                match found.with_walked_bridges(walked).stage_bootstrap_attempt(
                    &mut session,
                    store.storage_config,
                    target_policy == SnapshotRecoveryTargetPolicy::PreserveExisting,
                ) {
                    Ok(staged) => {
                        info!(height, "snapshot downloaded and verified");
                        return Ok(staged);
                    }
                    Err(error) if offered::semantic_failure_allows_older_target(&error) => {
                        debug!(height, %error, "snapshot source failed semantic verification; yielding to the next peer group");
                        retarget.reject(target_id, &providers, Instant::now());
                        // One complete semantic failure yields to the next peer group.
                        return Err(PeerBootstrapError::NoOffer.into());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) if bridge_target_allows_checkpoint_package_fallback(&error) => {
                debug!(height, %error, "snapshot target unavailable; trying an earlier target");
                last_error = Some(error.into());
                continue;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(last_error.unwrap_or(PeerBootstrapOpenError::NoNewerSnapshot))
}
