use super::*;

fn ticket(owner: u64) -> CutPlanTicket {
    CutPlanTicket {
        owner,
        session_generation: 1,
        sync_epoch: 1,
        cut_id: Hash384([1; 48]),
        cut_height: 1,
    }
}

#[test]
fn sync_stage_cleanup_backoff_is_owner_bound_and_capped() {
    let first = ticket(1);
    let second = ticket(2);
    let retry = SyncStageCleanupRetry {
        ticket: first,
        retry_at: std::time::Instant::now(),
        delay: SYNC_STAGE_CLEANUP_RETRY_INITIAL,
    };

    assert_eq!(
        next_sync_stage_cleanup_delay(Some(&retry), first),
        Duration::from_secs(2)
    );
    assert_eq!(
        next_sync_stage_cleanup_delay(Some(&retry), second),
        SYNC_STAGE_CLEANUP_RETRY_INITIAL
    );

    let capped = SyncStageCleanupRetry {
        delay: SYNC_STAGE_CLEANUP_RETRY_MAX,
        ..retry
    };
    assert_eq!(
        next_sync_stage_cleanup_delay(Some(&capped), first),
        SYNC_STAGE_CLEANUP_RETRY_MAX
    );
}

fn handoff(_peer: PeerId) -> HandoffEvidence {
    HandoffEvidence {
        recovery_source: true,
        authenticated: true,
        gap_held: true,
        remote_height: Some(45),
        local_height: 40,
        verified_height: Some(45),
        verified_local_backlog: false,
    }
}

#[test]
fn a_history_floor_seen_for_a_moment_does_not_trigger_a_history_handoff() {
    let evidence = HandoffEvidence {
        gap_held: false,
        ..handoff(PeerId::random())
    };
    assert!(!evidence.qualifies());
}

#[test]
fn a_gap_that_held_triggers_a_history_handoff_without_any_request() {
    let evidence = HandoffEvidence {
        gap_held: true,
        ..handoff(PeerId::random())
    };
    assert!(evidence.qualifies());
    assert!(
        !HandoffEvidence {
            recovery_source: false,
            ..evidence
        }
        .qualifies(),
        "only a source trusted before this process started"
    );
    assert!(
        !HandoffEvidence {
            verified_local_backlog: true,
            ..handoff(PeerId::random())
        }
        .qualifies(),
        "never while a verified successor is being replayed"
    );
}

#[test]
fn a_verified_source_after_a_real_stall_can_request_a_history_handoff() {
    assert!(handoff(PeerId::random()).qualifies());
}

#[test]
fn an_empty_range_cannot_short_circuit_the_local_stall_gate() {
    assert!(
        !HandoffEvidence {
            gap_held: false,
            ..handoff(PeerId::random())
        }
        .qualifies()
    );
}

#[test]
fn verified_local_replay_progress_defers_a_history_handoff() {
    let evidence = HandoffEvidence {
        verified_local_backlog: true,
        ..handoff(PeerId::random())
    };
    assert!(!evidence.qualifies());
}

#[test]
fn a_new_unpersisted_peer_cannot_trigger_a_history_handoff() {
    let evidence = HandoffEvidence {
        recovery_source: false,
        ..handoff(PeerId::random())
    };
    assert!(!evidence.qualifies());
}

#[test]
fn an_authenticated_address_rank_only_improves_live_sync_selection() {
    assert_eq!(merge_sync_source_rank(2, Some(0)), 0);
    assert_eq!(merge_sync_source_rank(2, Some(1)), 1);
    assert_eq!(merge_sync_source_rank(1, Some(0)), 0);
    assert_eq!(merge_sync_source_rank(0, Some(1)), 0);
    assert_eq!(merge_sync_source_rank(2, None), 2);
}

#[test]
fn no_height_claim_or_equal_old_certificate_authorizes_a_restart() {
    for verified_height in [None, Some(0), Some(40)] {
        let evidence = HandoffEvidence {
            verified_height,
            remote_height: Some(u64::MAX),
            gap_held: true,
            ..handoff(PeerId::random())
        };
        assert!(!evidence.qualifies());
    }
    assert!(
        HandoffEvidence {
            verified_height: Some(41),
            ..handoff(PeerId::random())
        }
        .qualifies()
    );
}
