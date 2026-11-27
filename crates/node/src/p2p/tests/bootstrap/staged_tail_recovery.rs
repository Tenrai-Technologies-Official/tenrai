use super::*;

#[test]
fn work_response_must_cover_every_requested_id() {
    let requested = [Hash384([1; 48]), Hash384([2; 48])];
    assert!(!work_covers(&requested, &[]));
}

#[test]
fn untrusted_hello_height_only_sets_a_bounded_prefix_request() {
    assert_eq!(prefix_request_maximum(8, u64::MAX), Some(MAX_CUTS));
    assert_eq!(prefix_request_maximum(8, 8), None);
    assert_eq!(prefix_request_maximum(9, 8), None);
}

#[test]
fn duplicate_pins_are_rejected_before_recovery() {
    let peer = PeerId::random();
    assert!(matches!(
        require_ordered_peers(&[peer, peer]),
        Err(StagedTailRecoveryError::DuplicatePeer)
    ));
}

#[test]
fn busy_peers_are_retryable_but_rejections_are_not() {
    let peer = PeerId::random();
    let mut unusable = HashSet::new();
    assert!(matches!(
        classify_request_failure("work", StagedTailError::Busy, &peer, &mut unusable),
        RequestFailure::Busy
    ));
    assert!(!unusable.contains(&peer));
    assert!(matches!(
        classify_request_failure("work", StagedTailError::Rejected, &peer, &mut unusable),
        RequestFailure::Skip
    ));
    assert!(unusable.contains(&peer));
}

#[test]
fn busy_retries_have_a_finite_backoff() {
    assert_eq!(busy_retry_delay(0), Some(Duration::from_secs(1)));
    assert_eq!(busy_retry_delay(1), Some(Duration::from_secs(2)));
    assert_eq!(busy_retry_delay(2), Some(Duration::from_secs(4)));
    assert_eq!(busy_retry_delay(3), None);
}

#[test]
fn exhausted_busy_retries_stay_distinct_from_no_bridge_peer() {
    let peer = PeerId::random();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime starts");
    let mut retry = BusyPeerRetry {
        candidates: vec![peer],
        round: BUSY_RETRY_DELAYS.len(),
    };
    assert!(matches!(
        runtime.block_on(retry.retry(vec![peer], Vec::new())),
        BusyRetryOutcome::StillBusy
    ));
}

#[test]
fn an_unreachable_peer_is_asked_again_and_not_left_out() {
    let peer = PeerId::random();
    let mut unusable = HashSet::new();
    assert!(matches!(
        classify_request_failure("cuts", StagedTailError::Unavailable, &peer, &mut unusable),
        RequestFailure::Unavailable
    ));
    assert!(!unusable.contains(&peer));
}

#[test]
fn peers_still_unreachable_after_the_last_wait_end_as_unavailable() {
    let (gone, busy) = (PeerId::random(), PeerId::random());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime starts");
    let mut retry = BusyPeerRetry {
        candidates: vec![gone, busy],
        round: BUSY_RETRY_DELAYS.len(),
    };
    assert!(matches!(
        runtime.block_on(retry.retry(Vec::new(), vec![gone])),
        BusyRetryOutcome::StillUnavailable
    ));
    assert!(matches!(
        runtime.block_on(retry.retry(vec![busy], vec![gone])),
        BusyRetryOutcome::StillBusy
    ));
    assert!(StagedTailRecoveryError::Unavailable.is_transient());
    assert!(!StagedTailRecoveryError::NoBridgePeer.is_transient());
    assert!(!StagedTailRecoveryError::TargetMismatch.is_transient());
}
