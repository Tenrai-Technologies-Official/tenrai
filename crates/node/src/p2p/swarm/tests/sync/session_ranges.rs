use super::*;

#[test]
fn fresh_nodes_accept_genesis_ranges_from_full_and_pruned_peers_without_archive_capability() {
    for mode in [StorageMode::Full, StorageMode::Pruned] {
        let test = fixture("session-day-zero-non-archive", 3, false);
        let mut session = test.awaiting(3);
        session.remote.as_mut().unwrap().storage = StorageCapability {
            mode,
            prune_days: Some(2),
            archive_capable: false,
        };
        assert!(session.source_preference_at(0, StorageMode::Full).is_some());
        session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
        assert_eq!(session.pending.len(), 3);
        test.close();
    }
}

#[test]
fn every_storage_pair_can_resume_at_the_served_floor() {
    let test = fixture("session-storage-pairs", 3, false);
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );
    let modes = [StorageMode::Archive, StorageMode::Full, StorageMode::Pruned];
    for mode in modes {
        let mut session = test.session(3);
        let remote = session.remote.as_mut().unwrap();
        remote.storage = StorageCapability {
            mode,
            prune_days: (mode != StorageMode::Archive).then_some(1),
            archive_capable: false,
        };
        remote.history_floor = 1;
        assert!(remote.has_consistent_history_capability());
        assert!(session.history_gap_at(0));
        assert!(!session.history_gap_at(1));
        for local in modes {
            assert_eq!(session.source_preference_at(0, local).unwrap().0, 1);
            assert_eq!(session.source_preference_at(1, local).unwrap().0, 0);
        }
        assert!(matches!(
            session.request_sync(&test.node).unwrap(),
            Some(PeerMessage::GetCuts { from_height: 2, .. })
        ));
        session
            .accept_cuts(&test.node, test.cuts[1..].to_vec())
            .unwrap();
        assert_eq!(session.pending.len(), 2);
    }
    test.close();
}

fn poison_engine(node: &NodeHost) {
    let engine = node.shared_engine();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = engine
            .write()
            .expect("engine lock is healthy before poisoning");
        panic!("poison the test engine");
    }));
}

#[test]
fn a_catch_up_status_refresh_does_not_reset_a_range() {
    let test = fixture("session-catch-up-status-refresh", 1, false);
    let mut session = test.awaiting(9);
    let mut refreshed = session.remote.unwrap();
    refreshed.catching_up = true;

    session.accept_hello(&test.node, refreshed).unwrap();

    assert!(session.awaiting_cuts());
    assert!(session.remote.unwrap().catching_up);
    test.close();
}

#[test]
fn a_status_refresh_from_a_peer_that_moved_ahead_keeps_the_range() {
    let test = fixture("session-moved-ahead", 4, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let pending = session.pending.len();
    let epoch = session.sync_epoch;
    let mut ahead = session.remote.unwrap();
    ahead.height += 5;
    ahead.tip = Hash384([2; 48]);

    session.accept_hello(&test.node, ahead).unwrap();

    assert_eq!(
        session.pending.len(),
        pending,
        "the certified range survives"
    );
    assert_eq!(session.sync_epoch, epoch, "progress is not a reset");
    assert_eq!(session.remote_height(), Some(14));
    test.close();
}

#[test]
fn a_new_tip_without_progress_restarts_the_range() {
    let test = fixture("session-same-height-tip", 4, true);
    let mut session = test.awaiting(9);
    session.accept_cuts(&test.node, test.cuts.clone()).unwrap();
    let epoch = session.sync_epoch;
    let mut other = session.remote.unwrap();
    other.tip = Hash384([2; 48]);

    session.accept_hello(&test.node, other).unwrap();

    assert!(session.pending.is_empty());
    assert_ne!(session.sync_epoch, epoch);
    test.close();
}

#[test]
fn a_peer_at_the_current_tip_remains_eligible_for_status_refresh() {
    let test = fixture("session-source-refresh", 1, false);
    let local_height = test.node.head().unwrap().height();
    let session = test.session(local_height);

    assert!(
        session
            .source_preference_at(local_height, StorageMode::Pruned)
            .is_some()
    );
    test.close();
}

#[test]
fn a_matching_finalized_head_is_accepted() {
    let test = fixture("session-matching-finalized-head", 1, false);
    let head = test.node.head().unwrap();
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();

    assert!(
        !session
            .accept_hello(
                &test.node,
                Hello {
                    version: P2P_WIRE_VERSION,
                    chain_id: head.chain_id(),
                    height: head.height(),
                    tip: head.cut_id(),
                    history_floor: 0,
                    storage: StorageCapability {
                        mode: StorageMode::Archive,
                        prune_days: None,
                        archive_capable: true,
                    },
                    catching_up: false,
                    rules: crate::p2p::wire::TEST_RULES,
                },
            )
            .unwrap()
    );
    assert_eq!(session.remote.unwrap().tip, head.cut_id());
    test.close();
}

#[test]
fn a_conflicting_finalized_head_is_rejected_before_status_changes() {
    let test = fixture("session-conflicting-finalized-head", 1, false);
    let head = test.node.head().unwrap();
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
    let accepted = Hello {
        version: P2P_WIRE_VERSION,
        chain_id: head.chain_id(),
        height: head.height(),
        tip: head.cut_id(),
        history_floor: 0,
        storage: StorageCapability {
            mode: StorageMode::Archive,
            prune_days: None,
            archive_capable: true,
        },
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    };
    session.accept_hello(&test.node, accepted).unwrap();

    let mut conflicting = accepted;
    conflicting.tip = Hash384([0; 48]);
    if conflicting.tip == head.cut_id() {
        conflicting.tip = Hash384([1; 48]);
    }
    assert!(matches!(
        session.accept_hello(&test.node, conflicting),
        Err(SyncFault::FinalizedHeadConflict)
    ));
    assert_eq!(session.remote.unwrap().tip, head.cut_id());
    test.close();
}

#[test]
fn an_authenticated_peer_retries_its_initial_status_until_it_arrives() {
    let test = fixture("session-initial-status", 1, false);
    let mut session = PeerSession::new(test_relay_limits());

    assert!(!session.needs_initial_status());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
    assert!(session.needs_initial_status());

    let head = test.node.head().unwrap();
    session
        .accept_hello(
            &test.node,
            Hello {
                version: P2P_WIRE_VERSION,
                chain_id: test.node.chain_id().unwrap(),
                height: head.height(),
                tip: head.cut_id(),
                history_floor: 0,
                storage: StorageCapability {
                    mode: StorageMode::Archive,
                    prune_days: None,
                    archive_capable: true,
                },
                catching_up: false,
                rules: crate::p2p::wire::TEST_RULES,
            },
        )
        .unwrap();
    assert!(!session.needs_initial_status());
    test.close();
}

#[test]
fn a_status_handshake_reports_when_another_source_is_needed() {
    let test = fixture("session-history-gap-handshake", 1, false);
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();

    let history_gap = session
        .accept_hello(
            &test.node,
            Hello {
                version: P2P_WIRE_VERSION,
                chain_id: test.node.chain_id().unwrap(),
                height: 9,
                tip: Hash384([9; 48]),
                history_floor: 1,
                storage: StorageCapability {
                    mode: StorageMode::Pruned,
                    prune_days: Some(2),
                    archive_capable: false,
                },
                catching_up: false,
                rules: crate::p2p::wire::TEST_RULES,
            },
        )
        .unwrap();
    assert!(history_gap);
    assert!(
        !session.awaiting_cuts(),
        "the central runner selector, not the status handshake, starts ranges"
    );
    test.close();
}

#[test]
fn a_status_with_a_history_anchor_above_its_head_is_rejected() {
    let test = fixture("session-invalid-history-floor", 1, false);
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();

    let error = expected_sync_peer_error(session.accept_hello(
        &test.node,
        Hello {
            version: P2P_WIRE_VERSION,
            chain_id: test.node.chain_id().unwrap(),
            height: 9,
            tip: Hash384([9; 48]),
            history_floor: 10,
            storage: StorageCapability::default(),
            catching_up: false,
            rules: crate::p2p::wire::TEST_RULES,
        },
    ));
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "peer advertised an inconsistent history capability"
    );
    test.close();
}

#[test]
fn an_archive_status_must_cover_history_from_genesis() {
    let test = fixture("session-invalid-archive-history", 1, false);
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();

    let error = expected_sync_peer_error(session.accept_hello(
        &test.node,
        Hello {
            version: P2P_WIRE_VERSION,
            chain_id: test.node.chain_id().unwrap(),
            height: 9,
            tip: Hash384([9; 48]),
            history_floor: 1,
            storage: StorageCapability {
                mode: StorageMode::Archive,
                prune_days: None,
                archive_capable: true,
            },
            catching_up: false,
            rules: crate::p2p::wire::TEST_RULES,
        },
    ));
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "peer advertised an inconsistent history capability"
    );
    test.close();
}

#[test]
fn a_history_gap_becomes_eligible_once_the_local_head_reaches_it() {
    let test = fixture("session-history-gap-bridged", 2, false);
    let mut session = test.session(9);
    session.remote.as_mut().unwrap().history_floor = 2;

    assert!(!session.ready_for_status_refresh_at(test.node.head().unwrap().height()));
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );
    assert!(!session.ready_for_status_refresh_at(test.node.head().unwrap().height()));
    assert_eq!(
        test.node.submit_cut(test.cuts[1].clone()).unwrap(),
        Acceptance::Accepted
    );
    assert!(session.ready_for_status_refresh_at(test.node.head().unwrap().height()));
    test.close();
}

#[test]
fn a_peer_that_is_not_ahead_does_not_enter_history_cooldown() {
    let test = fixture("session-history-level", 2, false);
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );
    assert_eq!(
        test.node.submit_cut(test.cuts[1].clone()).unwrap(),
        Acceptance::Accepted
    );
    let mut session = test.session(2);
    session.remote.as_mut().unwrap().history_floor = 2;

    assert!(session.request_sync(&test.node).unwrap().is_none());
    assert!(session.cut_range_retry_at().is_none());
    assert!(!session.history_gap_at(test.node.head().unwrap().height()));
    test.close();
}

#[test]
fn a_snapshot_anchor_does_not_bootstrap_an_older_head() {
    let test = fixture("session-snapshot-anchor", 1, false);
    let mut session = test.session(1);
    session.remote.as_mut().unwrap().history_floor = 1;

    assert!(session.request_sync(&test.node).unwrap().is_none());
    assert!(session.cut_range_retry_at().is_some());
    test.close();
}

#[test]
fn the_range_request_starts_at_the_local_head() {
    let test = fixture("session-start", 2, false);
    let mut session = test.session(9);
    let Some(PeerMessage::GetCuts {
        from_height,
        from_cut_id,
        maximum,
    }) = session.request_sync(&test.node).unwrap()
    else {
        panic!("a peer ahead of us is asked for cuts");
    };
    let head = test.node.head().unwrap();
    assert_eq!(from_height, head.height() + 1);
    assert_eq!(from_cut_id, head.cut_id());
    assert_eq!(maximum, MAX_CUTS);
    test.close();
}

#[test]
fn a_local_head_fault_is_not_a_peer_fault() {
    let test = fixture("session-local-head-fault", 1, false);
    let mut session = test.session(9);
    poison_engine(&test.node);

    assert!(matches!(
        session.request_sync(&test.node),
        Err(SyncFault::Local(HostError::Poisoned))
    ));
    test.close();
}

#[test]
fn a_local_head_fault_while_accepting_cuts_is_not_a_peer_fault() {
    let test = fixture("session-local-cut-head-fault", 1, false);
    let mut session = test.awaiting(9);
    poison_engine(&test.node);

    assert!(matches!(
        session.accept_cuts(&test.node, Vec::new()),
        Err(SyncFault::Local(HostError::Poisoned))
    ));
    test.close();
}

#[test]
fn an_empty_range_from_an_advertised_ahead_peer_is_cooled_before_retrying() {
    let test = fixture("session-empty-range", 1, false);
    let mut session = test.awaiting(9);

    assert_eq!(
        session.accept_cuts(&test.node, Vec::new()).unwrap(),
        CutRangeAcceptance::EmptyAhead
    );
    assert!(
        session.request_sync(&test.node).unwrap().is_none(),
        "the same peer is not polled again on the next dispatch"
    );

    let retry_at = session
        .cut_range_retry_at()
        .expect("an unavailable range has a retry deadline");
    assert!(matches!(
        session.request_sync_at(&test.node, retry_at).unwrap(),
        Some(PeerMessage::GetCuts { .. })
    ));
    test.close();
}

#[test]
fn an_empty_range_only_cools_its_source() {
    let test = fixture("session-empty-range-failover", 1, false);
    let mut unavailable = test.awaiting(9);
    let mut alternate = test.session(9);

    assert_eq!(
        unavailable.accept_cuts(&test.node, Vec::new()).unwrap(),
        CutRangeAcceptance::EmptyAhead
    );
    assert!(unavailable.request_sync(&test.node).unwrap().is_none());
    assert!(matches!(
        alternate.request_sync(&test.node).unwrap(),
        Some(PeerMessage::GetCuts { .. })
    ));
    test.close();
}

#[test]
fn a_short_range_at_the_remote_tip_stays_available() {
    let test = fixture("session-short-range", 1, false);
    let mut session = test.awaiting(1);

    assert_eq!(
        session
            .accept_cuts(&test.node, vec![test.cuts[0].clone()])
            .unwrap(),
        CutRangeAcceptance::Accepted
    );
    assert!(session.cut_range_retry_at().is_none());
    test.close();
}

#[test]
fn an_empty_response_after_local_catch_up_is_not_cooled() {
    let test = fixture("session-empty-caught-up", 1, false);
    let mut session = test.awaiting(1);
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );

    assert_eq!(
        session.accept_cuts(&test.node, Vec::new()).unwrap(),
        CutRangeAcceptance::Accepted
    );
    assert!(session.cut_range_retry_at().is_none());
    assert!(session.request_sync(&test.node).unwrap().is_none());
    test.close();
}

#[test]
fn an_unsolicited_range_is_rejected() {
    let test = fixture("session-unsolicited", 1, false);
    let mut session = test.session(9);
    let error = expected_sync_peer_error(session.accept_cuts(&test.node, test.cuts.clone()));
    assert_eq!(error.to_string(), "unsolicited cut range");
    test.close();
}

#[test]
fn a_range_that_skips_a_height_is_rejected() {
    let test = fixture("session-gap", 3, false);
    let mut session = test.awaiting(9);
    let skipped = vec![test.cuts[0].clone(), test.cuts[2].clone()];
    let error = expected_sync_peer_error(session.accept_cuts(&test.node, skipped));
    assert_eq!(error.to_string(), "cut range is not contiguous");
    test.close();
}

#[test]
fn a_range_that_does_not_link_to_the_head_is_rejected() {
    let test = fixture("session-link", 2, false);
    let mut session = test.session(9);
    session.cut_request = Some(CutRequest {
        from_height: 1,
        from_cut_id: Hash384([9; 48]),
    });
    let error = expected_sync_peer_error(session.accept_cuts(&test.node, test.cuts.clone()));
    assert_eq!(error.to_string(), "cut range does not form one history");
    test.close();
}

#[test]
fn a_range_longer_than_the_bound_is_rejected() {
    let test = fixture("session-bound", 1, false);
    let mut session = test.awaiting(9);
    let flood = std::iter::repeat_n(test.cuts[0].clone(), usize::from(MAX_CUTS) + 1).collect();
    let error = expected_sync_peer_error(session.accept_cuts(&test.node, flood));
    assert_eq!(error.to_string(), "cut range exceeds the requested bound");
    test.close();
}
