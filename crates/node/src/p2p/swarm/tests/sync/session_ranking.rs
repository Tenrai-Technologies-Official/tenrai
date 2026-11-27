use super::*;

#[test]
fn a_control_flood_is_refused_but_recovers() {
    let limit = test_relay_limits().inbound_control();
    let mut session = PeerSession::new(test_relay_limits());
    for _ in 0..limit {
        session
            .take_inbound_request()
            .expect("within the allowance");
    }
    assert_eq!(
        session.take_inbound_request().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_peer_gets_one_live_transaction_admission_at_a_time() {
    let mut session = PeerSession::new(test_relay_limits());
    assert!(session.start_transaction_admission());
    assert!(!session.start_transaction_admission());
    assert!(session.finish_transaction_admission(session.generation()));
    assert!(session.start_transaction_admission());
}

#[test]
fn stale_completions_do_not_mutate_a_replacement_session() {
    let now = Instant::now();
    let mut session = PeerSession::new(test_relay_limits()).with_generation(2);

    assert!(session.reserve_response_at(now, 1, ResponseClass::Relay));
    assert_eq!(
        session.release_response_at(1, now, 1, ResponseClass::Relay),
        None
    );
    assert_eq!(
        session.release_response_at(2, now, 1, ResponseClass::Relay),
        Some(true)
    );

    assert!(session.start_serving_body());
    assert!(!session.finish_serving_body(1));
    assert!(session.finish_serving_body(2));

    assert!(session.start_serving_range());
    assert!(!session.finish_serving_range(1));
    assert!(session.finish_serving_range(2));

    assert!(session.start_transaction_admission());
    assert!(!session.finish_transaction_admission(1));
    assert!(session.finish_transaction_admission(2));
}

#[test]
fn historical_serving_cannot_spend_a_peer_relay_budget() {
    let limits = test_relay_limits();
    let bytes = limits.response_bytes();
    let now = Instant::now();
    let mut session = PeerSession::new(limits);

    assert!(session.reserve_response_at(now, bytes, ResponseClass::HistoricalSync));
    assert!(session.reserve_response_at(now, bytes, ResponseClass::Relay));
    assert!(
        !session.reserve_response_at(now, 1, ResponseClass::HistoricalSync),
        "the historical budget is independently exhausted"
    );
    assert!(
        !session.reserve_response_at(now, 1, ResponseClass::Relay),
        "the relay budget is independently exhausted"
    );
}

#[test]
fn a_peer_leaves_a_range_and_history_slot_for_others() {
    let mut session = PeerSession::new(test_relay_limits());

    for _ in 0..MAX_RANGE_SERVE_PER_PEER {
        assert!(session.start_serving_range());
    }
    assert!(!session.start_serving_range());

    for _ in 0..MAX_HISTORY_BODY_SERVE_PER_PEER {
        assert!(session.start_serving_historical_body());
    }
    assert!(!session.start_serving_historical_body());
}

#[test]
fn a_reconnected_session_rejects_the_prior_sync_generation() {
    let prior = PeerSession::new(test_relay_limits()).with_generation(41);
    let replacement = PeerSession::new(test_relay_limits()).with_generation(42);

    assert!(prior.matches_generation(41));
    assert!(!replacement.matches_generation(41));
}

#[test]
fn catch_up_serving_outpaces_live_production() {
    let limits = test_relay_limits();
    let manifest = crate::genesis::manifest::GenesisManifest::from_json(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .expect("the manifest parses");
    let profile = manifest.build().expect("it builds").0.genesis();
    let live = usize::try_from(
        profile
            .operating_work()
            .rate()
            .work_blocks_per_second()
            .saturating_mul(60),
    )
    .unwrap()
        * profile.execution_rules().work_body().max_body_bytes;
    assert!(
        limits.response_bytes() > live,
        "a follower that can only match live production never catches up"
    );
}

#[test]
fn catch_up_requests_fit_the_serve_budget() {
    let manifest = crate::genesis::manifest::GenesisManifest::from_json(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .expect("the manifest parses");
    let profile = manifest.build().expect("it builds").0.genesis();
    let rate = profile.operating_work().rate();
    let blocks = rate.work_blocks_per_second() * 60;
    let cuts = 60_000 / rate.target_cut_interval_millis();
    let multiple = CATCH_UP_MULTIPLE as u32;
    let bodies = cuts * multiple * blocks.div_ceil(cuts).div_ceil(MAX_WORK_IDS as u32);
    let ranges = (cuts * multiple).div_ceil(u32::from(MAX_CUTS));

    assert!(
        test_relay_limits().sync_serve_requests() >= bodies + ranges,
        "a follower pulling four times the live rate stays inside its request budget"
    );
}

#[test]
fn certified_cut_limit_covers_registration_and_availability() {
    let manifest = crate::genesis::manifest::GenesisManifest::from_json(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .expect("the manifest parses");
    let profile = manifest.build().expect("it builds").0.genesis();
    let registrations = usize::try_from(profile.admission().registration_limits().blocks).unwrap();
    let availability = usize::try_from(profile.availability_batch_limits().max_entries).unwrap();
    let total = certified_cut_work_limit(profile).expect("the profile bound fits usize");
    let execution = usize::try_from(profile.execution_limits().max_blocks).unwrap();

    assert_eq!(total, registrations + availability);
    assert!(
        total > execution,
        "availability admissions are independent of the execution prefix"
    );
    let full_cut_bytes = total
        .checked_mul(profile.execution_rules().work_body().max_body_bytes)
        .unwrap();
    assert!(
        test_relay_limits().response_bytes() >= full_cut_bytes.saturating_mul(RESPONSE_HEADROOM),
        "a full certified cut remains within the response budget"
    );
}

#[test]
fn peer_exchange_is_limited_per_connection() {
    let mut session = PeerSession::new(test_relay_limits());
    assert!(session.take_peer_exchange_request().is_ok());
    assert_eq!(
        session.take_peer_exchange_request().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn peer_exchange_is_rate_limited_in_each_direction() {
    let test = fixture("session-exchange", 1, false);
    let mut session = test.session(1);
    assert!(session.request_peer_exchange());
    assert!(!session.request_peer_exchange());
    assert!(session.take_peer_exchange_request().is_ok());
    test.close();
}

#[test]
fn status_refresh_waits_for_active_sync_work() {
    let test = fixture("session-refresh", 1, false);
    let mut session = test.session(1);
    assert!(session.ready_for_status_refresh());
    session.cut_request = Some(CutRequest {
        from_height: 1,
        from_cut_id: Hash384([1; 48]),
    });
    assert!(!session.ready_for_status_refresh());
    test.close();
}

#[test]
fn a_status_refresh_put_off_while_busy_goes_out_once_idle() {
    let test = fixture("session-refresh-due", 1, false);
    let mut session = test.awaiting(1);
    let now = Instant::now();
    session.defer_status_refresh();
    assert!(
        !session.take_due_status_refresh_at(now),
        "the range in flight comes first"
    );

    session.cut_request = None;
    assert!(session.take_due_status_refresh_at(now));
    assert!(!session.take_due_status_refresh_at(now), "it goes out once");
    test.close();
}

#[test]
fn a_busy_peer_is_asked_for_its_status_again_after_a_growing_wait() {
    let test = fixture("session-refresh-busy", 1, false);
    let mut session = test.session(1);
    let now = Instant::now();
    session.back_off_status_refresh_at(now);
    assert!(!session.take_due_status_refresh_at(now));
    assert!(session.take_due_status_refresh_at(now + Duration::from_millis(100)));

    session.back_off_status_refresh_at(now);
    assert!(
        !session.take_due_status_refresh_at(now + Duration::from_millis(100)),
        "a second refusal doubles the wait"
    );
    assert!(session.take_due_status_refresh_at(now + Duration::from_millis(200)));

    let remote = session.remote.unwrap();
    session.accept_hello(&test.node, remote).unwrap();
    session.back_off_status_refresh_at(now);
    assert!(
        session.take_due_status_refresh_at(now + Duration::from_millis(100)),
        "an answer resets the wait"
    );
    test.close();
}

#[test]
fn historical_serving_yields_when_local_catch_up_starts() {
    let test = fixture("session-serving-backpressure", 1, false);
    let mut session = test.session(1);
    let head = test.node.head().unwrap();

    assert!(!session.sync_active());
    session.cut_request = Some(CutRequest {
        from_height: head.height() + 1,
        from_cut_id: head.cut_id(),
    });
    assert!(
        session.sync_active(),
        "a local range has priority over serving history"
    );
    session.pending.push_back(test.cuts[0].clone());
    assert!(session.sync_active());
    test.close();
}

#[test]
fn a_busy_range_waits_before_retrying_the_same_source() {
    let test = fixture("session-range-backoff", 1, false);
    let mut session = test.session(1);
    let now = Instant::now();

    assert!(session.request_sync_at(&test.node, now).unwrap().is_some());
    session.release_cut_request();
    session.back_off_range_retry_at(now);
    assert!(
        session
            .request_sync_at(
                &test.node,
                now + RANGE_RETRY_INITIAL - Duration::from_millis(1)
            )
            .unwrap()
            .is_none()
    );
    assert!(
        session
            .request_sync_at(&test.node, now + RANGE_RETRY_INITIAL)
            .unwrap()
            .is_some()
    );
    test.close();
}

#[test]
fn a_source_that_stays_busy_is_asked_less_and_less_often() {
    let test = fixture("session-range-growing-backoff", 1, false);
    let mut session = test.session(1);
    let mut now = Instant::now();
    let mut waits = Vec::new();

    for _ in 0..5 {
        assert!(session.request_sync_at(&test.node, now).unwrap().is_some());
        session.release_cut_request();
        session.back_off_range_retry_at(now);
        let mut wait = Duration::ZERO;
        while session
            .request_sync_at(&test.node, now + wait)
            .unwrap()
            .is_none()
        {
            wait += Duration::from_millis(50);
        }
        session.release_cut_request();
        waits.push(wait);
        now += wait;
    }

    assert_eq!(waits[0], RANGE_RETRY_INITIAL);
    assert!(waits.windows(2).all(|pair| pair[1] >= pair[0]));
    assert_eq!(*waits.last().unwrap(), RANGE_RETRY_MAX);

    session.mark_synced(0);
    session.back_off_range_retry_at(now);
    assert!(
        session
            .request_sync_at(&test.node, now + RANGE_RETRY_INITIAL)
            .unwrap()
            .is_some(),
        "an applied range starts the backoff over"
    );
    test.close();
}

#[test]
fn a_busy_or_unavailable_range_leaves_an_alternate_source_eligible() {
    let test = fixture("session-range-fallback", 1, false);
    let now = Instant::now();
    let mut refused = test.session(9);
    let mut alternate = test.session(9);

    assert!(refused.request_sync_at(&test.node, now).unwrap().is_some());
    refused.release_cut_request();
    refused.back_off_range_retry_at(now);
    assert!(refused.request_sync_at(&test.node, now).unwrap().is_none());
    assert!(matches!(
        alternate.request_sync_at(&test.node, now).unwrap(),
        Some(PeerMessage::GetCuts { .. })
    ));
    test.close();
}

#[test]
fn sync_cannot_start_before_the_status_handshake() {
    let test = fixture("session-handshake", 1, false);
    let error =
        expected_sync_peer_error(PeerSession::new(test_relay_limits()).request_sync(&test.node));
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "peer has not completed the status handshake"
    );
    test.close();
}

#[test]
fn a_peer_at_or_below_the_local_head_is_not_asked_for_cuts() {
    let test = fixture("session-level", 1, false);
    let mut session = test.session(0);
    assert!(session.request_sync(&test.node).unwrap().is_none());
    test.close();
}

#[test]
fn a_peer_is_used_when_its_history_anchor_matches_the_local_head() {
    let test = fixture("session-history-floor", 2, false);
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );
    let mut session = test.session(9);
    session.remote.as_mut().unwrap().history_floor = 1;

    assert!(matches!(
        session.request_sync(&test.node).unwrap(),
        Some(PeerMessage::GetCuts { from_height: 2, .. })
    ));
    assert!(session.cut_range_retry_at().is_none());
    test.close();
}

#[test]
fn a_peer_with_a_newer_history_anchor_is_not_used_for_direct_sync() {
    let test = fixture("session-history-gap", 2, false);
    assert_eq!(
        test.node.submit_cut(test.cuts[0].clone()).unwrap(),
        Acceptance::Accepted
    );
    let mut session = test.session(9);
    session.remote.as_mut().unwrap().history_floor = 2;

    assert!(session.request_sync(&test.node).unwrap().is_none());
    assert!(session.cut_range_retry_at().is_some());
    assert!(session.history_gap_at(test.node.head().unwrap().height()));
    assert!(
        !session.ready_for_status_refresh_at(test.node.head().unwrap().height()),
        "a known history gap is not polled again before another source advances the head"
    );
    test.close();
}

#[test]
fn an_empty_advertised_range_is_not_a_current_history_bridge() {
    let test = fixture("session-empty-bridge", 1, false);
    let local_height = test.node.head().unwrap().height();
    let mut session = test.session(9);

    assert!(session.can_bridge_local_head_at(local_height, Instant::now()));
    assert!(session.request_sync(&test.node).unwrap().is_some());
    assert_eq!(
        session.accept_cuts(&test.node, Vec::new()).unwrap(),
        CutRangeAcceptance::EmptyAhead
    );

    let unavailable_until = session.cut_range_retry_at().unwrap();
    assert!(!session.can_bridge_local_head_at(local_height, Instant::now()));
    assert!(session.can_bridge_local_head_at(local_height, unavailable_until));
    test.close();
}

#[test]
fn an_archive_source_ranks_ahead_of_a_pruned_source() {
    let test = fixture("session-source-preference", 1, false);
    let local_height = test.node.head().unwrap().height();
    let mut archive = test.session(100);
    let mut pruned = test.session(100);
    archive.remote.as_mut().unwrap().storage = StorageCapability {
        mode: StorageMode::Archive,
        prune_days: None,
        archive_capable: true,
    };
    pruned.remote.as_mut().unwrap().storage = StorageCapability {
        mode: StorageMode::Pruned,
        prune_days: Some(2),
        archive_capable: false,
    };
    pruned.remote.as_mut().unwrap().history_floor = 20;

    assert!(
        archive.source_preference_at(local_height, StorageMode::Pruned)
            < pruned.source_preference_at(local_height, StorageMode::Pruned)
    );
    test.close();
}

#[test]
fn a_source_that_bridges_the_local_head_ranks_ahead_of_one_that_cannot() {
    let test = fixture("session-bridge-preference", 1, false);
    let local_height = test.node.head().unwrap().height();
    let mut retained_archive = test.session(100);
    let mut bridge = test.session(100);
    retained_archive.remote.as_mut().unwrap().storage = StorageCapability {
        mode: StorageMode::Archive,
        prune_days: None,
        archive_capable: false,
    };
    retained_archive.remote.as_mut().unwrap().history_floor = local_height.saturating_add(1);
    bridge.remote.as_mut().unwrap().storage = StorageCapability {
        mode: StorageMode::Pruned,
        prune_days: Some(2),
        archive_capable: false,
    };
    bridge.remote.as_mut().unwrap().history_floor = 0;

    assert!(
        bridge.source_preference_at(local_height, StorageMode::Pruned)
            < retained_archive.source_preference_at(local_height, StorageMode::Pruned)
    );
    test.close();
}

#[test]
fn a_current_source_ranks_ahead_of_a_catching_up_source() {
    let test = fixture("session-catch-up-source-preference", 1, false);
    let local_height = test.node.head().unwrap().height();
    let current = test.session(100);
    let mut catching_up = test.session(100);
    catching_up.remote.as_mut().unwrap().catching_up = true;

    assert!(
        catching_up
            .source_preference_at(local_height, StorageMode::Pruned)
            .is_some()
    );
    assert!(
        current.source_preference_at(local_height, StorageMode::Pruned)
            < catching_up.source_preference_at(local_height, StorageMode::Pruned)
    );
    test.close();
}
