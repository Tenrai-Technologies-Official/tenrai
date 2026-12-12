use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn objectively_invalid_data_is() {
    assert!(is_peer_misconduct(&HostError::MalformedTransaction));
    assert!(is_peer_misconduct(&HostError::Engine(
        CutEngineError::TransactionAdmission(
            crate::chain::transaction_admission::TransactionAdmissionError::Payment(
                tenrai_traidag::PaymentError::Authorization(
                    tenrai_traidag::AuthorizationError::Signature,
                ),
            ),
        ),
    )));
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::TransactionAdmission(
            crate::chain::transaction_admission::TransactionAdmissionError::Payment(
                tenrai_traidag::PaymentError::Authorization(
                    tenrai_traidag::AuthorizationError::ReferencedKeyUnavailable,
                ),
            ),
        ),
    )));
    for follow in [
        FollowError::ChainId,
        FollowError::Predecessor,
        FollowError::Protocol,
        FollowError::Parameters,
        FollowError::RegistrationLimit,
        FollowError::RegistrationResources,
        FollowError::RegistrationArithmetic,
        FollowError::AvailabilityLimit,
        FollowError::AvailabilityResources,
        FollowError::AvailabilityArithmetic,
        FollowError::AnchorRegistrationCapacity,
        FollowError::DuplicateRegistration,
        FollowError::DuplicateAvailability,
        FollowError::AvailabilityOrder,
        FollowError::ZeroWorkId,
        FollowError::AvailabilityReceiptMismatch,
        FollowError::PacingSlot,
    ] {
        assert!(is_peer_misconduct(&HostError::Engine(
            CutEngineError::Follow(follow)
        )));
    }
    assert!(
        !is_peer_misconduct(&HostError::Engine(CutEngineError::Follow(
            FollowError::CommitmentMismatch
        ))),
        "a certified cut that replays differently means this node diverged"
    );
    assert!(is_peer_misconduct(&HostError::Engine(
        CutEngineError::Verify(tenrai_traidag::ConsensusCutVerifierError::ComputeRoot)
    )));
}

#[test]
fn local_certificate_context_is_not_a_peer_accusation() {
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::Verify(tenrai_traidag::ConsensusCutVerifierError::EpochSnapshotUnavailable)
    )));
}

#[test]
fn a_proof_of_work_failure_blames_the_sender_only_where_its_header_decides() {
    use tenrai_traidag::{TenQError, WorkRegistrationError};

    let header: [fn() -> TenQError; 4] = [
        || TenQError::TargetNotMet,
        || TenQError::CacheContextMismatch,
        || TenQError::WorkReferenceMismatch,
        || TenQError::AnchorHeightOutOfRange,
    ];
    let local: [fn() -> TenQError; 7] = [
        || TenQError::UnsupportedProfile,
        || TenQError::InvalidCache,
        || TenQError::EvaluationFailed,
        || TenQError::DatasetMismatch,
        || TenQError::DatasetBuildThreads,
        || TenQError::DatasetAllocation,
        || TenQError::DatasetMissing,
    ];
    for error in header {
        assert!(is_peer_misconduct(&HostError::Work(WorkPoolError::TenQ(
            error()
        ))));
        assert!(is_peer_misconduct(&HostError::Work(
            WorkPoolError::Registration(WorkRegistrationError::TenQ(error()))
        )));
    }
    for error in local {
        assert!(!is_peer_misconduct(&HostError::Work(WorkPoolError::TenQ(
            error()
        ))));
        assert!(!is_peer_misconduct(&HostError::Work(
            WorkPoolError::Registration(WorkRegistrationError::TenQ(error()))
        )));
    }
}

#[test]
fn invalid_work_is_classified_through_the_engine_error() {
    assert!(is_peer_misconduct(&HostError::Engine(
        CutEngineError::Pool(WorkPoolError::Registration(
            tenrai_traidag::WorkRegistrationError::AnchorMismatch,
        )),
    )));
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::Pool(WorkPoolError::Registration(
            tenrai_traidag::WorkRegistrationError::TenQ(tenrai_traidag::TenQError::DatasetMissing,),
        )),
    )));
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::Pool(WorkPoolError::Registration(
            tenrai_traidag::WorkRegistrationError::TransactionNotYetValid {
                transaction_id: Hash384::ZERO,
                valid_from_height: 2,
                registration_height: 1,
            },
        )),
    )));
    assert!(is_peer_misconduct(&HostError::Engine(
        CutEngineError::Pool(WorkPoolError::Availability(
            tenrai_traidag::AvailabilityTransitionError::TransactionValidityAfterWindow,
        )),
    )));
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::Pool(WorkPoolError::Availability(
            tenrai_traidag::AvailabilityTransitionError::NoRemainingRegistrationHeight,
        )),
    )));
}

#[test]
fn a_busy_engine_does_not_block_inventory_lookups() {
    let path = directory("busy-work-inventory");
    let engine = Arc::new(EngineLock::new(engine(&path)));
    let host = NodeHost::new(Arc::clone(&engine));
    let _held = engine.write().unwrap();

    assert!(matches!(
        host.try_has_cuts(&[Hash384::ZERO]),
        Err(HostError::Busy)
    ));
    assert_eq!(
        host.try_has_work(&[Hash384::ZERO]).unwrap(),
        vec![false],
        "held work is read from the served index, not behind the engine"
    );
    assert!(matches!(
        host.try_has_transactions(&[Hash384::ZERO]),
        Err(HostError::Busy)
    ));
    assert!(matches!(host.try_cut_at(1), Err(HostError::Busy)));
    assert!(
        host.try_cuts_from(1, 1).is_ok(),
        "history is read from the store, not behind the engine"
    );
    assert!(
        matches!(host.serve_works(&[Hash384::ZERO]).as_deref(), Ok([None])),
        "work is served from the served index and the store, not behind the engine"
    );

    drop(_held);
    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_busy_retention_boundary_is_retryable() {
    assert!(matches!(
        nonblocking_chain_error(ChainStoreError::Retention(RetentionStoreError::Busy)),
        HostError::Busy
    ));
    assert!(matches!(
        nonblocking_chain_error(ChainStoreError::FinalizedState(
            FinalizedStateStoreError::Busy
        )),
        HostError::Busy
    ));
}

#[test]
fn a_busy_local_host_error_is_retryable() {
    assert_eq!(
        host_error(HostError::Busy).kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        host_error(HostError::MissingWork).kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn retained_work_is_served_from_the_chain_snapshot() {
    let path = directory("host-retained-work");
    let mut source = engine(&path);
    let mut block_id = None;
    for height in 0..4 {
        if height == 1 {
            block_id = Some(mine_to(&mut source, 2, [7; 40], 0));
        }
        source.advance().unwrap();
    }
    let block_id = block_id.expect("the fixture mines one work block");
    drop(source);

    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let work = host
        .work(block_id)
        .unwrap()
        .expect("retained work remains servable after restart");
    assert_eq!(work.header.block_id(), block_id);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn mined_work_the_node_already_holds_is_known() {
    let path = directory("mined-work-known");
    let mut source = engine(&path);
    source.advance().unwrap();
    let block_id = mine_to(&mut source, 2, [7; 40], 0);
    let host = NodeHost::new(Arc::new(EngineLock::new(source)));
    let work = host
        .work(block_id)
        .unwrap()
        .expect("the pool holds the block");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

    assert_eq!(
        host.submit_mined_work(work.header, work.body, deadline)
            .unwrap(),
        Acceptance::Known,
        "a repeated block is not invalid"
    );

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn mining_releases_the_engine_while_the_store_is_busy() {
    use crate::p2p::{compact_work::LiveWork, host::LiveWorkAdmission};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let path = directory("mined-work-retention-busy");
    let mut source = engine(&path);
    source.advance().unwrap();
    let block_id = mine_to(&mut source, 2, [7; 40], 0);
    let work = source.pool().get(block_id).unwrap();
    let (header, body) = (work.header.clone(), work.body.clone());
    source.pool_mut().release([block_id]);
    let engine = Arc::new(EngineLock::new(source));
    let host = NodeHost::new(Arc::clone(&engine));
    let store = host.chain_store().unwrap().store().clone();
    let contender = host.clone();
    let (done, completion) = mpsc::channel();

    let worker = store.with_install_lock_for_test(|| {
        let header = header.clone();
        let body = body.clone();
        let worker = std::thread::spawn(move || {
            let result = contender.submit_mined_work(
                header.clone(),
                body.clone(),
                Instant::now() + Duration::from_millis(100),
            );
            let relay = contender.try_submit_live_raw(RawWorkPayload { header, body });
            done.send((result, relay)).unwrap();
        });
        let early = completion.recv_timeout(Duration::from_secs(2));
        let engine_available = engine.try_write().is_ok();
        (worker, early, engine_available)
    });
    let (worker, early, engine_available) = worker;
    worker.join().unwrap();

    assert!(matches!(
        early,
        Ok((Err(HostError::Busy), LiveWorkAdmission::Busy(LiveWork::Full(retry))))
            if retry.header.block_id() == block_id
    ));
    assert!(engine_available);
    assert_eq!(
        host.submit_mined_work(header, body, Instant::now() + Duration::from_secs(5))
            .unwrap(),
        Acceptance::Accepted,
    );

    drop(host);
    drop(engine);
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn mining_preparation_yields_the_writer_when_an_install_holds_storage() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let path = directory("mined-work-prepare-busy");
    let mut source = engine(&path);
    source.advance().unwrap();
    let block_id = mine_to(&mut source, 2, [7; 40], 0);
    let work = source.pool().get(block_id).unwrap();
    let (header, body) = (work.header.clone(), work.body.clone());
    source.pool_mut().release([block_id]);
    let engine = Arc::new(EngineLock::new(source));
    let host = NodeHost::new(Arc::clone(&engine));
    let store = host.chain_store().unwrap().store().clone();
    let contender = host.clone();
    let (done, completion) = mpsc::channel();

    let (worker, early, engine_available) = store.with_install_lock_for_test(|| {
        let header = header.clone();
        let body = body.clone();
        let worker = std::thread::spawn(move || {
            let result = contender.prepare_live_work_by(
                &header,
                &body,
                Instant::now() + Duration::from_millis(100),
            );
            done.send(matches!(result, Err(HostError::Busy))).unwrap();
        });
        let early = completion.recv_timeout(Duration::from_secs(2));
        let engine_available = engine.try_write().is_ok();
        (worker, early, engine_available)
    });
    worker.join().unwrap();

    assert!(matches!(early, Ok(true)));
    assert!(engine_available);
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        host.submit_mined_work(header.clone(), body.clone(), deadline)
            .unwrap(),
        Acceptance::Accepted,
    );
    assert_eq!(
        host.submit_mined_work(header, body, deadline).unwrap(),
        Acceptance::Known,
    );

    drop(host);
    drop(engine);
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn mined_work_leaves_half_of_the_pool_to_other_nodes() {
    let path = directory("mined-work-half-pool");
    let mut source = engine(&path);
    source.advance().unwrap();
    let held = mine_to(&mut source, 2, [7; 40], 0);
    let refused = mine_to(&mut source, 2, [8; 40], 0);
    let (header, body) = {
        let work = source.pool().get(refused).unwrap();
        (work.header.clone(), work.body.clone())
    };
    source.pool_mut().release([refused]);
    source.pool_mut().hold_at_most_for_test(2);
    let host = NodeHost::new(Arc::new(EngineLock::new(source)));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

    assert!(matches!(
        host.submit_mined_work(header.clone(), body.clone(), deadline),
        Err(HostError::Work(
            crate::chain::work_pool::WorkPoolError::Full
        ))
    ));
    let work = host.work(held).unwrap().expect("the pool holds the block");
    assert_eq!(
        host.submit_mined_work(work.header, work.body, deadline)
            .unwrap(),
        Acceptance::Known,
        "a block it holds is still known"
    );
    assert_eq!(
        host.submit_live_work(header, body).unwrap(),
        Acceptance::Accepted,
        "the same block from a peer finds room"
    );

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn blocks_read_together_answer_as_each_alone() {
    let path = directory("host-works-together");
    let mut source = engine(&path);
    let mut retained = None;
    for height in 0..4 {
        if height == 1 {
            retained = Some(mine_to(&mut source, 2, [7; 40], 0));
        }
        source.advance().unwrap();
    }
    let retained = retained.expect("the fixture mines one work block");
    let pooled = mine_to(&mut source, 5, [8; 40], 0);
    let host = NodeHost::new(Arc::new(EngineLock::new(source)));
    let content = |works: Vec<Option<RawWorkPayload>>| {
        works
            .into_iter()
            .map(|work| work.map(|work| (work.header.block_id(), work.body)))
            .collect::<Vec<_>>()
    };
    let ids = [pooled, retained, Hash384::ZERO, pooled];
    let alone = content(ids.iter().map(|id| host.work(*id).unwrap()).collect());

    assert_eq!(alone[0].as_ref().map(|work| work.0), Some(pooled));
    assert_eq!(alone[1].as_ref().map(|work| work.0), Some(retained));
    assert_eq!(alone[2], None);
    assert_eq!(content(host.works(&ids).unwrap()), alone);
    assert_eq!(content(host.serve_works(&ids).unwrap()), alone);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn transactions_read_together_answer_as_each_alone() {
    let (host, spends, _, path) = competing_spends("host-transactions-together", 2);
    let candidate = host
        .decode_transaction_candidate(&spends[0].canonical_bytes())
        .unwrap();
    host.submit_transaction_candidates(vec![candidate]).unwrap()[0]
        .as_ref()
        .unwrap();
    let ids = [
        spends[0].transaction_id(),
        spends[1].transaction_id(),
        Hash384::ZERO,
        spends[0].transaction_id(),
    ];
    let alone = ids
        .iter()
        .map(|id| host.transaction_bytes(*id).unwrap())
        .collect::<Vec<_>>();

    assert_eq!(alone[0], Some(spends[0].canonical_bytes()));
    assert_eq!(alone[1], None, "the competing spend was never pooled");
    assert_eq!(host.transactions_bytes(&ids).unwrap(), alone);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_installed_historical_cut_is_known() {
    let path = directory("historical-cut-known");
    let mut engine = engine(&path);
    let announcement = engine.advance_detailed().unwrap().payload.announcement();
    let expected = engine.chain().finalized_head().unwrap();
    let host = NodeHost::new(Arc::new(EngineLock::new(engine)));

    assert_eq!(host.submit_cut(announcement).unwrap(), Acceptance::Known);
    assert_eq!(host.head().unwrap(), expected);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_historical_owned_sync_replay_releases_its_stage() {
    let source_path = directory("owned-sync-historical-source");
    let follower_path = directory("owned-sync-historical-follower");
    let mut source = engine(&source_path);
    let announced = source.advance_detailed().unwrap().payload.announcement();
    drop(source);

    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&follower_path))));
    assert!(matches!(
        host.plan_sync_cut(&announced, &[], 71).unwrap(),
        SyncCutPlan::Missing(ref missing) if missing.is_empty()
    ));

    let local = host
        .write(|engine| engine.advance_detailed())
        .unwrap()
        .unwrap();
    let replay = host.submit_owned_sync_cut(announced.clone(), 71);
    if local.payload.announcement().candidate.id() == announced.candidate.id() {
        assert_eq!(replay.unwrap(), Acceptance::Known);
    } else {
        assert!(replay.is_err());
    }
    let height = announced.candidate.commitment().height();
    assert!(
        host.read(|engine| !engine.owns_staged_sync_cut(announced.candidate.id(), height, 71))
            .unwrap()
    );

    drop(host);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn storage_pressure_keeps_an_owned_sync_stage_for_retry() {
    let source_path = directory("owned-sync-pressure-source");
    let follower_path = directory("owned-sync-pressure-follower");
    let mut source = engine(&source_path);
    let announced = source.advance_detailed().unwrap().payload.announcement();
    drop(source);

    let monitor = DiskPressureMonitor::new(
        &follower_path,
        crate::DiskPressureConfig::new(
            crate::DiskPressureMode::Enforce,
            100,
            200,
            300,
            std::time::Duration::from_secs(1),
        )
        .unwrap(),
    );
    monitor.observe_probe_result(Ok(301));
    let host = NodeHost::with_disk_pressure(
        Arc::new(EngineLock::new(engine(&follower_path))),
        monitor.clone(),
    );
    let height = announced.candidate.commitment().height();
    assert!(matches!(
        host.plan_sync_cut(&announced, &[], 81).unwrap(),
        SyncCutPlan::Missing(ref missing) if missing.is_empty()
    ));

    monitor.observe_probe_result(Ok(100));
    assert!(matches!(
        host.submit_owned_sync_cut(announced.clone(), 81),
        Err(HostError::StoragePressure)
    ));
    assert!(
        host.read(|engine| engine.owns_staged_sync_cut(announced.candidate.id(), height, 81))
            .unwrap()
    );

    monitor.observe_probe_result(Ok(301));
    assert_eq!(
        host.submit_owned_sync_cut(announced, 81).unwrap(),
        Acceptance::Accepted
    );

    drop(host);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn relayed_cut_retires_voted_work_without_the_engine_lock() {
    check_received_cut_voted_work_retirement(None);
}

#[test]
fn owned_sync_cut_retires_voted_work_without_the_engine_lock() {
    check_received_cut_voted_work_retirement(Some(81));
}

fn check_received_cut_voted_work_retirement(sync_owner: Option<u64>) {
    use std::{cell::Cell, rc::Rc};
    use tenrai_traidag_storage::{StoreError, TraiDagStore, VotedWorkError};

    let source_path = directory("receive-voted-work-source");
    let follower_path = directory("receive-voted-work-follower");
    let mut source = engine(&source_path);
    let first = source.advance_detailed().unwrap().payload;
    let announced = source.advance_detailed().unwrap().payload.announcement();
    drop(source);
    let desired = FinalizedHead::from_candidate(announced.candidate);
    let height = desired.height();
    let mut follower = engine(&follower_path);
    follower.apply_certified_cut(first).unwrap();
    let id = mine_to(&mut follower, height, [7; 40], 0);
    let RawWorkPayload { header, body } = follower.raw_work_for(Hash384::ZERO, id).unwrap();
    let host = NodeHost::new(Arc::new(EngineLock::new(follower)));
    let mut cuts = host.subscribe_cuts();
    if let Some(owner) = sync_owner {
        assert!(matches!(
            host.plan_sync_cut(&announced, &[], owner).unwrap(),
            SyncCutPlan::Missing(ref missing) if missing.is_empty()
        ));
    }
    let chain = host.chain_store().unwrap();
    let store = chain.store().clone();
    let limits = chain.rules().at(height).execution_rules().work_body();
    store.record_voted_work(height, [(&header, &body)]).unwrap();
    store
        .record_voted_work(height + 1, [(&header, &body)])
        .unwrap();
    let shared = host.shared_engine();
    let reached_retirement = Rc::new(Cell::new(false));
    let reached = Rc::clone(&reached_retirement);
    TraiDagStore::before_voted_work_retirement_for_test(move || {
        reached.set(true);
        assert!(shared.try_write().is_ok());
        // Another worker may hold the install lock for a moment; retirement itself must not.
        let head = (0..200)
            .find_map(|_| match chain.try_finalized_head() {
                Err(crate::chain::bootstrap::ChainStoreError::FinalizedState(
                    tenrai_traidag_storage::FinalizedStateStoreError::Busy,
                )) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    None
                }
                other => Some(other),
            })
            .expect("the install lock is free while voted work is retired");
        assert_eq!(head.unwrap(), desired);
        assert!(
            chain
                .store()
                .voted_work_at(height, id, limits)
                .unwrap()
                .is_some()
        );
        Err(StoreError::Io(std::io::Error::other(
            "voted work retirement failed",
        )))
    });
    let accept = match sync_owner {
        Some(owner) => host.submit_owned_sync_cut(announced, owner),
        None => host.submit_cut(announced),
    };
    assert_eq!(accept.unwrap(), Acceptance::Accepted);
    assert!(reached_retirement.get());
    assert_eq!(
        FinalizedHead::from_candidate(cuts.try_recv().unwrap().candidate),
        desired
    );
    assert!(cuts.try_recv().is_err());
    assert!(store.voted_work_at(height, id, limits).unwrap().is_some());
    drop((store, host));

    let reopened = engine(&follower_path);
    assert_eq!(reopened.chain().finalized_head().unwrap(), desired);
    let store = reopened.chain().store();
    assert!(store.voted_work_at(height, id, limits).unwrap().is_none());
    assert!(
        store
            .voted_work_at(height + 1, id, limits)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        store.record_voted_work(height, [(&header, &body)]),
        Err(VotedWorkError::ClosedHeight)
    ));
    drop(reopened);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn only_a_verified_uninstalled_successor_can_keep_finality_following() {
    let source_path = directory("verified-successor-source");
    let follower_path = directory("verified-successor-follower");
    let mut source = engine(&source_path);
    let first = source.advance_detailed().unwrap().payload.announcement();
    let second = source.advance_detailed().unwrap().payload.announcement();
    drop(source);
    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&follower_path))));
    let initial = host.head().unwrap().height();
    assert!(!host.sync_continues_after(initial));
    host.plan_sync_cut(&first, &[], 81).unwrap();
    assert!(host.sync_continues_after(initial));
    let height = first.candidate.commitment().height();
    assert!(!host.sync_continues_after(height));
    host.submit_owned_sync_cut(first, 81).unwrap();
    assert!(
        !host.sync_continues_after(height),
        "an unverified queued next cut has no authority"
    );
    host.plan_sync_cut(&second, &[], 82).unwrap();
    assert!(host.sync_continues_after(height));
    host.submit_owned_sync_cut(second, 82).unwrap();
    assert!(!host.sync_continues_after(height + 1));
    drop(host);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn a_local_finality_commit_publishes_its_durable_cut() {
    let path = directory("local-finality-cut-feed");
    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let mut cuts = host.subscribe_cuts();

    let head = host.produce().unwrap();
    let announced = cuts.try_recv().unwrap();
    assert_eq!(FinalizedHead::from_candidate(announced.candidate), head);
    assert_eq!(
        announced.candidate.commitment().availability_outcome_id(),
        announced.availability_receipt.outcome().id()
    );

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn history_recovery_notices_are_rate_limited_per_head() {
    let path = directory("history-recovery-notices");
    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let mut notices = host.subscribe_history_recovery();
    let head = host.head().unwrap();
    let notice = HistoryRecoveryNotice {
        local_head: head,
        local_history_floor: 20,
        first_unserved_height: head.height() + 1,
    };
    let now = std::time::Instant::now();

    assert!(host.notify_history_recovery_at(notice, now));
    assert_eq!(notices.try_recv().unwrap(), notice);
    assert!(!host.notify_history_recovery_at(
        notice,
        now + HISTORY_RECOVERY_MIN_INTERVAL - std::time::Duration::from_millis(1),
    ));
    assert!(matches!(
        notices.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(host.notify_history_recovery_at(notice, now + HISTORY_RECOVERY_MIN_INTERVAL,));
    assert_eq!(notices.try_recv().unwrap(), notice);

    let full_notice = HistoryRecoveryNotice {
        local_head: head,
        local_history_floor: 0,
        first_unserved_height: head.height() + 1,
    };
    assert!(host.notify_history_recovery_at(full_notice, now + HISTORY_RECOVERY_MIN_INTERVAL * 2,));

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_verified_historical_conflict_halts_finality() {
    let local_path = directory("historical-finality-local");
    let rival_path = directory("historical-finality-rival");
    let mut local = engine(&local_path);
    let mut rival = engine(&rival_path);

    let local_first = local.advance_detailed().unwrap();
    let rival_first = rival
        .apply_certified_cut(local_first.payload.clone())
        .unwrap();
    assert_eq!(local_first.head, rival_first.head);

    mine_to(&mut rival, 2, [9; 40], 0);
    let rival_cut = rival.advance_detailed().unwrap().payload.announcement();
    local.advance_detailed().unwrap();
    let local_third = local.advance_detailed().unwrap();

    let host = NodeHost::new(Arc::new(EngineLock::new(local)));
    let mut invalid = rival_cut.clone();
    invalid.certificate = local_third.payload.certificate.clone();
    assert!(matches!(
        host.submit_cut(invalid),
        Err(HostError::Engine(CutEngineError::Verify(_)))
    ));
    assert_eq!(host.head().unwrap(), local_third.head);
    assert!(matches!(
        host.submit_cut(rival_cut),
        Err(HostError::Engine(CutEngineError::FinalityConflict {
            height: 2
        }))
    ));
    assert!(matches!(
        host.head(),
        Err(HostError::Chain(ChainStoreError::FinalizedState(
            FinalizedStateStoreError::FinalityHalted
        )))
    ));
    assert!(matches!(
        host.cuts_from(1, 1),
        Err(HostError::Chain(ChainStoreError::FinalizedState(
            FinalizedStateStoreError::FinalityHalted
        )))
    ));

    drop(host);
    drop(rival);
    let reopened = ChainStore::open(&local_path, &manifest()).unwrap();
    assert!(matches!(
        reopened.finalized_head(),
        Err(ChainStoreError::FinalizedState(
            FinalizedStateStoreError::FinalityHalted
        ))
    ));
    drop(reopened);
    let _ = std::fs::remove_dir_all(local_path);
    let _ = std::fs::remove_dir_all(rival_path);
}
