use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn work_from_a_full_or_closed_anchor_is_not_fetched_again() {
    use tenrai_traidag::AvailabilityTransitionError;
    assert!(is_final_work_rejection(&HostError::Work(
        WorkPoolError::Availability(AvailabilityTransitionError::AnchorSaturated)
    )));
    assert!(
        !is_final_work_rejection(&HostError::Work(WorkPoolError::AlreadyRejected)),
        "a cached rejection is scoped to one height"
    );
    assert!(
        !is_final_work_rejection(&HostError::Work(WorkPoolError::Full)),
        "a full pool makes room again"
    );
    assert!(!is_final_work_rejection(&HostError::Busy));
}

#[test]
fn a_height_dependent_work_refusal_does_not_penalize_its_peer() {
    use crate::chain::engine::RawWorkAuthorizationError;
    use tenrai_traidag::{
        AnchoredWorkAuthorizationError, EvidenceVerificationError, PaymentError,
        StakeAdmissionError,
    };

    let rejection = |source: AnchoredWorkAuthorizationError| {
        HostError::Engine(CutEngineError::RawWorkAuthorization(
            RawWorkAuthorizationError::Invalid {
                block_id: Hash384([1; 48]),
                transaction_id: Hash384([2; 48]),
                source: Box::new(source),
            },
        ))
    };
    for source in [
        StakeAdmissionError::HeartbeatNotAdvanceable,
        StakeAdmissionError::Evidence(EvidenceVerificationError::OutsideWindow),
    ] {
        assert!(!is_peer_misconduct(&rejection(source.into())));
    }
    assert!(is_peer_misconduct(&rejection(
        PaymentError::MissingAnchorInput.into()
    )));
}

#[test]
fn voted_available_work_is_servable_after_pool_eviction_and_restart() {
    fn evict_from_live_pool(
        engine: &mut crate::chain::engine::CutEngine,
        id: Hash384,
        phase: &str,
    ) {
        let work = engine.pool().get(id).unwrap();
        assert!(work.body.transactions().is_empty());
        engine
            .pool_mut()
            .give_way(&[crate::chain::work_pool::ExpiredWork {
                block_id: id,
                transaction_ids: Vec::new(),
            }]);
        assert!(
            engine.pool().get(id).is_none(),
            "{phase}: the signed work must actually leave the pool"
        );
    }

    let path = directory("voted-work-serving-after-eviction");
    let mut current = engine(&path);
    current.advance().unwrap();
    let height = current.chain().finalized_head().unwrap().height() + 1;
    let id = mine_to(&mut current, height, [7; 40], 0);
    let held = current.pool().get(id).unwrap();
    let expected = (held.header.clone(), held.body.clone());
    current
        .chain()
        .store()
        .record_voted_work(height, [(&expected.0, &expected.1)])
        .unwrap();
    current.chain().store().sync_logged().unwrap();
    evict_from_live_pool(&mut current, id, "before restart");
    let host = NodeHost::new(Arc::new(EngineLock::new(current)));
    let served = host
        .work(id)
        .unwrap()
        .expect("the vote's durable custody remains servable");
    assert_eq!((served.header, served.body), expected);
    let batch = host.works(&[id, Hash384([0xf5; 48])]).unwrap();
    assert_eq!(batch[0].as_ref().unwrap().header, expected.0);
    assert!(batch[1].is_none());
    drop(host);

    let mut restarted = engine(&path);
    assert!(
        restarted.pool().get(id).is_some(),
        "the obligation survives restart"
    );
    evict_from_live_pool(&mut restarted, id, "after restart");
    let host = NodeHost::new(Arc::new(EngineLock::new(restarted)));
    let served = host
        .work(id)
        .unwrap()
        .expect("custody does not depend on pool capacity");
    assert_eq!((served.header, served.body), expected);
    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_expired_transaction_is_not_fetched_again_but_one_with_a_missing_input_is() {
    use crate::chain::transaction_admission::TransactionAdmissionError;
    use tenrai_traidag::PaymentError;
    let admission = |error| HostError::Engine(CutEngineError::TransactionAdmission(error));
    assert!(is_final_transaction_rejection(&admission(
        TransactionAdmissionError::Expired
    )));
    assert!(!is_final_transaction_rejection(&admission(
        TransactionAdmissionError::Payment(PaymentError::FeeTooLow)
    )));
    assert!(!is_final_transaction_rejection(&admission(
        TransactionAdmissionError::FeeMassMismatch
    )));
    assert!(!is_final_transaction_rejection(&admission(
        TransactionAdmissionError::Payment(PaymentError::MissingAnchorInput)
    )));
    assert!(!is_final_transaction_rejection(&admission(
        TransactionAdmissionError::NotYetValid
    )));
    let settled = admission(TransactionAdmissionError::EvidenceSettled);
    assert!(
        is_final_transaction_rejection(&settled),
        "a removed validator does not come back"
    );
    assert!(
        !is_peer_misconduct(&settled),
        "a peer a cut behind still sees the validator"
    );
}

fn empty_sync_work() -> (WorkHeader, WorkBody) {
    let limits = WorkBodyLimits {
        max_body_bytes: 1_024,
        max_transactions: 0,
        max_authorizations: 0,
        max_transparent_payload_bytes: 0,
        transaction_limits: tenrai_traidag::TransactionLimits {
            max_wire_bytes: 1_024,
            max_inputs: 1,
            max_outputs: 1,
            max_operation_bytes: 1,
            max_witnesses: 1,
            max_signature_checks: 1,
        },
    };
    let body = WorkBody::new(ParentSet::new(Vec::new()).unwrap(), Vec::new(), limits).unwrap();
    let header = WorkHeader::new(
        Hash384([1; 48]),
        Hash384([2; 48]),
        body.parents_root(),
        body.payload_root(),
        0,
        0,
        RewardLock::key_mldsa65([3; 40]).unwrap(),
        [0; 32],
        [0; 32],
    )
    .unwrap();
    (header, body)
}

#[test]
fn being_behind_is_not_an_accusation() {
    assert!(!is_peer_misconduct(&HostError::Engine(
        CutEngineError::Follow(FollowError::Height)
    )));
    assert!(!is_peer_misconduct(&HostError::MissingWork));
    assert!(!is_peer_misconduct(&HostError::Poisoned));
    assert!(!is_peer_misconduct(&HostError::StoragePressure));
    assert!(!is_peer_misconduct(&HostError::Work(WorkPoolError::Full)));
    assert!(!is_peer_misconduct(&HostError::Work(
        WorkPoolError::ByteBudget
    )));
}

#[test]
fn heartbeat_snapshot_reads_only_requested_finalized_reserves() {
    let path = directory("heartbeat-snapshot");
    let host = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let validator_id = Hash384([0xa1; 48]);
    let consensus_key = MlDsa65KeygenSeed::from_bytes([0x44; 32])
        .public_key()
        .to_bytes();
    let reserve = OutPoint {
        transaction_id: Hash384([0x92; 48]),
        output_index: 7,
    };
    let head = host.head().unwrap();

    let snapshot = host
        .validator_heartbeat_snapshot(validator_id, &consensus_key, &[reserve])
        .unwrap();
    assert_eq!(snapshot.finalized_head(), head);
    assert_eq!(
        snapshot.finalized_anchor().finalized_height(),
        head.height()
    );
    assert_eq!(snapshot.execution_height(), head.height() + 1);
    assert_eq!(
        snapshot.execution_epoch(),
        snapshot
            .profile()
            .epoch_rules()
            .epoch_at_finalized_height(head.height() + 1)
    );
    assert_eq!(snapshot.validator().validator_id(), validator_id);
    assert_eq!(snapshot.fee_reserve(reserve), None);

    assert!(matches!(
        host.validator_heartbeat_snapshot(
            validator_id,
            &[0; MLDSA65_PUBLIC_KEY_BYTES],
            &[reserve],
        ),
        Err(HostError::HeartbeatSnapshot(
            ValidatorHeartbeatSnapshotError::ConsensusKeyMismatch
        ))
    ));

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_batch_of_relayed_transactions_ends_as_each_would_alone() {
    let path = directory("transaction-batch-admission");
    let fixture = funded_manifest();
    let mut engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    engine.advance().unwrap();
    let transaction = signed_payment(&engine, fixture.outpoint, fixture.amount, &fixture.owner);
    let conflict = signed_payment_at(&engine, fixture.outpoint, fixture.amount, &fixture.owner, 2);
    let host = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let candidate = |transaction: &WireTransaction| {
        host.decode_transaction_candidate(&transaction.canonical_bytes())
            .unwrap()
    };

    let results = host
        .submit_transaction_candidates(vec![
            candidate(&transaction),
            candidate(&transaction),
            candidate(&conflict),
        ])
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].as_ref().unwrap(), &transaction.transaction_id());
    assert!(
        matches!(
            results[1],
            Err(HostError::Mempool(
                crate::chain::mempool::MempoolError::Duplicate
            ))
        ),
        "the copy is refused as it is alone: {:?}",
        results[1]
    );
    assert!(
        matches!(
            results[2],
            Err(HostError::Mempool(
                crate::chain::mempool::MempoolError::InputConflict
            ))
        ),
        "the competing spend is refused as it is alone: {:?}",
        results[2]
    );
    assert_eq!(
        host.transaction_bytes(transaction.transaction_id())
            .unwrap(),
        Some(transaction.canonical_bytes())
    );
    assert_eq!(
        host.transaction_bytes(conflict.transaction_id()).unwrap(),
        None
    );
    assert!(
        host.submit_transaction_candidates(Vec::new())
            .unwrap()
            .is_empty()
    );
    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

/// Pooling changes no finalized state: the coin stays unspent.
pub(super) fn unspent(host: &NodeHost, outpoint: OutPoint) -> bool {
    let shared = host.shared_engine();
    let engine = shared.read().unwrap();
    let chain = engine.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    tenrai_traidag::UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
        .is_some()
}

#[test]
fn a_batch_of_spends_of_one_coin_pools_its_first_in_every_order() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let (host, spends, outpoint, path) = competing_spends("competing-spends-order", 3);
        let first = &spends[order[0]];
        let candidate = |transaction: &WireTransaction| {
            host.decode_transaction_candidate(&transaction.canonical_bytes())
                .unwrap()
        };
        let mut batch = order
            .iter()
            .map(|index| candidate(&spends[*index]))
            .collect::<Vec<_>>();
        batch.push(candidate(first));

        let results = host.submit_transaction_candidates(batch).unwrap();
        assert_eq!(
            results[0].as_ref().unwrap(),
            &first.transaction_id(),
            "order {order:?}"
        );
        for result in &results[1..3] {
            assert!(
                matches!(result, Err(HostError::Mempool(MempoolError::InputConflict))),
                "order {order:?}: a later spend of the coin is refused: {result:?}"
            );
        }
        assert!(
            matches!(results[3], Err(HostError::Mempool(MempoolError::Duplicate))),
            "order {order:?}: the copy is refused: {:?}",
            results[3]
        );
        assert_eq!(pooled(&host, &spends), vec![first.transaction_id()]);
        assert!(unspent(&host, outpoint));
        drop(host);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn spends_of_one_coin_sent_at_once_by_several_peers_pool_exactly_one() {
    for round in 0..4 {
        let (host, spends, outpoint, path) = competing_spends("competing-spends-parallel", 4);
        let results = std::thread::scope(|scope| {
            let (host, spends) = (&host, &spends);
            // Each peer relays the spends in its own order; one more submits them one by one.
            let mut senders = (0..spends.len())
                .map(|peer| {
                    scope.spawn(move || {
                        let batch = (0..spends.len())
                            .map(|offset| &spends[(peer + offset) % spends.len()])
                            .map(|spend| {
                                host.decode_transaction_candidate(&spend.canonical_bytes())
                                    .unwrap()
                            })
                            .collect();
                        host.submit_transaction_candidates(batch).unwrap()
                    })
                })
                .collect::<Vec<_>>();
            senders.push(scope.spawn(move || {
                spends
                    .iter()
                    .rev()
                    .map(|spend| host.submit_transaction_bytes(&spend.canonical_bytes()))
                    .collect()
            }));
            senders
                .into_iter()
                .flat_map(|sender| sender.join().unwrap())
                .collect::<Vec<_>>()
        });

        assert_eq!(results.len(), 5 * spends.len());
        let admitted = results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .collect::<Vec<_>>();
        assert_eq!(
            admitted.len(),
            1,
            "round {round}: one spend of the coin is pooled, once: {results:?}"
        );
        assert!(
            results.iter().all(|result| matches!(
                result,
                Ok(_)
                    | Err(HostError::Mempool(
                        MempoolError::InputConflict | MempoolError::Duplicate
                    ))
            )),
            "round {round}: every other submission is a conflict or a copy: {results:?}"
        );
        assert_eq!(pooled(&host, &spends), vec![*admitted[0]]);
        assert!(unspent(&host, outpoint));
        drop(host);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn a_duplicate_local_transaction_can_be_reannounced_after_late_subscription() {
    let path = directory("transaction-reannouncement");
    let fixture = funded_manifest();
    let mut engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    engine.advance().unwrap();
    let transaction = signed_payment(&engine, fixture.outpoint, fixture.amount, &fixture.owner);
    let conflict = signed_payment_at(&engine, fixture.outpoint, fixture.amount, &fixture.owner, 2);
    let expected = transaction.transaction_id();
    assert_ne!(conflict.transaction_id(), expected);
    let host = NodeHost::new(Arc::new(EngineLock::new(engine)));

    assert_eq!(
        host.submit_transaction_bytes(&transaction.canonical_bytes())
            .unwrap(),
        expected
    );
    let mut announcements = host.subscribe_transactions();
    assert!(matches!(
        announcements.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    let repeated = host
        .submit_transaction_bytes(&transaction.canonical_bytes())
        .expect_err("an already pooled transaction must not be admitted twice");
    assert!(
        matches!(
            repeated,
            HostError::Mempool(crate::chain::mempool::MempoolError::Duplicate)
        ),
        "unexpected repeated transaction result: {repeated:?}"
    );
    let conflict = host
        .submit_transaction_bytes(&conflict.canonical_bytes())
        .expect_err("a competing transaction must not reserve a pooled input");
    assert!(matches!(
        conflict,
        HostError::Mempool(crate::chain::mempool::MempoolError::InputConflict)
    ));
    assert!(matches!(
        announcements.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    assert!(host.reannounce_transaction(expected).unwrap());
    assert_eq!(announcements.try_recv().unwrap(), expected);
    assert_eq!(
        host.transaction_bytes(expected).unwrap(),
        Some(transaction.canonical_bytes())
    );

    assert!(!host.reannounce_transaction(Hash384::ZERO).unwrap());
    assert!(matches!(
        announcements.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn disk_pressure_blocks_ingress_and_new_canonical_commits() {
    let path = directory("disk-pressure-host");
    let monitor = DiskPressureMonitor::new(
        &path,
        crate::DiskPressureConfig::new(
            crate::DiskPressureMode::Enforce,
            100,
            200,
            300,
            std::time::Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(
        monitor.observe_probe_result(Ok(100)),
        crate::DiskPressure::Hard
    );
    let host =
        NodeHost::with_disk_pressure(Arc::new(EngineLock::new(engine(&path))), monitor.clone());

    assert!(matches!(
        host.require_optional_ingress(),
        Err(HostError::StoragePressure)
    ));
    assert!(matches!(
        host.require_durable_commit_headroom(),
        Err(HostError::StoragePressure)
    ));
    let (header, body) = empty_sync_work();
    assert!(matches!(
        host.submit_sync_work(Hash384::ZERO, header, body, 0),
        Err(HostError::StoragePressure)
    ));
    let head_before = host.head().unwrap();
    assert!(matches!(host.produce(), Err(HostError::StoragePressure)));
    assert_eq!(host.head().unwrap(), head_before);
    assert!(matches!(
        host.optional_write(|_| ()),
        Err(HostError::StoragePressure)
    ));
    assert!(matches!(
        host.optional_write_by(Instant::now(), |_| ()),
        Err(HostError::StoragePressure)
    ));
    assert!(!is_peer_misconduct(&HostError::StoragePressure));

    assert_eq!(
        monitor.observe_probe_result(Ok(200)),
        crate::DiskPressure::Soft
    );
    assert!(matches!(
        host.require_optional_ingress(),
        Err(HostError::StoragePressure)
    ));
    assert!(host.require_durable_commit_headroom().is_ok());

    assert_eq!(
        monitor.observe_probe_result(Ok(301)),
        crate::DiskPressure::Healthy
    );
    assert!(host.require_optional_ingress().is_ok());
    assert!(host.require_durable_commit_headroom().is_ok());
    assert_eq!(host.optional_write(|_| 7).unwrap(), 7);
    assert_eq!(host.optional_write_by(Instant::now(), |_| 8).unwrap(), 8);
    assert!(host.produce().is_ok());
    assert_ne!(host.head().unwrap(), head_before);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn disk_pressure_defers_a_received_cut_without_changing_the_head() {
    let source_path = directory("disk-pressure-cut-source");
    let follower_path = directory("disk-pressure-cut-follower");
    let announcement = engine(&source_path)
        .advance_detailed()
        .unwrap()
        .payload
        .announcement();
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
    assert_eq!(
        monitor.observe_probe_result(Ok(100)),
        crate::DiskPressure::Hard
    );
    let host = NodeHost::with_disk_pressure(
        Arc::new(EngineLock::new(engine(&follower_path))),
        monitor.clone(),
    );
    let head_before = host.head().unwrap();

    assert!(matches!(
        host.submit_cut(announcement.clone()),
        Err(HostError::StoragePressure)
    ));
    assert_eq!(host.head().unwrap(), head_before);

    assert_eq!(
        monitor.observe_probe_result(Ok(301)),
        crate::DiskPressure::Healthy
    );
    assert_eq!(host.submit_cut(announcement).unwrap(), Acceptance::Accepted);

    drop(host);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn a_successor_race_requires_a_historical_recheck() {
    assert!(recheck_historical_cut(&HostError::Engine(
        CutEngineError::HeadMoved
    )));
    assert!(recheck_historical_cut(&HostError::Engine(
        CutEngineError::Follow(FollowError::Height)
    )));
    assert!(!recheck_historical_cut(&HostError::Engine(
        CutEngineError::Follow(FollowError::Predecessor)
    )));
}

#[test]
fn the_history_recovery_check_answers_while_an_install_holds_the_engine() {
    let path = directory("recovery-check-beside-install");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let node = NodeHost::new(Arc::clone(&shared));
    let expected = node
        .storage_status()
        .unwrap()
        .permits_automatic_history_recovery();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (held, holding) = std::sync::mpsc::channel();
    let holder = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let _guard = shared.write_first().unwrap();
            held.send(()).unwrap();
            let _ = released.recv();
        })
    };
    holding.recv().unwrap();
    let (answer, answered) = std::sync::mpsc::channel();
    let asking = {
        let node = node.clone();
        std::thread::spawn(move || {
            let _ = answer.send((
                node.permits_automatic_history_recovery(),
                matches!(node.try_storage_status(), Err(HostError::Busy)),
            ));
        })
    };
    let answered = answered.recv_timeout(std::time::Duration::from_secs(5));
    drop(release);
    holder.join().unwrap();
    asking.join().unwrap();
    assert_eq!(
        answered,
        Ok((expected, true)),
        "the check waited for the engine, or the full status read past the install"
    );
    assert_eq!(
        node.try_storage_status()
            .unwrap()
            .permits_automatic_history_recovery(),
        expected
    );
    drop((node, shared));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_history_recovery_check_defers_while_the_store_is_installing() {
    let path = directory("recovery-check-beside-store-install");
    let node = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let chain = node.chain_store().unwrap();
    let expected = node.storage_status().unwrap();
    assert_eq!(expected.mode, crate::StorageMode::Full);
    let worker = node.clone();
    let (asking, result) = chain.store().with_install_lock_for_test(|| {
        let (answer, answered) = std::sync::mpsc::channel();
        let asking = std::thread::spawn(move || {
            let busy = matches!(worker.try_storage_status(), Err(HostError::Busy));
            let _ = answer.send(busy);
        });
        (
            asking,
            answered.recv_timeout(std::time::Duration::from_secs(5)),
        )
    });
    asking.join().unwrap();
    assert_eq!(result, Ok(true), "the status read waited for the store");
    assert_eq!(node.try_storage_status().unwrap(), expected);
    drop((chain, node));
    let _ = std::fs::remove_dir_all(path);
}
