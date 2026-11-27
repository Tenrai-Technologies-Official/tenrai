use crate::chain::engine::tests::{REGISTRATION_WINDOW_PROBE, directory, engine, mine};
use crate::chain::events::stored_event;
use tenrai_client_api::{
    ApiVersion, AtomAmount, FinalizedCut, Hash384Hex, NodeEvent, RewardReference,
    TransactionFailure, TransactionLifecycle, TransactionStatus,
};
use tenrai_primitives::Hash384;

#[test]
fn every_installed_cut_publishes_one_event() {
    let path = directory("events");
    let mut node = engine(&path);
    let (checkpoint, mut stream) = node.subscribe_events().unwrap();
    assert_eq!(checkpoint.finalized.height, 0);

    let head = node.advance().unwrap();
    let event = stream.try_recv().expect("the installed cut is published");
    match event {
        NodeEvent::CutFinalized(event) => {
            assert_eq!(event.cut.height, head.height());
            assert_eq!(event.cut.cut_id.to_hex(), head.cut_id().to_hex());
        }
        other => panic!("unexpected event: {other:?}"),
    }

    node.advance().unwrap();
    match stream.try_recv().unwrap() {
        NodeEvent::CutFinalized(event) => assert_eq!(event.cut.height, 2),
        other => panic!("unexpected event: {other:?}"),
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_reward_payment_is_carried_by_the_cut_that_made_it() {
    let path = directory("events-reward");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine(&mut node, 2);
    let (_, mut stream) = node.subscribe_events().unwrap();

    let mut rewards = Vec::new();
    for _ in 0..REGISTRATION_WINDOW_PROBE {
        node.advance().unwrap();
        while let Ok(event) = stream.try_recv() {
            if let NodeEvent::CutFinalized(event) = event {
                rewards.extend(event.rewards);
            }
        }
        if !rewards.is_empty() {
            break;
        }
    }
    assert_eq!(rewards.len(), 1);
    assert_eq!(rewards[0].block_id.to_hex(), block_id.to_hex());
    assert_ne!(rewards[0].amount.atoms(), 0);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_replayed_cut_matches_the_published_event() {
    let path = directory("events-replay");
    let mut node = engine(&path);
    node.advance().unwrap();
    mine(&mut node, 2);
    let (_, mut stream) = node.subscribe_events().unwrap();

    let mut published = Vec::new();
    for _ in 0..REGISTRATION_WINDOW_PROBE {
        node.advance().unwrap();
        while let Ok(NodeEvent::CutFinalized(event)) = stream.try_recv() {
            published.push(event);
        }
        if published.iter().any(|event| !event.rewards.is_empty()) {
            break;
        }
    }
    assert!(published.iter().any(|event| !event.rewards.is_empty()));
    for event in published {
        assert_eq!(stored_event(node.chain(), event.cut.height), Some(event));
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_pruned_cut_is_not_replayed() {
    let path = directory("events-pruned");
    let mut node = engine(&path);
    node.advance().unwrap();
    node.advance().unwrap();

    assert!(node.chain().store().forget_history_at(1).unwrap());
    assert!(stored_event(node.chain(), 1).is_none());
    assert!(stored_event(node.chain(), 2).is_some());
    assert!(stored_event(node.chain(), 3).is_none());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_status_watch_receives_only_its_transaction_updates() {
    let path = directory("status-watch");
    let mut node = engine(&path);
    let transaction_id = Hash384([7; 48]);
    node.track_received_work(Hash384([9; 48]), vec![transaction_id]);
    let mut watcher = node
        .subscribe_transaction_status(transaction_id, None)
        .unwrap();

    assert_eq!(watcher.snapshot.transaction_id.hash(), transaction_id);
    assert_eq!(
        watcher.snapshot.observed_work.unwrap().block_id.hash(),
        Hash384([9; 48])
    );

    node.track_received_work(Hash384([3; 48]), vec![transaction_id]);
    let update = watcher.updates.try_recv().unwrap();
    assert_eq!(
        update.observed_work.unwrap().block_id.hash(),
        Hash384([3; 48])
    );

    node.track_received_work(Hash384([2; 48]), vec![Hash384([8; 48])]);
    assert!(watcher.updates.try_recv().is_err());
    drop(watcher);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_status_watch_reconciles_a_later_durable_result() {
    let path = directory("status-watch-reconcile");
    let mut node = engine(&path);
    let transaction_id = Hash384([0x41; 48]);
    let failed = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(transaction_id),
        lifecycle: TransactionLifecycle::Failed,
        observed_work: Some(tenrai_client_api::ObservedWork {
            block_id: Hash384Hex::new(Hash384([0x42; 48])),
        }),
        registered_cut: None,
        finalized_cut: Some(FinalizedCut {
            height: 7,
            cut_id: Hash384Hex::new(Hash384([0x43; 48])),
            state_root: Hash384Hex::new(Hash384([0x44; 48])),
            validator_set_id: Hash384Hex::new(Hash384([0x45; 48])),
        }),
        failure: Some(TransactionFailure::NoEffect),
    };
    let mut watcher = node
        .subscribe_transaction_status(transaction_id, Some(failed))
        .unwrap();
    assert_eq!(watcher.snapshot.lifecycle, TransactionLifecycle::Failed);

    let applied = TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(transaction_id),
        lifecycle: TransactionLifecycle::Finalized,
        observed_work: Some(tenrai_client_api::ObservedWork {
            block_id: Hash384Hex::new(Hash384([0x46; 48])),
        }),
        registered_cut: None,
        finalized_cut: Some(FinalizedCut {
            height: 8,
            cut_id: Hash384Hex::new(Hash384([0x47; 48])),
            state_root: Hash384Hex::new(Hash384([0x48; 48])),
            validator_set_id: Hash384Hex::new(Hash384([0x49; 48])),
        }),
        failure: None,
    };
    node.reconcile_durable_transaction_status(Some(applied.clone()));

    assert_eq!(watcher.updates.try_recv().unwrap(), applied);
    drop(watcher);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_cut_that_pays_the_most_blocks_still_fits_one_stream_message() {
    let path = directory("events-largest");
    let mut node = engine(&path);
    let (_, mut stream) = node.subscribe_events().unwrap();
    node.advance().unwrap();
    let NodeEvent::CutFinalized(mut event) = stream.try_recv().unwrap() else {
        panic!("the installed cut is published");
    };
    let widest = RewardReference {
        block_id: Hash384Hex::new(Hash384([0xff; 48])),
        transaction_id: Hash384Hex::new(Hash384([0xff; 48])),
        output_index: u32::MAX,
        amount: AtomAmount::new(u128::MAX),
    };
    let most = node.chain().rules().genesis().execution_limits().max_blocks as usize;
    event.rewards = vec![widest; most];
    let body = serde_json::to_string(&NodeEvent::CutFinalized(event)).unwrap();
    assert!(
        body.len() <= crate::chain::stream::MAX_JSON_BYTES,
        "{} bytes",
        body.len()
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
