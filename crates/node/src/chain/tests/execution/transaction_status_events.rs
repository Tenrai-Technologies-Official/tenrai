use super::*;
use tenrai_client_api::{ApiVersion, FinalizedCut, Hash384Hex, TransactionLifecycle};

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn processing(marker: u8) -> TransactionStatus {
    TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(id(marker)),
        lifecycle: TransactionLifecycle::Processing,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: None,
    }
}

#[test]
fn a_watcher_gets_only_its_transaction_updates() {
    let mut subscriptions = TransactionStatusSubscriptions::default();
    let mut watcher = subscriptions.subscribe(processing(1)).unwrap();
    let expected = processing(1);

    subscriptions.publish([processing(2), expected.clone()]);

    assert_eq!(watcher.updates.try_recv().unwrap(), expected);
    assert!(watcher.updates.try_recv().is_err());
}

#[test]
fn finalized_failure_snapshot_can_receive_a_later_correction() {
    let mut subscriptions = TransactionStatusSubscriptions::default();
    let mut status = processing(1);
    status.lifecycle = TransactionLifecycle::Failed;
    status.failure = Some(tenrai_client_api::TransactionFailure::Conflict);
    status.finalized_cut = Some(FinalizedCut {
        height: 7,
        cut_id: Hash384Hex::new(id(2)),
        state_root: Hash384Hex::new(id(3)),
        validator_set_id: Hash384Hex::new(id(4)),
    });

    let mut watcher = subscriptions.subscribe(status).unwrap();

    assert_eq!(
        watcher.updates.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    );
    assert_eq!(subscriptions.watched_transactions(), 1);
}

#[test]
fn a_finalized_failure_watch_receives_a_later_applied_result() {
    let mut subscriptions = TransactionStatusSubscriptions::default();
    let mut failed = processing(1);
    failed.lifecycle = TransactionLifecycle::Failed;
    failed.failure = Some(tenrai_client_api::TransactionFailure::NoEffect);
    failed.finalized_cut = Some(FinalizedCut {
        height: 7,
        cut_id: Hash384Hex::new(id(2)),
        state_root: Hash384Hex::new(id(3)),
        validator_set_id: Hash384Hex::new(id(4)),
    });
    let mut watcher = subscriptions.subscribe(failed).unwrap();

    let mut applied = processing(1);
    applied.lifecycle = TransactionLifecycle::Finalized;
    applied.finalized_cut = Some(FinalizedCut {
        height: 8,
        cut_id: Hash384Hex::new(id(5)),
        state_root: Hash384Hex::new(id(6)),
        validator_set_id: Hash384Hex::new(id(7)),
    });
    subscriptions.publish([applied.clone()]);

    assert_eq!(watcher.updates.try_recv().unwrap(), applied);
}

#[test]
fn local_failure_snapshot_remains_watchable() {
    let mut subscriptions = TransactionStatusSubscriptions::default();
    let mut status = processing(5);
    status.lifecycle = TransactionLifecycle::Failed;
    status.failure = Some(tenrai_client_api::TransactionFailure::Dropped);

    let mut watcher = subscriptions.subscribe(status).unwrap();

    assert_eq!(
        watcher.updates.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    );
    assert_eq!(subscriptions.watched_transactions(), 1);
}

#[test]
fn inactive_watchers_are_reclaimed_before_the_limit_is_checked() {
    let mut subscriptions = TransactionStatusSubscriptions::default();
    let mut active = Vec::new();
    for marker in 0..MAX_STATUS_SUBSCRIBERS {
        active.push(subscriptions.subscribe(processing(marker as u8)).unwrap());
    }
    assert!(matches!(
        subscriptions.subscribe(processing(200)),
        Err(TransactionStatusSubscriptionError::AtCapacity)
    ));

    drop(active);
    assert!(subscriptions.subscribe(processing(200)).is_ok());
}
