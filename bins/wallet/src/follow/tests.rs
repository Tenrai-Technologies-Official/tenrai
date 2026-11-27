use super::*;
use tenrai_client_api::{
    ApiError, ApiErrorCode, ApiVersion, EventResyncReason, FinalizedCut, Hash384Hex, ObservedWork,
    SocketFailure, SocketNotification, SubscriptionResync,
};

fn status(lifecycle: TransactionLifecycle) -> TransactionStatus {
    TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(Hash384([7; 48])),
        lifecycle,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: None,
    }
}

fn cut(height: u64) -> Option<FinalizedCut> {
    Some(FinalizedCut {
        height,
        cut_id: Hash384Hex::new(Hash384([1; 48])),
        state_root: Hash384Hex::new(Hash384([2; 48])),
        validator_set_id: Hash384Hex::new(Hash384([3; 48])),
    })
}

#[test]
fn a_person_reads_each_stage_in_words() {
    let block = Hash384([9; 48]);
    let work = Some(ObservedWork {
        block_id: Hash384Hex::new(block),
    });
    assert_eq!(
        stage(&status(TransactionLifecycle::Processing)),
        "In the mempool, waiting for a block ..."
    );
    let mined = TransactionStatus {
        observed_work: work,
        ..status(TransactionLifecycle::Receiving)
    };
    assert_eq!(
        stage(&mined),
        format!("Mined in block {} ...", block.to_hex())
    );
    let registered = TransactionStatus {
        observed_work: work,
        registered_cut: cut(258),
        ..status(TransactionLifecycle::Registered)
    };
    assert_eq!(stage(&registered), "Registered in cut 258 ...");
    let done = TransactionStatus {
        finalized_cut: cut(259),
        ..registered
    };
    let done = TransactionStatus {
        lifecycle: TransactionLifecycle::Finalized,
        ..done
    };
    assert_eq!(stage(&done), "Final in cut 259.");
}

#[test]
fn a_failure_names_its_reason_and_whether_it_is_the_last_word() {
    let expired = TransactionStatus {
        finalized_cut: cut(300),
        failure: Some(TransactionFailure::Expired),
        ..status(TransactionLifecycle::Failed)
    };
    assert!(expired.is_terminal());
    assert_eq!(
        stage(&expired),
        "Failed: no block took it before it expired."
    );
    let dropped = TransactionStatus {
        failure: Some(TransactionFailure::Dropped),
        ..status(TransactionLifecycle::Failed)
    };
    assert!(!dropped.is_terminal());
    assert!(stage(&dropped).starts_with("Failed for now: the node dropped it"));
}

#[test]
fn a_refused_or_ended_watch_is_noticed_and_other_frames_do_not_stop_the_wait() {
    let id = Hash384([7; 48]);
    let pushed = |transaction: Hash384| {
        ServerFrame::Notification(SocketNotification {
            subscription: 1,
            event: SocketEvent::TransactionStatus(TransactionStatus {
                transaction_id: Hash384Hex::new(transaction),
                ..status(TransactionLifecycle::Processing)
            }),
        })
    };
    assert_eq!(prompt(&pushed(id), id, 3), Prompt::Read);
    assert_eq!(prompt(&pushed(Hash384([8; 48])), id, 3), Prompt::Ignore);
    let resync = ServerFrame::ResyncRequired(SubscriptionResync {
        subscription: 1,
        reason: EventResyncReason::StreamLagged,
    });
    assert_eq!(prompt(&resync, id, 3), Prompt::Lost);
    let busy = |request: Option<u64>| {
        ServerFrame::Error(SocketFailure {
            id: request,
            error: ApiError::new(ApiErrorCode::Unavailable, "busy".to_owned()).unwrap(),
        })
    };
    assert_eq!(prompt(&busy(Some(3)), id, 3), Prompt::Lost);
    assert_eq!(prompt(&busy(Some(4)), id, 3), Prompt::Ignore);
    assert_eq!(prompt(&busy(None), id, 3), Prompt::Ignore);
}
