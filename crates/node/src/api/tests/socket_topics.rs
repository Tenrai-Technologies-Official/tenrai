use super::*;

#[tokio::test]
async fn a_transaction_watch_starts_only_after_its_acknowledgement() {
    let (start, mut begun) = oneshot::channel();
    let mut subscriptions = Subscriptions::default();
    subscriptions.active.insert(
        7,
        Watch::Transaction {
            transaction_id: Hash384([7; 48]),
            start: Some(start),
            task: tokio::spawn(std::future::pending()),
        },
    );
    assert!(matches!(
        begun.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    subscriptions.start_after_ack(&ServerFrame::Subscribed(Subscribed {
        id: 1,
        subscription: 7,
        topic: SocketTopic::Transaction,
    }));
    assert!(begun.await.is_ok());
    subscriptions.close();
}

#[tokio::test]
async fn an_ended_transaction_watch_is_not_shared() {
    let ended = tokio::spawn(async {});
    while !ended.is_finished() {
        tokio::task::yield_now().await;
    }
    let mut subscriptions = Subscriptions::default();
    subscriptions.active.insert(
        4,
        Watch::Transaction {
            transaction_id: Hash384([4; 48]),
            start: None,
            task: ended,
        },
    );
    subscriptions.active.insert(
        5,
        Watch::Transaction {
            transaction_id: Hash384([5; 48]),
            start: None,
            task: tokio::spawn(std::future::pending()),
        },
    );

    assert_eq!(
        subscriptions.transaction_subscription(Hash384([4; 48])),
        None
    );
    assert_eq!(
        subscriptions.transaction_subscription(Hash384([5; 48])),
        Some(5)
    );
    subscriptions.close();
}

#[test]
fn duplicate_global_topics_reuse_the_same_subscription() {
    let mut subscriptions = Subscriptions::default();
    subscriptions
        .active
        .insert(3, Watch::Topic(SocketTopic::Cuts));

    assert_eq!(subscriptions.topic_subscription(SocketTopic::Cuts), Some(3));
    assert_eq!(subscriptions.topic_subscription(SocketTopic::Blocks), None);
}
