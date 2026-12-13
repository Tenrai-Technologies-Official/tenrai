use crate::api::{
    build,
    feed::Feed,
    pending::{PendingTracker, removal},
    snapshot,
};
use crate::chain::engine::{CutEngine, EngineLock};
use crate::chain::{
    api_limits::RpcLimits,
    engine::tests::{directory, engine},
    mempool::MempoolFee,
};
use crate::p2p::host::NodeHost;
use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};
use tenrai_client_api::{
    ApiVersion, FinalizedCut, Hash384Hex, MempoolRemovalReason, SocketEvent, TransactionFailure,
    TransactionLifecycle, TransactionStatus,
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
};
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, OutPoint, TransactionBody, TransactionType, TxOutput, WireTransaction,
    Witness,
};
use tower::ServiceExt;

fn payee() -> SpendLock {
    SpendLock::key_mldsa65([0x46; 40]).unwrap()
}

/// A node whose mempool holds one payment of 700 atoms to `payee()`.
pub(super) fn pooled(label: &str) -> (NodeHost, Hash384, std::path::PathBuf) {
    let path = directory(label);
    let mut node = engine(&path);
    node.advance().unwrap();
    let id = admit_payment(&mut node);
    (NodeHost::new(Arc::new(EngineLock::new(node))), id, path)
}

pub(super) fn admit_payment(node: &mut CutEngine) -> Hash384 {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        0,
        MAX_TRANSACTION_VALIDITY_CUTS,
        vec![OutPoint {
            transaction_id: Hash384([0x35; 48]),
            output_index: 0,
        }],
        vec![
            TxOutput {
                amount: 700,
                lock: payee(),
            },
            TxOutput {
                amount: 5,
                lock: SpendLock::key_mldsa65([0x47; 40]).unwrap(),
            },
        ],
        None,
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    let transaction = WireTransaction::new(
        body,
        vec![Witness::referenced([0x57; MLDSA65_SIGNATURE_BYTES])],
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    let bytes = transaction.canonical_bytes();
    let mass = rules.ledger().mass_rules().mass(&transaction).unwrap();
    node.accept_admitted_transaction(
        transaction,
        bytes.len(),
        mass,
        MempoolFee::new(1, mass),
        false,
    )
    .unwrap()
}

fn drain(events: &mut tokio::sync::broadcast::Receiver<SocketEvent>) -> Vec<SocketEvent> {
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    seen
}

#[test]
fn a_watched_address_hears_a_pooled_payment_until_it_finalizes() {
    let (node, id, path) = pooled("pending-watch");
    let feed = Feed::new(AddressNetwork::Development);
    let address = Address::new(payee()).to_text(AddressNetwork::Development);
    feed.watch(&[payee()]).unwrap();
    let mut events = feed.subscribe();
    let mut tracker = PendingTracker::default();

    tracker.queue(id);
    tracker.queue(id);
    tracker.scan(&node, &feed);
    let seen = drain(&mut events);
    assert_eq!(seen.len(), 1, "a transaction is announced once");
    let SocketEvent::MempoolTxSeen(event) = &seen[0] else {
        panic!("expected a pending payment, got {seen:?}");
    };
    assert_eq!(event.address, address);
    assert_eq!(event.transaction_id, Hash384Hex::new(id));
    assert_eq!(event.outputs.len(), 1);
    assert_eq!(event.outputs[0].amount.atoms(), 700);

    tracker.settle(&node, &feed, &[]);
    assert!(drain(&mut events).is_empty(), "still pooled, still pending");

    tracker.settle(
        &node,
        &feed,
        &[(id, MempoolRemovalReason::Finalized, Some(9))],
    );
    tracker.settle(
        &node,
        &feed,
        &[(id, MempoolRemovalReason::Finalized, Some(9))],
    );
    let removed = drain(&mut events);
    assert_eq!(removed.len(), 1, "the end is announced once");
    let SocketEvent::MempoolTxRemoved(event) = &removed[0] else {
        panic!("expected a removal, got {removed:?}");
    };
    assert_eq!(
        (event.reason, event.finalized_height),
        (MempoolRemovalReason::Finalized, Some(9))
    );
    assert!(tracker.is_idle());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn retry_only_requeues_outstanding_lookups_once() {
    let (node, pooled_id, path) = pooled("pending-retry");
    let feed = Feed::new(AddressNetwork::Development);
    feed.listen_mempool();
    let mut tracker = PendingTracker::default();
    let mut events = feed.subscribe();
    let missing = Hash384([0x71; 48]);
    let settled = Hash384([0x72; 48]);
    for id in [pooled_id, missing, settled] {
        tracker.announce(&feed, id, &[], 1);
    }
    drain(&mut events);
    assert_eq!(tracker.settle(&node, &feed, &[]), [missing, settled]);
    tracker.settle_durable(
        &node,
        &feed,
        [(
            settled,
            Some((settled, MempoolRemovalReason::Finalized, Some(2))),
        )],
    );
    tracker.retry([missing, missing, pooled_id, settled]);
    assert_eq!(tracker.settle(&node, &feed, &[]), [missing]);
    let shared = node.shared_engine();
    let busy = shared.write().unwrap();
    tracker.settle_durable(&node, &feed, [(missing, None)]);
    drop(busy);
    assert_eq!(tracker.settle(&node, &feed, &[]), [missing]);
    tracker.retry([missing]);
    assert!(
        tracker
            .settle(
                &node,
                &feed,
                &[(missing, MempoolRemovalReason::Expired, None)]
            )
            .is_empty()
    );
    assert_eq!(drain(&mut events).len(), 2);
    assert!(!tracker.is_idle());
    drop((node, shared));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_pool_stream_carries_every_output_and_nothing_runs_without_listeners() {
    let (node, id, path) = pooled("pending-stream");
    let feed = Feed::new(AddressNetwork::Development);
    let mut events = feed.subscribe();
    let mut tracker = PendingTracker::default();

    tracker.queue(id);
    tracker.scan(&node, &feed);
    assert!(drain(&mut events).is_empty());
    assert!(tracker.is_idle());

    feed.listen_mempool();
    tracker.queue(id);
    tracker.scan(&node, &feed);
    let seen = drain(&mut events);
    let [SocketEvent::MempoolTransaction(event)] = seen.as_slice() else {
        panic!("expected one pool event, got {seen:?}");
    };
    assert_eq!(event.outputs.len(), 2);
    tracker.settle(&node, &feed, &[(id, MempoolRemovalReason::Conflict, None)]);
    let removed = drain(&mut events);
    assert!(matches!(
        removed.as_slice(),
        [SocketEvent::MempoolTransactionRemoved(event)] if event.reason == MempoolRemovalReason::Conflict
    ));
    feed.stop_listening_mempool();
    assert!(!feed.wants_pending());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

fn status(
    lifecycle: TransactionLifecycle,
    failure: Option<TransactionFailure>,
) -> TransactionStatus {
    TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(Hash384([1; 48])),
        lifecycle,
        observed_work: None,
        registered_cut: None,
        finalized_cut: (lifecycle == TransactionLifecycle::Finalized).then(|| FinalizedCut {
            height: 12,
            cut_id: Hash384Hex::new(Hash384([2; 48])),
            state_root: Hash384Hex::new(Hash384([3; 48])),
            validator_set_id: Hash384Hex::new(Hash384([4; 48])),
        }),
        failure,
    }
}

#[test]
fn only_a_final_status_ends_a_pending_payment() {
    use MempoolRemovalReason as Reason;
    use TransactionFailure as Failure;
    use TransactionLifecycle as Lifecycle;
    assert_eq!(removal(&status(Lifecycle::Registered, None)), None);
    assert_eq!(removal(&status(Lifecycle::Receiving, None)), None);
    assert_eq!(
        removal(&status(Lifecycle::Finalized, None)),
        Some((Reason::Finalized, Some(12)))
    );
    for (failure, reason) in [
        (Failure::Expired, Reason::Expired),
        (Failure::Dropped, Reason::Evicted),
        (Failure::Conflict, Reason::Conflict),
        (Failure::NoEffect, Reason::Rejected),
        (Failure::Invalid, Reason::Rejected),
    ] {
        assert_eq!(
            removal(&status(Lifecycle::Failed, Some(failure))),
            Some((reason, None))
        );
    }
}

#[tokio::test]
async fn the_pending_snapshot_lists_what_the_pool_owes_an_address() {
    let (node, id, path) = pooled("pending-route");
    let chain = node.shared_engine().read().unwrap().chain().clone();
    let anchor = node.shared_engine().read().unwrap().work_anchor();
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, feed) = build(node, signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, anchor).unwrap());
    let ask = |addresses: Vec<String>| {
        let router = router.clone();
        async move {
            let mut request = Request::post("/v1/mempool/pending")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "api_version": 1, "addresses": addresses }).to_string(),
                ))
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };
    let address = Address::new(payee()).to_text(AddressNetwork::Development);
    let (status, answer) = ask(vec![address.clone()]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["entries"][0]["address"], address.as_str());
    assert_eq!(
        answer["entries"][0]["transaction_id"],
        Hash384Hex::new(id).to_string()
    );
    assert_eq!(answer["entries"][0]["outputs"][0]["amount"], "700");

    let stranger = Address::new(SpendLock::key_mldsa65([0x99; 40]).unwrap())
        .to_text(AddressNetwork::Development);
    let (_, empty) = ask(vec![stranger]).await;
    assert_eq!(empty["entries"].as_array().map(Vec::len), Some(0));
    let (status, _) = ask(vec![address; 65]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}
