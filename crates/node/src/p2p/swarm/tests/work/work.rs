use super::super::session::{CutRangeAcceptance, PeerSession, RelayLimits};
use super::*;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{advance_with_receipt, directory, engine};
use crate::p2p::{P2P_WIRE_VERSION, node_auth::NodeIdentityId, wire::Hello};
use std::{sync::Arc, time::Instant};

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn session_for(node: &NodeHost, identity: u8, remote: Hello) -> PeerSession {
    let mut session = PeerSession::new(RelayLimits::for_rules(node.rules().unwrap()));
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([identity; 32]))
        .unwrap();
    assert!(
        !session.accept_hello(node, remote).unwrap(),
        "the pre-pruning status can bridge the requester head"
    );
    session
}

#[test]
fn retention_advancing_after_hello_never_serves_stale_cuts() {
    let source_path = directory("work-retention-race-source");
    let client_path = directory("work-retention-race-client");
    let mut source_engine = engine(&source_path);
    advance_with_receipt(&mut source_engine);
    advance_with_receipt(&mut source_engine);
    let source = NodeHost::new(Arc::new(EngineLock::new(source_engine)));
    let client = NodeHost::new(Arc::new(EngineLock::new(engine(&client_path))));
    let client_head = client.head().unwrap();
    let advertised = source.try_sync_status().unwrap();
    assert_eq!(advertised.history_floor, 0);
    assert!(
        !source.try_cuts_from(1, 1).unwrap().is_empty(),
        "the source initially has the range it advertises"
    );
    let hello = Hello {
        version: P2P_WIRE_VERSION,
        chain_id: source.chain_id().unwrap(),
        height: advertised.head.height(),
        tip: advertised.head.cut_id(),
        history_floor: advertised.history_floor,
        storage: advertised.storage,
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    };
    let mut stale_source = session_for(&client, 1, hello);
    let PeerMessage::GetCuts {
        from_height,
        from_cut_id,
        maximum,
    } = stale_source.request_sync(&client).unwrap().unwrap()
    else {
        panic!("the advertised source is asked for its retained range");
    };
    assert_eq!(from_height, 1);
    assert_eq!(from_cut_id, client_head.cut_id());

    let store = source.chain_store().unwrap();
    assert!(store.store().forget_history_at(1).unwrap());
    store.note_unservable_history(1).unwrap();
    assert_eq!(source.try_sync_status().unwrap().history_floor, 1);

    let PeerMessage::Cuts { cuts } =
        cuts_response(&source, from_height, from_cut_id, maximum).unwrap()
    else {
        panic!("cut serving returns a cut-range response");
    };
    assert!(
        cuts.is_empty(),
        "the serving worker re-reads retention instead of using the stale Hello floor"
    );
    assert_eq!(
        stale_source.accept_cuts(&client, cuts).unwrap(),
        CutRangeAcceptance::EmptyAhead,
        "the requester cannot accept the obsolete advertised range"
    );
    assert!(
        !stale_source.can_bridge_local_head_at(client_head.height(), Instant::now()),
        "the stale source is cooled before another range request"
    );
    assert!(
        stale_source.request_sync(&client).unwrap().is_none(),
        "the requester does not spin on the stale source"
    );

    let mut alternate = session_for(&client, 2, hello);
    assert!(
        matches!(
            alternate.request_sync(&client).unwrap(),
            Some(PeerMessage::GetCuts { .. })
        ),
        "an independent source remains eligible for the runner fallback"
    );

    drop(store);
    drop(source);
    drop(client);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(client_path);
}

#[test]
fn a_history_worker_waits_for_the_install_boundary_and_reads_the_fresh_floor() {
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;

    let path = directory("work-history-waits-for-install");
    let mut source_engine = engine(&path);
    let first = advance_with_receipt(&mut source_engine)
        .payload
        .announcement();
    let second = advance_with_receipt(&mut source_engine)
        .payload
        .announcement();
    let source = NodeHost::new(Arc::new(EngineLock::new(source_engine)));
    let cached = source.try_sync_status().unwrap();
    assert_eq!(cached.history_floor, 0);
    let store = source.chain_store().unwrap();
    assert!(store.store().forget_history_at(1).unwrap());
    store.note_unservable_history(1).unwrap();

    let held = Arc::new(Barrier::new(2));
    let (release, released) = mpsc::channel();
    let held_store = store.store().clone();
    let held_barrier = Arc::clone(&held);
    let owner = std::thread::spawn(move || {
        held_store.with_install_lock_for_test(|| {
            held_barrier.wait();
            released.recv().unwrap();
        });
    });
    held.wait();

    let started = Arc::new(Barrier::new(2));
    let worker_started = Arc::clone(&started);
    let worker_source = source.clone();
    let (completed, completion) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        worker_started.wait();
        // Hold the nonblocking path busy even if the worker starts after unlock.
        // The real mutex still exercises the waiting path.
        let outcome = worker_source.with_busy_sync_status_for_test(|| {
            let retained = cuts_response(&worker_source, 2, first.candidate.id(), 2);
            let pruned = cuts_response(&worker_source, 1, cached.head.cut_id(), 2);
            (retained, pruned)
        });
        completed.send(outcome).unwrap();
    });
    started.wait();
    let early = completion.recv_timeout(Duration::from_millis(100));
    // These are the swarm's nonblocking status reads, independent of the
    // waiting history worker. A cached Hello cannot supply a retention floor.
    let fresh_status_busy = matches!(source.try_sync_status(), Err(HostError::Busy));
    let cached_head_available = source.try_head().is_ok();
    release.send(()).unwrap();
    owner.join().unwrap();
    let waited = matches!(early, Err(mpsc::RecvTimeoutError::Timeout));
    let outcome = match early {
        Ok(value) => value,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            completion.recv_timeout(Duration::from_secs(10)).unwrap()
        }
        Err(error) => panic!("history worker disconnected: {error}"),
    };
    worker.join().unwrap();
    assert!(
        waited,
        "the bounded worker waits rather than refusing the live install as busy"
    );
    assert!(
        fresh_status_busy && cached_head_available,
        "the swarm remains nonblocking without reusing an obsolete floor"
    );
    let (Ok(PeerMessage::Cuts { cuts: retained }), Ok(PeerMessage::Cuts { cuts: pruned })) =
        outcome
    else {
        panic!("the worker answers both retained and pruned ranges after the install");
    };
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].candidate.id(), second.candidate.id());
    assert!(
        pruned.is_empty(),
        "the worker must re-read the advanced floor"
    );
    drop(store);
    drop(source);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_history_worker_refuses_a_poisoned_local_engine() {
    let path = directory("work-history-poisoned-engine");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let source = NodeHost::new(Arc::clone(&shared));
    let to_poison = Arc::clone(&shared);
    assert!(
        std::thread::spawn(move || {
            let _guard = to_poison.write().unwrap();
            panic!("poison the test engine");
        })
        .join()
        .is_err()
    );
    assert!(matches!(source.cuts_from(1, 1), Err(HostError::Poisoned)));
    assert!(matches!(
        cuts_response(&source, 1, Hash384::ZERO, 1),
        Err(ResponseError::Unavailable(_))
    ));
    drop(shared);
    drop(source);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn transaction_response_ids_are_checked_before_admission() {
    assert_eq!(
        missing_requested_transactions(&[id(1), id(2), id(3)], &[id(3), id(1)]),
        Some(vec![id(2)])
    );
    assert_eq!(missing_requested_transactions(&[id(1)], &[id(2)]), None);
    assert_eq!(
        missing_requested_transactions(&[id(1)], &[id(1), id(1)]),
        None
    );
}

#[test]
fn a_transaction_that_left_the_pool_does_not_cost_the_others() {
    let lookup = |wanted: Hash384| Ok((wanted == id(2)).then_some(vec![2_u8]));
    let Ok(PeerMessage::Transactions(held)) = held_transactions(vec![id(1), id(2), id(3)], lookup)
    else {
        panic!("the held transaction is answered");
    };
    assert_eq!(held, vec![vec![2_u8]]);
    assert!(matches!(
        held_transactions(vec![id(1), id(3)], lookup),
        Err(ResponseError::Unavailable(_))
    ));
}

#[test]
fn a_busy_engine_is_a_retryable_response() {
    assert!(matches!(
        ResponseError::from(HostError::Busy),
        ResponseError::Busy
    ));
}

#[test]
fn an_unavailable_response_does_not_hide_a_validation_error() {
    assert!(matches!(
        ResponseError::from(HostError::MissingWork),
        ResponseError::Unavailable(_)
    ));
}
