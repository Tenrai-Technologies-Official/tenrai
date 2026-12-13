use super::*;
use crate::p2p::codec::{WireRequest, WireResponse};
use crate::p2p::swarm::request_tracker::{PendingRequest, ProtocolLane};
use libp2p::request_response::{Event, Message};
use std::time::{Duration, Instant};
use tenrai_traidag_storage::PruningPolicy;

async fn deliver(fixture: &Fixture, peer: PeerId, remote: Hello, identity: u8, tracked: bool) {
    // Each injection is an independent authenticated session. A real accepted response may
    // queue its next sync request, which must not consume a later test case's capacity.
    let mut swarm = swarm(&fixture.node);
    let mut runner = state(&fixture.node, &fixture.path, *swarm.local_peer_id());
    runner.sessions.insert(
        peer,
        authenticated_session(fixture, remote.height, identity),
    );
    let request = PeerMessage::Hello(remote);
    let id = swarm
        .behaviour_mut()
        .sync
        .send_request(&peer, WireRequest::from(PeerMessage::Hello(remote)));
    if tracked {
        assert!(runner.requests.insert(
            ProtocolLane::Sync,
            id,
            PendingRequest::sync(peer, &request).unwrap()
        ));
    }
    super::super::super::sync_lane::handle_sync_event(
        &fixture.node,
        &mut swarm,
        &mut runner,
        &queues(),
        Event::Message {
            peer,
            connection_id: ConnectionId::new_unchecked(1),
            message: Message::Response {
                request_id: id,
                response: WireResponse(PeerMessage::Hello(remote)),
            },
        },
    );
    tokio::time::timeout(
        Duration::from_secs(3),
        crate::p2p::bootstrap_server::drain_transfer_acknowledgments_for_test(
            &fixture.node.chain_store().unwrap(),
        ),
    )
    .await
    .unwrap();
}

/// The handler uses genuine finalized local cuts. This unit fixture starts after node
/// authentication; actual identity handshakes and package delivery are covered by TCP tests.
#[tokio::test]
// The fixture lock keeps the other engine tests out for the whole test, its awaits included.
#[allow(clippy::await_holding_lock)]
async fn an_authenticated_hello_response_releases_only_its_own_canonical_package_lease() {
    let _fixture_lock = ENGINE_FIXTURE_LOCK.lock().unwrap();
    let path = directory("runner-bootstrap-response-ack");
    let mut engine = engine(&path);
    for _ in 0..3 {
        advance_with_receipt(&mut engine);
    }
    let fixture = Fixture {
        node: NodeHost::new(Arc::new(EngineLock::new(engine))),
        cuts: Vec::new(),
        path,
    };
    let chain = fixture.node.chain_store().unwrap();
    let store = chain.store();
    store
        .configure_retention_transfer_policy(
            chain.genesis(),
            chain.rules(),
            PruningPolicy::new(2, 2_500).unwrap(),
            PruningPolicy::new(7, 2_500).unwrap(),
        )
        .unwrap();
    // Use the local installed binding as the test boundary.
    let manifest = Hash384([0x81; 48]);
    store.record_retention_package_install(1, manifest).unwrap();
    assert!(
        store
            .begin_retention_transfer(chain.genesis(), [1; 32], 1, manifest, true)
            .unwrap()
    );
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![1]);

    // A physical chunk-progress write must not drop this one canonical head ACK.
    let occupied_progress = crate::p2p::bootstrap_server::occupy_transfer_progress_for_test();
    let peer = PeerId::random();
    let head = fixture.node.head().unwrap();
    let remote = Hello {
        version: crate::p2p::P2P_WIRE_VERSION,
        chain_id: head.chain_id(),
        height: head.height(),
        tip: head.cut_id(),
        history_floor: 0,
        storage: Default::default(),
        catching_up: false,
        rules: fixture.node.rules_announcement(),
    };
    deliver(&fixture, peer, remote, 2, true).await;
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![1]);
    deliver(&fixture, peer, remote, 1, false).await;
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![1]);
    let wrong_old_cut = Hello {
        height: 2,
        tip: Hash384([0xff; 48]),
        ..remote
    };
    deliver(&fixture, peer, wrong_old_cut, 1, true).await;
    assert_eq!(store.retained_transfer_packages().unwrap(), vec![1]);

    // The matching canonical ACK uses its own bounded physical worker.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !store.retained_transfer_packages().unwrap().is_empty() {
        assert!(
            Instant::now() < deadline,
            "accepted Hello responses never acknowledged the package"
        );
        deliver(&fixture, peer, remote, 1, true).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop((occupied_progress, chain));
    fixture.close();
}
