//! A live block crosses the link as its header and transaction IDs. The receiver takes the
//! transactions from its own mempool and asks the sender only for the ones it lacks.

use crate::p2p::compact_admission_tests::Node;
use crate::p2p::compact_work::LiveWork;
use crate::p2p::host::{Acceptance, LiveWorkAdmission, NodeHost};
use crate::p2p::metrics::MessageClass;
use crate::p2p::resync_tests::{never_accused, peer_entry, spawn_swarm, stop};
use crate::p2p::swarm::trace;
use crate::p2p::swarm_socket_tests::{Transport, exclusive, identity, listen_addr, runtime};
use std::time::Duration;
use tenrai_primitives::Hash384;

// Allow a bounded reconnect when other tests occupy disk or crypto workers.
const MEET: Duration = Duration::from_secs(60);
const ARRIVE: Duration = Duration::from_secs(10);

pub(crate) async fn met(host: &NodeHost) -> bool {
    tokio::time::timeout(MEET, async {
        while !host
            .network_status()
            .peers
            .iter()
            .any(|peer| peer.authenticated && peer.finalized_height.is_some())
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

pub(crate) async fn holds(host: &NodeHost, block_id: Hash384) -> bool {
    tokio::time::timeout(ARRIVE, async {
        while !matches!(host.work(block_id), Ok(Some(_))) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

struct Traffic {
    bodies: u64,
    compact: u64,
    transactions: u64,
    block: u64,
    payment: u64,
}

/// Waits until a whole block came over the sync lane, as the answer to a block asked whole.
async fn whole_block_arrived(host: &NodeHost) -> bool {
    tokio::time::timeout(ARRIVE, async {
        while host.metrics().class(MessageClass::WorkBody).rx_bytes == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

/// Relays one block from a source to a receiver, whose mempool holds its payment or not and
/// whose finality waits for it or not, and measures what crossed the link.
fn relay(label: &str, receiver_pools_payment: bool, wanted: bool) -> Traffic {
    let _guard = exclusive();
    let (mut source, mut receiver) =
        Node::funded(&format!("{label}-source")).twin(&format!("{label}-receiver"));
    let payment = source.payment();
    let payment_bytes = u64::try_from(payment.canonical_bytes().len()).unwrap();
    source.pool(&payment);
    if receiver_pools_payment {
        receiver.pool(&payment);
    }
    let block = source.peer_block(vec![payment]);
    let block_id = block.header.block_id();
    let block_bytes = u64::try_from(block.body.encode().len()).unwrap();
    let (source_host, source_engine, source_path, _) = source.host();
    let (receiver_host, receiver_engine, receiver_path, _) = receiver.host();
    let peers = [
        identity(&source_path).peer_id,
        identity(&receiver_path).peer_id,
    ];
    trace::reset();

    let runtime = runtime();
    let arrived = runtime.block_on(async {
        let source_listen = listen_addr(Transport::Quic);
        let receiver_listen = listen_addr(Transport::Quic);
        let source_entry = peer_entry(&source_path, &source_listen);
        let receiver_entry = peer_entry(&receiver_path, &receiver_listen);
        let server = spawn_swarm(
            source_host.clone(),
            source_path.clone(),
            source_listen,
            vec![receiver_entry],
            "standard",
        );
        let client = spawn_swarm(
            receiver_host.clone(),
            receiver_path.clone(),
            receiver_listen,
            vec![source_entry],
            "standard",
        );
        // Exclude connection setup from the relay timing.
        assert!(
            met(&source_host).await && met(&receiver_host).await,
            "the two nodes never met"
        );
        if wanted {
            receiver_host.request_work(vec![block_id], Vec::new());
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(matches!(
            source_host.try_submit_live_work(LiveWork::Full(block)),
            LiveWorkAdmission::Accepted(Acceptance::Accepted)
        ));
        let submitted = std::time::Instant::now();
        let arrived = holds(&receiver_host, block_id).await;
        eprintln!(
            "{label}: the receiver held the block {:.2} s after the source took it",
            submitted.elapsed().as_secs_f64()
        );
        if wanted {
            assert!(
                whole_block_arrived(&receiver_host).await,
                "the block was not asked whole"
            );
        }
        stop(client).await;
        stop(server).await;
        arrived
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    if !arrived {
        // Report swarm activity and refusals on a late block.
        for (side, host, peer) in [
            ("source", &source_host, peers[0]),
            ("receiver", &receiver_host, peers[1]),
        ] {
            let metrics = host.metrics();
            eprintln!(
                "{label} {side}: busy work transactions {}, busy compact work {}, busy bodies {}, \
                 deferred work transactions {}",
                metrics.rejected_busy(MessageClass::WorkTransactions),
                metrics.rejected_busy(MessageClass::CompactWork),
                metrics.rejected_busy(MessageClass::WorkBody),
                metrics.deferred(MessageClass::WorkTransactions),
            );
            for line in trace::tail(peer, 80) {
                eprintln!("{label} {side}: {line}");
            }
        }
    }
    assert!(arrived, "the receiver never held the block");
    never_accused(&peers);

    let metrics = receiver_host.metrics();
    let traffic = Traffic {
        bodies: metrics.class(MessageClass::WorkBody).rx_bytes,
        compact: metrics.class(MessageClass::CompactWork).rx_bytes,
        transactions: metrics.class(MessageClass::WorkTransactions).rx_bytes,
        block: block_bytes,
        payment: payment_bytes,
    };
    drop((source_host, source_engine, receiver_host, receiver_engine));
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&receiver_path);
    traffic
}

#[test]
fn a_block_whose_transactions_are_pooled_crosses_as_ids_alone() {
    let traffic = relay("compact-relay-pooled", true, false);
    assert_eq!(traffic.bodies, 0, "no full body crossed the link");
    assert_eq!(traffic.transactions, 0, "nothing had to be fetched");
    assert!(traffic.compact > 0);
    assert!(
        traffic.compact * 4 < traffic.block,
        "compact {} bytes for a {} byte body",
        traffic.compact,
        traffic.block
    );
}

#[test]
fn a_missing_transaction_is_the_only_thing_fetched() {
    let traffic = relay("compact-relay-missing", false, false);
    assert_eq!(traffic.bodies, 0, "no full body crossed the link");
    assert!(traffic.compact > 0);
    assert!(traffic.transactions > 0, "the payment came from the sender");
    assert!(
        traffic.transactions <= traffic.payment + 64,
        "fetched {} bytes for a {} byte payment",
        traffic.transactions,
        traffic.payment
    );
}

#[test]
fn a_block_the_finality_waits_for_comes_whole() {
    let traffic = relay("compact-relay-wanted", false, true);
    assert!(
        traffic.bodies >= traffic.block,
        "the whole block crossed: {} bytes for a {} byte body",
        traffic.bodies,
        traffic.block
    );
    assert_eq!(
        traffic.transactions, 0,
        "nothing waited for a second round trip"
    );
}
