use super::*;
use crate::StorageConfig;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{
    CutEngine,
    tests::{manifest, prepare_signer, seats},
};
use crate::chain::follow::RawWorkPayload;
use crate::p2p::host::CommittedRoots;
use crate::p2p::swarm::{runner::hello_at, sync_serve::HistoricalServeWorkers};
use crate::p2p::wire::WireLimits;
use std::{collections::BTreeMap, path::Path};
use tenrai_traidag::FinalizedHead;

fn profile(mode: StorageMode) -> StorageConfig {
    match mode {
        StorageMode::Full => StorageConfig::default(),
        StorageMode::Pruned => StorageConfig::pruned(1).unwrap(),
        StorageMode::Archive => StorageConfig {
            mode,
            ..StorageConfig::default()
        },
    }
}

fn open(path: &Path, mode: StorageMode, validator: bool) -> NodeHost {
    let store = ChainStore::open_with_storage_mode(path, &manifest(), profile(mode)).unwrap();
    let engine = CutEngine::new(store, if validator { seats() } else { Vec::new() }).unwrap();
    if validator {
        prepare_signer(&engine);
    }
    NodeHost::new(Arc::new(EngineLock::new(engine)))
}

fn wire(message: PeerMessage) -> PeerMessage {
    let limits = WireLimits::for_rules(manifest().build().unwrap().0);
    PeerMessage::decode(&message.encode(), limits).unwrap()
}

const MODES: [StorageMode; 3] = [StorageMode::Full, StorageMode::Archive, StorageMode::Pruned];

struct History {
    hello: Hello,
    cuts: Vec<CutAnnouncement>,
    bodies: BTreeMap<Hash384, RawWorkPayload>,
    expected: FinalizedHead,
    roots: CommittedRoots,
}

// Record the replies first. No listener or signing service runs during replay.
fn history(from: StorageMode, from_validator: bool) -> History {
    let path = directory("offline-range-source");
    let mut chain = engine(&path);
    advance_with_receipt(&mut chain);
    mine_to(&mut chain, 2, [7; 40], 0);
    for _ in 1..4 {
        advance_with_receipt(&mut chain);
    }
    drop(chain);
    let host = open(&path, from, from_validator);
    let status = host.try_sync_status().unwrap();
    let hello = hello_at(&host, status, false);
    assert_eq!(hello.storage.mode, from);
    let expected = host.head().unwrap();
    let roots = host.finalized_roots().unwrap();
    let mut workers = HistoricalServeWorkers::for_role(from_validator);
    let peer = NodeIdentityId::from_bytes([1; 32]);
    assert!(workers.reserve(peer));
    let cuts = host.cuts_from(1, 4).unwrap();
    assert_eq!(cuts.len(), 4);
    let mut bodies = BTreeMap::new();
    for id in cuts.iter().flat_map(|c| c.registrations.iter().copied()) {
        bodies.insert(id, host.work(id).unwrap().unwrap());
    }
    assert!(!bodies.is_empty());
    assert!(workers.release(peer));
    drop(host);
    std::fs::remove_dir_all(&path).unwrap();
    History {
        hello,
        cuts,
        bodies,
        expected,
        roots,
    }
}

fn receive_work(
    session: &mut PeerSession,
    node: &NodeHost,
    bodies: &BTreeMap<Hash384, RawWorkPayload>,
) -> usize {
    let mut received = 0;
    while let Some(ask) = session.take_next_work_request() {
        let PeerMessage::GetWork { ids } = wire(ask.message()) else {
            unreachable!()
        };
        let data = ids.iter().map(|id| bodies[id].clone()).collect();
        let PeerMessage::Work(work) = wire(PeerMessage::Work(data)) else {
            unreachable!()
        };
        assert_eq!(ask.tickets.len(), work.len());
        for (ticket, raw) in ask.tickets.into_iter().zip(work) {
            assert!(matches!(
                session.accept_work_for(ticket, raw).unwrap(),
                WorkResponse::Accepted
            ));
        }
        while let Some(item) = session.take_ready_work_validation().unwrap() {
            node.submit_sync_work(
                item.ticket.cut_id,
                item.raw.header,
                item.raw.body,
                item.ticket.cut_height,
            )
            .unwrap();
            session
                .work_applied(item.ticket, Duration::ZERO, Default::default())
                .unwrap();
            received += 1;
        }
    }
    received
}

fn resume(data: &History, node: &NodeHost, last: u64) -> usize {
    let History {
        hello,
        cuts,
        bodies,
        ..
    } = data;
    let mut received = 0;
    let mut session = PeerSession::new(test_relay_limits());
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([1; 32]))
        .unwrap();
    let PeerMessage::Hello(advert) = wire(PeerMessage::Hello(*hello)) else {
        unreachable!()
    };
    assert!(!session.accept_hello(node, advert).unwrap());
    while node.head().unwrap().height() < last {
        let before = node.head().unwrap();
        assert!(
            session
                .source_preference_at(before.height(), node.storage_capability().mode)
                .is_some()
        );
        let request = session.request_sync(node).unwrap().unwrap();
        let PeerMessage::GetCuts {
            from_height,
            from_cut_id,
            maximum,
        } = wire(request)
        else {
            unreachable!()
        };
        assert_eq!(from_height, before.height() + 1);
        assert_eq!(from_cut_id, before.cut_id());
        let first = before.height() as usize;
        let end = (first + usize::from(maximum)).min(last as usize);
        let PeerMessage::Cuts { cuts: range } = wire(PeerMessage::Cuts {
            cuts: cuts[first..end].to_vec(),
        }) else {
            unreachable!()
        };
        assert_eq!(
            session.accept_cuts(node, range).unwrap(),
            CutRangeAcceptance::Accepted
        );
        for _ in first..end {
            received += receive_work(&mut session, node, bodies);
            let ReadyCut::Ready(ready) = session.ready_cut(node).unwrap() else {
                panic!("incomplete range")
            };
            assert_eq!(node.submit_cut(ready).unwrap(), Acceptance::Accepted);
            session.cut_applied(node).unwrap();
        }
        assert_eq!(node.head().unwrap().height(), end as u64);
    }
    assert_eq!(node.head().unwrap().height(), last);

    received
}

fn run_all_pairs() {
    for from in MODES {
        for from_validator in [false, true] {
            let data = history(from, from_validator);
            for to in MODES {
                for validator in [false, true] {
                    let path = directory("offline-range-receiver");
                    let mut received = 0;
                    for last in [1, 3, 4] {
                        let node = open(&path, to, validator);
                        assert_eq!(node.storage_capability().mode, to);
                        received += resume(&data, &node, last);
                    }
                    let node = open(&path, to, validator);
                    assert!(received > 0);
                    assert_eq!(node.head().unwrap(), data.expected);
                    assert_eq!(node.finalized_roots().unwrap(), data.roots);
                    eprintln!(
                        "PAIR {from:?} {from_validator} -> {to:?} {validator} cuts=4 bodies={received} reopen=true roots=true"
                    );
                    drop(node);
                    std::fs::remove_dir_all(path).unwrap();
                }
            }
        }
    }
}

#[test]
fn offline_storage_roles_follow_and_reopen() {
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(run_all_pairs)
        .unwrap()
        .join()
        .unwrap();
}
