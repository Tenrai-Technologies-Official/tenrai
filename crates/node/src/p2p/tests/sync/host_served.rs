//! Blocks and transactions this node holds go out without waiting for the engine lock, and a
//! block stays servable while the cut that executes it moves it from the pool to the store.

use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, mine_to};
use crate::chain::restart_tests::{funded_manifest, reopen_with_manifest, signed_payment_to};
use crate::p2p::host::NodeHost;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tenrai_primitives::{Hash384, SpendLock};

/// Runs `read` on another thread while this one holds the engine for writing, as a cut install
/// does, and returns what it read if that took less than a second.
fn read_while_written<T: Send + 'static>(
    host: &NodeHost,
    read: impl FnOnce(NodeHost) -> T + Send + 'static,
) -> Option<T> {
    let shared = host.shared_engine();
    let install = shared.write().unwrap();
    let reader = host.clone();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(read(reader));
    });
    let read = received.recv_timeout(Duration::from_secs(1)).ok();
    drop(install);
    read
}

fn block_ids(works: &[Option<crate::chain::follow::RawWorkPayload>]) -> Vec<Option<Hash384>> {
    works
        .iter()
        .map(|work| work.as_ref().map(|work| work.header.block_id()))
        .collect()
}

#[test]
fn held_and_executed_blocks_are_served_while_a_cut_install_holds_the_engine() {
    let path = directory("host-served-held");
    let mut source = engine(&path);
    let mut executed = None;
    for height in 0..4 {
        if height == 1 {
            executed = Some(mine_to(&mut source, 2, [7; 40], 0));
        }
        source.advance().unwrap();
    }
    let executed = executed.expect("the fixture mines one block before its cuts");
    let held = mine_to(&mut source, 5, [8; 40], 0);
    let host = NodeHost::new(Arc::new(EngineLock::new(source)));
    let ids = vec![held, executed, Hash384::ZERO, held];

    let served = read_while_written(&host, move |host| {
        (host.works(&ids).unwrap(), host.serve_works(&ids).unwrap())
    })
    .expect("blocks go out at once while the engine is held");
    let expected = vec![Some(held), Some(executed), None, Some(held)];
    assert_eq!(
        block_ids(&served.0),
        expected,
        "asked twice, answered twice"
    );
    assert_eq!(block_ids(&served.1), expected);
    let pooled = {
        let shared = host.shared_engine();
        let engine = shared.read().unwrap();
        vec![held, executed]
            .into_iter()
            .map(|id| engine.pool().get(id).is_some())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        pooled,
        vec![true, false],
        "the cuts executed the first block"
    );
    assert_eq!(
        read_while_written(&host, move |host| host
            .try_has_work(&[held, executed])
            .unwrap()),
        Some(pooled),
        "held work is what the pool holds"
    );

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn pooled_transactions_are_served_while_a_cut_install_holds_the_engine() {
    let path = directory("host-served-transactions");
    let fixture = funded_manifest();
    let mut engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    engine.advance().unwrap();
    let spend = signed_payment_to(
        &engine,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        1,
        SpendLock::key_mldsa65([0x91; 40]).unwrap(),
    );
    let host = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let candidate = host
        .decode_transaction_candidate(&spend.canonical_bytes())
        .unwrap();
    host.submit_transaction_candidates(vec![candidate]).unwrap()[0]
        .as_ref()
        .unwrap();
    let id = spend.transaction_id();

    let served = read_while_written(&host, move |host| {
        host.transactions_bytes(&[id, Hash384::ZERO, id]).unwrap()
    })
    .expect("transactions go out at once while the engine is held");
    assert_eq!(
        served,
        vec![
            Some(spend.canonical_bytes()),
            None,
            Some(spend.canonical_bytes())
        ]
    );

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_block_stays_servable_while_the_cuts_that_execute_it_install() {
    let path = directory("host-served-through-installs");
    let mut source = engine(&path);
    source.advance().unwrap();
    let mined = [21, 22, 23].map(|marker| mine_to(&mut source, 2, [marker; 40], 0));
    let host = NodeHost::new(Arc::new(EngineLock::new(source)));
    let stop = Arc::new(AtomicBool::new(false));
    let readers = (0..2)
        .map(|_| {
            let (host, stop) = (host.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut reads = 0_u32;
                while !stop.load(Ordering::Relaxed) {
                    let served = host.works(&mined).unwrap();
                    assert_eq!(
                        block_ids(&served),
                        mined.map(Some).to_vec(),
                        "a mined block is always served, from the pool or from the store"
                    );
                    reads += 1;
                }
                reads
            })
        })
        .collect::<Vec<_>>();
    let shared = host.shared_engine();
    for _ in 0..4 {
        shared.write().unwrap().advance().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        assert!(reader.join().expect("no reader saw a gap") > 0);
    }
    let engine = shared.read().unwrap();
    assert!(
        mined.iter().all(|id| engine.pool().get(*id).is_none()),
        "the cuts executed every mined block"
    );
    drop(engine);

    drop(host);
    let _ = std::fs::remove_dir_all(path);
}
