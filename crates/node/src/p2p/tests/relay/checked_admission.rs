use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{TEST_MINER_TAG, directory, engine};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::follow::RawWorkPayload;
use crate::chain::work_pool::WorkPoolError;
use crate::p2p::compact_work::LiveWork;
use crate::p2p::host::{
    Acceptance, HostError, LIVE_WORK_ENGINE_WAIT, LiveWorkAdmission, NodeHost, is_peer_misconduct,
};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Barrier};
use std::thread::JoinHandle;
use std::time::Instant;
use tenrai_traidag::{ParentSet, RewardLock, WorkBody, WorkHeader, tag_extranonce};

/// A block on the node's anchor whose proof of work meets the target exactly when `meets`.
fn block(node: &mut CutEngine, marker: u8, meets: bool) -> RawWorkPayload {
    let rules = node.chain().rules().genesis().execution_rules();
    let anchor = node.work_anchor().expect("a cut is installed");
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([marker; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [marker; 32]).unwrap(),
        )
        .unwrap();
        let (cache, tenq) = node.prepare_live_header(&header).unwrap();
        if cache.verify(&header, tenq).is_ok() == meets {
            return RawWorkPayload { header, body };
        }
    }
    panic!("no nonce within the probe budget");
}

/// Holds the engine as a cut install does, on another thread, until the sender is dropped.
fn install(engine: &Shared) -> (Sender<()>, JoinHandle<()>) {
    let (release, released) = channel::<()>();
    let (held, holding) = channel();
    let engine = Arc::clone(engine);
    let holder = std::thread::spawn(move || {
        let _guard = engine.write_first().unwrap();
        held.send(()).unwrap();
        let _ = released.recv();
    });
    holding.recv().unwrap();
    (release, holder)
}

fn accepted(admission: &LiveWorkAdmission) -> bool {
    matches!(admission, LiveWorkAdmission::Accepted(Acceptance::Accepted))
}

type Shared = Arc<EngineLock<CutEngine>>;

/// A node with a block of the anchor taken already, so its check is kept, and more blocks.
fn node_with(label: &str, more: &[(u8, bool)]) -> (Shared, NodeHost, Vec<RawWorkPayload>, PathBuf) {
    let path = directory(label);
    let mut node = engine(&path);
    node.advance().unwrap();
    let first = block(&mut node, 0x40, true);
    let blocks = more
        .iter()
        .map(|(marker, meets)| block(&mut node, *marker, *meets))
        .collect();
    let shared = Arc::new(EngineLock::new(node));
    let host = NodeHost::new(Arc::clone(&shared));
    assert!(accepted(&host.try_submit_live_raw(first)));
    (shared, host, blocks, path)
}

fn remove(shared: Shared, host: NodeHost, path: PathBuf) {
    drop((host, shared));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_block_checked_while_a_cut_installs_comes_back_at_once_with_its_check() {
    let (shared, host, mut blocks, path) = node_with("checked-install", &[(0x41, true)]);
    let second = blocks.remove(0);
    let second_id = second.header.block_id();

    let (release, holder) = install(&shared);
    let started = Instant::now();
    let LiveWorkAdmission::Busy(checked @ LiveWork::Checked(_)) = host.try_submit_live_raw(second)
    else {
        panic!("the block was checked against the kept anchor and waits for the install");
    };
    assert!(
        started.elapsed() < LIVE_WORK_ENGINE_WAIT,
        "it did not stand in line behind the install"
    );
    drop(release);
    holder.join().unwrap();

    assert!(accepted(&host.try_submit_live_work(checked)));
    assert!(shared.read().unwrap().pool().get(second_id).is_some());
    remove(shared, host, path);
}

#[test]
fn a_block_that_fails_a_kept_check_is_turned_down_only_at_the_head() {
    let (shared, host, mut blocks, path) = node_with("checked-kept-failure", &[(0x42, false)]);
    let bad = blocks.remove(0);

    let (release, holder) = install(&shared);
    let LiveWorkAdmission::Busy(LiveWork::Full(bad)) = host.try_submit_live_raw(bad) else {
        panic!("a block that fails a kept check waits to be checked at the head");
    };
    drop(release);
    holder.join().unwrap();

    let LiveWorkAdmission::Rejected(error) = host.try_submit_live_raw(bad) else {
        panic!("checked at the head, the block is turned down");
    };
    assert!(is_peer_misconduct(&error), "{error}");
    remove(shared, host, path);
}

#[test]
fn a_checked_block_is_taken_after_the_head_moved() {
    let (shared, host, mut blocks, path) = node_with("checked-head-moved", &[(0x43, true)]);
    let second = blocks.remove(0);
    let second_id = second.header.block_id();

    let (release, holder) = install(&shared);
    let LiveWorkAdmission::Busy(checked @ LiveWork::Checked(_)) = host.try_submit_live_raw(second)
    else {
        panic!("the block waits for the install");
    };
    drop(release);
    holder.join().unwrap();
    shared.write().unwrap().advance().unwrap();

    assert!(accepted(&host.try_submit_live_work(checked)));
    assert!(shared.read().unwrap().pool().get(second_id).is_some());
    remove(shared, host, path);
}

#[test]
fn two_workers_with_the_same_block_take_it_once() {
    let markers = (0x50..0x55)
        .map(|marker| (marker, true))
        .collect::<Vec<_>>();
    let (shared, host, blocks, path) = node_with("checked-race", &markers);
    for block in blocks {
        let id = block.header.block_id();
        let start = Arc::new(Barrier::new(2));
        let workers = (0..2)
            .map(|_| {
                let (host, block, start) = (host.clone(), block.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.wait();
                    host.try_submit_live_raw(block)
                })
            })
            .collect::<Vec<_>>();
        let answers = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(answers.iter().filter(|answer| accepted(answer)).count(), 1);
        assert!(answers.iter().all(|answer| matches!(
            answer,
            LiveWorkAdmission::Accepted(_)
                | LiveWorkAdmission::Busy(_)
                | LiveWorkAdmission::Rejected(HostError::Engine(CutEngineError::Pool(
                    WorkPoolError::Duplicate
                )))
        )));
        assert!(shared.read().unwrap().pool().get(id).is_some());
    }
    remove(shared, host, path);
}
