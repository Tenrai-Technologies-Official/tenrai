use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{TEST_MINER_TAG, directory, engine};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::follow::RawWorkPayload;
use crate::chain::work_pool::WorkPoolError;
use crate::p2p::compact_work::LiveWork;
use crate::p2p::host::{Acceptance, LIVE_WORK_ENGINE_WAIT, LiveWorkAdmission, NodeHost};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use tenrai_traidag::{ParentSet, RewardLock, WorkBody, WorkHeader, tag_extranonce};

/// A block that meets the node's target and is in no pool yet, as a peer would send it.
fn peer_block(node: &mut CutEngine) -> RawWorkPayload {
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
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [0x33; 32]).unwrap(),
        )
        .unwrap();
        match node.prepare_live_work(header.clone(), body.clone()) {
            Ok(_) => return RawWorkPayload { header, body },
            Err(CutEngineError::Pool(WorkPoolError::Registration(_))) => {}
            Err(error) => panic!("unexpected work admission error: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

/// Holds the engine's write lock on another thread for `held`, starting before this returns.
fn hold_engine(engine: &Arc<EngineLock<CutEngine>>, held: Duration) -> std::thread::JoinHandle<()> {
    let locked = Arc::new(Barrier::new(2));
    let (engine, signal) = (Arc::clone(engine), Arc::clone(&locked));
    let holder = std::thread::spawn(move || {
        let _guard = engine.write().unwrap();
        signal.wait();
        std::thread::sleep(held);
    });
    locked.wait();
    holder
}

#[test]
fn a_peer_block_waits_out_a_briefly_held_engine() {
    let path = directory("live-raw-wait");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block = peer_block(&mut node);
    let block_id = block.header.block_id();
    let shared = Arc::new(EngineLock::new(node));
    let host = NodeHost::new(Arc::clone(&shared));

    let holder = hold_engine(&shared, LIVE_WORK_ENGINE_WAIT / 4);
    assert!(matches!(
        host.try_submit_live_raw(block),
        LiveWorkAdmission::Accepted(Acceptance::Accepted)
    ));
    holder.join().unwrap();
    assert!(shared.read().unwrap().pool().get(block_id).is_some());
    drop((host, shared));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_peer_block_comes_back_busy_while_the_engine_stays_held() {
    let path = directory("live-raw-busy");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block = peer_block(&mut node);
    let block_id = block.header.block_id();
    let shared = Arc::new(EngineLock::new(node));
    let host = NodeHost::new(Arc::clone(&shared));

    let holder = hold_engine(&shared, LIVE_WORK_ENGINE_WAIT * 3);
    let started = Instant::now();
    let LiveWorkAdmission::Busy(LiveWork::Full(block)) = host.try_submit_live_raw(block) else {
        panic!("the engine was held longer than a block waits for it");
    };
    assert!(started.elapsed() >= LIVE_WORK_ENGINE_WAIT);
    assert!(
        started.elapsed() < LIVE_WORK_ENGINE_WAIT * 2,
        "one wait, then back to the queue"
    );
    holder.join().unwrap();
    assert!(shared.read().unwrap().pool().get(block_id).is_none());

    assert!(matches!(
        host.try_submit_live_raw(block),
        LiveWorkAdmission::Accepted(Acceptance::Accepted)
    ));
    drop((host, shared));
    let _ = std::fs::remove_dir_all(&path);
}
