use super::super::{QueueLimits, VerifiedRawWork, WorkPoolError};
use crate::chain::engine::{
    CutEngine,
    tests::{directory, engine, mine_to},
};
use tenrai_primitives::Hash384;

/// A pool that holds two blocks and is full, plus a third one that is known but not held.
fn full_pool(name: &str) -> (std::path::PathBuf, CutEngine, [Hash384; 2], VerifiedRawWork) {
    let path = directory(name);
    let mut node = engine(&path);
    node.advance().unwrap();
    let first = mine_to(&mut node, 2, [41; 40], 0);
    let second = mine_to(&mut node, 2, [42; 40], 0);
    let third = mine_to(&mut node, 2, [43; 40], 0);
    let missing = {
        let pool = node.pool();
        pool.copy_verified(pool.get(third).unwrap())
    };
    node.pool_mut().release([third]);
    let held_bytes = node.pool().encoded_bytes;
    node.pool_mut().limits = QueueLimits {
        max_entries: 2,
        max_encoded_bytes: held_bytes,
    };
    (path, node, [first, second], missing)
}

#[test]
fn a_full_pool_takes_work_a_proposal_names() {
    let (path, mut node, held, missing) = full_pool("work-pool-wanted");
    let wanted_id = missing.header.block_id();
    assert!(matches!(
        node.pool().preflight_live_header(2, &missing.header),
        Err(WorkPoolError::Full)
    ));

    assert_eq!(
        node.pool_mut().want(2, [wanted_id, held[0]]),
        vec![wanted_id]
    );
    let prepared = node
        .prepare_live_work(missing.header, missing.body)
        .unwrap();
    assert!(held.iter().all(|id| node.pool().get(*id).is_some()));
    assert!(node.pool().get(wanted_id).is_none());
    node.commit_live_work(prepared.authorize().unwrap())
        .unwrap();
    assert!(node.pool().get(wanted_id).is_some());
    assert!(node.pool().get(held[0]).is_some());
    assert!(node.pool().get(held[1]).is_none());
    assert_eq!(node.pool().len(), 2);
    assert_eq!(node.pool().wanted.len(), 2, "kept while the proposal waits");
    assert!(node.pool_mut().want(2, []).is_empty());
    assert!(node.pool().wanted.is_empty());

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn no_named_block_is_pushed_out_for_another() {
    let (path, mut node, held, missing) = full_pool("work-pool-wanted-all-named");
    let id = missing.header.block_id();
    // Room for three names, but the bytes of two blocks: the pool is full of named work.
    node.pool_mut().limits.max_entries = 3;

    assert_eq!(node.pool_mut().want(2, [id, held[0], held[1]]), vec![id]);
    assert!(matches!(
        node.pool().plan_live_admission(&missing),
        Err(WorkPoolError::ByteBudget)
    ));
    assert!(held.iter().all(|held| node.pool().get(*held).is_some()));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn work_nobody_asked_for_never_pushes_anything_out() {
    let (path, node, held, missing) = full_pool("work-pool-unwanted");

    assert!(matches!(
        node.pool().plan_live_admission(&missing),
        Err(WorkPoolError::Full)
    ));
    assert!(held.iter().all(|held| node.pool().get(*held).is_some()));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn work_already_in_a_cut_queue_is_never_pushed_out() {
    let (path, mut node, held, missing) = full_pool("work-pool-wanted-protected");
    let id = missing.header.block_id();
    node.pool_mut().mark_available(held).unwrap();
    node.pool_mut().want(2, [id]);

    assert!(matches!(
        node.pool().plan_live_admission(&missing),
        Err(WorkPoolError::Full)
    ));
    assert!(held.iter().all(|held| node.pool().get(*held).is_some()));

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

fn ids(gone: Vec<super::super::ExpiredWork>) -> Vec<Hash384> {
    gone.into_iter().map(|work| work.block_id).collect()
}

#[test]
fn a_certified_cut_pushes_out_the_newest_work_it_does_not_name() {
    let (path, mut node, held, missing) = full_pool("work-pool-room-for-cut");
    let staged = std::slice::from_ref(&missing);
    let newest = *held
        .iter()
        .max_by_key(|id| (node.pool().admitted[*id].admitted_at_height, **id))
        .unwrap();
    let older = held.into_iter().find(|id| *id != newest).unwrap();
    let room = |node: &CutEngine, named: Vec<Hash384>| {
        ids(node.pool().room_for_cut(&[], staged, named).unwrap())
    };

    assert_eq!(room(&node, vec![]), vec![newest]);
    assert_eq!(
        room(&node, vec![newest]),
        vec![older],
        "held work the cut admits stays"
    );
    node.pool_mut().want(2, [newest]);
    assert_eq!(room(&node, vec![]), vec![older], "wanted work goes last");
    assert_eq!(
        room(&node, vec![older]),
        vec![newest],
        "but a final cut comes first"
    );
    assert!(room(&node, held.to_vec()).is_empty());
    assert!(matches!(
        node.pool().can_replace_verified_batch([], staged),
        Err(WorkPoolError::Full)
    ));
    node.pool_mut().mark_available([older]).unwrap();
    assert_eq!(
        room(&node, vec![]),
        vec![newest],
        "queued work never gives way"
    );

    let gone = node.pool().room_for_cut(&[], staged, []).unwrap();
    node.pool()
        .can_replace_verified_batch(gone.iter().map(|work| work.block_id), staged)
        .unwrap();
    node.pool_mut().give_way(&gone);
    node.pool_mut()
        .replace_verified_batch_prechecked([], vec![missing.clone()]);
    assert!(node.pool().get(newest).is_none());
    assert!(node.pool().get(older).is_some());
    assert!(node.pool().get(missing.header.block_id()).is_some());

    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
