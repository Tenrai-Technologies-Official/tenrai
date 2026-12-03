use super::*;

/// Runs cuts until the anchor bucket that holds `expected` blocks has paid.
fn run_until_paid(engine: &mut CutEngine, budget: usize) -> Vec<tenrai_traidag::PaidWork> {
    let mut paid = Vec::new();
    for _ in 0..budget {
        paid.extend(engine.advance_detailed().unwrap().paid);
        if !paid.is_empty() {
            break;
        }
    }
    paid
}

#[test]
fn several_blocks_from_one_miner_each_get_their_own_reward() {
    let path = directory("many-blocks");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    let (first, first_nonce) = mine_from(&mut engine, 2, [7; 40], 0, 0);
    let (second, _) = mine_from(&mut engine, 2, [7; 40], 0, first_nonce + 1);
    let third = mine_to(&mut engine, 2, [7; 40], 2);
    assert_eq!(engine.pool().len(), 3, "three distinct blocks");
    assert_ne!(first, second);
    assert_ne!(second, third);

    let paid = run_until_paid(&mut engine, REGISTRATION_WINDOW_PROBE);
    let mut blocks: Vec<_> = paid.iter().map(|entry| entry.block_id).collect();
    blocks.sort_unstable();
    let mut expected = vec![first, second, third];
    expected.sort_unstable();
    assert_eq!(blocks, expected, "every block is paid once");

    let mut outpoints: Vec<_> = paid.iter().map(|entry| entry.outpoint).collect();
    outpoints.sort_unstable();
    outpoints.dedup();
    assert_eq!(outpoints.len(), 3, "reward outpoints never collide");

    let mut more = Vec::new();
    for _ in 0..4 {
        more.extend(engine.advance_detailed().unwrap().paid);
    }
    assert!(more.is_empty(), "no block is paid a second time");
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_miner_may_use_the_lock_that_already_holds_genesis_funds() {
    let path = directory("shared-lock");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    // 0x11 is the manifest's validator owner lock and its self-bond address.
    let block_id = mine_to(&mut engine, 2, [0x11; 40], 0);
    let paid = run_until_paid(&mut engine, REGISTRATION_WINDOW_PROBE);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].block_id, block_id);

    let view = engine
        .chain()
        .store()
        .finalized_state(engine.chain().genesis(), engine.chain().rules())
        .unwrap();
    let reader = view.state_nodes();
    let utxos = tenrai_traidag::UtxoMap::from_root(view.state().utxo().root());
    let reward = utxos.get(&reader, paid[0].outpoint).unwrap();
    assert!(
        reward.is_some(),
        "the reward output exists on its own outpoint"
    );
    assert_eq!(
        reward.unwrap().amount(),
        paid[0].amount,
        "staking with the same lock does not change the mining reward"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_same_work_cannot_be_admitted_twice() {
    let path = directory("replay");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let block_id = mine(&mut engine, 2);

    let held = engine.pool().get(block_id).expect("held work").clone();
    let error = engine
        .pool_mut()
        .admit_raw_at(2, held.header.clone(), held.body.clone())
        .expect_err("a held block cannot be admitted again");
    assert!(matches!(error, WorkPoolError::Duplicate), "{error}");

    engine.advance().unwrap();
    let error = engine
        .pool_mut()
        .admit_raw_at(3, held.header, held.body)
        .expect_err("a registered block cannot re-enter the queue");
    assert!(
        matches!(
            error,
            WorkPoolError::Duplicate | WorkPoolError::Registration(_)
        ),
        "{error}"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

/// Rebuilds a held block's header with one field replaced.
pub(super) fn tampered(
    engine: &CutEngine,
    block_id: Hash384,
    reward: Option<[u8; 40]>,
    nonce: Option<[u8; 32]>,
) -> (WorkHeader, WorkBody) {
    let held = engine.pool().get(block_id).expect("held work").clone();
    let header = held.header;
    let rebuilt = WorkHeader::new(
        header.chain_id(),
        header.work_ref(),
        header.parents_root(),
        header.payload_root(),
        header.payload_length(),
        header.payload_mass(),
        reward.map_or(header.reward_lock(), |bytes| {
            RewardLock::key_mldsa65(bytes).unwrap()
        }),
        nonce.unwrap_or(header.nonce()),
        header.extranonce(),
    )
    .unwrap();
    (rebuilt, held.body)
}

#[test]
fn redirecting_the_reward_lock_invalidates_the_proof_of_work() {
    let path = directory("reward-theft");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let block_id = mine(&mut engine, 2);

    let (stolen, body) = reward_redirect_without_valid_proof(&engine, block_id);
    assert_ne!(
        stolen.block_id(),
        block_id,
        "the lock is bound by the block ID"
    );
    let error = engine
        .pool_mut()
        .admit_raw_at(2, stolen, body)
        .expect_err("a redirected reward must not be admitted");
    assert!(
        matches!(error, WorkPoolError::Registration(_)),
        "unexpected error: {error}"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

fn reward_redirect_without_valid_proof(
    engine: &CutEngine,
    block_id: Hash384,
) -> (WorkHeader, WorkBody) {
    let rules = engine.chain().rules().genesis().execution_rules();
    let anchor = engine.work_anchor().expect("a cut must be installed first");
    let resolved = engine
        .pool()
        .anchors()
        .resolve(anchor.work_ref(), anchor.finalized_height() + 1)
        .unwrap();
    let tenq_anchor = rules.tenq_anchor(resolved).unwrap();
    let cache = TenQCache::prepare(tenq_anchor).unwrap();
    let target = tenq_anchor.target().to_be_bytes();

    for marker in 0_u8..=u8::MAX {
        let (header, body) = tampered(engine, block_id, Some([marker; 40]), None);
        if header.block_id() != block_id
            && !TenQCache::meets_target(&cache.evaluate(&header, tenq_anchor).unwrap(), &target)
        {
            return (header, body);
        }
    }
    panic!("every redirected reward lock unexpectedly met the development target");
}

#[test]
fn a_replaced_nonce_must_meet_the_target_on_its_own() {
    let path = directory("nonce-grind");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let block_id = mine(&mut engine, 2);

    let mut refused = 0;
    for candidate in 0_u32..32 {
        let mut nonce = [0_u8; 32];
        nonce[..4].copy_from_slice(&candidate.to_be_bytes());
        nonce[31] = 0xff;
        let (reworked, body) = tampered(&engine, block_id, None, Some(nonce));
        if reworked.block_id() == block_id {
            continue;
        }
        if let Err(error) = engine.pool_mut().admit_raw_at(2, reworked, body) {
            assert!(
                matches!(error, WorkPoolError::Registration(_)),
                "unexpected error: {error}"
            );
            refused += 1;
        }
    }
    assert!(
        refused > 0,
        "a nonce that does not meet the target must be refused"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_outside_its_registration_window_is_refused() {
    let path = directory("window");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let anchor = engine.work_anchor().unwrap();
    let beyond = anchor.finalized_height() + anchor.registration_window_heights() + 1;

    let rules = engine.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        anchor.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [0; 32],
        [0; 32],
    )
    .unwrap();

    let error = engine
        .pool_mut()
        .admit_raw_at(beyond, header.clone(), body.clone())
        .expect_err("a closed window must not admit work");
    assert!(
        matches!(
            error,
            WorkPoolError::Anchor(_) | WorkPoolError::Registration(_)
        ),
        "unexpected error: {error}"
    );

    let error = engine
        .pool_mut()
        .admit_raw_at(anchor.finalized_height(), header, body)
        .expect_err("work cannot register at or before its anchor");
    assert!(
        matches!(
            error,
            WorkPoolError::Anchor(_) | WorkPoolError::Registration(_)
        ),
        "unexpected error: {error}"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_bound_to_another_chain_is_refused() {
    let path = directory("foreign-chain");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let anchor = engine.work_anchor().unwrap();
    let rules = engine.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        Hash384([0xab; 48]),
        anchor.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [0; 32],
        [0; 32],
    )
    .unwrap();
    let block_id = header.block_id();
    let before = (engine.pool().len(), engine.pool().cache_count());
    let error = engine
        .pool_mut()
        .admit_raw_at(2, header, body)
        .expect_err("a foreign chain ID must not be admitted");
    assert!(
        matches!(
            error,
            WorkPoolError::TenQ(tenrai_traidag::TenQError::CacheContextMismatch)
        ),
        "unexpected error: {error}"
    );
    assert_eq!(
        (engine.pool().len(), engine.pool().cache_count()),
        before,
        "foreign-chain work must not change the pool or prepare epoch caches"
    );
    assert!(engine.pool().get(block_id).is_none());
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}
