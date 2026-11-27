use super::*;

#[test]
fn an_installed_cut_opens_an_anchor_for_work_registration() {
    let path = directory("anchor");
    let mut engine = engine(&path);
    assert!(engine.pool().anchors().is_empty());

    engine.advance().unwrap();
    assert_eq!(
        engine.pool().anchors().len(),
        1,
        "the finalized cut must be registerable against"
    );
    engine.advance().unwrap();
    assert_eq!(engine.pool().anchors().len(), 2);
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

pub(crate) fn mine_for_availability(
    node: &mut CutEngine,
    availability_height: u64,
    body: WorkBody,
) -> Hash384 {
    let rules = node
        .chain()
        .rules()
        .at(availability_height)
        .execution_rules();
    let anchor = node.work_anchor().expect("a cut must be installed first");
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();

    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([0x95; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(
                TEST_MINER_TAG,
                nonce.to_be_bytes().repeat(8).try_into().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let block_id = header.block_id();
        match node.verify_and_authorize_available_raw(availability_height, header, body.clone()) {
            Ok(verified) => {
                node.pool()
                    .can_hold_verified_batch(std::slice::from_ref(&verified))
                    .unwrap();
                node.pool_mut()
                    .hold_verified_batch_prechecked(vec![verified]);
                return block_id;
            }
            Err(CutEngineError::Pool(WorkPoolError::Registration(_))) => continue,
            Err(error) => panic!("availability work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn a_nonempty_availability_carry_is_durable_and_later_registers() {
    let path = directory("availability-carry-restart");
    let fixture = funded_manifest();
    let mut node =
        CutEngine::new(ChainStore::open(&path, &fixture.manifest).unwrap(), seats()).unwrap();
    node.advance().unwrap();

    let rules = node.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![signed_payment_at(
            &node,
            fixture.outpoint,
            fixture.amount,
            &fixture.owner,
            4,
        )],
        rules.work_body(),
    )
    .unwrap();
    let block_id = mine_for_availability(&mut node, 2, body);
    let available = node.advance_detailed().unwrap();
    assert_eq!(
        available
            .payload
            .availability_admissions
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>(),
        vec![block_id]
    );
    let availability_root = node
        .chain()
        .store()
        .finalized_state(node.chain().genesis(), node.chain().rules())
        .unwrap()
        .state()
        .availability_queue_root();
    assert_ne!(availability_root, AvailabilityQueue::empty_root());

    let carried = node.advance_detailed().unwrap();
    assert!(carried.payload.registrations.is_empty());
    assert!(carried.payload.availability_admissions.is_empty());
    let record = node
        .chain()
        .store()
        .cut_availability_record_at(node.chain().rules(), carried.head.height())
        .unwrap()
        .expect("a nonempty availability carry has a durable transition record");
    assert_eq!(
        record.predecessor_availability_queue_root(),
        availability_root
    );
    assert_eq!(record.post_availability_queue_root(), availability_root);
    assert!(record.admitted_block_ids().is_empty());
    assert!(record.selected_block_ids().is_empty());
    assert!(record.retired_block_ids().is_empty());

    drop(node);
    let mut node =
        CutEngine::new(ChainStore::open(&path, &fixture.manifest).unwrap(), seats()).unwrap();
    assert!(
        node.pool().get(block_id).is_some(),
        "restart restores work retained by the unchanged availability queue"
    );
    let registered = node.advance_detailed().unwrap();
    assert_eq!(
        registered
            .payload
            .registrations
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>(),
        vec![block_id]
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn finalized_work_cannot_reenter_a_local_availability_plan() {
    let path = directory("availability-finalized-replay");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine(&mut node, 2);
    let (header, body) = {
        let work = node.pool().get(block_id).unwrap();
        (work.header.clone(), work.body.clone())
    };

    node.advance().unwrap();
    node.advance().unwrap();
    node.advance().unwrap();
    assert!(node.pool().get(block_id).is_none());

    let before = node.chain().finalized_head().unwrap();
    let next_height = before.height() + 1;
    let replay = node
        .pool_mut()
        .verify_available_raw_at(next_height, header, body)
        .expect("a historical raw block remains structurally verifiable");
    node.pool()
        .can_hold_verified_batch(std::slice::from_ref(&replay))
        .unwrap();
    node.pool_mut().hold_verified_batch_prechecked(vec![replay]);

    let outcome = node
        .local_availability_outcome_for_test()
        .expect("the proposal leaves the finalized block out");
    assert!(
        outcome
            .descriptors()
            .iter()
            .all(|descriptor| descriptor.block_id() != block_id)
    );
    node.advance().unwrap();
    assert!(node.chain().finalized_head().unwrap().height() > before.height());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_finalized_block_submitted_again_is_already_known() {
    let path = directory("availability-finalized-resubmit");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine(&mut node, 2);
    let (header, body) = {
        let work = node.pool().get(block_id).unwrap();
        (work.header.clone(), work.body.clone())
    };
    node.advance().unwrap();
    node.advance().unwrap();
    node.advance().unwrap();
    assert!(node.pool().get(block_id).is_none());

    assert!(matches!(
        node.admit_live_work(header, body),
        Err(CutEngineError::Pool(WorkPoolError::Duplicate))
    ));
    assert!(node.pool().get(block_id).is_none());
    let before = node.chain().finalized_head().unwrap();
    node.advance().unwrap();
    assert!(node.chain().finalized_head().unwrap().height() > before.height());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_proposal_after_a_late_cut_names_only_a_little_more_than_a_steady_cut_holds() {
    let interval = Duration::from_millis(2_500);
    let start = std::time::Instant::now();
    let mut pace = CutPace::default();
    assert_eq!(pace.block_cap(250), 250, "nothing is late yet");

    pace.installed(start, interval);
    assert_eq!(pace.block_cap(250), 250);
    pace.installed(start + Duration::from_millis(2_900), interval);
    assert_eq!(pace.block_cap(250), 250, "within a fifth of the interval");
    pace.installed(start + Duration::from_millis(6_000), interval);
    assert_eq!(pace.block_cap(250), 156);
    assert_eq!(pace.block_cap(300), 187);
    assert!(pace.block_cap(250) > 250 / 2, "a backlog still shrinks");

    pace.installed(start + Duration::from_millis(8_500), interval);
    assert_eq!(pace.block_cap(250), 250, "one cut on time lifts it");
}

#[test]
fn each_failed_view_halves_the_blocks_a_proposal_names() {
    let caps = (0..10)
        .map(|view| proposal_block_cap(250, view))
        .collect::<Vec<_>>();
    assert_eq!(caps, [250, 125, 62, 31, 15, 7, 3, 1, 0, 0]);
    assert_eq!(proposal_block_cap(300, 8), 1);
    assert_eq!(proposal_block_cap(300, 9), 0);
    assert_eq!(proposal_block_cap(250, u64::MAX), 0);
}

#[test]
fn later_views_propose_fewer_blocks_down_to_none() {
    let path = directory("availability-shrinking-proposals");
    let mut node = engine(&path);
    node.advance().unwrap();
    for skip in 0..4 {
        mine_to(&mut node, 2, [7; 40], skip);
    }
    assert_eq!(node.pool().len(), 4);

    let named = |view| {
        node.build_local_availability_outcome(view, &|_, _| None)
            .unwrap()
            .descriptors()
            .len()
    };
    assert_eq!(named(0), 4);
    assert_eq!(named(6), 3);
    assert_eq!(named(7), 1);
    assert_eq!(named(8), 0);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_local_proposal_names_only_what_the_quorum_holds() {
    let path = directory("availability-quorum-held");
    let mut node = engine(&path);
    node.advance().unwrap();
    for skip in 0..4 {
        mine_to(&mut node, 2, [7; 40], skip);
    }
    let pending = node.pool().pending_availability_ids();
    assert_eq!(pending.len(), 4);
    let held = pending[..2].iter().copied().collect::<BTreeSet<_>>();

    let named = |quorum: &QuorumFilter<'_>| {
        node.build_local_availability_outcome(0, quorum)
            .unwrap()
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.block_id())
            .collect::<BTreeSet<_>>()
    };
    let seen = std::cell::RefCell::new(Vec::new());
    let narrowed = named(&|committee, candidates| {
        seen.borrow_mut()
            .push((committee.active().len(), candidates.len()));
        Some(held.clone())
    });
    assert_eq!(narrowed, held);
    assert_eq!(
        seen.borrow()[0].1,
        4,
        "the filter sees every settled candidate"
    );
    assert_eq!(
        named(&|_, _| None).len(),
        4,
        "without reports every candidate stays"
    );
    assert!(named(&|_, _| Some(BTreeSet::new())).is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

pub(super) fn block_ids(work: &[RawWorkPayload]) -> Vec<Hash384> {
    work.iter().map(|work| work.header.block_id()).collect()
}

fn availability_queue_len(engine: &CutEngine) -> usize {
    let chain = engine.chain();
    chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .availability_queue()
        .unwrap()
        .entries()
        .len()
}

#[test]
fn work_is_registered_in_the_cut_that_admits_it_and_executed_in_the_next() {
    let path = directory("work");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    let block_id = mine(&mut engine, 2);
    assert_eq!(engine.pool().len(), 1);

    let admitted = engine.advance_detailed().unwrap();
    assert_eq!(admitted.head.height(), 2);
    assert_eq!(
        block_ids(&admitted.payload.availability_admissions),
        vec![block_id]
    );
    assert_eq!(block_ids(&admitted.payload.registrations), vec![block_id]);
    assert_eq!(
        availability_queue_len(&engine),
        0,
        "work registered where it is admitted never waits for availability"
    );
    assert_eq!(
        engine.queue().entries().len(),
        1,
        "the cut must queue the work it admits"
    );
    assert_eq!(
        engine.queue().entries()[0].registered().block_id(),
        block_id
    );

    let executed = engine.advance().unwrap();
    assert_eq!(executed.height(), 3);
    assert!(
        engine.queue().entries().is_empty(),
        "the next cut must execute the queued work"
    );
    assert!(engine.pool().is_empty(), "executed work leaves the pool");
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

fn build_on_copy(copy: &CutEngine) -> Result<CutCandidateBuild, CutEngineError> {
    let receipt = receipt_for_current_head(copy);
    copy.build_receipt_candidate(copy.next_transition_proof()?, receipt)
}

/// Produces a cut the way the development validator does: built on a copy, signed and installed here.
fn advance_on_copy(engine: &mut CutEngine) -> CutOutcome {
    let receipt = receipt_for_current_head(engine);
    let transition = engine.next_transition_proof().unwrap();
    let expected = engine
        .build_receipt_candidate(transition.clone(), receipt.clone())
        .unwrap();
    let builder = engine.builder().unwrap();
    let build = builder
        .build(move |copy| copy.build_receipt_candidate(transition, receipt))
        .unwrap();
    assert_eq!(
        build.candidate(),
        expected.candidate(),
        "the copy must build the same candidate for the same certified availability receipt"
    );
    let certificate = engine.certify_build(&build).unwrap();
    let prepared = builder
        .build(|copy| copy.prepare_certified_candidate(build, certificate))
        .unwrap();
    drop(builder);
    engine.install_candidate(prepared).unwrap()
}

#[test]
fn cuts_built_on_a_copy_carry_work_through_like_cuts_built_in_place() {
    let path = directory("copy");
    let mut engine = engine(&path);
    advance_on_copy(&mut engine);

    let block_id = mine(&mut engine, 2);
    let admitted = advance_on_copy(&mut engine);
    assert_eq!(
        block_ids(&admitted.payload.availability_admissions),
        vec![block_id]
    );
    assert_eq!(block_ids(&admitted.payload.registrations), vec![block_id]);
    assert_eq!(
        engine.queue().entries()[0].registered().block_id(),
        block_id
    );
    let executed = advance_on_copy(&mut engine);
    assert_eq!(executed.head.height(), 3);
    assert!(engine.queue().entries().is_empty());
    assert!(engine.pool().is_empty(), "executed work leaves the pool");
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_that_arrives_while_a_copy_builds_waits_for_the_next_cut() {
    let path = directory("copy-arrival");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    let builder = engine.builder().unwrap();
    let build = builder.build(build_on_copy).unwrap();
    let block_id = mine(&mut engine, 2);
    let certificate = engine.certify_build(&build).unwrap();
    let prepared = builder
        .build(|copy| copy.prepare_certified_candidate(build, certificate))
        .unwrap();
    drop(builder);
    let installed = engine.install_candidate(prepared).unwrap();
    assert!(installed.payload.availability_admissions.is_empty());
    assert!(
        engine.pool().get(block_id).is_some(),
        "work the copy never saw stays in the pool"
    );

    let available = engine.advance_detailed().unwrap();
    assert_eq!(
        available
            .payload
            .availability_admissions
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>(),
        vec![block_id]
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_copy_built_before_the_head_moved_is_refused_unsigned() {
    let path = directory("copy-moved");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    let stale = engine.builder().unwrap().build(build_on_copy).unwrap();
    mine(&mut engine, 2);
    let moved = engine.advance_detailed().unwrap();
    assert_eq!(moved.payload.availability_admissions.len(), 1);
    assert_ne!(
        stale.candidate().id(),
        moved.head.cut_id(),
        "the installed cut must differ from the stale one"
    );

    assert!(matches!(
        engine.certify_build(&stale),
        Err(CutEngineError::HeadMoved)
    ));
    assert_eq!(engine.advance().unwrap().height(), 3);
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_copy_refuses_a_build_once_the_head_moved() {
    let path = directory("copy-head");
    let mut engine = engine(&path);
    engine.advance().unwrap();

    let before = engine.builder().unwrap();
    engine.advance().unwrap();
    assert!(matches!(
        before.build(build_on_copy),
        Err(CutEngineError::HeadMoved)
    ));

    let during = engine.builder().unwrap();
    let built = during.build(|copy| {
        let build = build_on_copy(copy);
        engine.advance().unwrap();
        build
    });
    assert!(matches!(built, Err(CutEngineError::HeadMoved)));
    assert_eq!(engine.chain().finalized_head().unwrap().height(), 3);
    drop((before, during, engine));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_closed_anchor_pays_the_miner_exactly_once() {
    let path = directory("reward-restart-replay");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let anchor = engine.work_anchor().unwrap();
    let closing_height = anchor.finalized_height() + anchor.registration_window_heights();
    assert_eq!(anchor.registration_window_heights(), 96);
    let block_id = mine(&mut engine, 2);
    let (header, body) = {
        let work = engine.pool().get(block_id).unwrap();
        (work.header.clone(), work.body.clone())
    };

    let registered = engine.advance_detailed().unwrap();
    assert_eq!(block_ids(&registered.payload.registrations), vec![block_id]);
    let executed = engine.advance_detailed().unwrap();
    assert_eq!(executed.head.height(), 3);
    assert!(executed.paid.is_empty());
    {
        let chain = engine.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        let status = tenrai_traidag::BlockStatus::from_root(view.state().block_status_root());
        let record = status
            .record(&view.state_nodes(), block_id)
            .unwrap()
            .unwrap();
        assert_eq!(record.execution_height(), Some(executed.head.height()));
        assert!(!record.is_anchor_closed());
    }

    let mut paid = Vec::new();
    for height in (executed.head.height() + 1)..=closing_height {
        let outcome = engine.advance_detailed().unwrap();
        assert_eq!(outcome.head.height(), height);
        if height < closing_height {
            assert!(outcome.paid.is_empty(), "an open anchor must not pay");
        }
        paid.extend(outcome.paid);
    }
    assert_eq!(
        engine.chain().finalized_head().unwrap().height(),
        closing_height
    );
    assert_eq!(paid.len(), 1, "the closing cut pays the block once");
    assert_eq!(paid[0].block_id, block_id);
    assert!(paid[0].amount > 0, "a nonempty bucket mints its budget");

    let reward = tenrai_traidag::work_reward_outpoint(
        engine
            .chain()
            .rules()
            .genesis()
            .execution_rules()
            .chain_id(),
        block_id,
    );
    assert_eq!(paid[0].outpoint, reward, "the reward outpoint is derived");

    let money = |node: &CutEngine| {
        let chain = node.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        crate::chain::fees::assert_value_conserved(&view);
        let settlement = view.settlement_state().unwrap();
        assert_eq!(settlement.paid_work_receipt_count(), 1);
        assert_ne!(settlement.paid_work_receipt_root(), Hash384::ZERO);
        let status = tenrai_traidag::BlockStatus::from_root(view.state().block_status_root());
        let reader = view.state_nodes();
        assert_eq!(status.record(&reader, block_id), Ok(None));
        let utxos = tenrai_traidag::UtxoMap::from_root(view.state().utxo().root());
        let output = utxos
            .get(&reader, reward)
            .unwrap()
            .expect("paid reward UTXO");
        assert_eq!(output.amount(), paid[0].amount);
        assert_eq!(output.created_finalized_height(), closing_height);
        assert_eq!(output.source(), tenrai_traidag::UtxoSource::WorkReward);
        let accounting = view.emission_accounting().unwrap();
        (
            view.head(),
            view.state().utxo().root(),
            utxos.total(&reader).unwrap(),
            output,
            accounting.record(),
            settlement.paid_work_receipt_root(),
            settlement.paid_work_receipt_count(),
            accounting.minted_atoms(),
            accounting.work_reserve_atoms(),
        )
    };
    let before_restart = money(&engine);
    drop(engine);

    // A fresh engine has neither the old pool entry nor its retired BlockStatus record.
    let mut reopened =
        CutEngine::new(ChainStore::open(&path, &manifest()).unwrap(), seats()).unwrap();
    assert_eq!(money(&reopened), before_restart, "money survives restart");
    assert!(reopened.pool().get(block_id).is_none());
    assert!(reopened.queue().entries().is_empty());
    let replay_height = reopened.chain().finalized_head().unwrap().height() + 1;
    assert_eq!(replay_height, anchor.finalized_height() + 97);
    assert!(
        reopened
            .pool()
            .anchors()
            .descriptors()
            .all(|retained| retained.work_ref() != header.work_ref()),
        "restart must not rely on the expired anchor being cached"
    );

    // Replay the identical, previously valid proof through the real live-admission path.
    let error = reopened
        .admit_live_work(header, body)
        .expect_err("a paid proof must not enter the next cut");
    assert!(
        matches!(
            error,
            CutEngineError::AnchorIndex(
                tenrai_traidag::AnchorIndexError::RegistrationOutsideWindow
            )
        ),
        "replay must fail on its expired anchored window: {error}"
    );
    assert!(reopened.pool().is_empty());
    assert!(reopened.queue().entries().is_empty());
    assert_eq!(
        money(&reopened),
        before_restart,
        "replay cannot alter the head, issued supply, reserve, UTXOs or receipt accumulator"
    );

    let next = reopened.advance_detailed().unwrap();
    assert_eq!(next.head.height(), replay_height);
    assert!(next.paid.is_empty(), "a paid block is never paid again");
    assert!(next.payload.registrations.is_empty());
    let after_cut = money(&reopened);
    assert_eq!(
        after_cut.3, before_restart.3,
        "the original UTXO is unchanged"
    );
    assert_eq!(
        after_cut.5, before_restart.5,
        "no second receipt is appended"
    );
    assert_eq!(after_cut.6, before_restart.6);
    assert_eq!(
        after_cut.8, before_restart.8,
        "work reserve is not debited again"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn work_past_its_anchors_share_leaves_the_pool_after_registration_fills_the_anchor() {
    let path = directory("saturated-anchor");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let share = engine
        .chain()
        .rules()
        .genesis()
        .admission()
        .registration_limits()
        .blocks as usize;
    for skip in 0..=share as u32 {
        mine_to(&mut engine, 2, [7; 40], skip);
    }
    assert_eq!(engine.pool().len(), share + 1);
    let admitted = engine.advance_detailed().unwrap();
    assert_eq!(admitted.payload.availability_admissions.len(), share);
    assert_eq!(admitted.payload.registrations.len(), share);
    assert_eq!(
        engine.pool().len(),
        share,
        "the block past the share is dropped"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}
