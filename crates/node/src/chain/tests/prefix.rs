use super::{
    LONGEST_SHARED_WAIT, NoCommittees, PREFIX_RUNS, PrefixCache, PrefixReader, PrefixSource,
    SHORTEST_SHARED_WAIT, Slot, anchor_views, historical_states, slot_for, workers_for,
};
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{
    advance_with_receipt, directory, mine, mine_for_availability, receipt_for_current_head,
    receipt_for_descriptors, seats,
};
use crate::chain::engine::{CutCandidateBuild, CutEngine, CutEngineError};
use crate::chain::restart_tests::{funded_manifest, signed_payment_at, signed_payment_to};

use crate::genesis::manifest::GenesisManifest;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tenrai_primitives::SpendLock;
use tenrai_traidag::state::TenQExecutionCaches;
use tenrai_traidag::{
    CutInputs, CutStateReceipt, EpochState, EvidenceCommitteeResolver,
    EvidenceCommitteeResolverError, EvidenceVerificationContext, FinalizedHead, ParentSet,
    PaymentNoEffect, PaymentOutcome, PosState, PrefixExecution, PrefixWork, ProducedCut, WorkBody,
    produce_cut,
};
use tenrai_traidag_storage::{RocksEvidenceCommitteeResolver, StateWrite};

fn prefix_runs() -> usize {
    PREFIX_RUNS.with(std::cell::Cell::get)
}

/// A chain and its next cut, not yet installed. That cut executes a block that spends a coin and
/// registers another block that spends the coin again, which the cut after it executes: only the
/// state the next cut leaves tells that the coin is gone.
fn next_cut_spends_a_coin_that_is_spent_again(
    label: &str,
) -> (PathBuf, CutEngine, CutCandidateBuild) {
    let path = directory(label);
    let fixture = funded_manifest();
    let mut node =
        CutEngine::new(ChainStore::open(&path, &fixture.manifest).unwrap(), seats()).unwrap();
    node.advance().unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let spend = |node: &CutEngine, recipient: u8| {
        let payment = signed_payment_to(
            node,
            fixture.outpoint,
            fixture.amount,
            &fixture.owner,
            2,
            SpendLock::key_mldsa65([recipient; 40]).unwrap(),
        );
        WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            vec![payment],
            rules.work_body(),
        )
        .unwrap()
    };
    let body = spend(&node, 0x53);
    mine_for_availability(&mut node, 2, body);
    let first = build(&node);
    install(&mut node, first);
    let body = spend(&node, 0x54);
    let spent_again = mine_for_availability(&mut node, 3, body);
    for _ in 0..4 {
        let next = build(&node);
        if next
            .produced
            .queue
            .entries()
            .iter()
            .any(|entry| entry.registered().block_id() == spent_again)
        {
            let chain = node.chain();
            assert_ne!(
                next.candidate().state().utxo(),
                chain
                    .store()
                    .finalized_state(chain.genesis(), chain.rules())
                    .unwrap()
                    .state()
                    .utxo(),
                "the cut spends the coin"
            );
            return (path, node, next);
        }
        install(&mut node, next);
    }
    panic!("no cut registered the second spend");
}

/// Two cuts of the next height: one names a new block, the other does not.
fn two_cuts_of_the_next_height(node: &mut CutEngine) -> (CutCandidateBuild, CutCandidateBuild) {
    let height = node.chain().finalized_head().unwrap().height() + 1;
    mine(node, height);
    let first = build(node);
    let empty = receipt_for_descriptors(node, Vec::new(), &seats()[0].seed);
    let second = node
        .build_receipt_candidate(node.next_transition_proof().unwrap(), empty)
        .unwrap();
    assert_ne!(first.candidate(), second.candidate());
    (first, second)
}

fn install(node: &mut CutEngine, build: CutCandidateBuild) {
    let certificate = node.certify_build(&build).unwrap();
    let prepared = node
        .prepare_certified_candidate(build, certificate)
        .unwrap();
    node.install_candidate(prepared).unwrap();
}

fn written_nodes(build: &CutCandidateBuild) -> Vec<StateWrite> {
    build
        .produced
        .state_nodes
        .iter()
        .map(|(id, bytes)| StateWrite::new(*id, bytes.clone()))
        .collect()
}

/// The prefix of the cut after `build`, run while `build` is still voted on.
fn run_before_install(
    node: &CutEngine,
    build: &CutCandidateBuild,
    nodes: Vec<StateWrite>,
) -> super::PrefixRun {
    let run = node
        .prefix_run_after(
            build.predecessor,
            build.candidate(),
            &build.produced.queue,
            nodes.into(),
        )
        .unwrap()
        .expect("the prefix runs before the install");
    assert!(run.before_install());
    run
}

/// A chain whose next cut executes a block carrying a signed payment.
fn queued_payment(label: &str) -> (PathBuf, GenesisManifest, CutEngine) {
    let path = directory(label);
    let fixture = funded_manifest();
    let mut node =
        CutEngine::new(ChainStore::open(&path, &fixture.manifest).unwrap(), seats()).unwrap();
    node.advance().unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let payment = signed_payment_at(&node, fixture.outpoint, fixture.amount, &fixture.owner, 4);
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![payment],
        rules.work_body(),
    )
    .unwrap();
    let block_id = mine_for_availability(&mut node, 2, body);
    for _ in 0..4 {
        if node
            .queue()
            .entries()
            .iter()
            .any(|entry| entry.registered().block_id() == block_id)
        {
            return (path, fixture.manifest, node);
        }
        node.advance().unwrap();
    }
    panic!("the payment block never reached the registration queue");
}

/// The cut of `build` made the old way, with its prefix run inside the cut.
fn produce_in_place(node: &CutEngine, build: &CutCandidateBuild) -> ProducedCut {
    let chain = node.chain();
    let (rules, genesis, store) = (chain.rules(), chain.genesis(), chain.store());
    let view = store.finalized_state(genesis, rules).unwrap();
    let predecessor = view.resolved();
    let outgoing = view.active_committee().unwrap();
    let incoming = view.successor_committee().unwrap();
    let evaluation_height = view.head().height() + 1;
    let run = node.prefix_run().unwrap();
    let anchor_views = anchor_views(store, genesis, rules, &run.anchor_states).unwrap();
    let evidence_resolver =
        RocksEvidenceCommitteeResolver::new(store, rules, genesis, predecessor, evaluation_height)
            .unwrap();
    let reader = PrefixReader::stored(view.state_nodes());
    let state = view.state();
    produce_cut(CutInputs {
        rules,
        predecessor,
        predecessor_daa: view.daa_record().unwrap(),
        predecessor_emission: view.emission_record().unwrap(),
        predecessor_accounting: view.emission_accounting_record().unwrap(),
        predecessor_settlement: view.settlement_record().unwrap(),
        stake_payouts: node.stake_payouts(evaluation_height).unwrap(),
        predecessor_epoch_state: EpochState::from_root(state.epoch_state_root()),
        predecessor_stake: PosState::from_roots(
            state.validator_registry_root(),
            state.stake_state_root(),
            state.pending_exit_root(),
        )
        .unwrap(),
        predecessor_priority: view.proposer_priority_state().unwrap(),
        outgoing_committee: &outgoing,
        incoming_committee: &incoming,
        transition_proof: build.produced.transition_proof.clone(),
        parent_precommit_receipt: build.produced.parent_precommit_receipt.clone(),
        queue: &node.queue,
        predecessor_availability_queue: &node.availability_queue,
        availability_admitted: build.availability.transition.admitted(),
        availability_queue: build.availability.transition.post_queue(),
        availability_outcome_id: build.availability.outcome_id(),
        availability_certificate_id: build.availability.certificate_id(),
        anchors: node.pool.anchors(),
        execution: PrefixExecution::Run(PrefixWork {
            artifacts: &run.artifacts,
            historical: historical_states(&anchor_views).unwrap(),
            tenq_caches: TenQExecutionCaches::new(run.caches.clone()).unwrap(),
            evidence: Some(EvidenceVerificationContext {
                rules,
                genesis,
                evaluation_height,
                resolver: &evidence_resolver,
            }),
        }),
        registrations: build.registrations.clone(),
        private: None,
        reader: &reader,
    })
    .unwrap()
}

fn build(node: &CutEngine) -> CutCandidateBuild {
    node.build_receipt_candidate(
        node.next_transition_proof().unwrap(),
        receipt_for_current_head(node),
    )
    .unwrap()
}

#[test]
fn a_cut_from_a_prefix_run_ahead_equals_the_cut_that_runs_it_in_place() {
    let (path, _, node) = queued_payment("prefix-ahead");
    let run = node.next_prefix_run().unwrap().expect("no prefix ran yet");
    let ran = std::thread::spawn(move || run.precompute().unwrap())
        .join()
        .unwrap();
    assert!(ran, "the other thread ran the prefix");
    assert!(node.next_prefix_run().unwrap().is_none());

    let runs = prefix_runs();
    let ahead = build(&node);
    assert_eq!(
        prefix_runs(),
        runs,
        "the build took the prefix that ran ahead"
    );
    assert_eq!(ahead.produced.execution_receipts.len(), 1);
    assert_eq!(
        ahead.produced.execution_receipts[0].receipts().len(),
        1,
        "the cut executes the payment"
    );
    let chain = node.chain();
    let predecessor = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    assert_ne!(
        ahead.produced.candidate.state().utxo(),
        predecessor.state().utxo(),
        "the payment moves value"
    );
    assert_eq!(ahead.produced, produce_in_place(&node, &ahead));

    // The same cut built with the prefix run during the build, as without a run ahead.
    node.prefixes
        .discard(node.chain().finalized_head().unwrap());
    let during = build(&node);
    assert_eq!(prefix_runs(), runs + 1);
    assert_eq!(ahead.produced, during.produced);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_later_view_builds_another_cut_from_the_same_prefix() {
    let (path, _, mut node) = queued_payment("prefix-views");
    let height = node.chain().finalized_head().unwrap().height() + 1;
    mine(&mut node, height);
    let first = build(&node);
    assert!(
        !first.availability.transition.admitted().is_empty(),
        "the first view names the new block"
    );
    let runs = prefix_runs();
    let empty = receipt_for_descriptors(&node, Vec::new(), &seats()[0].seed);
    let later = node
        .build_receipt_candidate(node.next_transition_proof().unwrap(), empty)
        .unwrap();
    assert_eq!(
        prefix_runs(),
        runs,
        "the later view runs no prefix of its own"
    );
    assert_ne!(first.candidate(), later.candidate());
    assert_eq!(
        first.produced.execution_receipts,
        later.produced.execution_receipts
    );
    assert_eq!(first.produced, produce_in_place(&node, &first));
    assert_eq!(later.produced, produce_in_place(&node, &later));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_prefix_serves_only_the_head_it_ran_on() {
    let (path, manifest, mut node) = queued_payment("prefix-head");
    let stale = node.next_prefix_run().unwrap().unwrap();
    let copy = node.builder().unwrap();
    build(&node);
    advance_with_receipt(&mut node);

    let runs = prefix_runs();
    let next = build(&node);
    assert_eq!(prefix_runs(), runs + 1, "a new head runs its own prefix");
    assert_eq!(next.produced, produce_in_place(&node, &next));
    assert!(
        !stale.precompute().unwrap(),
        "the head before keeps its prefix"
    );
    node.prefixes.discard(stale.head());
    assert!(matches!(stale.precompute(), Err(CutEngineError::HeadMoved)));
    assert!(matches!(
        copy.build(|engine| {
            engine.build_receipt_candidate(
                engine.next_transition_proof()?,
                receipt_for_current_head(engine),
            )
        }),
        Err(CutEngineError::HeadMoved)
    ));
    assert_eq!(prefix_runs(), runs + 1);
    assert!(
        node.next_prefix_run().unwrap().is_none(),
        "the new head's prefix stays"
    );

    // A restart keeps nothing: the reopened node runs the prefix again and gets the same cut.
    drop((stale, copy, node));
    let node = CutEngine::new(ChainStore::open(&path, &manifest).unwrap(), seats()).unwrap();
    let reopened = build(&node);
    assert_eq!(prefix_runs(), runs + 2);
    assert_eq!(reopened.produced, next.produced);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// The prefix read the cut before it from the nodes that cut writes and from nothing else new,
/// and it must give the same cut as the prefix run on the installed state.
#[test]
fn a_prefix_run_before_the_install_gives_the_cut_of_one_run_after_it() {
    let (path, mut node, next) =
        next_cut_spends_a_coin_that_is_spent_again("prefix-before-install");
    let predecessor = node.chain().finalized_head().unwrap();
    let head = FinalizedHead::from_candidate(next.candidate());
    let run = run_before_install(&node, &next, written_nodes(&next));
    assert!(run.precompute().unwrap(), "it ran on the voted cut");
    assert_eq!(
        node.chain().finalized_head().unwrap(),
        predecessor,
        "nothing was installed"
    );
    assert!(node.prefixes.covers(head));
    assert!(
        node.prefix_run_after(
            next.predecessor,
            next.candidate(),
            &next.produced.queue,
            written_nodes(&next).into(),
        )
        .unwrap()
        .is_none(),
        "a second run has nothing to do"
    );

    install(&mut node, next);
    assert_eq!(node.chain().finalized_head().unwrap(), head);
    assert!(node.next_prefix_run().unwrap().is_none(), "it is held");
    let runs = prefix_runs();
    let ahead = build(&node);
    assert_eq!(prefix_runs(), runs, "the build took it");
    let [executed] = ahead.produced.execution_receipts.as_slice() else {
        panic!("the cut executes the second spend");
    };
    assert!(
        matches!(
            executed.receipts(),
            [CutStateReceipt::Payment(payment)] if matches!(
                payment.outcome(),
                PaymentOutcome::NoEffect(PaymentNoEffect::InputUnavailable)
            )
        ),
        "the prefix read the state in which the coin is gone"
    );
    assert_eq!(ahead.produced, produce_in_place(&node, &ahead));

    // The same cut with the prefix run on the installed state.
    node.prefixes.discard(head);
    let after = build(&node);
    assert_eq!(prefix_runs(), runs + 1);
    assert_eq!(ahead.produced, after.produced);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_prefix_on_a_cut_that_lost_its_height_stays_unused() {
    let (path, mut node, _) = next_cut_spends_a_coin_that_is_spent_again("prefix-lost-height");
    let (next, other) = two_cuts_of_the_next_height(&mut node);
    assert!(
        run_before_install(&node, &next, written_nodes(&next))
            .precompute()
            .unwrap()
    );

    install(&mut node, other);
    assert!(
        node.next_prefix_run().unwrap().is_some(),
        "the installed cut has no prefix yet"
    );
    let runs = prefix_runs();
    let built = build(&node);
    assert_eq!(prefix_runs(), runs + 1, "the cut ran its own");
    assert_eq!(built.produced, produce_in_place(&node, &built));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// A node missing from the voted cut, or one with other content, ends the run: neither can pass
/// for an output that does not exist or change what the prefix computes.
#[test]
fn a_prefix_with_a_missing_or_wrong_node_ends_and_the_install_runs_it() {
    let (path, mut node, next) = next_cut_spends_a_coin_that_is_spent_again("prefix-bad-nodes");
    let head = FinalizedHead::from_candidate(next.candidate());
    let wrong = written_nodes(&next)
        .iter()
        .map(|node| {
            let mut bytes = node.value().to_vec();
            bytes[0] ^= 1;
            StateWrite::new(node.key(), bytes)
        })
        .collect();
    for nodes in [Vec::new(), wrong] {
        let run = run_before_install(&node, &next, nodes);
        assert!(run.precompute().is_err());
        assert!(!node.prefixes.covers(head), "nothing of the run stays");
    }

    install(&mut node, next);
    assert!(node.next_prefix_run().unwrap().is_some());
    let runs = prefix_runs();
    let built = build(&node);
    assert_eq!(prefix_runs(), runs + 1);
    assert_eq!(built.produced, produce_in_place(&node, &built));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// A run that started on a voted cut and finds that cut installed reads the stored state.
#[test]
fn a_prefix_for_a_cut_installed_meanwhile_reads_the_stored_state() {
    let (path, mut node, next) =
        next_cut_spends_a_coin_that_is_spent_again("prefix-installed-meanwhile");
    let run = run_before_install(&node, &next, Vec::new());
    install(&mut node, next);
    assert!(run.precompute().unwrap(), "no written node was needed");
    let runs = prefix_runs();
    let built = build(&node);
    assert_eq!(prefix_runs(), runs);
    assert_eq!(built.produced, produce_in_place(&node, &built));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_run_on_a_voted_cut_ends_when_another_head_was_installed() {
    let (path, mut node, _) = next_cut_spends_a_coin_that_is_spent_again("prefix-other-head");
    let (next, other) = two_cuts_of_the_next_height(&mut node);
    let run = run_before_install(&node, &next, written_nodes(&next));
    install(&mut node, other);
    assert!(matches!(run.precompute(), Err(CutEngineError::HeadMoved)));
    drop((run, node));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_committee_history_is_not_read_before_the_install() {
    let resolver = NoCommittees::default();
    assert!(!resolver.asked.load(Ordering::Relaxed));
    assert!(matches!(
        resolver.resolve_evidence_committee(1),
        Err(EvidenceCommitteeResolverError::Unavailable)
    ));
    assert!(
        resolver.asked.load(Ordering::Relaxed),
        "a run that asked is not kept"
    );
}

#[test]
fn the_prefix_of_a_voted_cut_leaves_the_one_of_the_finalized_head() {
    let (path, _, mut node) = queued_payment("prefix-slots");
    let finalized = node.chain().finalized_head().unwrap();
    let (first, second) = two_cuts_of_the_next_height(&mut node);
    let voted = FinalizedHead::from_candidate(first.candidate());
    let later_view = FinalizedHead::from_candidate(second.candidate());
    let cache = PrefixCache::default();
    assert_eq!(
        slot_for(
            &[Slot::Running(finalized), Slot::Running(voted)],
            later_view
        ),
        None
    );
    assert_eq!(
        slot_for(&[Slot::Empty, Slot::Running(voted)], later_view),
        Some(0)
    );
    let source_of = |node: &CutEngine, head| {
        let run = node.prefix_run().unwrap();
        cache.get_or_run(head, || run.execute()).unwrap().1
    };

    assert_eq!(source_of(&node, finalized), PrefixSource::Ran);
    assert_eq!(source_of(&node, voted), PrefixSource::Ran);
    assert_eq!(
        source_of(&node, finalized),
        PrefixSource::Held,
        "another view of this height still finds it"
    );
    assert_eq!(source_of(&node, voted), PrefixSource::Held);

    assert_eq!(source_of(&node, later_view), PrefixSource::Ran);
    assert!(cache.covers(later_view), "a newer proposal takes the place");
    assert!(!cache.covers(voted));
    assert!(cache.covers(finalized));

    node.advance().unwrap();
    node.advance().unwrap();
    let newest = node.chain().finalized_head().unwrap();
    assert_eq!(newest.height(), finalized.height() + 2);
    assert_eq!(source_of(&node, newest), PrefixSource::Ran);
    assert!(!cache.covers(finalized), "the lowest head makes room");
    assert!(cache.covers(later_view));

    assert_eq!(source_of(&node, finalized), PrefixSource::Ran);
    assert!(
        !cache.covers(finalized),
        "a head older than both runs without the cache"
    );
    assert!(cache.covers(newest) && cache.covers(later_view));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn builds_of_one_head_share_a_single_run() {
    let (path, _, node) = queued_payment("prefix-shared");
    let head = node.chain().finalized_head().unwrap();
    let cache = Arc::new(PrefixCache::default());
    let started = Arc::new(AtomicUsize::new(0));
    let threads = (0..4)
        .map(|_| {
            let run = node.prefix_run().unwrap();
            let cache = cache.clone();
            let started = started.clone();
            std::thread::spawn(move || {
                cache
                    .get_or_run(head, || {
                        started.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(200));
                        run.execute()
                    })
                    .unwrap()
            })
        })
        .collect::<Vec<_>>();
    let (prefixes, sources): (Vec<_>, Vec<_>) = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .unzip();
    assert_eq!(started.load(Ordering::SeqCst), 1);
    assert!(
        prefixes
            .windows(2)
            .all(|pair| Arc::ptr_eq(&pair[0], &pair[1]))
    );
    assert_eq!(
        sources
            .iter()
            .filter(|source| **source == PrefixSource::Ran)
            .count(),
        1
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_run_that_panics_lets_the_waiting_build_run_it() {
    let (path, _, node) = queued_payment("prefix-panic");
    let head = node.chain().finalized_head().unwrap();
    let cache = Arc::new(PrefixCache::default());
    let failing = cache.clone();
    let (entered, running) = std::sync::mpsc::channel();
    let panicking = std::thread::spawn(move || {
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            failing.get_or_run(head, || {
                entered.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                panic!("the run fails on purpose")
            })
        }))
        .is_err()
    });
    running
        .recv_timeout(Duration::from_secs(30))
        .expect("the first run starts");
    assert!(cache.covers(head));
    let run = node.prefix_run().unwrap();
    let (prefix, source) = cache.get_or_run(head, || run.execute()).unwrap();
    assert_eq!(source, PrefixSource::Ran, "the waiting build ran it itself");
    assert!(panicking.join().unwrap(), "the first run panicked");
    assert_eq!(prefix.predecessor().head(), head);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_build_does_not_wait_out_a_run_or_a_load_that_hangs() {
    let (path, _, node) = queued_payment("prefix-hung");
    let head = node.chain().finalized_head().unwrap();
    let cache = Arc::new(PrefixCache::default());
    let hung = cache.clone();
    let (entered, running) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hanging = std::thread::spawn(move || {
        hung.get_or_run(head, || {
            entered.send(()).unwrap();
            let _ = released.recv();
            Err(CutEngineError::HeadMoved)
        })
        .is_err()
    });
    running
        .recv_timeout(Duration::from_secs(30))
        .expect("the hanging run starts");
    let run = node.prefix_run().unwrap();
    let started = std::time::Instant::now();
    let (prefix, source) = cache.get_or_run(head, || run.execute()).unwrap();
    assert!(started.elapsed() >= LONGEST_SHARED_WAIT);
    assert_eq!(source, PrefixSource::Ran, "the build ran the prefix itself");
    assert_eq!(prefix.predecessor().head(), head);

    let loading = cache.load_paths(head).expect("the first load of the paths");
    let paths = cache.clone();
    let started = std::time::Instant::now();
    let skipped = std::thread::spawn(move || paths.load_paths(head).is_none())
        .join()
        .unwrap();
    assert!(skipped, "a load that hangs counts as done");
    assert!(started.elapsed() >= LONGEST_SHARED_WAIT);
    drop(loading);
    release.send(()).unwrap();
    assert!(hanging.join().unwrap());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_wait_for_another_run_follows_how_long_recent_runs_took() {
    let cache = PrefixCache::default();
    assert_eq!(cache.shared_wait(), LONGEST_SHARED_WAIT, "no run ended yet");
    cache.note_run(Duration::from_millis(20));
    assert_eq!(cache.shared_wait(), SHORTEST_SHARED_WAIT);
    cache.note_run(Duration::from_millis(700));
    assert_eq!(cache.shared_wait(), Duration::from_millis(1_400));
    cache.note_run(Duration::from_secs(60));
    assert_eq!(cache.shared_wait(), LONGEST_SHARED_WAIT);
    for _ in 0..16 {
        cache.note_run(Duration::from_millis(100));
    }
    assert_eq!(
        cache.shared_wait(),
        SHORTEST_SHARED_WAIT,
        "an old slow run ages out"
    );
}

#[test]
fn prefix_preparation_uses_one_worker_per_core_within_its_bounds() {
    assert_eq!(workers_for(1), 4);
    assert_eq!(workers_for(6), 6);
    assert_eq!(workers_for(8), 8);
    assert_eq!(workers_for(64), 16);
}

#[test]
fn the_paths_of_one_head_load_once_and_a_cut_waits_for_the_load_underway() {
    let (path, _, mut node) = queued_payment("prefix-paths-once");
    let head = node.chain().finalized_head().unwrap();
    let cache = Arc::new(PrefixCache::default());
    let loading = cache.load_paths(head).expect("the first load takes them");
    let waiting = std::thread::spawn({
        let cache = cache.clone();
        move || cache.load_paths(head).is_none()
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !waiting.is_finished(),
        "a second load waits for the one underway"
    );
    drop(loading);
    assert!(waiting.join().unwrap(), "and then loads nothing");
    assert!(cache.load_paths(head).is_none(), "loaded paths load once");

    node.advance().unwrap();
    let next = node.chain().finalized_head().unwrap();
    assert!(
        cache.load_paths(next).is_some(),
        "the next head's paths load anew"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
