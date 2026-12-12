use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn conflicting_leader_bodies_stop_local_availability_voting() {
    let path = directory("availability-leader-conflict");
    let mut engine = test_engine(&path);
    advance_with_receipt(&mut engine);
    mine(&mut engine, 2);
    let shared = Arc::new(EngineLock::new(engine));
    let config = FinalityConfig::for_rules(shared.read().unwrap().chain().rules()).unwrap();
    let mut finality = FinalityActor::new(Arc::clone(&shared), seats().remove(0), config).unwrap();
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let first = proposal(&finality, 8);

    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(first.clone()),
            false,
        )
        .unwrap();
    mine_to(&mut shared.write().unwrap(), 2, [8; 40], 1);
    let second = proposal(&finality, 9);
    assert_ne!(first.outcome().id(), second.outcome().id());

    assert!(matches!(
        availability.admit(&mut finality, AvailabilityMessage::Proposal(second), false,),
        Err(FinalityError::AvailabilityContext)
    ));
    assert!(availability.proposal_conflicted);
    assert!(availability.proposal.is_none());
    assert!(availability.votes.is_empty());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_missing_work_artifact_is_recoverable_for_availability() {
    let error = FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact));
    assert!(error.is_recoverable_availability_fault());
}

/// The whole committee stops after certifying a block's availability and proposing the cut
/// that names it; the block lived only in memory until the votes kept it.
#[test]
fn voted_work_lets_a_restarted_committee_finish_its_height() {
    let path = directory("availability-voted-work-restart");
    let (block_id, height) = {
        let mut engine = test_engine(&path);
        advance_with_receipt(&mut engine);
        let height = engine.chain().finalized_head().unwrap().height() + 1;
        let block_id = mine(&mut engine, height);
        let (shared, mut finality) = finality_over(engine);
        let mut availability = AvailabilityActor::new();

        drive_step(&mut availability, &mut finality).unwrap();
        assert!(finality.holds_availability_receipt());
        assert_eq!(
            finality.drive_with_finality(false).unwrap(),
            FinalityProgress::Pending
        );
        let store = finality.chain().unwrap().store().clone();
        store.sync_logged().unwrap();
        let limits = shared
            .read()
            .unwrap()
            .chain()
            .rules()
            .genesis()
            .execution_rules()
            .work_body();
        assert_eq!(store.voted_work(height, limits).unwrap().len(), 1);
        (block_id, height)
    };

    let engine = test_engine(&path);
    assert!(engine.pool().get(block_id).is_some());
    let (shared, mut finality) = finality_over(engine);
    finality.restore_outbox().unwrap();

    assert!(matches!(
        finality.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == height
    ));
    let limits = shared
        .read()
        .unwrap()
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .work_body();
    let store = finality.chain().unwrap().store().clone();
    assert!(store.voted_work(height, limits).unwrap().is_empty());

    drop(store);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn voted_work_retirement_leaves_the_engine_free_and_failure_keeps_the_cut() {
    use std::{cell::Cell, rc::Rc};
    use tenrai_traidag_storage::{StoreError, TraiDagStore, VotedWorkError};

    let path = directory("availability-voted-work-sync-failure");
    let mut engine = test_engine(&path);
    advance_with_receipt(&mut engine);
    let height = engine.chain().finalized_head().unwrap().height() + 1;
    let block_id = mine(&mut engine, height);
    let (shared, mut finality) = finality_over(engine);
    let mut availability = AvailabilityActor::new();
    drive_step(&mut availability, &mut finality).unwrap();
    assert_eq!(
        finality.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );

    let chain = finality.chain().unwrap();
    let store = chain.store().clone();
    let limits = chain.rules().at(height).execution_rules().work_body();
    let (header, body) = store
        .voted_work_at(height, block_id, limits)
        .unwrap()
        .unwrap();
    store
        .record_voted_work(height + 1, [(&header, &body)])
        .unwrap();
    let reached_retirement = Rc::new(Cell::new(false));
    let reached = Rc::clone(&reached_retirement);
    let during_cleanup = Arc::clone(&shared);
    TraiDagStore::before_voted_work_retirement_for_test(move || {
        reached.set(true);
        assert!(during_cleanup.try_write().is_ok());
        let installed = chain.try_finalized_head().unwrap();
        assert_eq!(installed.height(), height);
        assert!(
            chain
                .store()
                .voted_work_at(height, block_id, limits)
                .unwrap()
                .is_some()
        );
        Err(StoreError::Io(std::io::Error::other(
            "voted work retirement failed",
        )))
    });

    let FinalityProgress::Finalized(head) = finality.drive().unwrap() else {
        panic!("a failed custody retirement must leave the certified cut finalized");
    };
    assert!(reached_retirement.get());
    assert_eq!(head.height(), height);
    assert_eq!(finality.position().0, height + 1);
    assert!(
        store
            .voted_work_at(height, block_id, limits)
            .unwrap()
            .is_some()
    );
    drop((store, finality, shared, availability));

    let reopened = test_engine(&path);
    assert_eq!(reopened.chain().finalized_head().unwrap(), head);
    let store = reopened.chain().store();
    assert!(
        store
            .voted_work_at(height, block_id, limits)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .voted_work_at(height + 1, block_id, limits)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        store.record_voted_work(height, [(&header, &body)]),
        Err(VotedWorkError::ClosedHeight)
    ));

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

/// The whole committee stops after its votes on a cut that runs a private registration; the
/// registration lived only in the private pool until the votes kept it.
#[test]
fn voted_private_items_let_a_restarted_committee_finish_its_height() {
    use crate::p2p::private_relay_tests::{ACTIVATION, open, private_manifest, registration};
    use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;

    let path = directory("availability-voted-private-restart");
    let manifest = private_manifest();
    let (item, height) = {
        let mut engine = open(&path, &manifest);
        for _ in 1..=ACTIVATION {
            advance_with_receipt(&mut engine);
        }
        let signed = registration(&engine, 0x78);
        engine.admit_private_registration(&signed).unwrap();
        let item = Tsp2ItemId::Registration(
            crate::chain::private_tests::registration_frame(&signed)
                .unwrap()
                .id(),
        );
        let height = engine.chain().finalized_head().unwrap().height() + 1;
        mine(&mut engine, height);
        let (_shared, mut finality) = finality_over(engine);
        let mut availability = AvailabilityActor::new();

        drive_step(&mut availability, &mut finality).unwrap();
        assert_eq!(
            finality.drive_with_finality(false).unwrap(),
            FinalityProgress::Pending
        );
        let store = finality.chain().unwrap().store().clone();
        store.sync_logged().unwrap();
        assert_eq!(
            store.voted_private_items(height).unwrap().len(),
            1,
            "the votes kept the item"
        );
        (item, height)
    };

    let engine = open(&path, &manifest);
    assert!(
        engine
            .private_relay_view()
            .unwrap()
            .inventory
            .contains(&item),
        "back in the pool"
    );
    let (shared, mut finality) = finality_over(engine);
    finality.restore_outbox().unwrap();

    assert!(matches!(
        finality.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == height
    ));
    assert_eq!(
        shared
            .read()
            .unwrap()
            .private_records_from(0, 8)
            .unwrap()
            .len(),
        1,
        "the registration ran"
    );
    let store = finality.chain().unwrap().store().clone();
    assert!(
        store.voted_private_items(height).unwrap().is_empty(),
        "and its custody ended with the install"
    );

    drop(store);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(&path);
}

/// The sync installs cuts without the finality service. Until the finality round has followed
/// the head, its proposer and view are those of the height before.
#[test]
fn the_availability_round_waits_for_a_finality_round_behind_the_head() {
    let path = directory("availability-round-behind-head");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let open = finality.round().context().height();

    advance_with_receipt(&mut shared.write().unwrap());

    let error = availability.drive(&mut finality).unwrap_err();
    assert!(error.is_recoverable_availability_fault(), "{error}");
    assert!(availability.pending_outbound.is_empty());
    assert!(!finality.holds_availability_receipt());

    assert!(finality.reconcile_head().unwrap());
    assert_eq!(finality.round().context().height(), open + 1);
    drive_step(&mut availability, &mut finality).unwrap();
    assert!(finality.holds_availability_receipt());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_validator_does_not_propose_at_a_height_it_abstained_at() {
    let path = directory("availability-abstained-height");
    let (shared, mut finality) = make_finality(&path);
    let holdings = Arc::new(Mutex::new(HoldingsBook::default()));
    let mut availability = AvailabilityActor::with_holdings(Arc::clone(&holdings));
    let open = finality.round().context().height();

    holdings.lock().unwrap().abstain(open..=open + 1);
    drive_step(&mut availability, &mut finality).unwrap();
    assert!(availability.proposal.is_none());
    assert!(!finality.holds_availability_receipt());

    holdings.lock().unwrap().abstain(open + 1..=open + 2);
    drive_step(&mut availability, &mut finality).unwrap();
    assert!(
        finality.holds_availability_receipt(),
        "outside its word it proposes again"
    );

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_lone_validator_sends_its_receipt_to_nobody() {
    let path = directory("availability-receipt-alone");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();

    drive_step(&mut availability, &mut finality).unwrap();
    assert!(finality.holds_availability_receipt());
    assert!(
        availability
            .pending_outbound
            .iter()
            .all(|outbound| !matches!(outbound.message, AvailabilityMessage::Receipt(_)))
    );

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

/// The proposer's own vote first writes the work it names to disk, so the proposal is queued
/// alone and the vote follows in the next pass.
#[test]
fn a_proposal_is_queued_before_the_proposers_own_vote() {
    let path = directory("availability-proposal-before-vote");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();

    availability.drive(&mut finality).unwrap();
    let queued = |availability: &AvailabilityActor| {
        availability
            .pending_outbound
            .iter()
            .map(|outbound| match outbound.message {
                AvailabilityMessage::Proposal(_) => "proposal",
                AvailabilityMessage::Vote(_) => "vote",
                AvailabilityMessage::Receipt(_) => "receipt",
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(queued(&availability), ["proposal"]);
    assert!(availability.owes_own_vote(&finality));
    assert!(!finality.holds_availability_receipt());

    availability.drive(&mut finality).unwrap();
    assert!(!availability.owes_own_vote(&finality));
    assert_eq!(queued(&availability)[..2], ["proposal", "vote"]);
    assert!(finality.holds_availability_receipt());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

fn committee_round(local: u32, view: u64) -> RoundState {
    committee_round_of(4, local, view)
}

fn committee_round_of(members: u8, local: u32, view: u64) -> RoundState {
    let committee = ActiveCommittee::new(
        Hash384([7; 48]),
        1,
        u128::from(members),
        (1_u8..=members)
            .map(|marker| ActiveValidator {
                validator_id: Hash384([marker; 48]),
                consensus_public_key: MlDsa65KeygenSeed::from_bytes([marker; 32])
                    .public_key()
                    .to_bytes(),
                endpoint: validator_endpoint(marker),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: u32::from(members),
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let mut round = RoundState::new(
        RoundContext::new(Hash384([7; 48]), 1, 1),
        committee,
        priority,
        local,
        RoundLimits::new(32, 2).unwrap(),
    )
    .unwrap();
    round.join_view(view).unwrap();
    round
}

#[test]
fn a_receipt_goes_only_to_the_proposers_of_this_view_and_the_next() {
    for view in [0, 1, 5] {
        for local in 0..4 {
            let round = committee_round(local, view);
            let mut expected = Vec::new();
            for proposer in [proposer(&round, view), proposer(&round, view + 1)] {
                if proposer != local && !expected.contains(&proposer) {
                    expected.push(proposer);
                }
            }
            assert_eq!(receipt_recipients(&round, local).unwrap(), expected);
            assert!(expected.len() <= 2);
        }
    }
}

#[test]
fn in_a_larger_committee_only_the_three_members_after_a_proposer_send_it_a_receipt() {
    const MEMBERS: u8 = 8;
    let size = u32::from(MEMBERS);
    for view in [0, 1, 5] {
        let rounds = (0..size)
            .map(|local| committee_round_of(MEMBERS, local, view))
            .collect::<Vec<_>>();
        for target in [view, view + 1] {
            let proposer = proposer(&rounds[0], target);
            let helpers = (1..=RECEIPT_HELPERS)
                .map(|step| (proposer + step) % size)
                .collect::<BTreeSet<_>>();
            let senders = (0..size)
                .filter(|&local| {
                    receipt_recipients(&rounds[local as usize], local)
                        .unwrap()
                        .contains(&proposer)
                })
                .collect::<BTreeSet<_>>();
            assert_eq!(senders, helpers);
        }
    }
}
