use super::*;

fn advance_empty_view(finality: &mut FinalityActor) {
    use tenrai_traidag::{RoundAction, Vote, VotePhase};
    let round = finality.round.as_mut().unwrap();
    round.on_proposal_timeout().unwrap();
    for phase in [VotePhase::Prevote, VotePhase::Precommit] {
        let Some(RoundAction::SignVote { body, .. }) = round.next_action().unwrap() else {
            panic!("missing timeout vote");
        };
        assert_eq!(body.phase(), phase);
        round.confirm_local_vote(body).unwrap();
        round
            .admit_vote(
                Vote::sign(
                    body,
                    finality.seat.signer_index,
                    &finality.seat.seed,
                    [0x78; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            )
            .unwrap();
        match phase {
            VotePhase::Prevote => round.on_prevote_timeout().unwrap(),
            VotePhase::Precommit => round.on_precommit_timeout().unwrap(),
            VotePhase::Handoff => unreachable!(),
        }
    }
}

#[test]
fn an_unchanged_round_checkpoint_does_not_repeat_the_durable_write() {
    use tenrai_traidag_storage::{StoreError, TraiDagStore};

    let path = directory("round-recovery-repeated-checkpoint");
    let (shared, mut finality) = make_finality(&path);
    let chain = finality.chain().unwrap();
    TraiDagStore::before_durable_write_for_test(|| {
        TraiDagStore::before_durable_write_for_test(|| Err(StoreError::DurabilityLockPoisoned));
        Ok(())
    });
    finality.persist_view_recovery().unwrap();
    let first = finality.round().recovery_state();
    let signer = finality.seat.signer_index;

    let unchanged = finality.persist_view_recovery();
    advance_empty_view(&mut finality);
    let next = finality.round().recovery_state();
    let changed = finality.persist_view_recovery();
    assert!(unchanged.is_ok());
    assert!(changed.is_err());
    assert_eq!(
        chain
            .store()
            .round_recovery(signer, first.context())
            .unwrap(),
        Some(first)
    );

    finality.persist_view_recovery().unwrap();
    assert_eq!(
        chain
            .store()
            .round_recovery(signer, next.context())
            .unwrap(),
        Some(next)
    );
    drop(finality);
    drop(chain);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn local_availability_messages_wait_for_the_overlay_in_order() {
    let path = directory("availability-outbound-buffer");
    let (shared, finality) = make_finality(&path);
    let proposal = proposal(&finality, 1);
    let vote = AvailabilityVote::sign(
        vote_body(proposal.outcome(), proposal.view()),
        finality.seat.signer_index,
        &finality.seat.seed,
        [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let proposal = AvailabilityMessage::Proposal(proposal);
    let vote = AvailabilityMessage::Vote(vote);
    let node = NodeHost::new(Arc::clone(&shared));
    let mut actor = AvailabilityActor::new();

    actor
        .enqueue_all([proposal.clone(), proposal.clone(), vote.clone()])
        .unwrap();
    assert_eq!(actor.pending_outbound.len(), 2);

    while node
        .publish_availability(AvailabilityOutbound::committee(proposal.clone()))
        .is_ok()
    {}
    actor.flush_outbound(&finality, &node).unwrap();
    assert_eq!(
        actor
            .pending_outbound
            .front()
            .map(|outbound| &outbound.message),
        Some(&proposal)
    );

    let mut outbox = node.take_availability_outbox().unwrap();
    while outbox.try_recv().is_ok() {}
    actor.flush_outbound(&finality, &node).unwrap();
    let sent = outbox.try_recv().unwrap().into_inner();
    assert_eq!(sent, AvailabilityOutbound::committee(proposal));
    let sent = outbox.try_recv().unwrap().into_inner();
    assert_eq!(sent, AvailabilityOutbound::committee(vote));
    assert!(actor.pending_outbound.is_empty());

    drop(outbox);
    drop(actor);
    drop(node);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_rebased_head_discards_stale_availability_outbound() {
    let path = directory("availability-outbound-rebased-head");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let message = AvailabilityMessage::Proposal(proposal(&finality, 2));
    availability.enqueue_all([message]).unwrap();
    let node = NodeHost::new(Arc::clone(&shared));
    let mut outbox = node.take_availability_outbox().unwrap();

    advance_with_receipt(&mut shared.write().unwrap());
    assert!(finality.reconcile_head().unwrap());
    availability.flush_outbound(&finality, &node).unwrap();

    assert!(availability.pending_outbound.is_empty());
    assert!(outbox.try_recv().is_err());

    drop(outbox);
    drop(availability);
    drop(node);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_missing_artifact_while_certifying_stays_available_for_retrieval() {
    let path = directory("availability-certification-missing-work");
    let mut engine = test_engine(&path);
    advance_with_receipt(&mut engine);
    let height = engine.chain().finalized_head().unwrap().height() + 1;
    let block_id = mine(&mut engine, height);
    let (shared, mut finality) = finality_over(engine);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let proposal = proposal(&finality, 3);
    let vote = AvailabilityVote::sign(
        vote_body(proposal.outcome(), proposal.view()),
        finality.seat.signer_index,
        &finality.seat.seed,
        [4; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();

    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposal),
            false,
        )
        .unwrap();
    availability
        .admit(&mut finality, AvailabilityMessage::Vote(vote), false)
        .unwrap();
    shared.write().unwrap().pool_mut().release([block_id]);

    availability.drive(&mut finality).unwrap();

    assert!(availability.proposal.is_none());
    let (missing, holders) = availability.missing_work(&finality).unwrap();
    assert_eq!(missing, vec![block_id]);
    assert_eq!(
        holders.len(),
        1,
        "the proposer that waits for its data holds it"
    );
    assert!(!finality.holds_availability_receipt());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_availability_vote_leaves_only_after_its_reservation_is_on_disk() {
    let path = directory("availability-outbound-sync");
    let (shared, finality) = make_finality(&path);
    let proposal = proposal(&finality, 3);
    let body = vote_body(proposal.outcome(), proposal.view());
    let chain = finality.chain().unwrap();
    let rules = chain
        .rules()
        .id_at(proposal.outcome().context().target_height());
    let store = chain.store().clone();
    store
        .reserve_availability_vote(rules, finality.seat.signer_index, proposal.outcome(), body)
        .unwrap();
    assert!(store.has_logged_records());
    let vote = AvailabilityVote::sign(
        body,
        finality.seat.signer_index,
        &finality.seat.seed,
        [4; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let node = NodeHost::new(Arc::clone(&shared));
    let mut outbox = node.take_availability_outbox().unwrap();
    let mut actor = AvailabilityActor::new();
    actor
        .enqueue_all([AvailabilityMessage::Vote(vote.clone())])
        .unwrap();

    actor.flush_outbound(&finality, &node).unwrap();

    assert!(!store.has_logged_records());
    assert_eq!(
        outbox.try_recv().unwrap().into_inner().message,
        AvailabilityMessage::Vote(vote)
    );
    drop(outbox);
    drop(actor);
    drop(node);
    drop(store);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn votes_wait_for_a_valid_leader_proposal() {
    let path = directory("availability-vote-before-proposal");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let proposal = proposal(&finality, 3);
    let vote = AvailabilityVote::sign(
        vote_body(proposal.outcome(), proposal.view()),
        finality.seat.signer_index,
        &finality.seat.seed,
        [4; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();

    availability
        .admit(&mut finality, AvailabilityMessage::Vote(vote), false)
        .unwrap();
    assert!(availability.votes.is_empty());
    assert_eq!(availability.deferred_votes.len(), 1);

    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposal),
            false,
        )
        .unwrap();
    assert_eq!(availability.votes.len(), 1);
    assert!(availability.deferred_votes.is_empty());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn randomized_signatures_for_one_vote_are_idempotent() {
    let path = directory("availability-randomized-vote");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let proposal = proposal(&finality, 5);
    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposal.clone()),
            false,
        )
        .unwrap();

    let body = vote_body(proposal.outcome(), proposal.view());
    let first = AvailabilityVote::sign(
        body,
        finality.seat.signer_index,
        &finality.seat.seed,
        [0x11; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let second = AvailabilityVote::sign(
        body,
        finality.seat.signer_index,
        &finality.seat.seed,
        [0x22; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();

    availability
        .admit(&mut finality, AvailabilityMessage::Vote(first), false)
        .unwrap();
    availability
        .admit(&mut finality, AvailabilityMessage::Vote(second), false)
        .unwrap();
    assert_eq!(availability.votes.len(), 1);

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_full_local_outbox_does_not_reserve_an_unpublishable_vote() {
    let path = directory("availability-outbound-backpressure");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let proposal = proposal(&finality, 6);
    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposal.clone()),
            false,
        )
        .unwrap();
    availability.pending_outbound = (0..MAX_PENDING_OUTBOUND)
        .map(|_| AvailabilityOutbound::committee(AvailabilityMessage::Proposal(proposal.clone())))
        .collect();

    assert!(
        availability
            .vote_for_current_proposal(&mut finality)
            .unwrap()
            .is_empty()
    );
    assert!(availability.votes.is_empty());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_new_view_discards_only_uncertified_availability_state() {
    let path = directory("availability-view-rebase");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let proposal = proposal(&finality, 7);
    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposal.clone()),
            false,
        )
        .unwrap();
    availability
        .enqueue_all([AvailabilityMessage::Proposal(proposal)])
        .unwrap();
    availability.clear_uncertified_view();

    assert!(availability.proposal.is_none());
    assert!(availability.votes.is_empty());
    assert!(availability.pending_outbound.is_empty());

    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn receipt_request_markers_remain_bounded_while_the_height_does_not_finalize() {
    let path = directory("availability-receipt-view-window");
    let (shared, mut finality) = make_finality(&path);
    let mut availability = AvailabilityActor::new();
    availability.reconcile(&finality).unwrap();
    let head = availability.head;
    let held_block = Hash384([0x77; 48]);
    availability.kept_work.insert(held_block);
    availability.receipt_sent.insert(finality.seat.signer_index);
    for _ in 0..512 {
        let view = finality.round().view();
        for member in 0..finality.round().committee().active().len() {
            availability
                .receipt_asked
                .insert((u32::try_from(member).unwrap(), view));
        }
        // Exercise actual RoundState transitions; no consensus wall clock is advanced.
        advance_empty_view(&mut finality);
        availability.reconcile(&finality).unwrap();
        assert!(
            availability
                .receipt_asked
                .iter()
                .all(|(_, view)| finality.round().retains_view(*view))
        );
        assert!(
            availability.receipt_asked.len()
                <= finality.round().committee().active().len()
                    * super::super::FINALITY_VIEW_RETENTION as usize
        );
        assert_eq!(availability.head, head);
        assert!(availability.kept_work.contains(&held_block));
        assert!(
            availability
                .receipt_sent
                .contains(&finality.seat.signer_index)
        );
    }
    drop(availability);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn saturated_work_custody_refuses_a_new_vote_but_the_real_producer_eventually_finalizes_empty() {
    use tenrai_traidag::WorkHeader;
    use tenrai_traidag_storage::AvailabilityVoteIntentSlot;
    let path = directory("availability-custody-budget-progress");
    let mut engine = test_engine(&path);
    advance_with_receipt(&mut engine);
    let height = engine.chain().finalized_head().unwrap().height() + 1;
    let block_id = mine(&mut engine, height);
    let (shared, mut finality) = finality_over(engine);
    let proposed = proposal(&finality, 0x41);
    assert!(!proposed.outcome().descriptors().is_empty());
    let works = finality
        .with_engine_read(|engine| engine.voted_work(&[block_id]))
        .unwrap();
    let (template, body) = &works[0];
    // Fill the local custody journal with small unique headers. These are quota fixtures,
    // never submitted or asserted to have valid proof of work.
    let headers = (0_u64..65_536)
        .map(|index| {
            let mut nonce = [0xc7; 32];
            nonce[..8].copy_from_slice(&index.to_be_bytes());
            WorkHeader::new(
                template.chain_id(),
                template.work_ref(),
                template.parents_root(),
                template.payload_root(),
                template.payload_length(),
                template.payload_mass(),
                template.reward_lock(),
                nonce,
                template.extranonce(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let chain = finality.chain().unwrap();
    let store = chain.store();
    store
        .record_voted_work(height, headers.iter().map(|header| (header, body)))
        .unwrap();
    let mut availability = AvailabilityActor::new();
    availability
        .admit(
            &mut finality,
            AvailabilityMessage::Proposal(proposed.clone()),
            false,
        )
        .unwrap();
    assert!(
        availability
            .vote_for_current_proposal(&mut finality)
            .unwrap()
            .is_empty()
    );
    assert!(availability.votes.is_empty());
    assert!(availability.kept_work.is_empty());
    let vote = vote_body(proposed.outcome(), proposed.view());
    assert!(
        store
            .availability_vote_intent(
                chain.rules().id_at(height),
                finality.seat.signer_index,
                AvailabilityVoteIntentSlot::from_outcome(proposed.outcome(), vote).unwrap()
            )
            .unwrap()
            .is_none()
    );

    // Keep real work in the pool while failed views halve the proposal.
    // The resulting proposal must need no new custody.
    for _ in 0..64 {
        advance_empty_view(&mut finality);
    }
    finality.persist_view_recovery().unwrap();
    let empty = finality
        .with_engine_read(|engine| {
            engine.build_local_availability_outcome(finality.round().view(), &|_, _| None)
        })
        .unwrap();
    assert!(empty.descriptors().is_empty());
    assert!(shared.read().unwrap().pool().get(block_id).is_some());
    drive_step(&mut availability, &mut finality).unwrap();
    assert!(finality.holds_availability_receipt());
    assert!(matches!(finality.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == height));
    let limits = chain.rules().at(height).execution_rules().work_body();
    assert!(store.voted_work(height, limits).unwrap().is_empty());
    drop(headers);
    drop(works);
    drop(availability);
    drop(finality);
    drop(chain);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_certified_head_move_during_view_recovery_keeps_old_intents_and_reconciles() {
    use tenrai_traidag_storage::AvailabilityProposalIntentSlot;
    let path = directory("availability-recovery-head-race");
    let (shared, mut finality) = make_finality(&path);
    let initial = proposal(&finality, 0x42);
    let old_height = finality.round().context().height();
    let old_context = initial.outcome().context();
    let slot = AvailabilityProposalIntentSlot::from_context(old_context, 2);
    let chain = finality.chain().unwrap();
    chain
        .store()
        .reserve_availability_proposal(
            chain.rules().id_at(old_height),
            finality.seat.signer_index,
            slot,
            b"retained old intent",
        )
        .unwrap();
    for _ in 0..64 {
        advance_empty_view(&mut finality);
    }
    // Install a valid cut through the engine while the actor is still timing out
    // the old round. This exercises the race with public sync.
    advance_with_receipt(&mut shared.write().unwrap());
    assert_eq!(finality.round().context().height(), old_height);
    finality.persist_view_recovery().unwrap();
    assert_eq!(
        chain
            .store()
            .availability_proposal_intent(
                chain.rules().id_at(old_height),
                finality.seat.signer_index,
                slot
            )
            .unwrap()
            .unwrap()
            .payload(),
        b"retained old intent"
    );
    assert!(matches!(
        finality.drive().unwrap(),
        FinalityProgress::Pending
    ));
    assert_eq!(finality.round().context().height(), old_height + 1);
    assert_eq!(finality.round().view(), 0);
    drop(chain);
    drop(finality);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}
