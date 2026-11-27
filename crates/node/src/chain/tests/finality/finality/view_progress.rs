use super::*;

pub(in crate::chain::finality) fn weighted_actor(
    path: &std::path::PathBuf,
) -> (FinalityActor, Vec<CommitteeSeat>) {
    use crate::p2p::load_fixture::{seats_of, staked_committee_manifest};
    use tenrai_primitives::params::staking::MIN_VALIDATOR_SELF_BOND_ATOMS;
    let bond = MIN_VALIDATOR_SELF_BOND_ATOMS;
    let (fixture, members) = staked_committee_manifest(
        tenrai_traidag::Network::Development,
        1,
        1_000_000_000_000,
        &[4 * bond, 3 * bond, 3 * bond],
    );
    let chain = ChainStore::open(path, &fixture.manifest).unwrap();
    let mut signers = seats_of(&chain, &members);
    signers.sort_by_key(|seat| seat.signer_index);
    let local = CommitteeSeat {
        signer_index: signers[0].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[0].seed.as_bytes()),
    };
    if !chain
        .store()
        .has_validator_signer_continuity(local.seed.public_key().as_bytes())
        .unwrap()
    {
        chain
            .prepare_genesis_validator_signer_continuity(local.seed.public_key().as_bytes())
            .unwrap();
    }
    let config = FinalityConfig::for_rules(chain.rules()).unwrap();
    let engine = CutEngine::new(chain, Vec::new()).unwrap();
    let actor = FinalityActor::new(Arc::new(EngineLock::new(engine)), local, config).unwrap();
    let weights = actor
        .round()
        .committee()
        .active()
        .iter()
        .map(|member| member.weight)
        .collect::<Vec<_>>();
    assert_eq!(
        weights[0] * 10,
        actor.round().committee().total_eligible_weight() * 4
    );
    assert_eq!(weights[1], weights[2]);
    (actor, signers)
}

pub(in crate::chain::finality) fn signed_progress_vote(
    actor: &FinalityActor,
    signer: &CommitteeSeat,
    view: u64,
) -> Vote {
    let context = actor.round().context();
    Vote::sign(
        VoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height(),
            view,
            VotePhase::Precommit,
            nil_value(),
        ),
        signer.signer_index,
        &signer.seed,
        [43; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn a_returning_mainnet_weighted_anchor_catches_a_distant_honest_view_without_retaining_its_payloads()
 {
    let path = directory("finality-distant-weighted-view");
    let (mut actor, signers) = weighted_actor(&path);
    for signer in &signers[1..] {
        let vote = signed_progress_vote(&actor, signer, 100);
        assert!(matches!(
            actor.round().validate_future_vote(&vote),
            Err(tenrai_traidag::RoundError::FutureView)
        ));
        actor.admit(ConsensusMessage::Vote(vote)).unwrap();
    }
    assert!(
        actor.deferred.is_empty(),
        "far-future signed payloads must not consume the replay queue"
    );
    assert_eq!(actor.future_view_progress.len(), 2);
    assert_eq!(actor.view_join_target().unwrap(), Some(100));
    for expected in [32, 64, 96, 100] {
        assert_eq!(actor.join_later_view().unwrap(), Some(expected));
        let recovery = actor
            .chain
            .store()
            .round_recovery(actor.seat.signer_index, actor.round().context())
            .unwrap()
            .unwrap();
        assert_eq!(
            recovery.view(),
            expected,
            "every bounded jump checkpoints before later signing"
        );
        assert!(actor.deferred.is_empty());
    }
    assert_eq!(actor.join_later_view().unwrap(), None);
    assert!(actor.future_view_progress.is_empty());
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn one_small_signer_cannot_bomb_views_and_mixed_progress_only_supports_the_lower_view() {
    let path = directory("finality-distant-view-threshold");
    let (mut actor, signers) = weighted_actor(&path);
    for view in 100..132 {
        actor
            .admit(ConsensusMessage::Vote(signed_progress_vote(
                &actor,
                &signers[1],
                view,
            )))
            .unwrap();
    }
    assert_eq!(
        actor.future_view_progress.len(),
        1,
        "one current member owns only one metadata slot"
    );
    assert_eq!(
        actor.view_join_target().unwrap(),
        None,
        "thirty percent cannot move the anchor alone"
    );
    actor
        .admit(ConsensusMessage::Vote(signed_progress_vote(
            &actor,
            &signers[2],
            50,
        )))
        .unwrap();
    assert_eq!(
        actor.view_join_target().unwrap(),
        Some(50),
        "low-view power cannot support the other signer's higher claim"
    );
    assert_eq!(actor.join_later_view().unwrap(), Some(32));
    assert_eq!(actor.join_later_view().unwrap(), Some(50));
    assert_eq!(actor.view_join_target().unwrap(), None);
    actor.rebase().unwrap();
    assert!(
        actor.future_view_progress.is_empty(),
        "new certified contexts never inherit old member hints"
    );
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn forged_and_cross_context_distant_votes_never_become_view_progress() {
    let path = directory("finality-distant-view-authentication");
    let (mut actor, signers) = weighted_actor(&path);
    let good = signed_progress_vote(&actor, &signers[1], 100);
    let mut bytes = good.encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let forged = Vote::from_bytes(&bytes).unwrap();
    assert!(actor.admit(ConsensusMessage::Vote(forged)).is_err());
    let context = actor.round().context();
    for (chain, protocol, set, height, phase) in [
        (
            Hash384([0xa1; 48]),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height(),
            VotePhase::Precommit,
        ),
        (
            context.chain_id(),
            context.protocol_version().checked_add(1).unwrap(),
            actor.round().validator_set_id(),
            context.height(),
            VotePhase::Precommit,
        ),
        (
            context.chain_id(),
            context.protocol_version(),
            Hash384([0xa2; 48]),
            context.height(),
            VotePhase::Precommit,
        ),
        (
            context.chain_id(),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height() + 1,
            VotePhase::Precommit,
        ),
        (
            context.chain_id(),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height(),
            VotePhase::Handoff,
        ),
    ] {
        let vote = Vote::sign(
            VoteBody::new(chain, protocol, set, height, 100, phase, nil_value()),
            signers[1].signer_index,
            &signers[1].seed,
            [44; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        assert!(actor.admit(ConsensusMessage::Vote(vote)).is_err());
    }
    assert!(actor.future_view_progress.is_empty());
    assert!(actor.deferred.is_empty());
    assert_eq!(actor.round().view(), 0);
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

fn weighted_envelope(actor: &FinalityActor, signers: &[CommitteeSeat]) -> ProposalEnvelope {
    use tenrai_traidag::{
        AvailabilityCertificate, AvailabilityProposal, AvailabilityVote, AvailabilityVoteBody,
        AvailabilityVotePhase,
    };
    let engine = actor.engine.read().unwrap();
    let outcome = engine.local_availability_outcome_for_test().unwrap();
    let context = outcome.context();
    let leader = actor.round().expected_proposer(0).unwrap();
    let leader_index = actor
        .round()
        .committee()
        .active()
        .iter()
        .position(|member| member.validator_id == leader)
        .unwrap();
    let proposal = AvailabilityProposal::sign(
        outcome.clone(),
        0,
        signers[leader_index].signer_index,
        &signers[leader_index].seed,
        [47; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let body = AvailabilityVoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.params_hash(),
        context.validator_set_id(),
        context.predecessor_height(),
        context.predecessor_cut_id(),
        context.predecessor_state_root(),
        context.target_height(),
        0,
        AvailabilityVotePhase::Precommit,
        outcome.id(),
    );
    let votes = signers[..2]
        .iter()
        .map(|signer| {
            AvailabilityVote::sign(
                body,
                signer.signer_index,
                &signer.seed,
                [48; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    let receipt = AvailabilityReceipt::new(
        proposal,
        AvailabilityCertificate::from_votes(votes).unwrap(),
        engine
            .chain()
            .rules()
            .at(context.target_height())
            .availability_batch_limits(),
        actor.round().committee().active().len().try_into().unwrap(),
    )
    .unwrap();
    receipt.verify(actor.round().committee()).unwrap();
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let body = ProposalBody::new(
        context.chain_id(),
        context.protocol_version(),
        context.validator_set_id(),
        context.target_height(),
        0,
        build.candidate().id(),
        None,
        Hash384::ZERO,
    )
    .unwrap();
    let proposal = Proposal::sign(
        body,
        signers[leader_index].signer_index,
        &signers[leader_index].seed,
        [49; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate: build.candidate(),
            parent_precommit_receipt: build.parent_precommit_receipt().clone(),
            transition: build.transition_proof().clone(),
            registration_ids: build
                .registrations()
                .iter()
                .map(|entry| entry.registered.block_id())
                .collect(),
            availability_receipt: receipt,
            polc: None,
        },
        ProposalEnvelopeLimits::for_rules(engine.chain().rules()).unwrap(),
    )
    .unwrap()
}

#[test]
fn bounded_distant_progress_keeps_the_signed_lock_in_every_durable_checkpoint() {
    let path = directory("finality-distant-view-keeps-lock");
    let (mut actor, signers) = weighted_actor(&path);
    let context = actor.round().context();
    let envelope = weighted_envelope(&actor, &signers);
    let value = envelope.candidate().id();
    actor
        .admit(ConsensusMessage::Proposal(Box::new(envelope)))
        .unwrap();
    actor.drive_with_finality(false).unwrap();
    actor
        .admit(ConsensusMessage::Vote(weighted_vote(
            &actor,
            &signers[1],
            VotePhase::Prevote,
            value,
        )))
        .unwrap();
    actor.drive_with_finality(false).unwrap();
    assert_eq!(actor.round().locked_value().unwrap().value_digest(), value);
    // The same candidate can receive a later envelope without becoming valid in that
    // later view. Pruning must retain the candidate by its protected ID, not envelope view.
    let original = actor.prepared.get(&value).unwrap().envelope().clone();
    let polc = actor.round().valid_polc().unwrap().unwrap();
    let leader = actor.round().expected_proposer(1).unwrap();
    let index = actor
        .round()
        .committee()
        .active()
        .iter()
        .position(|member| member.validator_id == leader)
        .unwrap();
    let body = ProposalBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height(),
        1,
        value,
        Some(0),
        polc_digest(&polc),
    )
    .unwrap();
    let proposal = Proposal::sign(
        body,
        signers[index].signer_index,
        &signers[index].seed,
        [53; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let later = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate: original.candidate(),
            parent_precommit_receipt: original.parent_precommit_receipt().clone(),
            transition: original.transition().clone(),
            registration_ids: original.registration_ids().to_vec(),
            availability_receipt: original.availability_receipt().clone(),
            polc: Some(polc),
        },
        ProposalEnvelopeLimits::for_rules(actor.chain.rules()).unwrap(),
    )
    .unwrap()
    .with_private(original.private().clone());
    actor
        .admit(ConsensusMessage::Proposal(Box::new(later)))
        .unwrap();
    assert_eq!(
        actor
            .prepared
            .get(&value)
            .unwrap()
            .envelope()
            .proposal()
            .body()
            .view(),
        1
    );
    assert_eq!(actor.round().valid_value().unwrap().view(), 0);
    for signer in &signers[1..] {
        let future = signed_progress_vote(&actor, signer, 100);
        actor.admit(ConsensusMessage::Vote(future)).unwrap();
    }
    for expected in [32, 64, 96, 100] {
        assert_eq!(actor.join_later_view().unwrap(), Some(expected));
        assert!(
            actor.prepared.contains_key(&value),
            "the protected candidate survives its newer envelope's retirement"
        );
        let lock = actor.round().locked_value().unwrap();
        assert_eq!((lock.view(), lock.value_digest()), (0, value));
        let recovery = actor
            .chain
            .store()
            .round_recovery(signers[0].signer_index, context)
            .unwrap()
            .unwrap();
        assert_eq!(recovery.view(), expected);
        let locked = recovery.locked().unwrap();
        assert_eq!((locked.view(), locked.value_digest()), (0, value));
    }
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

pub(in crate::chain::finality) fn weighted_vote(
    actor: &FinalityActor,
    signer: &CommitteeSeat,
    phase: VotePhase,
    value: Hash384,
) -> Vote {
    let context = actor.round().context();
    Vote::sign(
        VoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height(),
            actor.round().view(),
            phase,
            value,
        ),
        signer.signer_index,
        &signer.seed,
        [46; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn the_two_small_members_wait_and_the_returning_anchor_can_progress_with_only_one_of_them() {
    let path = directory("finality-mainnet-minority-pacemaker");
    let (mut anchor, signers) = weighted_actor(&path);
    let shared = Arc::clone(&anchor.engine);
    let local = CommitteeSeat {
        signer_index: signers[1].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[1].seed.as_bytes()),
    };
    anchor
        .chain
        .prepare_genesis_validator_signer_continuity(local.seed.public_key().as_bytes())
        .unwrap();
    let mut small = FinalityActor::new(Arc::clone(&shared), local, anchor.config).unwrap();
    small.on_proposal_timeout_with_finality(false).unwrap();
    small
        .admit(ConsensusMessage::Vote(weighted_vote(
            &small,
            &signers[2],
            VotePhase::Prevote,
            nil_value(),
        )))
        .unwrap();
    for _ in 0..100 {
        assert!(matches!(
            small.on_prevote_timeout_with_finality(false),
            Err(FinalityError::Round(
                tenrai_traidag::RoundError::PrevoteQuorumPending
            ))
        ));
    }
    small.restore_outbox().unwrap();
    assert_eq!(
        small.position().1,
        0,
        "restart does not manufacture quorum progress"
    );
    // C is now offline. A40 + B30 still reach the actual weighted quorum in the same view.
    anchor.on_proposal_timeout_with_finality(false).unwrap();
    anchor
        .admit(ConsensusMessage::Vote(weighted_vote(
            &anchor,
            &signers[1],
            VotePhase::Prevote,
            nil_value(),
        )))
        .unwrap();
    small
        .admit(ConsensusMessage::Vote(weighted_vote(
            &small,
            &signers[0],
            VotePhase::Prevote,
            nil_value(),
        )))
        .unwrap();
    anchor.drive_with_finality(false).unwrap();
    small.drive_with_finality(false).unwrap();
    assert!(anchor.round().has_local_vote(VotePhase::Precommit));
    assert!(small.round().has_local_vote(VotePhase::Precommit));
    anchor
        .admit(ConsensusMessage::Vote(weighted_vote(
            &anchor,
            &signers[1],
            VotePhase::Precommit,
            nil_value(),
        )))
        .unwrap();
    small
        .admit(ConsensusMessage::Vote(weighted_vote(
            &small,
            &signers[0],
            VotePhase::Precommit,
            nil_value(),
        )))
        .unwrap();
    assert_eq!(anchor.join_later_view().unwrap(), Some(1));
    assert_eq!(small.join_later_view().unwrap(), Some(1));
    assert_eq!(
        anchor.round().expected_proposer(1).unwrap(),
        small.round().expected_proposer(1).unwrap()
    );
    drop(small);
    drop(anchor);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_locked_candidate_and_its_full_prevote_proof_survive_rolling_journal_pruning_and_reopen() {
    let path = directory("finality-protected-value-restart");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate_id = proposal.candidate().id();
    let mut running = actor(engine);
    running
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(
        running.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );
    assert_eq!(
        running.round().locked_value().unwrap().value_digest(),
        candidate_id
    );
    assert!(running.round().valid_polc().unwrap().is_some());
    running.round.as_mut().unwrap().join_view(100).unwrap();
    running.persist_view_recovery().unwrap();
    let chain = running.chain().unwrap();
    let limits = ProposalEnvelopeLimits::for_rules(chain.rules()).unwrap();
    // The protected bundle must stand independently of the rolling proposal/outbox journal.
    chain
        .store()
        .clear_prepared_proposals_for_height(
            running.round().context().height(),
            tenrai_traidag_storage::MAX_VALIDATOR_PREPARED_PROPOSALS,
            limits,
        )
        .unwrap();
    drop(chain);
    drop(running);
    let mut restored = reopened_actor(&path);
    assert_eq!(restored.position().1, 100);
    assert_eq!(restored.round().locked_value().unwrap().view(), 0);
    assert_eq!(
        restored.round().valid_value().unwrap().value_digest(),
        candidate_id
    );
    assert!(restored.round().valid_polc().unwrap().is_some());
    assert!(restored.prepared.contains_key(&candidate_id));
    restored.try_propose().unwrap();
    assert!(
        restored.round().has_proposal_at(100),
        "a full recovered valid proof can be reproposed"
    );
    let proof = restored
        .prepared
        .get(&candidate_id)
        .unwrap()
        .envelope()
        .polc()
        .unwrap();
    assert_eq!(proof.body().view(), 0);
    drop(restored);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_verified_distant_quorum_certificate_moves_a_lagging_node_without_raw_vote_delivery() {
    let path = directory("finality-distant-certificate-progress");
    let (anchor, signers) = weighted_actor(&path);
    let local = CommitteeSeat {
        signer_index: signers[1].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[1].seed.as_bytes()),
    };
    anchor
        .chain
        .prepare_genesis_validator_signer_continuity(local.seed.public_key().as_bytes())
        .unwrap();
    let mut actor = FinalityActor::new(Arc::clone(&anchor.engine), local, anchor.config).unwrap();
    let context = actor.round().context();
    let body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height(),
        100,
        VotePhase::Prevote,
        nil_value(),
    );
    let proof = Certificate::from_votes(
        [0, 2]
            .map(|index| {
                Vote::sign(
                    body,
                    signers[index].signer_index,
                    &signers[index].seed,
                    [50; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .to_vec(),
    )
    .unwrap();
    proof.verify(actor.round().committee()).unwrap();
    actor.admit(ConsensusMessage::Certificate(proof)).unwrap();
    assert_eq!(actor.view_join_target().unwrap(), Some(100));
    assert!(
        actor.deferred.is_empty(),
        "the far certificate payload is not retained"
    );
    for next in [32, 64, 96, 100] {
        assert_eq!(actor.join_later_view().unwrap(), Some(next));
    }
    let current = actor.position();
    let bad_body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height() + 1,
        200,
        VotePhase::Prevote,
        nil_value(),
    );
    let foreign = Certificate::from_votes(
        [0, 2]
            .map(|index| {
                Vote::sign(
                    bad_body,
                    signers[index].signer_index,
                    &signers[index].seed,
                    [51; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .to_vec(),
    )
    .unwrap();
    assert!(actor.admit(ConsensusMessage::Certificate(foreign)).is_err());
    assert_eq!(actor.position(), current);
    assert_eq!(actor.view_join_target().unwrap(), None);
    drop(actor);
    drop(anchor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_exact_quorum_certificate_with_the_own_anchor_signature_is_still_sufficient_progress() {
    let path = directory("finality-own-anchor-certificate-progress");
    let (mut actor, signers) = weighted_actor(&path);
    let context = actor.round().context();
    let body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height(),
        100,
        VotePhase::Prevote,
        nil_value(),
    );
    let proof = Certificate::from_votes(
        [0, 1]
            .map(|index| {
                Vote::sign(
                    body,
                    signers[index].signer_index,
                    &signers[index].seed,
                    [52; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .to_vec(),
    )
    .unwrap();
    let mut bytes = proof.encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let forged = Certificate::from_bytes(
        &bytes,
        actor.round().committee().active().len().try_into().unwrap(),
    )
    .unwrap();
    assert!(actor.admit(ConsensusMessage::Certificate(forged)).is_err());
    assert!(actor.certified_future_view.is_none());
    actor.admit(ConsensusMessage::Certificate(proof)).unwrap();
    assert_eq!(
        actor.future_view_progress.len(),
        1,
        "the remote signer alone is only thirty percent"
    );
    assert_eq!(actor.certified_future_view, Some(100));
    assert_eq!(actor.view_join_target().unwrap(), Some(100));
    assert!(actor.deferred.is_empty());
    actor.rebase().unwrap();
    assert!(actor.certified_future_view.is_none());
    assert_eq!(actor.view_join_target().unwrap(), None);
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}
