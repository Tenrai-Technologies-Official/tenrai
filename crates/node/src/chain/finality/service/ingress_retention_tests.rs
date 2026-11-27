use super::*;
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, seats};
use crate::chain::finality::tests::view_progress::{signed_progress_vote, weighted_actor};
use crate::p2p::consensus::{ConsensusIngressResultInbox, ConsensusMessage, vote_semantic_id};
use std::sync::Arc;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Certificate, RoundError, VoteBody, nil_value};

fn attached(
    actor: FinalityActor,
    signers: &[CommitteeSeat],
) -> (AttachedFinalityService, NodeHost) {
    let node = NodeHost::new(Arc::clone(&actor.engine));
    let local = CommitteeSeat {
        signer_index: signers[0].signer_index,
        seed: MlDsa65KeygenSeed::from_bytes(*signers[0].seed.as_bytes()),
    };
    let mut service = attach_finality_service(node.clone(), local, actor.config).unwrap();
    service.actor = actor;
    (service, node)
}

fn vote_at(
    actor: &FinalityActor,
    signer: &CommitteeSeat,
    view: u64,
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
            view,
            phase,
            value,
        ),
        signer.signer_index,
        &signer.seed,
        [0x94; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

fn deliver(
    service: &mut AttachedFinalityService,
    results: &mut ConsensusIngressResultInbox,
    clock: &mut Pacemaker,
    message: ConsensusMessage,
    sequence: u64,
) -> ConsensusIngressDisposition {
    let ticket = ConsensusIngressTicket::from_sequence(sequence);
    service
        .handle_inbound(ConsensusEvent { ticket, message }, clock, &mut false)
        .unwrap();
    let result = results.try_recv().unwrap().into_inner();
    assert_eq!(result.ticket(), ticket);
    result.disposition()
}

#[test]
fn distant_signed_votes_are_retryable_then_the_exact_payloads_enter_the_joined_round() {
    let path = directory("ingress-far-vote-payload-retry");
    let (actor, signers) = weighted_actor(&path);
    let (mut service, node) = attached(actor, &signers);
    let mut results = node.take_consensus_ingress_results().unwrap();
    let mut clock = Pacemaker::new(service.config, service.actor.position().0);
    let votes = signers[1..]
        .iter()
        .map(|signer| signed_progress_vote(&service.actor, signer, 100))
        .collect::<Vec<_>>();
    for (index, vote) in votes.iter().enumerate() {
        assert_eq!(
            deliver(
                &mut service,
                &mut results,
                &mut clock,
                ConsensusMessage::Vote(vote.clone()),
                index as u64 + 1,
            ),
            ConsensusIngressDisposition::Ahead
        );
    }
    assert_eq!(service.actor.round().view(), 32);
    assert!(service.actor.deferred.is_empty());
    while service.actor.round().view() < 100 {
        assert!(service.actor.join_later_view().unwrap().is_some());
    }
    for (index, vote) in votes.iter().enumerate() {
        assert_eq!(
            deliver(
                &mut service,
                &mut results,
                &mut clock,
                ConsensusMessage::Vote(vote.clone()),
                index as u64 + 10,
            ),
            ConsensusIngressDisposition::AcceptedForLocalProcessing
        );
        let conflicting = vote_at(
            &service.actor,
            &signers[index + 1],
            100,
            VotePhase::Precommit,
            Hash384([0x95; 48]),
        );
        assert_eq!(
            service
                .actor
                .round()
                .contradicted_vote(&conflicting)
                .unwrap()
                .encode(),
            vote.encode(),
            "the exact retransmitted signature is retained, not only its scalar view"
        );
    }
    assert_eq!(service.actor.round().votes_at_view().1, 2);
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_full_deferred_queue_drops_retryably_and_keeps_a_later_exact_reoffer() {
    let path = directory("ingress-deferred-capacity-retry");
    let (mut actor, signers) = weighted_actor(&path);
    for view in 3..19 {
        for signer in &signers[1..] {
            for phase in [VotePhase::Prevote, VotePhase::Precommit] {
                let vote = vote_at(&actor, signer, view, phase, nil_value());
                assert!(
                    actor
                        .admit_for_ingress(ConsensusMessage::Vote(vote))
                        .unwrap()
                );
            }
        }
    }
    assert_eq!(
        actor.deferred.len(),
        crate::chain::finality::MAX_DEFERRED_MESSAGES
    );
    let target = vote_at(&actor, &signers[1], 19, VotePhase::Prevote, nil_value());
    let target_id = vote_semantic_id(&target);
    let (mut service, node) = attached(actor, &signers);
    let mut results = node.take_consensus_ingress_results().unwrap();
    let mut clock = Pacemaker::new(service.config, service.actor.position().0);
    assert_eq!(
        deliver(
            &mut service,
            &mut results,
            &mut clock,
            ConsensusMessage::Vote(target.clone()),
            1,
        ),
        ConsensusIngressDisposition::Ahead
    );
    assert!(!service.actor.deferred.contains_key(&target_id));
    assert_eq!(service.actor.round().view(), 18);
    assert_eq!(
        deliver(
            &mut service,
            &mut results,
            &mut clock,
            ConsensusMessage::Vote(target.clone()),
            2,
        ),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
    assert!(matches!(
        service.actor.admit(ConsensusMessage::Vote(target)),
        Err(FinalityError::Round(RoundError::DuplicateVote))
    ));
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_deferred_vote_is_retried_while_earlier_entries_still_wait_for_their_views() {
    use crate::chain::finality::MAX_DEFERRED_RETRIES;

    let path = directory("ingress-deferred-retry-order");
    let (mut actor, signers) = weighted_actor(&path);
    let signer = &signers[1];
    let ready = (3..=5)
        .map(|view| vote_at(&actor, signer, view, VotePhase::Prevote, nil_value()))
        .max_by_key(vote_semantic_id)
        .unwrap();
    let ready_id = vote_semantic_id(&ready);
    let pending: Vec<_> = (8..=31)
        .map(|view| vote_at(&actor, signer, view, VotePhase::Prevote, nil_value()))
        .filter(|vote| vote_semantic_id(vote) < ready_id)
        .take(MAX_DEFERRED_RETRIES)
        .collect();
    assert_eq!(pending.len(), MAX_DEFERRED_RETRIES);
    for vote in pending.into_iter().chain([ready.clone()]) {
        assert!(
            actor
                .admit_for_ingress(ConsensusMessage::Vote(vote))
                .unwrap()
        );
    }

    actor.retry_deferred();
    assert_eq!(actor.deferred.len(), MAX_DEFERRED_RETRIES + 1);
    actor
        .round
        .as_mut()
        .unwrap()
        .join_view(ready.body().view())
        .unwrap();
    actor.retry_deferred();
    assert_eq!(actor.deferred.len(), MAX_DEFERRED_RETRIES);
    assert!(!actor.deferred.contains_key(&ready_id));
    assert!(matches!(
        actor.admit(ConsensusMessage::Vote(ready)),
        Err(FinalityError::Round(RoundError::DuplicateVote))
    ));
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn genuinely_retained_current_and_deferred_votes_remain_accepted() {
    let path = directory("ingress-retained-payload-accepted");
    let (actor, signers) = weighted_actor(&path);
    let (mut service, node) = attached(actor, &signers);
    let mut results = node.take_consensus_ingress_results().unwrap();
    let mut clock = Pacemaker::new(service.config, service.actor.position().0);
    let current = vote_at(
        &service.actor,
        &signers[1],
        0,
        VotePhase::Prevote,
        nil_value(),
    );
    assert_eq!(
        deliver(
            &mut service,
            &mut results,
            &mut clock,
            ConsensusMessage::Vote(current),
            1
        ),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
    assert_eq!(service.actor.round().votes_at_view().0, 1);
    let future = signed_progress_vote(&service.actor, &signers[1], 3);
    let id = vote_semantic_id(&future);
    assert_eq!(
        deliver(
            &mut service,
            &mut results,
            &mut clock,
            ConsensusMessage::Vote(future),
            2
        ),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
    assert!(service.actor.deferred.contains_key(&id));
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_distant_full_certificate_is_retryable_until_its_payload_can_be_retained() {
    let path = directory("ingress-far-certificate-retry");
    let (mut actor, signers) = weighted_actor(&path);
    let votes = signers
        .iter()
        .map(|signer| signed_progress_vote(&actor, signer, 100))
        .collect();
    let certificate = Certificate::from_votes(votes).unwrap();
    assert!(
        !actor
            .admit_for_ingress(ConsensusMessage::Certificate(certificate.clone()))
            .unwrap()
    );
    assert!(actor.deferred.is_empty());
    while actor.round().view() < 100 {
        assert!(actor.join_later_view().unwrap().is_some());
    }
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Certificate(certificate.clone()))
            .unwrap()
    );
    assert_eq!(
        actor
            .round()
            .precommit_evidence_at(100)
            .unwrap()
            .unwrap()
            .encode(),
        certificate.encode()
    );
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn next_height_capacity_drops_are_retryable_instead_of_acknowledged() {
    let path = directory("ingress-early-capacity-retry");
    let (actor, signers) = weighted_actor(&path);
    let (mut service, node) = attached(actor, &signers);
    let mut results = node.take_consensus_ingress_results().unwrap();
    let mut clock = Pacemaker::new(service.config, service.actor.position().0);
    let context = service.actor.round().context();
    for view in 0..129 {
        let vote = Vote::sign(
            VoteBody::new(
                context.chain_id(),
                context.protocol_version(),
                service.actor.round().validator_set_id(),
                context.height() + 1,
                view,
                VotePhase::Precommit,
                nil_value(),
            ),
            signers[1].signer_index,
            &signers[1].seed,
            [0x96; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        assert_eq!(
            deliver(
                &mut service,
                &mut results,
                &mut clock,
                ConsensusMessage::Vote(vote),
                view + 1
            ),
            if view < 128 {
                ConsensusIngressDisposition::AcceptedForLocalProcessing
            } else {
                ConsensusIngressDisposition::Ahead
            }
        );
    }
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_held_next_height_certificate_can_be_reoffered_after_becoming_only_a_hint() {
    let path = directory("ingress-held-height-becomes-hint");
    let shared = Arc::new(crate::chain::engine::EngineLock::new(engine(&path)));
    let node = NodeHost::new(Arc::clone(&shared));
    let config = FinalityConfig::for_rules(shared.read().unwrap().chain().rules()).unwrap();
    let mut service = attach_finality_service(node.clone(), seats().remove(0), config).unwrap();
    let mut results = node.take_consensus_ingress_results().unwrap();
    let mut clock = Pacemaker::new(config, service.actor.position().0);
    let context = service.actor.round().context();
    let body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        service.actor.round().validator_set_id(),
        context.height() + 1,
        100,
        VotePhase::Precommit,
        nil_value(),
    );
    let vote = Vote::sign(
        body,
        0,
        &seats()[0].seed,
        [0x97; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let certificate = Certificate::from_votes(vec![vote]).unwrap();
    let message = ConsensusMessage::Certificate(certificate.clone());
    assert_eq!(
        deliver(&mut service, &mut results, &mut clock, message.clone(), 1),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
    advance_with_receipt(&mut shared.write().unwrap());
    assert!(service.actor.reconcile_head().unwrap());
    service.admit_early(&mut clock, &mut false).unwrap();
    assert!(service.actor.deferred.is_empty());
    assert!(service.actor.round().view() < 100);
    assert_eq!(
        deliver(&mut service, &mut results, &mut clock, message.clone(), 2),
        ConsensusIngressDisposition::Ahead,
        "the exact formerly held frame is retryable when only its certified view survives"
    );
    while service.actor.round().view() < 100 {
        assert!(service.actor.join_later_view().unwrap().is_some());
    }
    assert_eq!(
        deliver(&mut service, &mut results, &mut clock, message, 3),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
    assert_eq!(
        service
            .actor
            .round()
            .precommit_evidence_at(100)
            .unwrap()
            .unwrap()
            .encode(),
        certificate.encode()
    );
    drop(results);
    drop(service);
    drop(node);
    drop(shared);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn the_availability_early_cap_reports_retry_for_a_validly_signed_dropped_frame() {
    use crate::p2p::availability::AvailabilityMessage;
    use tenrai_traidag::{AvailabilityVote, AvailabilityVoteBody, AvailabilityVotePhase};
    let path = directory("ingress-early-availability-capacity-retry");
    let (actor, signers) = weighted_actor(&path);
    let (mut service, node) = attached(actor, &signers);
    let mut results = node.take_availability_ingress_results().unwrap();
    let outcome = service
        .actor
        .engine
        .read()
        .unwrap()
        .local_availability_outcome_for_test()
        .unwrap();
    let context = outcome.context();
    for sequence in 0..129_u64 {
        // Authentication is real. Early staging must stay bounded even for an equivocating
        // current committee member; validation of its next-view bodies happens later.
        let body = AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.target_height(),
            1,
            AvailabilityVotePhase::Prevote,
            Hash384([sequence as u8; 48]),
        );
        let vote = AvailabilityVote::sign(
            body,
            signers[1].signer_index,
            &signers[1].seed,
            [0x99; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        let ticket = AvailabilityIngressTicket::from_sequence(sequence + 1);
        service
            .handle_availability_inbound(AvailabilityEvent {
                ticket,
                message: AvailabilityMessage::Vote(vote),
            })
            .unwrap();
        let result = results.try_recv().unwrap().into_inner();
        assert_eq!(result.ticket(), ticket);
        assert_eq!(
            result.disposition(),
            if sequence < 128 {
                AvailabilityIngressDisposition::HeldForLocalProcessing
            } else {
                AvailabilityIngressDisposition::Ahead
            }
        );
    }
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
