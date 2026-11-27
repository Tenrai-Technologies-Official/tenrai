use super::*;
use tenrai_traidag::Certificate;

fn signed_at(actor: &FinalityActor, view: u64, phase: VotePhase, value: Hash384) -> Vote {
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
        0,
        &seats()[0].seed,
        [0x98; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

/// Fifty-eight distinct signed vote slots plus six genuine single-validator certificates.
/// Admission itself keeps all of them; no fabricated byte counter or private cache mutation.
fn fill_deferred(actor: &mut FinalityActor) {
    for view in 3..32 {
        for phase in [VotePhase::Prevote, VotePhase::Precommit] {
            let vote = signed_at(actor, view, phase, nil_value());
            assert!(
                actor
                    .admit_for_ingress(ConsensusMessage::Vote(vote))
                    .unwrap()
            );
        }
    }
    for view in 3..9 {
        let certificate = Certificate::from_votes(vec![signed_at(
            actor,
            view,
            VotePhase::Precommit,
            nil_value(),
        )])
        .unwrap();
        assert!(
            actor
                .admit_for_ingress(ConsensusMessage::Certificate(certificate))
                .unwrap()
        );
    }
    assert_eq!(
        actor.deferred.len(),
        crate::chain::finality::MAX_DEFERRED_MESSAGES
    );
}

#[test]
fn an_unavailable_current_proposal_is_retryable_when_its_deferred_queue_is_full() {
    let source_path = directory("ingress-current-proposal-drop-source");
    let follower_path = directory("ingress-current-proposal-drop-follower");
    let mut source = test_engine(&source_path);
    advance_with_receipt(&mut source);
    mine(&mut source, 2);
    let proposal = empty_envelope(&source);
    assert_eq!(proposal.registration_ids().len(), 1);
    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        source.chain().finalized_head().unwrap()
    );
    let mut actor = actor(follower);
    fill_deferred(&mut actor);
    let message = ConsensusMessage::Proposal(Box::new(proposal));
    let id = message.id().unwrap();
    assert!(!actor.admit_for_ingress(message.clone()).unwrap());
    assert!(!actor.round().has_proposal_at(0));
    assert!(!actor.deferred.contains_key(&id));
    actor.clear_deferred();
    assert!(actor.admit_for_ingress(message.clone()).unwrap());
    assert_eq!(
        actor.deferred[&id].message.encode().unwrap(),
        message.encode().unwrap()
    );
    assert!(
        actor.admit_for_ingress(message).unwrap(),
        "an already retained retry stays accepted"
    );
    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn a_full_stale_proposal_cache_drops_retryably_but_an_existing_proposal_stays_accepted() {
    let path = directory("ingress-stale-proposal-capacity-retry");
    let engine = test_engine(&path);
    let base = empty_envelope(&engine);
    let proposals = (0..5)
        .map(|view| {
            envelope_at_view(
                &engine,
                base.candidate(),
                base.parent_precommit_receipt().clone(),
                base.transition().clone(),
                base.registration_ids().to_vec(),
                base.availability_receipt().clone(),
                view,
            )
        })
        .collect::<Vec<_>>();
    let mut actor = actor(engine);
    actor.round.as_mut().unwrap().join_view(64).unwrap();
    for (index, proposal) in proposals.iter().enumerate() {
        assert_eq!(
            actor
                .admit_for_ingress(ConsensusMessage::Proposal(Box::new(proposal.clone())))
                .unwrap(),
            index < crate::chain::finality::MAX_STALE_PROPOSAL_CACHE
        );
    }
    assert_eq!(
        actor.stale_proposals.len(),
        crate::chain::finality::MAX_STALE_PROPOSAL_CACHE
    );
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Proposal(Box::new(proposals[0].clone())))
            .unwrap()
    );
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn stale_proposal_validation_does_not_discard_a_catching_up_certificate() {
    let path = directory("ingress-stale-proposal-validation");
    let mut engine = test_engine(&path);
    mine_for_the_next_cut(&mut engine);
    let proposal = empty_envelope(&engine);
    assert_eq!(proposal.registration_ids().len(), 1);
    let incomplete = envelope(
        &engine,
        proposal.candidate(),
        proposal.parent_precommit_receipt().clone(),
        proposal.transition().clone(),
        Vec::new(),
        proposal.availability_receipt().clone(),
    );
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);
    actor.round.as_mut().unwrap().join_view(64).unwrap();

    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Proposal(Box::new(incomplete)))
            .unwrap()
    );
    let proposal = ConsensusMessage::Proposal(Box::new(proposal));
    assert!(!actor.admit_for_ingress(proposal.clone()).unwrap());

    let certificate = Certificate::from_votes(vec![signed_at(
        &actor,
        0,
        VotePhase::Precommit,
        candidate_id,
    )])
    .unwrap();
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Certificate(certificate))
            .unwrap()
    );
    assert!(actor.certified_catchup.contains_key(&candidate_id));
    assert!(!actor.prepared.contains_key(&candidate_id));
    assert!(actor.admit_for_ingress(proposal).unwrap());
    assert!(actor.prepared.contains_key(&candidate_id));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_certified_stale_proposal_waits_for_its_work_artifacts() {
    let source_path = directory("ingress-stale-work-source");
    let follower_path = directory("ingress-stale-work-follower");
    let mut source = test_engine(&source_path);
    mine_for_the_next_cut(&mut source);
    let proposal = empty_envelope(&source);
    let work = proposal.registration_ids().to_vec();
    assert_eq!(work.len(), 1);

    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        source.chain().finalized_head().unwrap()
    );
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(follower);
    actor.round.as_mut().unwrap().join_view(64).unwrap();
    let certificate = Certificate::from_votes(vec![signed_at(
        &actor,
        0,
        VotePhase::Precommit,
        candidate_id,
    )])
    .unwrap();
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Certificate(certificate))
            .unwrap()
    );
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Proposal(Box::new(proposal)))
            .unwrap()
    );
    assert_eq!(actor.deferred_proposal_work(), work);
    assert!(!actor.prepared.contains_key(&candidate_id));

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn a_full_stale_certificate_cache_drops_retryably_but_a_retained_proof_stays_accepted() {
    let path = directory("ingress-stale-certificate-capacity-retry");
    let engine = test_engine(&path);
    let value = empty_envelope(&engine).candidate().id();
    let mut actor = actor(engine);
    actor.round.as_mut().unwrap().join_view(64).unwrap();
    let certificates = (0..5)
        .map(|view| {
            Certificate::from_votes(vec![signed_at(&actor, view, VotePhase::Precommit, value)])
                .unwrap()
        })
        .collect::<Vec<_>>();
    for (index, certificate) in certificates.iter().enumerate() {
        assert_eq!(
            actor
                .admit_for_ingress(ConsensusMessage::Certificate(certificate.clone()))
                .unwrap(),
            index < crate::chain::finality::MAX_CERTIFIED_CATCHUP_CERTIFICATES
        );
    }
    assert_eq!(
        actor.certified_catchup[&value].len(),
        crate::chain::finality::MAX_CERTIFIED_CATCHUP_CERTIFICATES
    );
    assert!(
        actor
            .admit_for_ingress(ConsensusMessage::Certificate(certificates[0].clone()))
            .unwrap()
    );
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}
