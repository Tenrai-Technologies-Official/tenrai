use super::*;
use crate::chain::engine::EngineLock;

fn certificate_for_value(actor: &FinalityActor, view: u64, value: Hash384) -> Certificate {
    let context = actor.round().context();
    let body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height(),
        view,
        VotePhase::Precommit,
        value,
    );
    Certificate::from_votes(vec![
        Vote::sign(
            body,
            0,
            &seats()[0].seed,
            [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    ])
    .unwrap()
}

fn handoff_seed(signer_index: u32) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes(
        [u8::try_from(signer_index).unwrap() + 0x31; ML_DSA65_KEYGEN_SEED_BYTES],
    )
}

fn configure_nonleader_handoff(actor: &mut FinalityActor) -> (HandoffDescriptor, u32) {
    let head = actor
        .engine
        .read()
        .unwrap()
        .chain()
        .finalized_head()
        .unwrap();
    let committee = ActiveCommittee::new(
        head.chain_id(),
        head.protocol_version(),
        4,
        (0_u32..4)
            .map(|signer_index| {
                let seed = handoff_seed(signer_index);
                ActiveValidator {
                    validator_id: Hash384([u8::try_from(signer_index).unwrap() + 1; 48]),
                    consensus_public_key: seed.public_key().to_bytes(),
                    endpoint: validator_endpoint(u8::try_from(signer_index).unwrap() + 1),
                    weight: 1,
                }
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 4,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let priority = ProposerPriorityState::for_activated_committee(&committee).unwrap();
    let context = RoundContext::new(head.chain_id(), head.protocol_version(), head.height() + 1);
    let probe = RoundState::new(
        context,
        committee.clone(),
        priority.clone(),
        0,
        actor.config.round_limits(),
    )
    .unwrap();
    let leader = probe.expected_proposer(0).unwrap();
    let leader_index = committee
        .active()
        .iter()
        .position(|validator| validator.validator_id == leader)
        .unwrap()
        .try_into()
        .unwrap();
    let local_signer_index = (0_u32..4)
        .find(|signer_index| *signer_index != leader_index)
        .unwrap();
    actor.seat = CommitteeSeat {
        signer_index: local_signer_index,
        seed: handoff_seed(local_signer_index),
    };
    actor.round = Some(
        RoundState::new(
            context,
            committee.clone(),
            priority,
            local_signer_index,
            actor.config.round_limits(),
        )
        .unwrap(),
    );
    let descriptor = HandoffDescriptor::new(
        head.chain_id(),
        head.protocol_version(),
        0,
        1,
        head.height(),
        head.cut_id(),
        Hash384([0x51; 48]),
        Hash384([0x52; 48]),
        Hash384([0x53; 48]),
        committee.validator_set_id(),
        head.params_hash(),
    )
    .unwrap();
    actor.handoff = Some(HandoffState::new(descriptor));
    actor.authorized_handoff = None;
    (descriptor, leader_index)
}

#[test]
fn a_matching_later_qc_unblocks_a_reproposed_certified_value() {
    let path = directory("finality-stale-certificate-reproposal");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let receipt = receipt_for_current_head(&engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let candidate = build.candidate();
    let proposal = envelope_at_view(
        &engine,
        candidate,
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
        2,
    );
    let mut actor = actor(engine);
    for _ in 0..FINALITY_VIEW_RETENTION + 3 {
        advance_nil_round(&mut actor, false);
    }

    actor
        .admit(ConsensusMessage::Certificate(certificate_at(candidate, 1)))
        .unwrap();
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(actor.stale_proposals.len(), 1);
    actor
        .admit(ConsensusMessage::Certificate(certificate_at(candidate, 2)))
        .unwrap();
    assert!(actor.stale_proposals.is_empty());
    assert_eq!(
        actor
            .certified_catchup
            .get(&candidate.id())
            .unwrap()
            .values()
            .next()
            .unwrap()
            .body()
            .view(),
        1
    );
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn equivalent_stale_certificates_choose_a_stable_representative() {
    let path = directory("finality-stale-certificate-order");
    let mut actor = actor(test_engine(&path));
    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    let value = Hash384([0x86; 48]);
    let later = certificate_for_value(&actor, 1, value);
    let earlier = certificate_for_value(&actor, 0, value);

    actor.admit(ConsensusMessage::Certificate(later)).unwrap();
    actor.admit(ConsensusMessage::Certificate(earlier)).unwrap();

    assert_eq!(actor.certified_catchup.len(), 1);
    assert_eq!(
        actor
            .certified_catchup
            .get(&value)
            .unwrap()
            .values()
            .next()
            .unwrap()
            .body()
            .view(),
        0
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn different_stale_certified_values_stop_the_finality_actor() {
    let path = directory("finality-stale-certificate-conflict");
    let mut actor = actor(test_engine(&path));
    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    let first = certificate_for_value(&actor, 0, Hash384([0x88; 48]));
    let conflicting = certificate_for_value(&actor, 1, Hash384([0x89; 48]));

    actor.admit(ConsensusMessage::Certificate(first)).unwrap();
    assert!(matches!(
        actor.admit(ConsensusMessage::Certificate(conflicting)),
        Err(FinalityError::ConflictingCertifiedCut)
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn conflicting_current_height_certificates_halt_before_canonical_install() {
    let path = directory("finality-current-certificate-conflict");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let mut actor = actor(engine);
    let first = certificate_for_value(&actor, 0, Hash384([0x8a; 48]));
    let conflicting = certificate_for_value(&actor, 1, Hash384([0x8b; 48]));

    actor.admit(ConsensusMessage::Certificate(first)).unwrap();
    let error = actor
        .admit(ConsensusMessage::Certificate(conflicting))
        .unwrap_err();
    assert!(error.requires_finality_halt());
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        before
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_stale_rival_certificate_halts_against_a_retained_certificate() {
    let path = directory("finality-stale-rival-certificate");
    let mut actor = actor(test_engine(&path));
    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    // Earlier retained views already contain authenticated nil quorums.
    // The unfinished current view isolates the non-nil rival-certificate case.
    let active_view = actor.round().view();
    let before = actor.chain().unwrap().finalized_head().unwrap();
    let active = certificate_for_value(&actor, active_view, Hash384([0x8c; 48]));
    let stale = certificate_for_value(&actor, 0, Hash384([0x8d; 48]));

    actor.admit(ConsensusMessage::Certificate(active)).unwrap();
    let error = actor
        .admit(ConsensusMessage::Certificate(stale))
        .unwrap_err();
    assert!(error.requires_finality_halt());
    assert!(matches!(error, FinalityError::ConflictingCertifiedCut));
    assert_eq!(actor.chain().unwrap().finalized_head().unwrap(), before);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_active_rival_certificate_halts_against_stale_catchup() {
    let path = directory("finality-active-rival-certificate");
    let mut actor = actor(test_engine(&path));
    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    let stale = certificate_for_value(&actor, 0, Hash384([0x8e; 48]));
    // Earlier retained views already contain authenticated nil quorums.
    // The unfinished current view isolates the non-nil rival-certificate case.
    let active_view = actor.round().view();
    let before = actor.chain().unwrap().finalized_head().unwrap();
    let active = certificate_for_value(&actor, active_view, Hash384([0x8f; 48]));

    actor.admit(ConsensusMessage::Certificate(stale)).unwrap();
    let error = actor
        .admit(ConsensusMessage::Certificate(active))
        .unwrap_err();
    assert!(error.requires_finality_halt());
    assert!(matches!(error, FinalityError::ConflictingCertifiedCut));
    assert_eq!(actor.chain().unwrap().finalized_head().unwrap(), before);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_retained_nil_quorum_cannot_be_replaced_by_a_non_nil_certificate() {
    let path = directory("finality-retained-nil-certificate-conflict");
    let mut actor = actor(test_engine(&path));
    for _ in 0..FINALITY_VIEW_RETENTION + 1 {
        advance_nil_round(&mut actor, false);
    }
    let before = actor.chain().unwrap().finalized_head().unwrap();
    let view = actor.round().retained_view_floor();
    let rival = certificate_for_value(&actor, view, Hash384([0x90; 48]));
    let error = actor
        .admit(ConsensusMessage::Certificate(rival))
        .unwrap_err();
    assert!(error.requires_finality_halt());
    assert!(matches!(
        error,
        FinalityError::Round(tenrai_traidag::RoundError::ConflictingQuorum)
    ));
    assert_eq!(actor.chain().unwrap().finalized_head().unwrap(), before);
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_local_proposal_uses_the_next_finalized_pacing_slot() {
    let path = directory("finality-pacing-slot");
    let engine = test_engine(&path);
    let expected = engine.chain().finalized_head().unwrap().pacing_slot() + 1;
    let mut actor = actor(engine);

    actor.try_propose().unwrap();

    let prepared = actor.prepared.values().next().unwrap();
    assert_eq!(prepared.candidate().commitment().pacing_slot(), expected);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_local_vote_is_reserved_before_round_state_accepts_it_and_on_disk_before_it_leaves() {
    let path = directory("finality-journal");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let mut actor = actor(engine);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();

    let (signer_index, body) = match actor.round.as_mut().unwrap().next_action().unwrap() {
        Some(tenrai_traidag::RoundAction::SignVote { signer_index, body }) => (signer_index, body),
        other => panic!("expected a prevote action, got {other:?}"),
    };
    actor.sign_vote(signer_index, body).unwrap();

    let chain = actor.chain().unwrap();
    let messages = chain.store().validator_outbox(8).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].message().class(), ValidatorOutboundClass::Vote);
    let conflicting = VoteBody::new(
        body.chain_id(),
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
        body.phase(),
        Hash384([0x91; 48]),
    );
    assert!(matches!(
        chain.store().reserve_vote_body(signer_index, conflicting),
        Err(SignerSafetyStoreError::Equivocation)
    ));
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        before
    );

    assert!(chain.store().has_logged_records());
    let node = NodeHost::new(Arc::clone(&actor.engine));
    let mut outbox = node.take_consensus_outbox().unwrap();
    actor.flush_outbound(&node).unwrap();
    assert!(!chain.store().has_logged_records());
    assert!(matches!(
        outbox.try_recv().unwrap().into_inner(),
        ConsensusMessage::Vote(_)
    ));

    drop(outbox);
    drop(node);
    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_epoch_handoff_quorum_without_the_view_zero_leader_persists_its_proof() {
    let path = directory("finality-handoff-without-leader");
    let mut actor = actor(test_engine(&path));
    let (descriptor, leader_index) = configure_nonleader_handoff(&mut actor);
    let local_signer_index = actor.seat.signer_index;

    assert!(!actor.round().local_is_proposer().unwrap());
    assert_ne!(local_signer_index, leader_index);
    assert_eq!(
        actor.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );
    assert!(
        actor.handoff.as_ref().unwrap().has_vote(local_signer_index),
        "a non-leader votes directly for the canonical descriptor"
    );

    let committee = actor.round().committee().clone();
    let body = actor.handoff.as_ref().unwrap().vote_body().unwrap();
    for signer_index in (0_u32..4)
        .filter(|signer_index| *signer_index != leader_index && *signer_index != local_signer_index)
    {
        let vote = Vote::sign(
            body,
            signer_index,
            &handoff_seed(signer_index),
            [u8::try_from(signer_index).unwrap() + 0x61; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
        actor.admit(ConsensusMessage::HandoffVote(vote)).unwrap();
    }

    assert!(actor.handoff.as_ref().unwrap().certificate().is_some());
    assert_eq!(
        actor.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );

    let proof = actor
        .authorized_handoff
        .as_ref()
        .expect("quorum proof is authorized without a leader proposal");
    assert_eq!(proof.descriptor(), descriptor);
    assert_eq!(proof.verify(&committee), Ok(()));
    assert!(
        proof
            .certificate()
            .signatures()
            .iter()
            .all(|signature| signature.signer_index != leader_index),
        "the designated view-zero leader supplied neither a proposal nor a vote"
    );
    let classes: Vec<_> = actor
        .chain()
        .unwrap()
        .store()
        .validator_outbox(8)
        .unwrap()
        .into_iter()
        .map(|entry| entry.message().class())
        .collect();
    assert_eq!(
        classes,
        vec![
            ValidatorOutboundClass::HandoffVote,
            ValidatorOutboundClass::HandoffCertificate,
        ]
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_key_outside_the_successor_committee_stays_inactive() {
    let path = directory("finality-inactive");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let config = FinalityConfig::for_rules(engine.chain().rules()).unwrap();
    let seat = CommitteeSeat {
        signer_index: 0,
        seed: MlDsa65KeygenSeed::from_bytes([0x79; 32]),
    };
    let mut actor = FinalityActor::new(Arc::new(EngineLock::new(engine)), seat, config).unwrap();

    assert!(!actor.is_active());
    assert!(matches!(actor.drive().unwrap(), FinalityProgress::Pending));
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap(),
        before
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_genesis_validator_without_local_continuity_cannot_start() {
    let path = directory("finality-signer-continuity-genesis");
    let engine = Arc::new(EngineLock::new(unprepared_engine(&path)));
    let seat = seats().remove(0);
    let public_key = *seat.seed.public_key().as_bytes();
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();

    assert!(
        !engine
            .read()
            .unwrap()
            .chain()
            .store()
            .has_validator_signer_continuity(&public_key)
            .unwrap()
    );
    let error = match FinalityActor::new(Arc::clone(&engine), seat, config) {
        Ok(_) => panic!("an active genesis key without its signer journal must not start"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        FinalityError::Engine(CutEngineError::Chain(
            crate::chain::bootstrap::ChainStoreError::ValidatorSignerContinuityRequired
        ))
    ));

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn explicit_genesis_signer_preparation_allows_the_validator_to_start() {
    let path = directory("finality-signer-continuity-genesis-prepared");
    let engine = Arc::new(EngineLock::new(unprepared_engine(&path)));
    let seat = seats().remove(0);
    let public_key = *seat.seed.public_key().as_bytes();
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();

    engine
        .read()
        .unwrap()
        .chain()
        .prepare_genesis_validator_signer_continuity(&public_key)
        .unwrap();
    let actor = FinalityActor::new(Arc::clone(&engine), seat, config).unwrap();
    assert!(
        engine
            .read()
            .unwrap()
            .chain()
            .store()
            .has_validator_signer_continuity(&public_key)
            .unwrap()
    );

    drop(actor);
    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn genesis_signer_preparation_refuses_inactive_keys_and_later_heads() {
    let path = directory("finality-signer-continuity-genesis-guards");
    let mut engine = unprepared_engine(&path);
    let active_key = *seats()[0].seed.public_key().as_bytes();

    assert!(matches!(
        engine
            .chain()
            .prepare_genesis_validator_signer_continuity(&[0x7A; ML_DSA65_PUBLIC_KEY_BYTES]),
        Err(crate::chain::bootstrap::ChainStoreError::ValidatorSignerGenesisKeyNotActive)
    ));

    engine.advance().unwrap();
    assert!(matches!(
        engine
            .chain()
            .prepare_genesis_validator_signer_continuity(&active_key),
        Err(
            crate::chain::bootstrap::ChainStoreError::ValidatorSignerGenesisPreparationHeight {
                height: 1
            }
        )
    ));

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn genesis_signer_preparation_is_one_time() {
    let path = directory("finality-signer-continuity-genesis-once");
    let engine = unprepared_engine(&path);
    let public_key = *seats()[0].seed.public_key().as_bytes();

    engine
        .chain()
        .prepare_genesis_validator_signer_continuity(&public_key)
        .unwrap();
    assert!(matches!(
        engine
            .chain()
            .prepare_genesis_validator_signer_continuity(&public_key),
        Err(crate::chain::bootstrap::ChainStoreError::ValidatorSignerContinuityAlreadyPrepared)
    ));

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_inactive_validator_key_initializes_signer_continuity_before_activation() {
    let path = directory("finality-signer-continuity-inactive");
    let mut engine = test_engine(&path);
    engine.advance().unwrap();
    let engine = Arc::new(EngineLock::new(engine));
    let seat = CommitteeSeat {
        signer_index: 0,
        seed: MlDsa65KeygenSeed::from_bytes([0x79; 32]),
    };
    let public_key = *seat.seed.public_key().as_bytes();
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();

    let actor = FinalityActor::new(Arc::clone(&engine), seat, config).unwrap();
    assert!(!actor.is_active());
    assert!(
        engine
            .read()
            .unwrap()
            .chain()
            .store()
            .has_validator_signer_continuity(&public_key)
            .unwrap()
    );

    drop(actor);
    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_copied_active_key_without_local_continuity_cannot_start_after_genesis() {
    let path = directory("finality-signer-continuity-active");
    let mut engine = unprepared_engine(&path);
    engine.advance().unwrap();
    let engine = Arc::new(EngineLock::new(engine));
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();

    let error = match FinalityActor::new(Arc::clone(&engine), seats().remove(0), config) {
        Ok(_) => panic!("an active key without its signer journal must not start"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        FinalityError::Engine(CutEngineError::Chain(
            crate::chain::bootstrap::ChainStoreError::ValidatorSignerContinuityRequired
        ))
    ));

    drop(engine);
    let _ = std::fs::remove_dir_all(path);
}
