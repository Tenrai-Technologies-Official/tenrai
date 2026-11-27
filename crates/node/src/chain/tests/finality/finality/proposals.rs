use super::*;

#[test]
fn a_proposal_does_not_mutate_the_canonical_head_before_its_certificate() {
    let path = directory("finality-proposal");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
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

    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert_eq!(
        actor.drive_with_finality(false).unwrap(),
        FinalityProgress::Pending
    );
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
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_duplicate_proposal_restores_missing_precomputation() {
    let path = directory("finality-prepared-retry");
    let engine = test_engine(&path);
    let proposal = empty_envelope(&engine);
    let candidate_id = proposal.candidate().id();
    let mut actor = actor(engine);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
        .unwrap();
    actor.prepared.remove(&candidate_id);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert!(
        actor.prepared.contains_key(&candidate_id),
        "a deferred artifact retry restores the candidate needed by its certificate"
    );

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_unvalidated_proposal_is_rejected_without_touching_the_head() {
    let path = directory("finality-invalid-proposal");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let receipt = receipt_for_current_head(&engine);
    let build = engine
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let body = ProposalBody::new(
        before.chain_id(),
        before.protocol_version(),
        build.candidate().commitment().validator_set_id(),
        before.height() + 1,
        0,
        build.candidate().id(),
        None,
        Hash384::ZERO,
    )
    .unwrap();
    let invalid = ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal: Proposal::sign(
                body,
                0,
                &MlDsa65KeygenSeed::from_bytes([0x55; 32]),
                [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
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
    .unwrap();
    let mut actor = actor(engine);

    assert!(
        actor
            .admit(ConsensusMessage::Proposal(Box::new(invalid)))
            .is_err()
    );
    assert!(actor.prepared.is_empty());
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
fn a_proposal_with_unavailable_work_is_retained_without_entering_the_round() {
    let source_path = directory("finality-source");
    let follower_path = directory("finality-follower");
    let mut source = test_engine(&source_path);
    advance_with_receipt(&mut source);
    mine(&mut source, 2);
    let receipt = receipt_for_current_head(&source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let proposal = envelope(
        &source,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    );

    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    assert_eq!(
        follower.chain().finalized_head().unwrap(),
        source.chain().finalized_head().unwrap()
    );
    let before = follower.chain().finalized_head().unwrap();
    let mut actor = actor(follower);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert!(actor.prepared.is_empty());
    assert_eq!(actor.deferred.len(), 1);
    assert!(!actor.round().has_proposal_at(0));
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
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

/// A chain that runs private transfers from the second cut on.
fn private_engine(path: &std::path::PathBuf) -> CutEngine {
    let mut fixture = crate::chain::private_tests::funded_manifest_with(
        MlDsa65KeygenSeed::from_bytes([0x6c; 32]),
        10_000_000_000,
    );
    fixture.manifest.upgrades = vec![tenrai_traidag::ManifestUpgrade {
        height: 2,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development-private".into(),
    }];
    let store = crate::chain::bootstrap::ChainStore::open(path, &fixture.manifest).unwrap();
    let engine = CutEngine::new(store, seats()).unwrap();
    crate::chain::engine::tests::prepare_signer(&engine);
    engine
}

/// Two nodes at the cut that starts private transfers, with the signed registration of an account.
fn private_pair(
    label: &str,
) -> (
    CutEngine,
    std::path::PathBuf,
    CutEngine,
    std::path::PathBuf,
    Vec<u8>,
) {
    let source_path = directory(&format!("{label}-source"));
    let voter_path = directory(&format!("{label}-voter"));
    let mut source = private_engine(&source_path);
    let mut voter = private_engine(&voter_path);
    for _ in 0..2 {
        advance_with_receipt(&mut source);
        advance_with_receipt(&mut voter);
    }
    let head = source.chain().finalized_head().unwrap();
    assert_eq!(voter.chain().finalized_head().unwrap(), head);
    let (_, signed) = crate::chain::private_tests::registration(&source, [0x41; 32]);
    let frame = crate::chain::private_tests::registration_frame(&signed).unwrap();
    assert_eq!(
        frame.funding().body().inputs().len(),
        1,
        "the publication spends a real dedicated sponsor coin"
    );
    assert_ne!(
        frame.id(),
        frame.authorization().id(),
        "proposal items identify the full paid frame"
    );
    (source, source_path, voter, voter_path, signed)
}

pub(super) fn proposal_of(
    source: &CutEngine,
) -> (
    ProposalEnvelope,
    tenrai_traidag::tsp2::cut_items::Tsp2CutItems,
) {
    let receipt = receipt_for_current_head(source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let items = build.private_items().clone();
    let proposal = envelope(
        source,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    );
    (proposal, items)
}

#[test]
fn a_proposal_with_private_items_waits_for_them_and_then_enters_the_round() {
    let (source, source_path, voter, voter_path, signed) = private_pair("finality-private-wait");
    source.admit_private_registration(&signed).unwrap();
    let (proposal, items) = proposal_of(&source);
    assert_eq!(
        items.registrations(),
        &[crate::chain::private_tests::registration_frame(&signed)
            .unwrap()
            .id()]
    );
    assert_eq!(items.registrations().len(), 1);
    let proposal = proposal.with_private(items.clone());
    let wanted: Vec<_> = items.ids().collect();

    let mut actor = actor(voter);
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal.clone())))
        .unwrap();
    assert!(
        actor.prepared.is_empty(),
        "it cannot run a cut it lacks items of"
    );
    assert_eq!(
        actor.deferred.len(),
        1,
        "the proposal waits, it is not refused"
    );
    assert!(!actor.round().has_proposal_at(0));
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .private_relay_view()
            .unwrap()
            .wanted,
        wanted
    );

    // The relay brings the item; the waiting proposal enters the round and names the same cut.
    actor
        .engine
        .read()
        .unwrap()
        .admit_private_registration(&signed)
        .unwrap();
    assert!(
        actor
            .engine
            .read()
            .unwrap()
            .private_relay_view()
            .unwrap()
            .wanted
            .is_empty()
    );
    actor.retry_deferred();
    assert!(actor.round().has_proposal_at(0));
    assert_eq!(actor.prepared.len(), 1);
    assert!(actor.prepared.contains_key(&proposal.candidate().id()));

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(voter_path);
}

/// A stale proposal a quorum certified waits for its items too, and then finalizes.
#[test]
fn a_certified_stale_proposal_waits_for_its_private_items() {
    let (source, source_path, voter, voter_path, signed) = private_pair("finality-private-stale");
    source.admit_private_registration(&signed).unwrap();
    let before = voter.chain().finalized_head().unwrap();
    let receipt = receipt_for_current_head(&source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let items = build.private_items().clone();
    assert_eq!(
        items.registrations(),
        &[crate::chain::private_tests::registration_frame(&signed)
            .unwrap()
            .id()]
    );
    let candidate = build.candidate();
    let proposal = envelope_at_view(
        &source,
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
    )
    .with_private(items.clone());

    let mut actor = actor(voter);
    for _ in 0..FINALITY_VIEW_RETENTION + 3 {
        advance_nil_round(&mut actor, false);
    }
    actor
        .admit(ConsensusMessage::Certificate(certificate_at(candidate, 2)))
        .unwrap();
    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert!(
        actor.prepared.is_empty(),
        "it cannot run a cut it lacks items of"
    );
    assert_eq!(
        actor.deferred.len(),
        1,
        "the proposal waits, it is not refused"
    );
    let wanted: Vec<_> = items.ids().collect();
    assert_eq!(
        actor
            .engine
            .read()
            .unwrap()
            .private_relay_view()
            .unwrap()
            .wanted,
        wanted
    );

    actor
        .engine
        .read()
        .unwrap()
        .admit_private_registration(&signed)
        .unwrap();
    actor.retry_deferred();
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(voter_path);
}

#[test]
fn a_proposal_cannot_name_other_private_items_than_its_cut_ran() {
    let (source, source_path, voter, voter_path, signed) = private_pair("finality-private-false");
    let (empty_proposal, none) = proposal_of(&source);
    assert!(none.is_empty());
    source.admit_private_registration(&signed).unwrap();
    let (proposal, items) = proposal_of(&source);
    assert_eq!(
        items.registrations(),
        &[crate::chain::private_tests::registration_frame(&signed)
            .unwrap()
            .id()]
    );
    assert_ne!(proposal.candidate().id(), empty_proposal.candidate().id());

    // The voter holds the item. A cut that ran it, named without it, gives another candidate.
    voter.admit_private_registration(&signed).unwrap();
    let mut actor = actor(voter);
    let conceals = actor.admit(ConsensusMessage::Proposal(Box::new(proposal)));
    assert!(
        matches!(
            conceals,
            Err(FinalityError::Engine(CutEngineError::Follow(
                FollowError::CommitmentMismatch
            )))
        ),
        "{conceals:?}"
    );
    assert!(actor.prepared.is_empty());

    // So does a cut that did not run it, named with it.
    let claims = actor.admit(ConsensusMessage::Proposal(Box::new(
        empty_proposal.with_private(items),
    )));
    assert!(
        matches!(
            claims,
            Err(FinalityError::Engine(CutEngineError::Follow(
                FollowError::CommitmentMismatch
            )))
        ),
        "{claims:?}"
    );
    assert!(actor.prepared.is_empty());

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(voter_path);
}

#[test]
fn a_proposer_cannot_sign_other_private_items_than_it_built() {
    let (source, source_path, voter, voter_path, signed) = private_pair("finality-private-built");
    source.admit_private_registration(&signed).unwrap();
    let (proposal, items) = proposal_of(&source);
    assert_eq!(
        items.registrations(),
        &[crate::chain::private_tests::registration_frame(&signed)
            .unwrap()
            .id()]
    );
    let receipt = receipt_for_current_head(&source);
    let build = |source: &CutEngine| {
        source
            .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
            .unwrap()
    };
    assert!(matches!(
        build(&source).into_prepared(proposal.clone()),
        Err(CutEngineError::Follow(FollowError::CommitmentMismatch))
    ));
    let prepared = build(&source).into_prepared(proposal.clone().with_private(items.clone()));
    let prepared = prepared
        .map_err(|_| "the proposal names what was built")
        .unwrap();
    assert!(prepared.carries(&proposal.clone().with_private(items)));
    assert!(
        !prepared.carries(&proposal),
        "another proposal that names other items"
    );

    drop(prepared);
    drop((source, voter));
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(voter_path);
}

#[test]
fn a_waiting_proposal_asks_the_peers_for_the_work_its_receipt_names() {
    let source_path = directory("finality-waiting-source");
    let follower_path = directory("finality-waiting-follower");
    let mut source = test_engine(&source_path);
    advance_with_receipt(&mut source);
    let block_id = mine(&mut source, 2);
    let receipt = receipt_for_current_head(&source);
    let build = source
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
        .unwrap();
    let proposal = envelope(
        &source,
        build.candidate(),
        build.parent_precommit_receipt().clone(),
        build.transition_proof().clone(),
        build
            .registrations()
            .iter()
            .map(|entry| entry.registered.block_id())
            .collect(),
        receipt,
    );
    let mut follower = test_engine(&follower_path);
    advance_with_receipt(&mut follower);
    let mut actor = actor(follower);

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert_eq!(actor.deferred_proposal_work(), vec![block_id]);
    let mut availability = super::super::availability::AvailabilityActor::new();
    let (missing, holders) = availability.missing_work(&actor).unwrap();
    assert_eq!(missing, vec![block_id]);
    assert!(
        holders.is_empty(),
        "an actor that never reconciled knows no committee"
    );

    drop(actor);
    drop(source);
    let _ = std::fs::remove_dir_all(source_path);
    let _ = std::fs::remove_dir_all(follower_path);
}

#[test]
fn an_authenticated_future_vote_is_retained_within_actor_bounds() {
    let path = directory("finality-future-vote");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let mut actor = actor(engine);
    let context = actor.round().context();
    let vote = Vote::sign(
        VoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            actor.round().validator_set_id(),
            context.height(),
            3,
            VotePhase::Prevote,
            Hash384([0x45; 48]),
        ),
        0,
        &seats()[0].seed,
        [0x15; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();

    actor.admit(ConsensusMessage::Vote(vote)).unwrap();
    assert_eq!(actor.deferred.len(), 1);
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
fn randomized_future_vote_retransmissions_share_one_deferred_entry() {
    let path = directory("finality-future-vote-retransmission");
    let engine = test_engine(&path);
    let mut actor = actor(engine);
    let context = actor.round().context();
    let body = VoteBody::new(
        context.chain_id(),
        context.protocol_version(),
        actor.round().validator_set_id(),
        context.height(),
        3,
        VotePhase::Prevote,
        Hash384([0x45; 48]),
    );
    let first = Vote::sign(
        body,
        0,
        &seats()[0].seed,
        [0x15; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let second = Vote::sign(
        body,
        0,
        &seats()[0].seed,
        [0x16; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();

    assert_ne!(first.encode(), second.encode());
    actor.admit(ConsensusMessage::Vote(first)).unwrap();
    actor.admit(ConsensusMessage::Vote(second)).unwrap();
    assert_eq!(actor.deferred.len(), 1);

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_certificate_waits_for_its_locally_reconstructed_proposal() {
    let path = directory("finality-certificate-first");
    let engine = test_engine(&path);
    let before = engine.chain().finalized_head().unwrap();
    let proposal = empty_envelope(&engine);
    let candidate = proposal.candidate();
    let mut actor = actor(engine);

    actor
        .admit(ConsensusMessage::Certificate(certificate(candidate)))
        .unwrap();
    assert!(matches!(actor.drive().unwrap(), FinalityProgress::Pending));
    assert!(matches!(
        actor.on_proposal_timeout().unwrap(),
        FinalityProgress::Pending
    ));
    assert!(matches!(
        actor.on_prevote_timeout().unwrap(),
        FinalityProgress::Pending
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

    actor
        .admit(ConsensusMessage::Proposal(Box::new(proposal)))
        .unwrap();
    assert!(matches!(
        actor.drive().unwrap(),
        FinalityProgress::Finalized(head) if head.height() == before.height() + 1
    ));

    drop(actor);
    let _ = std::fs::remove_dir_all(path);
}
