use super::*;
use crate::consensus_profile::canonical::NetworkIdentity;
use crate::pos::PendingExitQueue;
use crate::{
    ConsensusProfile, CutTransitionProof, GenesisDescriptor, HandoffDescriptor,
    IncomingHandoffProof, Network, ResolvedFinalizedState, Target, ValueRoot,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

fn target(marker: u8) -> Target {
    Target::from_be_bytes([marker; 32]).unwrap()
}

pub(crate) fn profile(limits: CommitteeLimits) -> ConsensusProfile {
    ConsensusProfile::rule_set(
        Network::Development,
        NetworkIdentity {
            chain_id: Hash384([1; 48]),
            work_profile_id: Hash384([2; 48]),
            registration_profile_id: Hash384([3; 48]),
            controller_segment_id: Hash384([4; 48]),
            initial_target: target(1),
            pow_limit: target(2),
        },
        Network::Development.params(),
        Network::Development
            .rule_set_parameters()
            .for_committee(limits.max_active_validators),
        crate::GENESIS_PROTOCOL_VERSION,
        limits,
    )
    .unwrap()
}

fn state_with_parameters(
    protocol_version: u16,
    params_hash: Hash384,
    height: u64,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        protocol_version,
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(11); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        crate::disabled_compute_root(),
        params_hash,
    )
}

fn state(profile: ConsensusProfile, height: u64, marker: u8) -> StateCommitment {
    state_with_parameters(
        profile.execution_rules().protocol_version(),
        profile.params_hash(),
        height,
        marker,
    )
}

fn resolved(
    profile: ConsensusProfile,
    head: FinalizedHead,
    state: StateCommitment,
) -> ResolvedFinalizedState {
    ResolvedFinalizedState::new(profile.into(), head, state).unwrap()
}

fn verifier(limits: CommitteeLimits) -> ConsensusCutVerifier {
    let profile = profile(limits);
    let genesis_state = state(profile, 0, 6);
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([5; 48]),
        genesis_state.root(),
        Hash384([7; 48]),
    )
    .unwrap();
    ConsensusCutVerifier::new(profile.into(), genesis).unwrap()
}

fn genesis_resolved(verifier: ConsensusCutVerifier) -> ResolvedFinalizedState {
    resolved(
        verifier.rules().genesis(),
        verifier.genesis().finalized_head(),
        state(verifier.rules().genesis(), 0, 6),
    )
}

fn committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([8; 32]);
    let committee = ActiveCommittee::new(
        Hash384([1; 48]),
        crate::WORK_HEADER_VERSION,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([9; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(9),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    (committee, key)
}

fn undercovered_committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([25; 32]);
    let committee = ActiveCommittee::new(
        Hash384([1; 48]),
        crate::WORK_HEADER_VERSION,
        100,
        vec![ActiveValidator {
            validator_id: Hash384([26; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(26),
            weight: 80,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .unwrap();
    (committee, key)
}

fn incoming_committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([31; 32]);
    let committee = ActiveCommittee::new(
        Hash384([1; 48]),
        crate::WORK_HEADER_VERSION,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([32; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(32),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    (committee, key)
}

fn candidate(previous: FinalizedHead, committee: &ActiveCommittee) -> CutCandidate {
    let state = state_with_parameters(
        previous.protocol_version(),
        previous.params_hash(),
        previous.height() + 1,
        10,
    );
    CutCandidate::new(
        CutCommitment::new(
            previous.chain_id(),
            previous.protocol_version(),
            previous.height() + 1,
            previous.pacing_slot() + 1,
            previous.cut_id(),
            Hash384([21; 48]),
            Hash384([22; 48]),
            state.root(),
            committee.validator_set_id(),
            previous.params_hash(),
            no_transition_id(),
            Hash384([23; 48]),
            Hash384([24; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

fn certificate(candidate: CutCandidate, key: &MlDsa65KeygenSeed) -> Certificate {
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            0,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        key,
        [24; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

fn with_transition_id(candidate: CutCandidate, transition_id: Hash384) -> CutCandidate {
    let commitment = candidate.commitment();
    CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            transition_id,
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        candidate.state(),
    )
    .unwrap()
}

fn with_compute_root(candidate: CutCandidate, compute_root: Hash384) -> CutCandidate {
    let previous_state = candidate.state();
    let state = StateCommitment::new(
        previous_state.protocol_version(),
        previous_state.height(),
        previous_state.utxo(),
        previous_state.queue_root(),
        crate::AvailabilityQueue::empty_root(),
        previous_state.block_status_root(),
        previous_state.validator_registry_root(),
        previous_state.key_registry_root(),
        previous_state.stake_state_root(),
        previous_state.pending_exit_root(),
        previous_state.proposer_priority_root(),
        previous_state.epoch_state_root(),
        previous_state.emission_root(),
        previous_state.emission_accounting_root(),
        previous_state.daa_root(),
        previous_state.settlement_root(),
        compute_root,
        previous_state.params_hash(),
    );
    let commitment = candidate.commitment();
    CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            commitment.registration_root(),
            state.root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            commitment.availability_outcome_id(),
            commitment.availability_certificate_id(),
            commitment.parent_precommit_receipt_id(),
        ),
        state,
    )
    .unwrap()
}

fn boundary_candidate(
    verifier: ConsensusCutVerifier,
    outgoing: &ActiveCommittee,
    incoming: &ActiveCommittee,
) -> (ResolvedFinalizedState, CutCandidate) {
    let boundary = verifier.rules().genesis().epoch_rules().cuts_per_epoch();
    let rules = verifier.rules().genesis().execution_rules();
    let previous_state = state(verifier.rules().genesis(), boundary - 1, 61);
    let previous_head = FinalizedHead::test_head(
        rules.chain_id(),
        rules.protocol_version(),
        boundary - 1,
        Hash384([61; 48]),
        previous_state.root(),
        outgoing.validator_set_id(),
        verifier.rules().genesis().params_hash(),
    );
    let previous = resolved(verifier.rules().genesis(), previous_head, previous_state);
    let boundary_state = state(verifier.rules().genesis(), boundary, 63);
    let candidate = CutCandidate::new(
        CutCommitment::new(
            previous_head.chain_id(),
            previous_head.protocol_version(),
            boundary,
            previous_head.pacing_slot() + 1,
            previous_head.cut_id(),
            Hash384([63; 48]),
            Hash384([64; 48]),
            boundary_state.root(),
            incoming.validator_set_id(),
            previous_head.params_hash(),
            no_transition_id(),
            Hash384([65; 48]),
            Hash384([66; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        boundary_state,
    )
    .unwrap();
    (previous, candidate)
}

fn handoff_transition(
    profile: ConsensusProfile,
    previous: ResolvedFinalizedState,
    incoming: &ActiveCommittee,
    key: &MlDsa65KeygenSeed,
    queue_root: Hash384,
    availability_queue_root: Hash384,
) -> CutTransitionProof {
    let previous_head = previous.head();
    let incoming_epoch = profile
        .epoch_rules()
        .epoch_at_finalized_height(previous_head.height() + 1);
    let descriptor = HandoffDescriptor::new(
        previous_head.chain_id(),
        previous_head.protocol_version(),
        incoming_epoch - 1,
        incoming_epoch,
        previous_head.height(),
        previous_head.cut_id(),
        queue_root,
        availability_queue_root,
        previous_head.validator_set_id(),
        incoming.validator_set_id(),
        previous_head.params_hash(),
    )
    .unwrap();
    let vote = Vote::sign(
        VoteBody::new(
            descriptor.chain_id(),
            descriptor.protocol_version(),
            descriptor.incoming_validator_set_id(),
            descriptor.first_incoming_height().unwrap(),
            0,
            VotePhase::Handoff,
            descriptor.digest(),
        ),
        0,
        key,
        [65; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    CutTransitionProof::epoch_handoff(IncomingHandoffProof::new(
        descriptor,
        Certificate::from_votes(vec![vote]).unwrap(),
    ))
}

#[test]
fn profile_bound_verifier_accepts_a_matching_certified_cut() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let candidate = candidate(previous.head(), &committee);
    let transition = CutTransitionProof::ordinary();
    let certified = verifier
        .verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &committee,
        )
        .unwrap();

    assert_eq!(certified.head().height(), 1);
    assert_eq!(
        certified.head().params_hash(),
        verifier.rules().genesis().params_hash()
    );
}

#[test]
fn certificate_precheck_accepts_a_matching_successor() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let candidate = candidate(previous.head(), &committee);
    let certificate = certificate(candidate, &key);

    verifier
        .verify_certificate_with_committee(candidate, &certificate, previous, &committee)
        .unwrap();
}

#[test]
fn certificate_precheck_rejects_a_certificate_for_another_candidate() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let signed = candidate(previous.head(), &committee);
    let certificate = certificate(signed, &key);
    let candidate = with_transition_id(signed, Hash384([60; 48]));

    assert_eq!(
        verifier.verify_certificate_with_committee(candidate, &certificate, previous, &committee),
        Err(ConsensusCutVerifierError::Cut(
            CutValidationError::Certificate(CertificateError::UnexpectedVoteBody)
        ))
    );
}

#[test]
fn verifier_rejects_an_arbitrary_transition_id_on_an_ordinary_cut() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let candidate = with_transition_id(candidate(previous.head(), &committee), Hash384([60; 48]));
    let transition = CutTransitionProof::ordinary();

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &committee,
        ),
        Err(ConsensusCutVerifierError::OrdinaryTransitionId)
    );
}

#[test]
fn verifier_rejects_a_noncanonical_compute_root() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let candidate = with_compute_root(candidate(previous.head(), &committee), Hash384([61; 48]));

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &committee,
        ),
        Err(ConsensusCutVerifierError::ComputeRoot)
    );
}

/// Under rules with private transfers a cut commits their state: the disabled root is refused,
/// while a cut that commits private state passes this rule.
#[test]
fn verifier_rejects_the_disabled_compute_root_under_private_rules() {
    let profile = profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
    .with_private_transfers();
    let genesis_state = state(profile, 0, 6);
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([5; 48]),
        genesis_state.root(),
        Hash384([7; 48]),
    )
    .unwrap();
    let verifier = ConsensusCutVerifier::new(profile.into(), genesis).unwrap();
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);

    let disabled = candidate(previous.head(), &committee);
    assert_eq!(
        disabled.state().compute_root(),
        crate::disabled_compute_root()
    );
    assert_eq!(
        verifier.verify_with_committee(
            disabled,
            certificate(disabled, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &committee,
        ),
        Err(ConsensusCutVerifierError::ComputeRoot)
    );

    let private = with_compute_root(disabled, Hash384([61; 48]));
    assert_ne!(
        verifier.verify_with_committee(
            private,
            certificate(private, &key),
            &CutTransitionProof::ordinary(),
            previous,
            &committee,
        ),
        Err(ConsensusCutVerifierError::ComputeRoot)
    );
}

#[test]
fn verifier_fails_closed_at_an_epoch_boundary_without_a_handoff() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let (previous, candidate) = boundary_candidate(verifier, &committee, &committee);
    let transition = CutTransitionProof::ordinary();

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &committee,
        ),
        Err(ConsensusCutVerifierError::EpochHandoffRequired)
    );
}

#[test]
fn verifier_accepts_a_context_bound_epoch_handoff() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (outgoing, _) = committee();
    let (incoming, key) = incoming_committee();
    let (previous, unsigned) = boundary_candidate(verifier, &outgoing, &incoming);
    let transition = handoff_transition(
        verifier.rules().genesis(),
        previous,
        &incoming,
        &key,
        previous.state().queue_root(),
        previous.state().availability_queue_root(),
    );
    let CutTransitionProof::EpochHandoff(proof) = &transition else {
        panic!("expected an epoch handoff proof");
    };
    let candidate = with_transition_id(unsigned, proof.descriptor().transition_id());

    let certified = verifier
        .verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &incoming,
        )
        .unwrap();

    assert_eq!(
        certified.head().validator_set_id(),
        incoming.validator_set_id()
    );
}

#[test]
fn verifier_rejects_a_handoff_with_a_foreign_predecessor_queue() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (outgoing, _) = committee();
    let (incoming, key) = incoming_committee();
    let (previous, unsigned) = boundary_candidate(verifier, &outgoing, &incoming);
    let transition = handoff_transition(
        verifier.rules().genesis(),
        previous,
        &incoming,
        &key,
        Hash384([99; 48]),
        previous.state().availability_queue_root(),
    );
    let CutTransitionProof::EpochHandoff(proof) = &transition else {
        panic!("expected an epoch handoff proof");
    };
    let candidate = with_transition_id(unsigned, proof.descriptor().transition_id());

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &incoming,
        ),
        Err(ConsensusCutVerifierError::HandoffQueue)
    );
}

#[test]
fn verifier_rejects_a_handoff_with_a_foreign_predecessor_availability_queue() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (outgoing, _) = committee();
    let (incoming, key) = incoming_committee();
    let (previous, unsigned) = boundary_candidate(verifier, &outgoing, &incoming);
    let transition = handoff_transition(
        verifier.rules().genesis(),
        previous,
        &incoming,
        &key,
        previous.state().queue_root(),
        Hash384([99; 48]),
    );
    let CutTransitionProof::EpochHandoff(proof) = &transition else {
        panic!("expected an epoch handoff proof");
    };
    let candidate = with_transition_id(unsigned, proof.descriptor().transition_id());

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &incoming,
        ),
        Err(ConsensusCutVerifierError::HandoffAvailabilityQueue)
    );
}

#[test]
fn verifier_rejects_a_head_outside_its_genesis_profile() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let wrong = FinalizedHead::test_head(
        verifier.genesis().chain_id(),
        verifier.genesis().protocol_version(),
        0,
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([99; 48]),
    );

    assert_eq!(
        verifier.validate_head(wrong),
        Err(ConsensusCutVerifierError::HeadParameters)
    );
}

#[test]
fn verifier_rejects_a_committee_that_only_meets_looser_local_limits() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = undercovered_committee();
    let previous = genesis_resolved(verifier);
    let candidate = candidate(previous.head(), &committee);
    let transition = CutTransitionProof::ordinary();

    assert_eq!(
        verifier.verify_with_committee(
            candidate,
            certificate(candidate, &key),
            &transition,
            previous,
            &committee
        ),
        Err(ConsensusCutVerifierError::Committee(
            CommitteeError::InsufficientCoverage
        ))
    );
}

/// Builds an ahead cut under `set` without its intervening history.
fn ahead(previous: FinalizedHead, set: Hash384, chain_id: Hash384, distance: u64) -> CutCandidate {
    let height = previous.height() + distance;
    let state = state_with_parameters(
        previous.protocol_version(),
        previous.params_hash(),
        height,
        11,
    );
    CutCandidate::new(
        CutCommitment::new(
            chain_id,
            previous.protocol_version(),
            height,
            previous.pacing_slot() + distance,
            Hash384([40; 48]),
            Hash384([21; 48]),
            Hash384([22; 48]),
            state.root(),
            set,
            previous.params_hash(),
            no_transition_id(),
            Hash384([23; 48]),
            Hash384([24; 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

#[test]
fn an_ahead_certificate_of_the_known_set_proves_its_height() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let previous = genesis_resolved(verifier);
    let head = previous.head();
    let far = ahead(head, committee.validator_set_id(), head.chain_id(), 5_000);

    verifier
        .verify_ahead_certificate_with_committee(far, &certificate(far, &key), previous, &committee)
        .unwrap();
}

#[test]
fn an_ahead_certificate_is_refused_for_the_successor_another_set_signer_or_chain() {
    let verifier = verifier(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    });
    let (committee, key) = committee();
    let (incoming, incoming_key) = incoming_committee();
    let previous = genesis_resolved(verifier);
    let head = previous.head();
    let check = |candidate: CutCandidate, signer: &MlDsa65KeygenSeed| {
        verifier.verify_ahead_certificate_with_committee(
            candidate,
            &certificate(candidate, signer),
            previous,
            &committee,
        )
    };

    let next = ahead(head, committee.validator_set_id(), head.chain_id(), 1);
    assert_eq!(
        check(next, &key),
        Err(ConsensusCutVerifierError::Cut(
            CutValidationError::NonContiguousHeight
        ))
    );
    let other_set = ahead(head, incoming.validator_set_id(), head.chain_id(), 5_000);
    assert_eq!(
        check(other_set, &incoming_key),
        Err(ConsensusCutVerifierError::Cut(
            CutValidationError::Committee
        ))
    );
    let other_signer = ahead(head, committee.validator_set_id(), head.chain_id(), 5_000);
    assert!(matches!(
        check(other_signer, &incoming_key),
        Err(ConsensusCutVerifierError::Cut(
            CutValidationError::Certificate(_)
        ))
    ));
    let other_chain = ahead(head, committee.validator_set_id(), Hash384([77; 48]), 5_000);
    assert_eq!(
        check(other_chain, &key),
        Err(ConsensusCutVerifierError::Cut(
            CutValidationError::Predecessor
        ))
    );
}
