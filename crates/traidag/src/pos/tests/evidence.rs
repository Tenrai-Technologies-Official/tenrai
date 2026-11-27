use super::*;
use crate::consensus_profile::canonical::NetworkIdentity;
use crate::pos::PendingExitQueue;
use crate::{
    ActiveValidator, CommitteeLimits, Network, StateCommitment, Target, ValueRoot, VoteBody,
    VotePhase,
};
use crate::{ConsensusProfile, PaymentRules};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{RuleSetParameters, params::consensus::DEVELOPMENT_100};

const CHAIN: Hash384 = Hash384([7; 48]);

fn rules() -> PaymentRules {
    let ledger = crate::LedgerRules::new(
        crate::TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        crate::TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 1,
            output_mass: 1,
            witness_mass: 1,
            operation_byte_mass: 1,
            payload_byte_mass: 1,
        },
        crate::FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    PaymentRules::new(CHAIN, crate::GENESIS_PROTOCOL_VERSION, ledger).unwrap()
}

fn committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([4; 32]);
    let committee = ActiveCommittee::new(
        CHAIN,
        crate::GENESIS_PROTOCOL_VERSION,
        10,
        vec![ActiveValidator {
            validator_id: Hash384([9; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(9),
            weight: 10,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    (committee, key)
}

fn identity() -> NetworkIdentity {
    let mut initial_target = [0_u8; 32];
    initial_target[31] = 1;
    let mut pow_limit = [0_u8; 32];
    pow_limit[31] = 2;
    NetworkIdentity {
        chain_id: CHAIN,
        work_profile_id: Hash384([21; 48]),
        registration_profile_id: Hash384([22; 48]),
        controller_segment_id: Hash384([23; 48]),
        initial_target: Target::from_be_bytes(initial_target).unwrap(),
        pow_limit: Target::from_be_bytes(pow_limit).unwrap(),
    }
}

fn profile() -> ConsensusProfile {
    ConsensusProfile::with_committee(
        Network::Development,
        identity(),
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn genesis_state(
    profile: ConsensusProfile,
    validator_registry_root: Hash384,
    stake_state_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        ValueRoot::new(Hash384([24; 48]), 0),
        Hash384([25; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([26; 48]),
        validator_registry_root,
        Hash384([27; 48]),
        stake_state_root,
        PendingExitQueue::empty().root(),
        Hash384([28; 48]),
        Hash384([29; 48]),
        Hash384([30; 48]),
        Hash384([31; 48]),
        Hash384([32; 48]),
        Hash384([33; 48]),
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

struct StaticEvidenceResolver {
    evaluation_height: u64,
    committee: ActiveCommittee,
}

impl EvidenceCommitteeResolver for StaticEvidenceResolver {
    fn resolve_evidence_committee(
        &self,
        evidence_height: u64,
    ) -> Result<Option<EvidenceCommitteeResolution>, EvidenceCommitteeResolverError> {
        Ok(Some(EvidenceCommitteeResolution::new(
            self.evaluation_height,
            evidence_height,
            self.committee.clone(),
        )))
    }
}

struct PanicEvidenceResolver;

impl EvidenceCommitteeResolver for PanicEvidenceResolver {
    fn resolve_evidence_committee(
        &self,
        _evidence_height: u64,
    ) -> Result<Option<EvidenceCommitteeResolution>, EvidenceCommitteeResolverError> {
        panic!("outside-window evidence must not resolve a committee")
    }
}

fn evidence_fixture(
    evaluation_height: u64,
) -> (
    ConsensusProfile,
    GenesisDescriptor,
    ActiveCommittee,
    MlDsa65KeygenSeed,
    StaticEvidenceResolver,
) {
    let profile = profile();
    let (committee, key) = committee();
    let validator_registry_root = Hash384([34; 48]);
    let stake_state_root = Hash384([35; 48]);
    let state = genesis_state(profile, validator_registry_root, stake_state_root);
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([36; 48]),
        state.root(),
        committee.validator_set_id(),
    )
    .unwrap();
    let resolver = StaticEvidenceResolver {
        evaluation_height,
        committee: committee.clone(),
    };
    (profile, genesis, committee, key, resolver)
}

fn evidence(
    committee: &ActiveCommittee,
    key: &MlDsa65KeygenSeed,
    chain: Hash384,
    height: u64,
    phase: VotePhase,
    first_value: Hash384,
    second_value: Hash384,
) -> EquivocationEvidence {
    let first = Vote::sign(
        VoteBody::new(
            chain,
            crate::GENESIS_PROTOCOL_VERSION,
            committee.validator_set_id(),
            height,
            3,
            phase,
            first_value,
        ),
        0,
        key,
        [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let second = Vote::sign(
        VoteBody::new(
            chain,
            crate::GENESIS_PROTOCOL_VERSION,
            committee.validator_set_id(),
            height,
            3,
            phase,
            second_value,
        ),
        0,
        key,
        [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    if first < second {
        EquivocationEvidence::vote(first, second)
    } else {
        EquivocationEvidence::vote(second, first)
    }
}

fn signed(
    committee: &ActiveCommittee,
    key: &MlDsa65KeygenSeed,
    phase: VotePhase,
    value: Hash384,
    randomness: u8,
) -> Vote {
    Vote::sign(
        VoteBody::new(
            CHAIN,
            crate::GENESIS_PROTOCOL_VERSION,
            committee.validator_set_id(),
            8,
            3,
            phase,
            value,
        ),
        0,
        key,
        [randomness; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn two_conflicting_votes_become_the_same_verifiable_evidence_in_either_order() {
    let (committee, key) = committee();
    let first = signed(&committee, &key, VotePhase::Prevote, Hash384([1; 48]), 1);
    let second = signed(&committee, &key, VotePhase::Prevote, Hash384([2; 48]), 2);
    let evidence = equivocation_evidence(&first, &second).unwrap();
    assert_eq!(
        equivocation_evidence(&second, &first),
        Some(evidence.clone())
    );
    assert!(evidence.is_canonical());
    let verified = verified_for_test(rules(), evidence, committee.clone()).unwrap();
    assert_eq!(verified.validator_id(), Hash384([9; 48]));

    let repeat = signed(&committee, &key, VotePhase::Prevote, Hash384([1; 48]), 3);
    assert_eq!(equivocation_evidence(&first, &repeat), None);
    let precommit = signed(&committee, &key, VotePhase::Precommit, Hash384([2; 48]), 2);
    assert_eq!(equivocation_evidence(&first, &precommit), None);
    let handoff_first = signed(&committee, &key, VotePhase::Handoff, Hash384([1; 48]), 1);
    let handoff_second = signed(&committee, &key, VotePhase::Handoff, Hash384([2; 48]), 2);
    assert_eq!(equivocation_evidence(&handoff_first, &handoff_second), None);
}

#[test]
fn signed_vote_equivocation_is_bound_to_one_committee() {
    let (committee, key) = committee();
    let evidence = evidence(
        &committee,
        &key,
        CHAIN,
        8,
        VotePhase::Precommit,
        Hash384([1; 48]),
        Hash384([2; 48]),
    );
    let verified = verified_for_test(rules(), evidence, committee.clone()).unwrap();
    assert_eq!(verified.validator_id(), Hash384([9; 48]));
    assert_eq!(verified.validator_set_id(), committee.validator_set_id());
    assert_eq!(verified.evidence_height(), 8);
    assert!(verified.reverify(rules().chain_id()).is_ok());
}

#[test]
fn evidence_window_is_inclusive_and_rejects_future_heights() {
    assert!(evidence_is_within_window(10, 8, 2));
    assert!(evidence_is_within_window(10, 10, 2));
    assert!(!evidence_is_within_window(10, 7, 2));
    assert!(!evidence_is_within_window(10, 11, 2));
}

#[test]
fn outside_window_inspection_skips_historical_resolution() {
    let (profile, genesis, committee, key, _) = evidence_fixture(1);
    let window = profile.unbonding_policy().evidence_window_finalized_cuts();
    let old = evidence(
        &committee,
        &key,
        CHAIN,
        1,
        VotePhase::Precommit,
        Hash384([37; 48]),
        Hash384([38; 48]),
    );
    assert_eq!(
        inspect_equivocation(
            profile.into(),
            genesis,
            window + 2,
            &PanicEvidenceResolver,
            &old,
        ),
        Ok(EvidenceInspection::OutsideWindow)
    );

    let future = evidence(
        &committee,
        &key,
        CHAIN,
        window + 2,
        VotePhase::Precommit,
        Hash384([39; 48]),
        Hash384([40; 48]),
    );
    assert_eq!(
        inspect_equivocation(profile.into(), genesis, 1, &PanicEvidenceResolver, &future),
        Ok(EvidenceInspection::OutsideWindow)
    );
}

#[test]
fn verification_accepts_the_window_boundary_and_rejects_other_heights() {
    let window = profile()
        .unbonding_policy()
        .evidence_window_finalized_cuts();
    let (profile, genesis, committee, key, resolver) = evidence_fixture(window + 1);
    let at_height_one = evidence(
        &committee,
        &key,
        CHAIN,
        1,
        VotePhase::Precommit,
        Hash384([41; 48]),
        Hash384([42; 48]),
    );
    assert!(
        verify_equivocation(
            profile.into(),
            genesis,
            window + 1,
            &resolver,
            &at_height_one,
        )
        .is_ok()
    );
    assert_eq!(
        verify_equivocation(
            profile.into(),
            genesis,
            window + 2,
            &resolver,
            &at_height_one,
        ),
        Err(EvidenceVerificationError::OutsideWindow)
    );

    let future = evidence(
        &committee,
        &key,
        CHAIN,
        window + 2,
        VotePhase::Precommit,
        Hash384([43; 48]),
        Hash384([44; 48]),
    );
    assert_eq!(
        verify_equivocation(profile.into(), genesis, 1, &resolver, &future),
        Err(EvidenceVerificationError::OutsideWindow)
    );
    assert!(matches!(
        verify_work_equivocation(
            profile.into(),
            genesis,
            window + 1,
            &resolver,
            &at_height_one,
        ),
        Ok(Some(_))
    ));
    assert_eq!(
        verify_work_equivocation(
            profile.into(),
            genesis,
            window + 2,
            &PanicEvidenceResolver,
            &at_height_one,
        ),
        Ok(None)
    );
    assert_eq!(
        verify_work_equivocation(profile.into(), genesis, 1, &PanicEvidenceResolver, &future),
        Err(EvidenceVerificationError::OutsideWindow)
    );
}

#[test]
fn work_cannot_treat_evidence_as_expired_if_a_scheduled_window_can_reopen() {
    let (profile, genesis, committee, key, _) = evidence_fixture(1);
    let window = profile.unbonding_policy().evidence_window_finalized_cuts();
    let proof = evidence(
        &committee,
        &key,
        CHAIN,
        1,
        VotePhase::Precommit,
        Hash384([46; 48]),
        Hash384([47; 48]),
    );
    let upgrade = ConsensusProfile::upgrade_for(
        Network::Development,
        identity(),
        DEVELOPMENT_100,
        RuleSetParameters::v1(),
        crate::GENESIS_PROTOCOL_VERSION + 1,
    )
    .unwrap();
    let wider_window = upgrade.unbonding_policy().evidence_window_finalized_cuts();
    assert!(wider_window > window + 2);
    let before_expiry = RuleSchedule::new(profile, [(wider_window + 1, upgrade)]).unwrap();
    assert_eq!(
        verify_work_equivocation(
            before_expiry,
            genesis,
            window + 2,
            &PanicEvidenceResolver,
            &proof,
        ),
        Err(EvidenceVerificationError::OutsideWindow)
    );
    let after_expiry = RuleSchedule::new(profile, [(wider_window + 2, upgrade)]).unwrap();
    assert_eq!(
        verify_work_equivocation(
            after_expiry,
            genesis,
            window + 2,
            &PanicEvidenceResolver,
            &proof,
        ),
        Ok(None)
    );
}

#[test]
fn verification_rejects_a_resolution_from_another_evaluation_height() {
    let (profile, genesis, committee, key, resolver) = evidence_fixture(2);
    let proof = evidence(
        &committee,
        &key,
        CHAIN,
        1,
        VotePhase::Precommit,
        Hash384([44; 48]),
        Hash384([45; 48]),
    );
    assert_eq!(
        verify_equivocation(profile.into(), genesis, 1, &resolver, &proof),
        Err(EvidenceVerificationError::ResolutionContext)
    );
}

#[test]
fn verified_proof_cannot_replace_another_candidate_identity() {
    let (committee, key) = committee();
    let evidence = evidence(
        &committee,
        &key,
        CHAIN,
        8,
        VotePhase::Precommit,
        Hash384([1; 48]),
        Hash384([2; 48]),
    );
    let verified = verified_for_test(rules(), evidence, committee).unwrap();
    let matching = EvidenceCandidate::from_verified_for_test(&verified);
    assert!(verified.matches_candidate(matching));

    let mismatched = EvidenceCandidate {
        evidence_id: Hash384([31; 48]),
        ..matching
    };
    assert!(!verified.matches_candidate(mismatched));
}

#[test]
fn bare_handoff_votes_are_not_slashable_evidence() {
    let (committee, key) = committee();
    let evidence = evidence(
        &committee,
        &key,
        CHAIN,
        8,
        VotePhase::Handoff,
        Hash384([1; 48]),
        Hash384([2; 48]),
    );
    assert_eq!(
        verified_for_test(rules(), evidence, committee),
        Err(EvidenceVerificationError::UnsupportedPhase)
    );
}

#[test]
fn wrong_chain_nonconflicting_and_tampered_votes_fail_closed() {
    let (committee, key) = committee();
    let wrong_chain = evidence(
        &committee,
        &key,
        Hash384([8; 48]),
        8,
        VotePhase::Precommit,
        Hash384([1; 48]),
        Hash384([2; 48]),
    );
    assert_eq!(
        verified_for_test(rules(), wrong_chain, committee.clone()),
        Err(EvidenceVerificationError::Profile)
    );

    let same = evidence(
        &committee,
        &key,
        CHAIN,
        8,
        VotePhase::Precommit,
        Hash384([3; 48]),
        Hash384([3; 48]),
    );
    assert_eq!(
        verified_for_test(rules(), same, committee.clone()),
        Err(EvidenceVerificationError::NonConflicting)
    );

    let mut first = Vote::sign(
        VoteBody::new(
            CHAIN,
            crate::GENESIS_PROTOCOL_VERSION,
            committee.validator_set_id(),
            8,
            3,
            VotePhase::Prevote,
            Hash384([4; 48]),
        ),
        0,
        &key,
        [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    let second = Vote::sign(
        VoteBody::new(
            CHAIN,
            crate::GENESIS_PROTOCOL_VERSION,
            committee.validator_set_id(),
            8,
            3,
            VotePhase::Prevote,
            Hash384([5; 48]),
        ),
        0,
        &key,
        [4; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    first[200] ^= 1;
    let tampered = if first < second {
        EquivocationEvidence::vote(first, second)
    } else {
        EquivocationEvidence::vote(second, first)
    };
    assert!(matches!(
        verified_for_test(rules(), tampered.clone(), committee),
        Err(EvidenceVerificationError::Vote(VoteError::Signature))
    ));
    let (profile, genesis, _, _, resolver) = evidence_fixture(8);
    assert!(matches!(
        verify_work_equivocation(profile.into(), genesis, 8, &resolver, &tampered),
        Err(EvidenceVerificationError::Vote(VoteError::Signature))
    ));
}
