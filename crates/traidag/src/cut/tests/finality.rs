use super::*;
use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, CutCandidate, CutCommitment,
    StateCommitment, ValueRoot, Vote, VoteBody, VotePhase, WORK_HEADER_VERSION,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

const VERSION: u16 = WORK_HEADER_VERSION;
const CHAIN_ID: Hash384 = Hash384([1; 48]);
const PARAMS_HASH: Hash384 = Hash384([2; 48]);

fn tagged(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([3; 32]);
    let committee = ActiveCommittee::new(
        CHAIN_ID,
        VERSION,
        1,
        vec![ActiveValidator {
            validator_id: tagged(4),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(4),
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

fn initial_head(committee: &ActiveCommittee) -> FinalizedHead {
    FinalizedHead::test_head(
        CHAIN_ID,
        VERSION,
        0,
        tagged(5),
        tagged(6),
        committee.validator_set_id(),
        PARAMS_HASH,
    )
}

fn state(protocol_version: u16, height: u64, marker: u8, params_hash: Hash384) -> StateCommitment {
    StateCommitment::new(
        protocol_version,
        height,
        ValueRoot::new(tagged(marker), u128::from(marker)),
        tagged(marker.wrapping_add(1)),
        crate::AvailabilityQueue::empty_root(),
        tagged(marker.wrapping_add(2)),
        tagged(marker.wrapping_add(3)),
        tagged(marker.wrapping_add(11)),
        tagged(marker.wrapping_add(4)),
        PendingExitQueue::empty().root(),
        tagged(marker.wrapping_add(5)),
        tagged(marker.wrapping_add(6)),
        tagged(marker.wrapping_add(7)),
        tagged(marker.wrapping_add(12)),
        tagged(marker.wrapping_add(8)),
        tagged(marker.wrapping_add(9)),
        tagged(marker.wrapping_add(10)),
        params_hash,
    )
}

fn certified(
    previous: FinalizedHead,
    committee: &ActiveCommittee,
    key: &MlDsa65KeygenSeed,
    marker: u8,
) -> CertifiedCut {
    certified_with_parameters(previous, committee, key, marker, PARAMS_HASH).unwrap()
}

fn certified_with_parameters(
    previous: FinalizedHead,
    committee: &ActiveCommittee,
    key: &MlDsa65KeygenSeed,
    marker: u8,
    params_hash: Hash384,
) -> Result<CertifiedCut, CutValidationError> {
    let height = previous.height() + 1;
    let state = state(previous.protocol_version(), height, marker, params_hash);
    let candidate = CutCandidate::new(
        CutCommitment::new(
            previous.chain_id(),
            previous.protocol_version(),
            height,
            previous.pacing_slot() + 1,
            previous.cut_id(),
            tagged(marker.wrapping_add(11)),
            tagged(marker.wrapping_add(12)),
            state.root(),
            committee.validator_set_id(),
            params_hash,
            tagged(marker.wrapping_add(13)),
            tagged(marker.wrapping_add(14)),
            tagged(marker.wrapping_add(15)),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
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
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    CertifiedCut::verify(
        candidate,
        Certificate::from_votes(vec![vote]).unwrap(),
        previous,
        previous.rules(),
        committee,
    )
}

#[test]
fn installs_a_direct_successor() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let first_head = first.head();
    let second = certified(first_head, &committee, &key, 30);
    let mut gate = FinalityGate::from_certified(first, initial).unwrap();

    assert_eq!(gate.install(second.clone()), Ok(FinalityInstall::Applied));
    assert_eq!(gate.head(), second.head());
    assert_eq!(gate.parent(), first_head);
    assert_eq!(gate.accepted_cut_id(), second.head().cut_id());
    assert_eq!(gate.accepted(), &second);
    assert!(!gate.is_halted());
}

#[test]
fn replay_of_the_current_certificate_is_idempotent() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let expected_head = first.head();
    let mut gate = FinalityGate::from_certified(first.clone(), initial).unwrap();

    assert_eq!(gate.install(first), Ok(FinalityInstall::Replay));
    assert_eq!(gate.head(), expected_head);
    assert!(!gate.is_halted());
}

#[test]
fn stale_and_skipped_cuts_do_not_change_finality() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let second = certified(first.head(), &committee, &key, 30);
    let third = certified(second.head(), &committee, &key, 40);
    let fourth = certified(third.head(), &committee, &key, 50);
    let mut gate = FinalityGate::from_certified(first.clone(), initial).unwrap();
    gate.install(second.clone()).unwrap();

    assert_eq!(
        gate.install(first),
        Err(FinalityGateError::Stale {
            finalized_height: 2,
            received_height: 1,
        })
    );
    assert_eq!(
        gate.install(fourth),
        Err(FinalityGateError::Skipped {
            finalized_height: 2,
            expected_height: 3,
            received_height: 4,
        })
    );
    assert_eq!(gate.head(), second.head());
    assert!(!gate.is_halted());
}

#[test]
fn rejects_a_successor_with_the_wrong_parent() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let wrong_parent = FinalizedHead::test_head(
        CHAIN_ID,
        VERSION,
        first.head().height(),
        tagged(99),
        first.head().state_root(),
        committee.validator_set_id(),
        PARAMS_HASH,
    );
    let wrong = certified(wrong_parent, &committee, &key, 30);
    let mut gate = FinalityGate::from_certified(first.clone(), initial).unwrap();

    assert_eq!(
        gate.install(wrong),
        Err(FinalityGateError::Successor(
            CutValidationError::Predecessor
        ))
    );
    assert_eq!(gate.head(), first.head());
    assert!(!gate.is_halted());
}

#[test]
fn refuses_an_initial_cut_with_a_nonmatching_parent() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let wrong_parent = FinalizedHead::test_head(
        CHAIN_ID,
        VERSION,
        initial.height(),
        tagged(98),
        initial.state_root(),
        committee.validator_set_id(),
        PARAMS_HASH,
    );

    assert!(matches!(
        FinalityGate::from_certified(first, wrong_parent),
        Err(FinalityGateError::Successor(
            CutValidationError::Predecessor
        ))
    ));
}

#[test]
fn foreign_chain_or_protocol_does_not_halt_the_local_history() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let foreign_chain_parent = FinalizedHead::test_head(
        tagged(90),
        VERSION,
        0,
        tagged(91),
        tagged(92),
        committee.validator_set_id(),
        PARAMS_HASH,
    );
    let foreign_protocol_parent = FinalizedHead::test_head(
        CHAIN_ID,
        VERSION + 1,
        0,
        tagged(93),
        tagged(94),
        committee.validator_set_id(),
        PARAMS_HASH,
    );
    let foreign_chain = certified(foreign_chain_parent, &committee, &key, 30);
    let foreign_protocol = certified(foreign_protocol_parent, &committee, &key, 40);
    let mut gate = FinalityGate::from_certified(first.clone(), initial).unwrap();

    assert_eq!(
        gate.install(foreign_chain),
        Err(FinalityGateError::ForeignChain)
    );
    assert_eq!(
        gate.install(foreign_protocol),
        Err(FinalityGateError::ProtocolVersion)
    );
    assert_eq!(gate.head(), first.head());
    assert!(!gate.is_halted());
}

#[test]
fn same_height_cut_from_another_ancestry_does_not_halt() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let alternate_first = certified(initial, &committee, &key, 21);
    let accepted = certified(first.head(), &committee, &key, 30);
    let unrelated = certified(alternate_first.head(), &committee, &key, 40);
    let mut gate = FinalityGate::from_certified(first, initial).unwrap();
    gate.install(accepted.clone()).unwrap();

    assert_eq!(
        gate.install(unrelated),
        Err(FinalityGateError::Successor(
            CutValidationError::Predecessor
        ))
    );
    assert_eq!(gate.head(), accepted.head());
    assert!(gate.conflict().is_none());
    assert!(!gate.is_halted());
}

#[test]
fn parameter_profile_change_is_rejected_before_finality() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let first_head = first.head();
    let accepted = certified(first_head, &committee, &key, 30);
    assert_eq!(
        certified_with_parameters(first_head, &committee, &key, 40, tagged(90)),
        Err(CutValidationError::Rules)
    );

    let alternate_key = MlDsa65KeygenSeed::from_bytes([8; 32]);
    let alternate_committee = ActiveCommittee::new(
        CHAIN_ID,
        VERSION,
        1,
        vec![ActiveValidator {
            validator_id: tagged(91),
            consensus_public_key: alternate_key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(91),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let wrong_validator_set = certified(first_head, &alternate_committee, &alternate_key, 50);
    let mut validator_gate = FinalityGate::from_certified(first, initial).unwrap();
    validator_gate.install(accepted).unwrap();

    assert_eq!(
        validator_gate.install(wrong_validator_set),
        Err(FinalityGateError::ValidatorSet)
    );
    assert!(!validator_gate.is_halted());
}

#[test]
fn conflicting_current_height_halts_without_reorg() {
    let (committee, key) = committee();
    let initial = initial_head(&committee);
    let first = certified(initial, &committee, &key, 20);
    let accepted = certified(first.head(), &committee, &key, 30);
    let conflicting = certified(first.head(), &committee, &key, 40);
    let conflicting_id = conflicting.head().cut_id();
    let successor = certified(accepted.head(), &committee, &key, 50);
    let mut gate = FinalityGate::from_certified(first, initial).unwrap();
    gate.install(accepted.clone()).unwrap();

    assert_eq!(gate.install(conflicting), Err(FinalityGateError::Conflict));
    assert!(gate.is_halted());
    assert_eq!(gate.head(), accepted.head());

    let evidence = gate.conflict().unwrap();
    assert_eq!(evidence.height(), accepted.head().height());
    assert_eq!(evidence.accepted_cut_id(), accepted.head().cut_id());
    assert_eq!(evidence.conflicting_cut_id(), conflicting_id);
    assert_eq!(evidence.accepted(), &accepted);
    assert_eq!(evidence.conflicting().head().cut_id(), conflicting_id);
    assert_eq!(gate.install(successor), Err(FinalityGateError::Halted));
    assert_eq!(gate.head(), accepted.head());
}
