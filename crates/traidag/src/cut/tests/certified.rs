use super::*;
use crate::{ActiveValidator, CommitteeLimits, ValueRoot, Vote, WORK_HEADER_VERSION};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

const VERSION: u16 = WORK_HEADER_VERSION;

fn state(height: u64, params_hash: Hash384) -> StateCommitment {
    state_at(VERSION, height, params_hash)
}

fn state_at(version: u16, height: u64, params_hash: Hash384) -> StateCommitment {
    StateCommitment::new(
        version,
        height,
        ValueRoot::new(Hash384([1; 48]), 7),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([12; 48]),
        Hash384([5; 48]),
        PendingExitQueue::empty().root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([13; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        params_hash,
    )
}

fn committee() -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let committee = ActiveCommittee::new(
        Hash384([20; 48]),
        VERSION,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([21; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(21),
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

fn previous(committee: &ActiveCommittee) -> FinalizedHead {
    FinalizedHead {
        chain_id: Hash384([20; 48]),
        protocol_version: VERSION,
        height: 0,
        pacing_slot: 0,
        cut_id: Hash384([22; 48]),
        state_root: Hash384([23; 48]),
        validator_set_id: committee.validator_set_id(),
        params_hash: Hash384([24; 48]),
    }
}

fn candidate(previous: FinalizedHead, committee: &ActiveCommittee) -> CutCandidate {
    candidate_with_params(previous, committee, previous.params_hash())
}

fn candidate_with_params(
    previous: FinalizedHead,
    committee: &ActiveCommittee,
    params_hash: Hash384,
) -> CutCandidate {
    candidate_at(previous, committee, VERSION, params_hash)
}

fn candidate_at(
    previous: FinalizedHead,
    committee: &ActiveCommittee,
    version: u16,
    params_hash: Hash384,
) -> CutCandidate {
    let state = state_at(version, 1, params_hash);
    CutCandidate::new(
        CutCommitment::new(
            previous.chain_id(),
            version,
            1,
            1,
            previous.cut_id(),
            Hash384([25; 48]),
            Hash384([26; 48]),
            state.root(),
            committee.validator_set_id(),
            params_hash,
            Hash384([27; 48]),
            Hash384([28; 48]),
            Hash384([29; 48]),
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
            3,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        key,
        [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

#[test]
fn candidate_binds_the_committed_post_state() {
    let (committee, _) = committee();
    let previous = previous(&committee);
    let state = state(1, previous.params_hash());
    let commitment = CutCommitment::new(
        previous.chain_id(),
        VERSION,
        1,
        1,
        previous.cut_id(),
        Hash384([25; 48]),
        Hash384([26; 48]),
        Hash384([28; 48]),
        committee.validator_set_id(),
        previous.params_hash(),
        Hash384([27; 48]),
        Hash384([29; 48]),
        Hash384([30; 48]),
        crate::ParentPrecommitReceipt::not_sampled().id(),
    );
    assert_eq!(
        CutCandidate::new(commitment, state),
        Err(CutValidationError::StateRoot)
    );
}

#[test]
fn certified_cut_advances_only_the_matching_head() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let certified = CertifiedCut::verify(
        candidate,
        certificate(candidate, &key),
        previous,
        previous.rules(),
        &committee,
    )
    .unwrap();
    let head = certified.head();

    assert_eq!(head.height(), 1);
    assert_eq!(head.pacing_slot(), 1);
    assert_eq!(head.cut_id(), candidate.id());
    assert_eq!(head.state_root(), candidate.state().root());
    assert_eq!(head.validator_set_id(), committee.validator_set_id());
}

#[test]
fn a_certificate_cannot_authenticate_a_different_cut() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            VotePhase::Precommit,
            Hash384([99; 48]),
        ),
        0,
        &key,
        [10; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let certificate = Certificate::from_votes(vec![vote]).unwrap();

    assert_eq!(
        CertifiedCut::verify(
            candidate,
            certificate,
            previous,
            previous.rules(),
            &committee
        ),
        Err(CutValidationError::Certificate(
            CertificateError::UnexpectedVoteBody
        ))
    );
}

#[test]
fn successor_height_and_predecessor_are_not_optional() {
    let (committee, _) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let wrong = FinalizedHead {
        cut_id: Hash384([33; 48]),
        ..previous
    };
    assert_eq!(
        candidate.validate_successor(wrong, previous.rules()),
        Err(CutValidationError::Predecessor)
    );

    let skipped = FinalizedHead {
        height: 1,
        ..previous
    };
    assert_eq!(
        candidate.validate_successor(skipped, previous.rules()),
        Err(CutValidationError::NonContiguousHeight)
    );
}

#[test]
fn successor_pacing_slot_must_be_contiguous() {
    let (committee, _) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let equal_slot = FinalizedHead {
        pacing_slot: candidate.commitment().pacing_slot(),
        ..previous
    };

    assert_eq!(
        candidate.validate_successor(equal_slot, previous.rules()),
        Err(CutValidationError::NonContiguousPacingSlot)
    );

    let later_slot = FinalizedHead {
        pacing_slot: candidate.commitment().pacing_slot() + 1,
        ..previous
    };
    assert_eq!(
        candidate.validate_successor(later_slot, previous.rules()),
        Err(CutValidationError::NonContiguousPacingSlot)
    );
}

#[test]
fn a_cut_names_the_rules_of_its_own_height() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let candidate = candidate_with_params(previous, &committee, Hash384([34; 48]));
    let upgraded = RuleSetId {
        protocol_version: VERSION,
        params_hash: Hash384([34; 48]),
    };

    assert_eq!(
        CertifiedCut::verify(
            candidate,
            certificate(candidate, &key),
            previous,
            previous.rules(),
            &committee,
        ),
        Err(CutValidationError::Rules)
    );
    let certified = CertifiedCut::verify(
        candidate,
        certificate(candidate, &key),
        previous,
        upgraded,
        &committee,
    )
    .expect("the cut that activates an upgrade follows a parent of other rules");
    assert_eq!(certified.head().rules(), upgraded);
    assert_eq!(
        self::candidate(previous, &committee).validate_successor(previous, upgraded),
        Err(CutValidationError::Rules)
    );
}

#[test]
fn a_quorum_on_a_later_protocol_shows_a_release_is_behind() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let known = previous.rules();
    let later = candidate_at(previous, &committee, VERSION + 1, Hash384([34; 48]));
    let shows = |candidate: CutCandidate, certificate: Certificate, previous| {
        CertifiedCut::certifies_later_rules(candidate, &certificate, previous, known, &committee)
    };

    assert!(shows(later, certificate(later, &key), previous));
    let reparametrized = candidate_with_params(previous, &committee, Hash384([34; 48]));
    assert!(
        !shows(reparametrized, certificate(reparametrized, &key), previous),
        "other parameters under the same protocol version are no later release"
    );
    let stranger = MlDsa65KeygenSeed::from_bytes([10; 32]);
    assert!(
        !shows(later, certificate(later, &stranger), previous),
        "only the committee this node knows can show it"
    );
    let elsewhere = FinalizedHead {
        cut_id: Hash384([99; 48]),
        ..previous
    };
    assert!(
        !shows(later, certificate(later, &key), elsewhere),
        "the cut has to continue the local head"
    );
}

#[test]
fn finalized_head_record_is_fixed_width_and_round_trips_through_a_certified_cut() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let certified = CertifiedCut::verify(
        candidate,
        certificate(candidate, &key),
        previous,
        previous.rules(),
        &committee,
    )
    .unwrap();
    let head = certified.head();
    let encoded = head.encode();

    assert_eq!(encoded.len(), FINALIZED_HEAD_RECORD_BYTES);
    assert_eq!(&encoded[0..48], head.chain_id().as_bytes());
    assert_eq!(&encoded[48..50], &head.protocol_version().to_be_bytes());
    assert_eq!(&encoded[50..58], &head.height().to_be_bytes());
    assert_eq!(&encoded[58..66], &head.pacing_slot().to_be_bytes());

    let record = FinalizedHead::decode_record(&encoded).unwrap();
    assert_eq!(record.encode(), encoded);
    assert_eq!(record.resolve(&certified), Ok(head));
}

#[test]
fn finalized_head_record_rejects_noncanonical_lengths() {
    let bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
    assert_eq!(
        FinalizedHead::decode_record(&bytes[..FINALIZED_HEAD_RECORD_BYTES - 1]),
        Err(FinalizedHeadRecordError::WrongLength)
    );

    let mut extended = Vec::from(bytes);
    extended.push(0);
    assert_eq!(
        FinalizedHead::decode_record(&extended),
        Err(FinalizedHeadRecordError::WrongLength)
    );
}

#[test]
fn tampered_head_record_cannot_restore_a_live_head() {
    let (committee, key) = committee();
    let previous = previous(&committee);
    let candidate = candidate(previous, &committee);
    let certified = CertifiedCut::verify(
        candidate,
        certificate(candidate, &key),
        previous,
        previous.rules(),
        &committee,
    )
    .unwrap();
    let mut encoded = certified.head().encode();
    encoded[58] ^= 1;

    let record = FinalizedHead::decode_record(&encoded).unwrap();
    assert_eq!(
        record.resolve(&certified),
        Err(FinalizedHeadRecordError::CertifiedCutMismatch)
    );
}
