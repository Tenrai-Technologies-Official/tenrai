use super::*;
use crate::{
    ActiveValidator, CommitteeLimits, FinalizedHead, StateCommitment, ValueRoot, Vote,
    patricia::{MapError, NodeReader},
    pos::PendingExitQueue,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

#[derive(Default)]
struct Reader {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for Reader {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

fn limits() -> CommitteeLimits {
    CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 10_000,
    }
}

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(limits())
}

fn committee(
    profile: crate::ConsensusProfile,
    markers: &[u8],
) -> (ActiveCommittee, Vec<MlDsa65KeygenSeed>) {
    let keys = markers
        .iter()
        .map(|marker| MlDsa65KeygenSeed::from_bytes([*marker; 32]))
        .collect::<Vec<_>>();
    let validators = keys
        .iter()
        .zip(markers)
        .map(|(key, marker)| ActiveValidator {
            validator_id: Hash384([*marker; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(*marker),
            weight: 1,
        })
        .collect::<Vec<_>>();
    let total_eligible_weight = u128::try_from(validators.len()).unwrap();
    (
        ActiveCommittee::new(
            profile.execution_rules().chain_id(),
            profile.execution_rules().protocol_version(),
            total_eligible_weight,
            validators,
            limits(),
        )
        .unwrap(),
        keys,
    )
}

fn state(
    profile: crate::ConsensusProfile,
    height: u64,
    attendance_root: Hash384,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([1; 48]), 0),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        PendingExitQueue::empty().root(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        profile.params_hash(),
    )
    .with_attendance_root(attendance_root)
}

fn predecessor(
    profile: crate::ConsensusProfile,
    height: u64,
    attendance_root: Hash384,
    committee: &ActiveCommittee,
    cut_marker: u8,
) -> ResolvedFinalizedState {
    let state = state(profile, height, attendance_root);
    let head = FinalizedHead::test_head(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        height,
        Hash384([cut_marker; 48]),
        state.root(),
        committee.validator_set_id(),
        profile.params_hash(),
    );
    ResolvedFinalizedState::new(profile.into(), head, state).unwrap()
}

fn certificate(
    predecessor: ResolvedFinalizedState,
    committee: &ActiveCommittee,
    keys: &[MlDsa65KeygenSeed],
) -> Certificate {
    let head = predecessor.head();
    let body = VoteBody::new(
        head.chain_id(),
        head.protocol_version(),
        committee.validator_set_id(),
        head.height(),
        0,
        VotePhase::Precommit,
        head.cut_id(),
    );
    Certificate::from_votes(
        keys.iter()
            .enumerate()
            .map(|(index, key)| {
                Vote::sign(
                    body,
                    u32::try_from(index).unwrap(),
                    key,
                    [u8::try_from(index).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

fn absorb(reader: &mut Reader, transition: &AttendanceTransition) {
    reader.nodes.extend(
        transition
            .state_nodes()
            .map(|(id, bytes)| (id, bytes.to_vec())),
    );
}

#[test]
fn genesis_initializes_the_first_window_and_the_prior_qc_claims_its_slot() {
    let profile = profile();
    let (committee, keys) = committee(profile, &[1, 2]);
    let rules = EpochRules::new(12, 1).unwrap();
    let mut reader = Reader::default();
    let genesis = predecessor(profile, 0, AttendanceState::empty().root(), &committee, 9);

    let initialized = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor: genesis,
        parent_precommits: None,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        epoch_rules: rules,
        reader: &reader,
    })
    .unwrap();
    absorb(&mut reader, &initialized);
    let first = predecessor(profile, 1, initialized.root(), &committee, 10);
    let qc = certificate(first, &committee, &keys);

    let transition = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor: first,
        parent_precommits: Some(&qc),
        outgoing_committee: &committee,
        incoming_committee: &committee,
        epoch_rules: rules,
        reader: &reader,
    })
    .unwrap();
    absorb(&mut reader, &transition);

    let records = transition.successor().load(&reader).unwrap();
    let active = records.active_window().unwrap();
    assert_eq!(active.epoch(), 0);
    assert!(active.claimed(0, 1).unwrap());
    assert!(active.claimed(1, 1).unwrap());
    assert_eq!(records.latest_closed_epoch(), None);
}

#[test]
fn an_epoch_boundary_summarizes_the_outgoing_committee_and_opens_the_incoming_one() {
    let profile = profile();
    let (outgoing, outgoing_keys) = committee(profile, &[1, 2]);
    let (incoming, _) = committee(profile, &[3, 4]);
    let rules = EpochRules::new(12, 1).unwrap();
    let mut reader = Reader::default();
    let attendance = AttendanceState::empty();
    let binding = CommitteeBinding::from_committee(&outgoing).unwrap();
    let mut window = binding.window(0).unwrap();
    for slot in 0..8 {
        window.claim(0, slot).unwrap();
    }
    let update = attendance.store(&reader, window).unwrap();
    reader
        .nodes
        .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    let attendance = attendance.apply(&update).unwrap();
    let prior = predecessor(profile, 11, attendance.root(), &outgoing, 11);
    let qc = certificate(prior, &outgoing, &outgoing_keys);

    let transition = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor: prior,
        parent_precommits: Some(&qc),
        outgoing_committee: &outgoing,
        incoming_committee: &incoming,
        epoch_rules: rules,
        reader: &reader,
    })
    .unwrap();
    absorb(&mut reader, &transition);

    let records = transition.successor().load(&reader).unwrap();
    let summary = records.latest_closed_epoch().unwrap();
    assert_eq!(summary.epoch(), 0);
    assert_eq!(summary.member_ids(), &[Hash384([1; 48]), Hash384([2; 48])]);
    assert!(summary.is_qualified(0));
    assert!(!summary.is_qualified(1));
    let active = records.active_window().unwrap();
    assert_eq!(active.epoch(), 1);
    assert!(active.matches_committee(
        1,
        incoming.validator_set_id(),
        incoming.members_root().unwrap(),
        2,
    ));
    assert!(active.slot_claims().iter().all(|claims| claims.is_empty()));
}

#[test]
fn a_qc_for_another_finalized_cut_is_rejected_before_it_changes_attendance() {
    let profile = profile();
    let (committee, keys) = committee(profile, &[1, 2]);
    let rules = EpochRules::new(12, 1).unwrap();
    let mut reader = Reader::default();
    let genesis = predecessor(profile, 0, AttendanceState::empty().root(), &committee, 9);
    let initialized = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor: genesis,
        parent_precommits: None,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        epoch_rules: rules,
        reader: &reader,
    })
    .unwrap();
    absorb(&mut reader, &initialized);
    let prior = predecessor(profile, 1, initialized.root(), &committee, 10);
    let head = prior.head();
    let wrong = VoteBody::new(
        head.chain_id(),
        head.protocol_version(),
        committee.validator_set_id(),
        head.height(),
        0,
        VotePhase::Precommit,
        Hash384([99; 48]),
    );
    let certificate = Certificate::from_votes(
        keys.iter()
            .enumerate()
            .map(|(index, key)| {
                Vote::sign(
                    wrong,
                    u32::try_from(index).unwrap(),
                    key,
                    [u8::try_from(index).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap();

    assert_eq!(
        AttendanceTransition::prepare(AttendanceTransitionInput {
            predecessor: prior,
            parent_precommits: Some(&certificate),
            outgoing_committee: &committee,
            incoming_committee: &committee,
            epoch_rules: rules,
            reader: &reader,
        }),
        Err(AttendanceTransitionError::Certificate(
            CertificateError::UnexpectedVoteBody
        ))
    );
}

#[test]
fn short_epoch_profiles_keep_only_the_canonical_empty_attendance_state() {
    let profile = profile();
    let (committee, _) = committee(profile, &[1]);
    let predecessor = predecessor(profile, 3, AttendanceState::empty().root(), &committee, 7);
    let reader = Reader::default();

    let transition = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor,
        parent_precommits: None,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        epoch_rules: EpochRules::new(3, 1).unwrap(),
        reader: &reader,
    })
    .unwrap();
    assert_eq!(transition.root(), AttendanceState::empty().root());
    assert_eq!(transition.state_nodes().count(), 0);
}

fn precommits(
    predecessor: ResolvedFinalizedState,
    committee: &ActiveCommittee,
    keys: &[MlDsa65KeygenSeed],
    signers: &[u32],
) -> Certificate {
    let head = predecessor.head();
    let body = VoteBody::new(
        head.chain_id(),
        head.protocol_version(),
        committee.validator_set_id(),
        head.height(),
        0,
        VotePhase::Precommit,
        head.cut_id(),
    );
    Certificate::from_votes(
        signers
            .iter()
            .map(|signer| {
                Vote::sign(
                    body,
                    *signer,
                    &keys[*signer as usize],
                    [u8::try_from(*signer).unwrap(); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

/// Three cuts to an attendance slot, so heights 0 to 2 share slot 0.
fn epochs() -> EpochRules {
    EpochRules::new(3 * ATTENDANCE_SLOTS_PER_EPOCH as u64, 1).unwrap()
}

/// Three members, the attendance window opened at genesis, and height 1 finalized.
fn first_height(
    reader: &mut Reader,
) -> (
    ActiveCommittee,
    Vec<MlDsa65KeygenSeed>,
    ResolvedFinalizedState,
) {
    let profile = profile();
    let (committee, keys) = committee(profile, &[1, 2, 3]);
    let genesis = predecessor(profile, 0, AttendanceState::empty().root(), &committee, 9);
    let initialized = AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor: genesis,
        parent_precommits: None,
        outgoing_committee: &committee,
        incoming_committee: &committee,
        epoch_rules: epochs(),
        reader: &*reader,
    })
    .unwrap();
    absorb(reader, &initialized);
    let first = predecessor(profile, 1, initialized.root(), &committee, 10);
    (committee, keys, first)
}

fn credit(
    reader: &Reader,
    committee: &ActiveCommittee,
    predecessor: ResolvedFinalizedState,
    parent_precommits: Option<&Certificate>,
) -> Result<AttendanceTransition, AttendanceTransitionError> {
    AttendanceTransition::prepare(AttendanceTransitionInput {
        predecessor,
        parent_precommits,
        outgoing_committee: committee,
        incoming_committee: committee,
        epoch_rules: epochs(),
        reader,
    })
}

#[test]
fn precommits_below_a_quorum_credit_exactly_their_signers() {
    let mut reader = Reader::default();
    let (committee, keys, first) = first_height(&mut reader);
    let one = precommits(first, &committee, &keys, &[1]);

    let transition = credit(&reader, &committee, first, Some(&one)).unwrap();
    absorb(&mut reader, &transition);
    let active = transition.successor().load(&reader).unwrap();
    let active = active.active_window().unwrap();
    assert!(!active.claimed(0, 0).unwrap());
    assert!(active.claimed(1, 0).unwrap());
    assert!(!active.claimed(2, 0).unwrap());
}

#[test]
fn the_same_cut_with_the_same_precommits_gives_every_node_the_same_attendance() {
    let mut reader = Reader::default();
    let (committee, keys, first) = first_height(&mut reader);
    let carried = precommits(first, &committee, &keys, &[0, 2]);

    let one = credit(&reader, &committee, first, Some(&carried)).unwrap();
    let other = credit(&reader, &committee, first, Some(&carried)).unwrap();
    assert_eq!(one.root(), other.root());
    let without = credit(&reader, &committee, first, None).unwrap();
    assert_ne!(one.root(), without.root());
}

#[test]
fn a_member_its_slot_already_credited_cannot_be_carried_again() {
    let mut reader = Reader::default();
    let (committee, keys, first) = first_height(&mut reader);
    let both = precommits(first, &committee, &keys, &[0, 1]);
    let transition = credit(&reader, &committee, first, Some(&both)).unwrap();
    absorb(&mut reader, &transition);
    let profile = profile();
    let second = predecessor(profile, 2, transition.root(), &committee, 11);

    assert_eq!(
        AttendanceTransition::uncredited(second, epochs(), &reader, [0, 1, 2]),
        Ok(vec![2])
    );
    let again = precommits(second, &committee, &keys, &[1, 2]);
    assert_eq!(
        credit(&reader, &committee, second, Some(&again)).map(|transition| transition.root()),
        Err(AttendanceTransitionError::AlreadyCredited)
    );
    let fresh = precommits(second, &committee, &keys, &[2]);
    assert!(credit(&reader, &committee, second, Some(&fresh)).is_ok());
}

#[test]
fn a_forged_precommit_credits_nobody() {
    let mut reader = Reader::default();
    let (committee, keys, first) = first_height(&mut reader);
    let honest = precommits(first, &committee, &keys, &[0]);
    let forged = Certificate::new(
        honest.body(),
        vec![crate::CertificateSignature {
            signer_index: 1,
            signature: honest.signatures()[0].signature,
        }],
    )
    .unwrap();

    assert_eq!(
        credit(&reader, &committee, first, Some(&forged)).map(|transition| transition.root()),
        Err(AttendanceTransitionError::Certificate(
            CertificateError::Signature
        ))
    );
}

#[test]
fn a_profile_without_attendance_takes_no_parent_precommits() {
    let profile = profile();
    let (committee, keys) = committee(profile, &[1]);
    let predecessor = predecessor(profile, 3, AttendanceState::empty().root(), &committee, 7);
    let reader = Reader::default();
    let carried = precommits(predecessor, &committee, &keys, &[0]);

    let short = EpochRules::new(3, 1).unwrap();
    assert_eq!(
        AttendanceTransition::uncredited(predecessor, short, &reader, [0]),
        Ok(Vec::new())
    );
    assert_eq!(
        AttendanceTransition::prepare(AttendanceTransitionInput {
            predecessor,
            parent_precommits: Some(&carried),
            outgoing_committee: &committee,
            incoming_committee: &committee,
            epoch_rules: short,
            reader: &reader,
        })
        .map(|transition| transition.root()),
        Err(AttendanceTransitionError::DisabledPrecommits)
    );
}
