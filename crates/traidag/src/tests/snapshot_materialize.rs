use super::*;
use crate::test_support::attendance_for_snapshot_epoch_with_committees;
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, CommitteeMembers, EpochSnapshotOrigin,
    EpochSnapshotRoots,
};
use std::collections::BTreeMap;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn committee(profile: ConsensusProfile, marker: u8) -> (ActiveCommittee, CommitteeMembers) {
    let committee = ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([marker; 48]),
            consensus_public_key: [marker; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint: crate::test_support::validator_endpoint(marker),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let members = committee.members().unwrap();
    (committee, members)
}

fn snapshot(
    rules: RuleSchedule,
    epoch: u64,
    attendance_root: Hash384,
    committee: &ActiveCommittee,
) -> EpochSnapshot {
    let origin = if epoch == 0 {
        EpochSnapshotOrigin::Genesis
    } else {
        EpochSnapshotOrigin::Finalized {
            height: rules
                .at(0)
                .epoch_rules()
                .snapshot_source_height(epoch)
                .unwrap(),
            cut_id: Hash384([41; 48]),
            state_root: Hash384([42; 48]),
        }
    };
    EpochSnapshot::from_committee_with_attendance(
        rules,
        epoch,
        0,
        origin,
        EpochSnapshotRoots {
            validator_registry_root: Hash384([43; 48]),
            stake_state_root: Hash384([44; 48]),
            attendance_root,
        },
        committee,
    )
    .unwrap()
}

/// The values of the state private transfers start from, and the root that names them.
fn private_values() -> (Hash384, BTreeMap<Hash384, Vec<u8>>) {
    let start = crate::tsp2::cut_transition::Tsp2CutTransition::activation().unwrap();
    let values = BTreeMap::from([
        (
            start.extension.root(),
            start.extension.canonical_bytes().to_vec(),
        ),
        (
            start.note_log.state_commitment(),
            start.note_log.canonical_bytes().to_vec(),
        ),
        (
            start.registry.root(),
            start.registry.canonical_bytes().to_vec(),
        ),
        (start.lane.root(), start.lane.canonical_bytes().to_vec()),
    ]);
    (start.extension.root(), values)
}

#[test]
fn a_snapshot_holds_exactly_the_private_values_its_rules_and_root_name() {
    let (root, values) = private_values();
    let none = BTreeMap::new();
    let disabled = disabled_compute_root();
    let (without, with) = (profile(), profile().with_private_transfers());

    assert!(matches!(
        validate_private_values(without, disabled, &none),
        Ok(None)
    ));
    for (compute_root, frames) in [(disabled, &values), (root, &none), (root, &values)] {
        assert!(matches!(
            validate_private_values(without, compute_root, frames),
            Err(SnapshotSemanticError::ComputeRoot)
        ));
    }
    assert!(matches!(
        validate_private_values(with, disabled, &none),
        Err(SnapshotSemanticError::ComputeRoot)
    ));
    assert!(matches!(
        validate_private_values(with, root, &values),
        Ok(Some(_))
    ));

    for missing in values.keys() {
        let mut frames = values.clone();
        frames.remove(missing);
        assert!(matches!(
            validate_private_values(with, root, &frames),
            Err(SnapshotSemanticError::Private(_))
        ));
    }

    let mut surplus = values.clone();
    surplus.insert(Hash384([9; 48]), vec![1]);
    assert!(matches!(
        validate_private_values(with, root, &surplus),
        Err(SnapshotSemanticError::PrivateValues)
    ));

    // The value decodes, but its hash does not match the committed root.
    let (lane_root, lane) = {
        let start = crate::tsp2::cut_transition::Tsp2CutTransition::activation().unwrap();
        (start.lane.root(), start.lane)
    };
    let mut changed = values.clone();
    let other = lane.advance(1, 0).unwrap();
    changed.insert(lane_root, other.canonical_bytes().to_vec());
    assert!(matches!(
        validate_private_values(with, root, &changed),
        Err(SnapshotSemanticError::Private(_))
    ));
}

#[test]
fn retained_attendance_summary_must_match_historical_members() {
    let profile = profile();
    let rules: RuleSchedule = profile.into();
    let (historical, historical_members) = committee(profile, 11);
    let (foreign, _) = committee(profile, 12);
    let (successor, successor_members) = committee(profile, 13);
    let (attendance, reader) =
        attendance_for_snapshot_epoch_with_committees(2, &foreign, &successor);
    let snapshots = vec![
        snapshot(rules, 0, AttendanceState::empty().root(), &historical),
        snapshot(rules, 2, attendance.root(), &successor),
    ];
    let members = BTreeMap::from([
        (historical.members_root().unwrap(), historical_members),
        (successor.members_root().unwrap(), successor_members),
    ]);

    assert!(matches!(
        validate_retained_attendance_summaries(&snapshots, &reader, &members),
        Err(SnapshotSemanticError::CommitteeFrames)
    ));
}

#[test]
fn retained_attendance_summary_accepts_its_historical_members() {
    let profile = profile();
    let rules: RuleSchedule = profile.into();
    let (historical, historical_members) = committee(profile, 21);
    let (successor, successor_members) = committee(profile, 22);
    let (attendance, reader) =
        attendance_for_snapshot_epoch_with_committees(2, &historical, &successor);
    let snapshots = vec![
        snapshot(rules, 0, AttendanceState::empty().root(), &historical),
        snapshot(rules, 2, attendance.root(), &successor),
    ];
    let members = BTreeMap::from([
        (historical.members_root().unwrap(), historical_members),
        (successor.members_root().unwrap(), successor_members),
    ]);

    assert!(validate_retained_attendance_summaries(&snapshots, &reader, &members).is_ok());
}

#[test]
fn retained_attendance_summary_requires_its_historical_member_frame() {
    let profile = profile();
    let rules: RuleSchedule = profile.into();
    let (historical, _) = committee(profile, 31);
    let (successor, successor_members) = committee(profile, 32);
    let (attendance, reader) =
        attendance_for_snapshot_epoch_with_committees(2, &historical, &successor);
    let snapshots = vec![
        snapshot(rules, 0, AttendanceState::empty().root(), &historical),
        snapshot(rules, 2, attendance.root(), &successor),
    ];
    let members = BTreeMap::from([(successor.members_root().unwrap(), successor_members)]);

    assert!(matches!(
        validate_retained_attendance_summaries(&snapshots, &reader, &members),
        Err(SnapshotSemanticError::CommitteeFrames)
    ));
}

#[test]
fn retained_active_attendance_window_must_match_its_committee() {
    let profile = profile();
    let rules: RuleSchedule = profile.into();
    let (historical, historical_members) = committee(profile, 41);
    let (foreign, _) = committee(profile, 42);
    let (successor, successor_members) = committee(profile, 43);
    let (attendance, reader) =
        attendance_for_snapshot_epoch_with_committees(2, &historical, &foreign);
    let snapshots = vec![
        snapshot(rules, 0, AttendanceState::empty().root(), &historical)
            .extended()
            .unwrap(),
        snapshot(rules, 2, attendance.root(), &successor),
    ];
    let members = BTreeMap::from([
        (historical.members_root().unwrap(), historical_members),
        (successor.members_root().unwrap(), successor_members),
    ]);

    assert!(matches!(
        validate_retained_attendance_summaries(&snapshots, &reader, &members),
        Err(SnapshotSemanticError::CommitteeFrames)
    ));
}
