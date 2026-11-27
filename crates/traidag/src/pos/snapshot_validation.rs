use super::{
    EpochSnapshot, EpochSnapshotError, PosState,
    snapshot::{
        CommitteeRules, SnapshotAttendanceEligibility, derive_committee_with_attendance,
        state_records, validate_position_indexes,
    },
};
use crate::patricia::NodeReader;
use crate::{ActiveCommittee, CommitteeMembers, ConsensusProfile};

pub(super) fn validate_membership_against_state<V: NodeReader, P: NodeReader, A: NodeReader>(
    snapshot: &EpochSnapshot,
    profile: ConsensusProfile,
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
    attendance_reader: &A,
    members: &CommitteeMembers,
) -> Result<ActiveCommittee, EpochSnapshotError> {
    if snapshot.validator_registry_root() != state.validator_registry_root() {
        return Err(EpochSnapshotError::ValidatorRootMismatch);
    }

    let attendance = SnapshotAttendanceEligibility::from_state(
        profile,
        snapshot.epoch(),
        snapshot.attendance_root(),
        attendance_reader,
    )?;
    if snapshot.stake_state_root() != state.stake_state_root() {
        return Err(EpochSnapshotError::StakeRootMismatch);
    }

    let (validators, positions) = state_records(profile, state, validator_reader, position_reader)?;
    validate_position_indexes(
        position_reader,
        &validators,
        &positions,
        profile
            .epoch_snapshot_limits()
            .max_positions_per_validator(),
    )?;
    let rules = profile.execution_rules();
    let committee = derive_committee_with_attendance(
        CommitteeRules {
            chain_id: rules.chain_id(),
            protocol_version: rules.protocol_version(),
            committee_limits: profile.committee_limits(),
            max_positions_per_validator: profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
            heartbeat_grace_epochs: profile
                .rule_set_parameters()
                .validator_heartbeat_grace_epochs(),
        },
        snapshot.epoch(),
        &attendance,
        validators,
        positions,
    )?;
    if committee.descriptor()? != *snapshot.committee() || committee.members()? != members.clone() {
        return Err(EpochSnapshotError::CommitteeStateMismatch);
    }
    Ok(committee)
}
