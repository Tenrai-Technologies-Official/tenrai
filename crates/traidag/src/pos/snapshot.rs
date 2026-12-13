use super::{
    PosState, PosStateError, StakePositionKind, StakePositionLifecycle, StakePositionRecord,
    ValidatorLifecycle, ValidatorPositionIndex, ValidatorPositionIndexError, ValidatorRecord,
    validator_position_walk_limits,
};
use crate::patricia::{NodeReader, WalkLimits};
use crate::{
    ATTENDANCE_SLOTS_PER_EPOCH, ActiveCommittee, ActiveValidator, AttendanceError, AttendanceState,
    CommitteeDescriptor, CommitteeError, CommitteeMembers, ConsensusProfile, GenesisDescriptor,
    ResolvedFinalizedState, RuleSchedule, StateCommitment,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod committee;
pub(in crate::pos) use committee::*;

/// Committee data derived from authenticated stake state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochSnapshot {
    epoch: u64,
    extension_index: u64,
    origin: EpochSnapshotOrigin,
    validator_registry_root: Hash384,
    stake_state_root: Hash384,
    attendance_root: Hash384,
    committee: CommitteeDescriptor,
}

/// The state roots an epoch snapshot commits to besides its committee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochSnapshotRoots {
    pub validator_registry_root: Hash384,
    pub stake_state_root: Hash384,
    pub attendance_root: Hash384,
}

/// The authenticated state from which a committee was selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochSnapshotOrigin {
    Genesis,
    Finalized {
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
    },
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochSnapshotError {
    #[error("the resolved finalized state belongs to another consensus profile")]
    ProfileMismatch,
    #[error("committee extension counter overflowed")]
    ExtensionOverflow,
    #[error("the finalized state does not commit to the supplied validator registry")]
    ValidatorRootMismatch,
    #[error("the finalized state does not commit to the supplied stake state")]
    StakeRootMismatch,
    #[error("the attendance state does not match the snapshot schedule")]
    AttendanceSchedule,
    #[error("the snapshot source does not match the resolved finalized state")]
    SourceMismatch,
    #[error("a genesis snapshot was checked as a finalized-state snapshot")]
    GenesisSource,
    #[error("epoch zero requires a genesis-origin snapshot")]
    GenesisOriginRequired,
    #[error("epoch snapshot source is outside its finalized-height schedule")]
    SourceSchedule,
    #[error("the genesis snapshot does not match the genesis state")]
    GenesisMismatch,
    #[error("epoch-state limits do not fit this platform")]
    Limits,
    #[error("validator registry contains the same validator more than once")]
    DuplicateValidator,
    #[error("stake state contains a position without a validator")]
    DanglingPosition,
    #[error("stake position generation does not match its validator")]
    PositionGeneration,
    #[error("validator self-bond reference is invalid")]
    InvalidSelfBond,
    #[error("eligible validator has no bonded self-bond")]
    MissingSelfBond,
    #[error("validator live-position count does not match the stake map")]
    PositionCountMismatch,
    #[error("validator exceeds the profiled stake-position capacity")]
    PositionCapacity,
    #[error("validator live-position count overflowed")]
    PositionCountOverflow,
    #[error("validator position index does not match the committed stake positions")]
    PositionIndexMismatch,
    #[error("eligible stake weight overflowed")]
    WeightOverflow,
    #[error("epoch snapshot committee does not match authenticated stake state")]
    CommitteeStateMismatch,
    #[error(transparent)]
    Validator(#[from] super::ValidatorRecordError),
    #[error(transparent)]
    ValidatorPositionIndex(#[from] ValidatorPositionIndexError),
    #[error(transparent)]
    Record(#[from] super::snapshot_record::EpochSnapshotRecordError),
    #[error(transparent)]
    State(#[from] PosStateError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Epoch(#[from] super::EpochRulesError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
}

/// The closed quorum-attendance result that can disqualify prior committee members.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct SnapshotAttendanceEligibility {
    unqualified_incumbents: BTreeSet<Hash384>,
}

impl SnapshotAttendanceEligibility {
    fn unrestricted() -> Self {
        Self::default()
    }

    pub(super) fn from_state<R: NodeReader>(
        profile: ConsensusProfile,
        target_epoch: u64,
        attendance_root: Hash384,
        reader: &R,
    ) -> Result<Self, EpochSnapshotError> {
        // Retained snapshots must always carry a readable attendance closure.
        let records = AttendanceState::from_root(attendance_root).load(reader)?;

        // Epoch one is frozen before any closed attendance window exists.
        if target_epoch <= 1 {
            return Ok(Self::unrestricted());
        }
        if profile.epoch_rules().cuts_per_epoch() < ATTENDANCE_SLOTS_PER_EPOCH as u64 {
            return Ok(Self::unrestricted());
        }

        let source_epoch = target_epoch
            .checked_sub(1)
            .ok_or(EpochSnapshotError::AttendanceSchedule)?;
        let active = records
            .active_window()
            .ok_or(EpochSnapshotError::AttendanceSchedule)?;
        let summary = records
            .latest_closed_epoch()
            .ok_or(EpochSnapshotError::AttendanceSchedule)?;
        if active.epoch() != source_epoch || summary.epoch().checked_add(1) != Some(source_epoch) {
            return Err(EpochSnapshotError::AttendanceSchedule);
        }

        let mut unqualified_incumbents = BTreeSet::new();
        for member_index in 0..summary.member_count() {
            if !summary.is_qualified(member_index as u8) {
                unqualified_incumbents.insert(summary.member_ids()[member_index as usize]);
            }
        }
        Ok(Self {
            unqualified_incumbents,
        })
    }

    fn allows(&self, validator_id: Hash384) -> bool {
        !self.unqualified_incumbents.contains(&validator_id)
    }
}

impl EpochSnapshot {
    /// Derives a future committee from an already-finalized state.
    pub fn derive_for_epoch<V: NodeReader, P: NodeReader, A: NodeReader>(
        rules: RuleSchedule,
        finalized: ResolvedFinalizedState,
        state: &PosState,
        validator_reader: &V,
        position_reader: &P,
        attendance_reader: &A,
        epoch: u64,
    ) -> Result<(Self, CommitteeMembers), EpochSnapshotError> {
        if epoch == 0 {
            return Err(EpochSnapshotError::GenesisOriginRequired);
        }
        // The cut after the source commits the snapshot, so its rules size the committee.
        let profile = rules.at(finalized.head().height().saturating_add(1));
        if finalized.head().height() != profile.epoch_rules().snapshot_source_height(epoch)? {
            return Err(EpochSnapshotError::SourceSchedule);
        }
        if rules.of_state(finalized).is_none() {
            return Err(EpochSnapshotError::ProfileMismatch);
        }
        let rules = profile.execution_rules();
        let commitment = finalized.state();
        if commitment.validator_registry_root() != state.validator_registry_root() {
            return Err(EpochSnapshotError::ValidatorRootMismatch);
        }
        if commitment.stake_state_root() != state.stake_state_root() {
            return Err(EpochSnapshotError::StakeRootMismatch);
        }
        let attendance = SnapshotAttendanceEligibility::from_state(
            profile,
            epoch,
            commitment.attendance_root(),
            attendance_reader,
        )?;

        let (validators, positions) =
            state_records(profile, state, validator_reader, position_reader)?;
        validate_position_indexes(
            position_reader,
            &validators,
            &positions,
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
        )?;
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
            epoch,
            &attendance,
            validators,
            positions,
        )?;

        let snapshot = Self {
            epoch,
            origin: EpochSnapshotOrigin::Finalized {
                height: commitment.height(),
                cut_id: finalized.head().cut_id(),
                state_root: finalized.head().state_root(),
            },
            validator_registry_root: state.validator_registry_root(),
            stake_state_root: state.stake_state_root(),
            attendance_root: commitment.attendance_root(),
            committee: committee.descriptor()?,
            extension_index: 0,
        };
        Ok((snapshot, committee.members()?))
    }

    fn validate_committee_limits(
        &self,
        profile: ConsensusProfile,
    ) -> Result<(), EpochSnapshotError> {
        let limits = profile.committee_limits();
        if self.committee.member_count() > limits.max_active_validators {
            return Err(CommitteeError::TooManyValidators.into());
        }
        if self.committee.active_weight() > self.committee.total_eligible_weight() {
            return Err(CommitteeError::ActiveWeightExceedsEligible.into());
        }
        if self.committee.active_weight()
            < crate::cut::required_active_coverage(
                self.committee.total_eligible_weight(),
                limits.required_coverage_bps,
            )?
        {
            return Err(CommitteeError::InsufficientCoverage.into());
        }
        if self.committee.active_weight() < self.committee.quorum_weight() {
            return Err(CommitteeError::InsufficientQuorumCapacity.into());
        }
        Ok(())
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn extension_index(&self) -> u64 {
        self.extension_index
    }

    pub const fn final_epoch(&self) -> u64 {
        self.epoch.saturating_add(self.extension_index)
    }

    pub const fn covers(&self, epoch: u64) -> bool {
        epoch >= self.epoch && epoch <= self.final_epoch()
    }

    pub fn extended(&self) -> Result<Self, EpochSnapshotError> {
        Ok(Self {
            epoch: self.epoch,
            extension_index: self
                .extension_index
                .checked_add(1)
                .ok_or(EpochSnapshotError::ExtensionOverflow)?,
            origin: self.origin,
            validator_registry_root: self.validator_registry_root,
            stake_state_root: self.stake_state_root,
            attendance_root: self.attendance_root,
            committee: self.committee,
        })
    }

    pub const fn source_height(&self) -> u64 {
        match self.origin {
            EpochSnapshotOrigin::Genesis => 0,
            EpochSnapshotOrigin::Finalized { height, .. } => height,
        }
    }

    pub const fn origin(&self) -> EpochSnapshotOrigin {
        self.origin
    }

    pub const fn source_cut_id(&self) -> Option<Hash384> {
        match self.origin {
            EpochSnapshotOrigin::Genesis => None,
            EpochSnapshotOrigin::Finalized { cut_id, .. } => Some(cut_id),
        }
    }

    pub const fn source_state_root(&self) -> Option<Hash384> {
        match self.origin {
            EpochSnapshotOrigin::Genesis => None,
            EpochSnapshotOrigin::Finalized { state_root, .. } => Some(state_root),
        }
    }

    pub const fn validator_registry_root(&self) -> Hash384 {
        self.validator_registry_root
    }

    pub const fn stake_state_root(&self) -> Hash384 {
        self.stake_state_root
    }

    pub const fn attendance_root(&self) -> Hash384 {
        self.attendance_root
    }

    pub const fn committee(&self) -> &CommitteeDescriptor {
        &self.committee
    }

    pub const fn committee_members_root(&self) -> Hash384 {
        self.committee.members_root()
    }

    pub fn resolve_committee(
        &self,
        rules: RuleSchedule,
        members: &CommitteeMembers,
    ) -> Result<ActiveCommittee, EpochSnapshotError> {
        let profile = rules.at_snapshot(self.origin);
        let rules = profile.execution_rules();
        Ok(ActiveCommittee::resolve(
            rules.chain_id(),
            rules.protocol_version(),
            self.committee,
            members,
            profile.committee_limits(),
        )?)
    }

    /// Re-derives the committed membership from authenticated stake state.
    /// Source finality is checked separately.
    pub fn validate_membership_against_state<V: NodeReader, P: NodeReader, A: NodeReader>(
        &self,
        rules: RuleSchedule,
        state: &PosState,
        validator_reader: &V,
        position_reader: &P,
        attendance_reader: &A,
        members: &CommitteeMembers,
    ) -> Result<ActiveCommittee, EpochSnapshotError> {
        super::snapshot_validation::validate_membership_against_state(
            self,
            rules.at_snapshot(self.origin),
            state,
            validator_reader,
            position_reader,
            attendance_reader,
            members,
        )
    }

    pub fn verify_source(
        &self,
        rules: RuleSchedule,
        source: ResolvedFinalizedState,
    ) -> Result<(), EpochSnapshotError> {
        let profile = rules.at_snapshot(self.origin);
        let EpochSnapshotOrigin::Finalized {
            height,
            cut_id,
            state_root,
        } = self.origin
        else {
            return Err(EpochSnapshotError::GenesisSource);
        };
        if self.epoch == 0 || height != profile.epoch_rules().snapshot_source_height(self.epoch)? {
            return Err(EpochSnapshotError::SourceSchedule);
        }
        if rules.of_state(source).is_none()
            || height != source.head().height()
            || cut_id != source.head().cut_id()
            || state_root != source.head().state_root()
            || self.validator_registry_root != source.state().validator_registry_root()
            || self.stake_state_root != source.state().stake_state_root()
            || self.attendance_root != source.state().attendance_root()
        {
            return Err(EpochSnapshotError::SourceMismatch);
        }
        self.validate_committee_limits(profile)?;
        Ok(())
    }

    pub fn verify_genesis(
        &self,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        state: StateCommitment,
    ) -> Result<(), EpochSnapshotError> {
        let profile = rules.genesis();
        if self.origin != EpochSnapshotOrigin::Genesis
            || self.epoch != 0
            || genesis.chain_id() != profile.execution_rules().chain_id()
            || genesis.protocol_version() != profile.execution_rules().protocol_version()
            || genesis.params_hash() != profile.params_hash()
            || state.height() != 0
            || state.protocol_version() != profile.execution_rules().protocol_version()
            || state.params_hash() != profile.params_hash()
            || state.root() != genesis.finalized_head().state_root()
            || state.validator_registry_root() != self.validator_registry_root
            || state.stake_state_root() != self.stake_state_root
            || state.attendance_root() != self.attendance_root
            || genesis.finalized_head().validator_set_id() != self.committee.validator_set_id()
        {
            return Err(EpochSnapshotError::GenesisMismatch);
        }
        self.validate_committee_limits(profile)?;
        Ok(())
    }

    pub fn derive_genesis<V: NodeReader, P: NodeReader>(
        profile: ConsensusProfile,
        state: &PosState,
        validator_reader: &V,
        position_reader: &P,
    ) -> Result<(Self, CommitteeMembers), EpochSnapshotError> {
        let rules = profile.execution_rules();
        let (validators, positions) =
            state_records(profile, state, validator_reader, position_reader)?;
        validate_position_indexes(
            position_reader,
            &validators,
            &positions,
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
        )?;
        let committee = derive_committee(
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
            0,
            validators,
            positions,
        )?;
        let snapshot = Self {
            epoch: 0,
            extension_index: 0,
            origin: EpochSnapshotOrigin::Genesis,
            validator_registry_root: state.validator_registry_root(),
            stake_state_root: state.stake_state_root(),
            attendance_root: AttendanceState::empty().root(),
            committee: committee.descriptor()?,
        };
        Ok((snapshot, committee.members()?))
    }

    pub fn from_committee(
        rules: RuleSchedule,
        epoch: u64,
        extension_index: u64,
        origin: EpochSnapshotOrigin,
        validator_registry_root: Hash384,
        stake_state_root: Hash384,
        committee: &ActiveCommittee,
    ) -> Result<Self, EpochSnapshotError> {
        Self::from_committee_with_attendance(
            rules,
            epoch,
            extension_index,
            origin,
            EpochSnapshotRoots {
                validator_registry_root,
                stake_state_root,
                attendance_root: AttendanceState::empty().root(),
            },
            committee,
        )
    }

    pub fn from_committee_with_attendance(
        rules: RuleSchedule,
        epoch: u64,
        extension_index: u64,
        origin: EpochSnapshotOrigin,
        roots: EpochSnapshotRoots,
        committee: &ActiveCommittee,
    ) -> Result<Self, EpochSnapshotError> {
        let EpochSnapshotRoots {
            validator_registry_root,
            stake_state_root,
            attendance_root,
        } = roots;
        let descriptor = committee.descriptor()?;
        Self::from_record(
            rules,
            super::snapshot_record::DecodedSnapshotFields {
                epoch,
                extension_index,
                origin,
                validator_registry_root,
                stake_state_root,
                attendance_root,
                validator_set_id: descriptor.validator_set_id(),
                total_eligible_weight: descriptor.total_eligible_weight(),
                active_weight: descriptor.active_weight(),
                quorum_weight: descriptor.quorum_weight(),
                member_count: descriptor.member_count(),
                members_root: descriptor.members_root(),
            },
        )
    }

    pub fn from_record(
        rules: RuleSchedule,
        fields: super::snapshot_record::DecodedSnapshotFields,
    ) -> Result<Self, EpochSnapshotError> {
        let profile = rules.at_snapshot(fields.origin);
        if (fields.epoch == 0) != (fields.origin == EpochSnapshotOrigin::Genesis) {
            return Err(EpochSnapshotError::GenesisOriginRequired);
        }
        if let EpochSnapshotOrigin::Finalized { height, .. } = fields.origin
            && height != profile.epoch_rules().snapshot_source_height(fields.epoch)?
        {
            return Err(EpochSnapshotError::SourceSchedule);
        }
        let snapshot = Self {
            epoch: fields.epoch,
            extension_index: fields.extension_index,
            origin: fields.origin,
            validator_registry_root: fields.validator_registry_root,
            stake_state_root: fields.stake_state_root,
            attendance_root: fields.attendance_root,
            committee: CommitteeDescriptor::from_record(
                fields.validator_set_id,
                fields.total_eligible_weight,
                fields.active_weight,
                fields.quorum_weight,
                fields.member_count,
                fields.members_root,
            )?,
        };
        snapshot.validate_committee_limits(profile)?;
        Ok(snapshot)
    }
}

pub(super) fn state_records<V: NodeReader, P: NodeReader>(
    profile: ConsensusProfile,
    state: &PosState,
    validator_reader: &V,
    position_reader: &P,
) -> Result<(Vec<ValidatorRecord>, Vec<StakePositionRecord>), EpochSnapshotError> {
    let limits = profile.epoch_snapshot_limits();
    let max_nodes =
        usize::try_from(limits.max_nodes_per_map()).map_err(|_| EpochSnapshotError::Limits)?;
    let max_validators =
        usize::try_from(limits.max_validator_records()).map_err(|_| EpochSnapshotError::Limits)?;
    let max_positions =
        usize::try_from(limits.max_stake_positions()).map_err(|_| EpochSnapshotError::Limits)?;
    Ok((
        state.validator_records(validator_reader, WalkLimits::new(max_nodes, max_validators))?,
        state.position_records(position_reader, WalkLimits::new(max_nodes, max_positions))?,
    ))
}

#[cfg(test)]
#[path = "tests/snapshot.rs"]
mod tests;
