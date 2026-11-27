use crate::patricia::MemoryNodeStore;
#[cfg(test)]
use crate::pos::PendingExitQueue;
use crate::{
    AttendanceState, BlockStatus, ConsensusProfile, DaaControllerError, DaaControllerState,
    DaaControllerStateRecord, DaaStateRecordError, EmissionAccounting, EmissionAccountingError,
    EmissionAccountingRecord, EmissionError, EmissionState, EmissionStateRecord, EpochSnapshot,
    EpochSnapshotError, EpochState, EpochStateError, EpochStateUpdate, GenesisDescriptor,
    KeyRegistry, ProposerPriorityError, ProposerPriorityState, ResolvedFinalizedState,
    ResolvedFinalizedStateError, RuleSchedule, SettlementError, SettlementLimits, SettlementState,
    StateCommitment, disabled_compute_root,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Complete, profile-bound state required to bootstrap the height-zero cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisStateBundle {
    descriptor: GenesisDescriptor,
    state: StateCommitment,
    daa_state: DaaControllerStateRecord,
    emission_state: EmissionStateRecord,
    emission_accounting: EmissionAccountingRecord,
    epoch_snapshot: EpochSnapshot,
    committee_members: crate::CommitteeMembers,
    proposer_priority_state: ProposerPriorityState,
    epoch_state_update: EpochStateUpdate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum GenesisStateBundleError {
    #[error("the supplied genesis descriptor is not the configured network identity")]
    GenesisIdentity,
    #[error("the genesis descriptor belongs to another consensus profile")]
    DescriptorProfile,
    #[error("the genesis state is not at finalized height zero")]
    StateHeight,
    #[error("the genesis state uses another protocol version")]
    StateProtocol,
    #[error("the genesis state uses another parameter profile")]
    StateParameters,
    #[error("the genesis descriptor does not commit to the supplied state")]
    StateRoot,
    #[error("the genesis state does not commit to the supplied DAA controller record")]
    DaaRoot,
    #[error("the genesis state does not commit to the initial emission schedule")]
    EmissionRoot,
    #[error("the genesis state does not commit to the initial emission accounting record")]
    EmissionAccountingRoot,
    #[error("the DAA controller record is not the profile's initial controller state")]
    DaaInitialState,
    #[error("the genesis state does not commit to the canonical epoch-zero snapshot")]
    EpochStateRoot,
    #[error("the genesis state does not commit to the canonical initial proposer-priority state")]
    ProposerPriorityRoot,
    #[error("the genesis key registry must use the canonical empty root")]
    KeyRegistryRoot,
    #[error("the genesis attendance state must use the canonical empty root")]
    AttendanceRoot,
    #[error("the genesis block-status map must use the canonical empty root")]
    BlockStatusRoot,
    #[error("the genesis settlement state must use the canonical empty root")]
    SettlementRoot,
    #[error("the genesis compute root must use the canonical disabled root")]
    ComputeRoot,
    #[error(transparent)]
    ResolvedState(#[from] ResolvedFinalizedStateError),
    #[error(transparent)]
    DaaController(#[from] DaaControllerError),
    #[error(transparent)]
    DaaRecord(#[from] DaaStateRecordError),
    #[error(transparent)]
    Emission(#[from] EmissionError),
    #[error(transparent)]
    EmissionAccounting(#[from] EmissionAccountingError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    ProposerPriority(#[from] ProposerPriorityError),
    #[error(transparent)]
    EpochSnapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
}

impl GenesisStateBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        profile: ConsensusProfile,
        expected_genesis_id: Hash384,
        descriptor: GenesisDescriptor,
        state: StateCommitment,
        daa_state: DaaControllerStateRecord,
        epoch_snapshot: EpochSnapshot,
        committee_members: crate::CommitteeMembers,
    ) -> Result<Self, GenesisStateBundleError> {
        let rules = profile.execution_rules();
        if descriptor.network() != rules.network()
            || descriptor.chain_id() != rules.chain_id()
            || descriptor.protocol_version() != rules.protocol_version()
            || descriptor.params_hash() != profile.params_hash()
        {
            return Err(GenesisStateBundleError::DescriptorProfile);
        }
        if descriptor.genesis_id() != expected_genesis_id {
            return Err(GenesisStateBundleError::GenesisIdentity);
        }
        if state.height() != 0 {
            return Err(GenesisStateBundleError::StateHeight);
        }
        if state.protocol_version() != rules.protocol_version() {
            return Err(GenesisStateBundleError::StateProtocol);
        }
        if state.params_hash() != profile.params_hash() {
            return Err(GenesisStateBundleError::StateParameters);
        }
        if descriptor.finalized_head().state_root() != state.root() {
            return Err(GenesisStateBundleError::StateRoot);
        }
        if state.daa_root() != daa_state.commitment() {
            return Err(GenesisStateBundleError::DaaRoot);
        }
        let emission_state = EmissionState::new(profile.emission())?.record();
        if state.emission_root() != emission_state.commitment() {
            return Err(GenesisStateBundleError::EmissionRoot);
        }
        let emission_accounting = canonical_genesis_emission_accounting(profile)?;
        if state.emission_accounting_root() != emission_accounting.commitment() {
            return Err(GenesisStateBundleError::EmissionAccountingRoot);
        }
        if state.key_registry_root() != KeyRegistry::empty().root() {
            return Err(GenesisStateBundleError::KeyRegistryRoot);
        }
        if state.attendance_root() != AttendanceState::empty().root() {
            return Err(GenesisStateBundleError::AttendanceRoot);
        }
        if state.block_status_root() != BlockStatus::empty().root() {
            return Err(GenesisStateBundleError::BlockStatusRoot);
        }
        if state.settlement_root() != canonical_genesis_settlement_root(profile)? {
            return Err(GenesisStateBundleError::SettlementRoot);
        }
        if state.compute_root() != disabled_compute_root() {
            return Err(GenesisStateBundleError::ComputeRoot);
        }

        let expected_daa = DaaControllerState::new(
            profile.daa(),
            profile.admission(),
            profile.controller_segment_id(),
            0,
        )?;
        if daa_state.state()? != expected_daa {
            return Err(GenesisStateBundleError::DaaInitialState);
        }

        epoch_snapshot.verify_genesis(RuleSchedule::genesis_only(profile), descriptor, state)?;
        let committee = epoch_snapshot
            .resolve_committee(RuleSchedule::genesis_only(profile), &committee_members)?;
        let proposer_priority_state = canonical_genesis_proposer_priority_state(&committee)?;
        if state.proposer_priority_root() != proposer_priority_state.root() {
            return Err(GenesisStateBundleError::ProposerPriorityRoot);
        }
        let epoch_state_update = bootstrap_epoch_state(profile, &epoch_snapshot)?;
        if epoch_state_update.root() != state.epoch_state_root() {
            return Err(GenesisStateBundleError::EpochStateRoot);
        }

        Ok(Self {
            descriptor,
            committee_members,
            state,
            daa_state,
            emission_state,
            emission_accounting,
            epoch_snapshot,
            proposer_priority_state,
            epoch_state_update,
        })
    }

    pub const fn descriptor(&self) -> GenesisDescriptor {
        self.descriptor
    }

    pub const fn genesis_id(&self) -> Hash384 {
        self.descriptor.genesis_id()
    }

    pub const fn state(&self) -> StateCommitment {
        self.state
    }

    /// Returns the height-zero state after rebinding it to the active profile.
    pub fn resolved_state(
        &self,
        profile: ConsensusProfile,
    ) -> Result<ResolvedFinalizedState, GenesisStateBundleError> {
        let rules = profile.execution_rules();
        if self.descriptor.network() != rules.network()
            || self.descriptor.chain_id() != rules.chain_id()
            || self.descriptor.protocol_version() != rules.protocol_version()
            || self.descriptor.params_hash() != profile.params_hash()
        {
            return Err(GenesisStateBundleError::DescriptorProfile);
        }
        Ok(ResolvedFinalizedState::new(
            RuleSchedule::genesis_only(profile),
            self.descriptor.finalized_head(),
            self.state,
        )?)
    }

    pub const fn daa_state(&self) -> DaaControllerStateRecord {
        self.daa_state
    }

    pub const fn emission_state(&self) -> EmissionStateRecord {
        self.emission_state
    }

    pub const fn emission_accounting(&self) -> EmissionAccountingRecord {
        self.emission_accounting
    }

    pub fn epoch_snapshot(&self) -> &EpochSnapshot {
        &self.epoch_snapshot
    }

    pub fn committee_members(&self) -> &crate::CommitteeMembers {
        &self.committee_members
    }

    pub fn committee(
        &self,
        profile: ConsensusProfile,
    ) -> Result<crate::ActiveCommittee, EpochSnapshotError> {
        self.epoch_snapshot
            .resolve_committee(RuleSchedule::genesis_only(profile), &self.committee_members)
    }

    pub fn proposer_priority_state(&self) -> &ProposerPriorityState {
        &self.proposer_priority_state
    }

    pub fn epoch_state_update(&self) -> &EpochStateUpdate {
        &self.epoch_state_update
    }

    pub fn epoch_state_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.epoch_state_update.nodes()
    }
}

/// Returns the empty settlement commitment bound to a profile at height zero.
pub fn canonical_genesis_settlement_root(
    profile: ConsensusProfile,
) -> Result<Hash384, SettlementError> {
    let limits = SettlementLimits::from_profile(profile)?;
    Ok(SettlementState::empty(limits, 0)?.root())
}

/// Returns the profile-bound value-accounting record at finalized height zero.
pub fn canonical_genesis_emission_accounting(
    profile: ConsensusProfile,
) -> Result<EmissionAccountingRecord, EmissionAccountingError> {
    let rules = profile.execution_rules();
    Ok(EmissionAccounting::new(profile.emission(), rules.chain_id())?.record())
}

/// Builds the zeroed priority vector for the height-zero committee.
pub fn canonical_genesis_proposer_priority_state(
    committee: &crate::ActiveCommittee,
) -> Result<ProposerPriorityState, ProposerPriorityError> {
    ProposerPriorityState::for_activated_committee(committee)
}

fn bootstrap_epoch_state(
    profile: ConsensusProfile,
    snapshot: &EpochSnapshot,
) -> Result<EpochStateUpdate, EpochStateError> {
    let state = EpochState::empty();
    let reader = MemoryNodeStore::default();
    let mut overlay = state.overlay(RuleSchedule::genesis_only(profile), &reader);
    overlay.insert(snapshot.clone())?;
    overlay.finish()
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
