use super::allocation::{GenesisAllocationError, GenesisAllocationManifest};
use super::descriptor::{GenesisDescriptor, GenesisDescriptorError};
use super::state::{
    GenesisStateBundle, GenesisStateBundleError, canonical_genesis_emission_accounting,
    canonical_genesis_proposer_priority_state, canonical_genesis_settlement_root,
};
use crate::ordered_index::{OrderedIndexError, OrderedIndexNodeReader};
use crate::patricia::{MapError, NodeReader};
use crate::pos::ValidatorPositionIndex;
use crate::{
    AttendanceState, BlockStatus, ConsensusProfile, DaaControllerError, DaaControllerState,
    DaaControllerStateRecord, EmissionAccountingError, EmissionError, EmissionState, EpochSnapshot,
    EpochSnapshotError, EpochState, EpochStateError, KeyRegistry, PosState, PosStateError,
    ProposerPriorityError, RegistrationQueue, RuleSchedule, SettlementError, StakePositionError,
    StakePositionKind, StakePositionLifecycle, StakePositionRecord, StateCommitment,
    ValidatorLifecycle, ValidatorOverlayEndpoint, ValidatorOverlayEndpointError,
    ValidatorPositionIndexError, ValidatorRecord, ValidatorRecordError, disabled_compute_root,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::{AuthProfile, Hash384, SpendLock, sha384_domain_hash};
use thiserror::Error;

pub const GENESIS_CUT_DOMAIN: &[u8] = b"TRAI_GENESIS_CUT_V1";
pub const GENESIS_POSITION_DOMAIN: &[u8] = b"TRAI_GENESIS_POSITION_V1";

/// A launch validator, bonded from one genesis allocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisValidator {
    pub validator_id: Hash384,
    pub owner_lock: SpendLock,
    pub reward_lock: SpendLock,
    pub consensus_public_key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
    pub endpoint: ValidatorOverlayEndpoint,
    pub self_bond_allocation: usize,
    pub commission_bps: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisState {
    bundle: GenesisStateBundle,
    nodes: Vec<(Hash384, Vec<u8>)>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum GenesisBuildError {
    #[error("genesis needs at least one validator to certify the first cut")]
    NoValidators,
    #[error("genesis has more validators than the profiled committee capacity")]
    ValidatorCapacity,
    #[error("genesis validators repeat a validator ID")]
    DuplicateValidator,
    #[error("genesis validators repeat a consensus public key")]
    DuplicateConsensusKey,
    #[error("genesis validators repeat a validator-overlay peer identity")]
    DuplicateEndpointPeerId,
    #[error("genesis validators repeat a validator-overlay node-auth identity")]
    DuplicateEndpointNodeAuthIdentity,
    #[error("two genesis validators claim the same self-bond allocation")]
    DuplicateBond,
    #[error("a genesis validator names an allocation the manifest does not have")]
    UnknownBond,
    #[error("a genesis validator self-bond is below the profile minimum")]
    SelfBondMinimum,
    #[error("a genesis validator commission is outside the profile range")]
    CommissionBps,
    #[error("native lock profile is unavailable for genesis validators")]
    NativeValidatorLock,
    #[error(transparent)]
    Allocation(#[from] GenesisAllocationError),
    #[error(transparent)]
    Validator(#[from] ValidatorRecordError),
    #[error(transparent)]
    Endpoint(#[from] ValidatorOverlayEndpointError),
    #[error(transparent)]
    Position(#[from] StakePositionError),
    #[error(transparent)]
    ValidatorPositionIndex(#[from] ValidatorPositionIndexError),
    #[error(transparent)]
    Pos(#[from] PosStateError),
    #[error(transparent)]
    Snapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
    #[error(transparent)]
    Map(#[from] MapError),
    #[error(transparent)]
    Descriptor(#[from] GenesisDescriptorError),
    #[error(transparent)]
    Bundle(#[from] GenesisStateBundleError),
    #[error(transparent)]
    Daa(#[from] DaaControllerError),
    #[error(transparent)]
    Emission(#[from] EmissionError),
    #[error(transparent)]
    EmissionAccounting(#[from] EmissionAccountingError),
    #[error(transparent)]
    ProposerPriority(#[from] ProposerPriorityError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
}

#[derive(Default)]
struct GenesisNodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl GenesisNodes {
    fn extend<'a>(&mut self, nodes: impl Iterator<Item = (Hash384, &'a [u8])>) {
        for (id, bytes) in nodes {
            self.nodes.insert(id, bytes.to_vec());
        }
    }

    fn into_vec(self) -> Vec<(Hash384, Vec<u8>)> {
        self.nodes.into_iter().collect()
    }
}

impl NodeReader for GenesisNodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

impl OrderedIndexNodeReader for GenesisNodes {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

impl GenesisState {
    pub const fn bundle(&self) -> &GenesisStateBundle {
        &self.bundle
    }

    pub const fn descriptor(&self) -> GenesisDescriptor {
        self.bundle.descriptor()
    }

    pub fn nodes(&self) -> &[(Hash384, Vec<u8>)] {
        &self.nodes
    }

    pub fn into_nodes(self) -> Vec<(Hash384, Vec<u8>)> {
        self.nodes
    }
}

pub fn genesis_position_id(allocation_commitment: Hash384, validator_id: Hash384) -> Hash384 {
    sha384_domain_hash(
        GENESIS_POSITION_DOMAIN,
        &[allocation_commitment.as_bytes(), validator_id.as_bytes()],
    )
}

/// Builds the height-zero state; bonded allocations become self-bond positions.
pub fn build_genesis_state(
    profile: ConsensusProfile,
    allocations: &GenesisAllocationManifest,
    validators: &[GenesisValidator],
) -> Result<GenesisState, GenesisBuildError> {
    if validators.is_empty() {
        return Err(GenesisBuildError::NoValidators);
    }
    if validators.len()
        > usize::try_from(profile.committee_limits().max_active_validators)
            .expect("profiled validator capacity fits usize")
    {
        return Err(GenesisBuildError::ValidatorCapacity);
    }
    let mut seen_validators = BTreeSet::new();
    let mut seen_consensus_keys = BTreeSet::new();
    let mut seen_endpoint_peer_ids = BTreeSet::new();
    let mut seen_endpoint_node_auth_identities = BTreeSet::new();
    let mut bonded = BTreeSet::new();
    for validator in validators {
        if validator.owner_lock.auth_profile() == AuthProfile::NativeV1
            || validator.reward_lock.auth_profile() == AuthProfile::NativeV1
        {
            return Err(GenesisBuildError::NativeValidatorLock);
        }
        if !seen_validators.insert(validator.validator_id) {
            return Err(GenesisBuildError::DuplicateValidator);
        }
        if !seen_consensus_keys.insert(validator.consensus_public_key) {
            return Err(GenesisBuildError::DuplicateConsensusKey);
        }
        validator.endpoint.validate()?;
        if !seen_endpoint_peer_ids.insert(validator.endpoint.peer_id().to_vec()) {
            return Err(GenesisBuildError::DuplicateEndpointPeerId);
        }
        if !seen_endpoint_node_auth_identities
            .insert(validator.endpoint.node_auth_identity().to_vec())
        {
            return Err(GenesisBuildError::DuplicateEndpointNodeAuthIdentity);
        }
        let allocation = allocations
            .allocations()
            .get(validator.self_bond_allocation)
            .ok_or(GenesisBuildError::UnknownBond)?;
        if !bonded.insert(validator.self_bond_allocation) {
            return Err(GenesisBuildError::DuplicateBond);
        }
        if !profile
            .stake_admission_policy()
            .meets_self_bond_minimum(allocation.amount)
        {
            return Err(GenesisBuildError::SelfBondMinimum);
        }
        if !profile
            .stake_admission_policy()
            .valid_validator_commission_bps(validator.commission_bps)
        {
            return Err(GenesisBuildError::CommissionBps);
        }
    }

    let mut nodes = GenesisNodes::default();
    let utxo_state = allocations.build_utxo_state_without(&bonded)?;
    nodes.extend(utxo_state.authenticated_nodes());
    let utxo_root = utxo_state.value_root();

    let stake = PosState::empty();
    let mut overlay = stake.overlay(&nodes, &nodes, &nodes);
    let mut position_index_nodes = Vec::new();
    for validator in validators {
        let position_id = genesis_position_id(allocations.commitment(), validator.validator_id);
        let position_index = ValidatorPositionIndex::empty(validator.validator_id);
        let position_index_update = position_index.insert(
            &nodes,
            position_id,
            profile
                .epoch_snapshot_limits()
                .max_positions_per_validator(),
        )?;
        let record = ValidatorRecord::new_with_position_index_and_commission(
            validator.validator_id,
            validator.owner_lock,
            0,
            0,
            validator.consensus_public_key,
            validator.endpoint.clone(),
            position_id,
            position_index_update.root(),
            ValidatorLifecycle::Eligible,
            0,
            None,
            validator.commission_bps,
        )?;
        let principal = allocations.allocations()[validator.self_bond_allocation].amount;
        let position = StakePositionRecord::new(
            position_id,
            validator.owner_lock,
            validator.reward_lock,
            validator.validator_id,
            record.penalty_generation(),
            principal,
            0,
            StakePositionKind::SelfBond,
            StakePositionLifecycle::Bonded,
        )?;
        overlay.insert_validator(record)?;
        overlay.insert_position(
            position,
            profile.epoch_snapshot_limits().max_stake_positions(),
        )?;
        position_index_nodes.extend(
            position_index_update
                .nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
    }
    let update = overlay.finish()?;
    let stake = stake.apply(&update)?;
    nodes.extend(
        position_index_nodes
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice())),
    );
    nodes.extend(
        update
            .validator_nodes()
            .chain(update.stake_nodes())
            .chain(update.validator_position_nodes()),
    );

    let (snapshot, members) = EpochSnapshot::derive_genesis(profile, &stake, &nodes, &nodes)?;
    let epoch_state = EpochState::empty();
    let mut epoch_overlay = epoch_state.overlay(RuleSchedule::genesis_only(profile), &nodes);
    epoch_overlay.insert(snapshot.clone())?;
    let epoch_update = epoch_overlay.finish()?;
    let epoch_state = epoch_state.apply(&epoch_update)?;

    let daa_state = DaaControllerStateRecord::from_state(DaaControllerState::new(
        profile.daa(),
        profile.admission(),
        profile.controller_segment_id(),
        0,
    )?);
    let committee = snapshot.resolve_committee(RuleSchedule::genesis_only(profile), &members)?;
    let state = StateCommitment::new(
        profile.execution_rules().protocol_version(),
        0,
        utxo_root,
        RegistrationQueue::default().root(),
        crate::AvailabilityQueue::empty_root(),
        BlockStatus::empty().root(),
        stake.validator_registry_root(),
        KeyRegistry::empty().root(),
        stake.stake_state_root(),
        stake.pending_exit_root(),
        canonical_genesis_proposer_priority_state(&committee)?.root(),
        epoch_state.root(),
        EmissionState::new(profile.emission())?.commitment(),
        canonical_genesis_emission_accounting(profile)?.commitment(),
        daa_state.commitment(),
        canonical_genesis_settlement_root(profile)?,
        disabled_compute_root(),
        profile.params_hash(),
    )
    .with_attendance_root(AttendanceState::empty().root());

    let validator_set_id = snapshot.committee().validator_set_id();
    let cut_id = sha384_domain_hash(
        GENESIS_CUT_DOMAIN,
        &[
            profile.execution_rules().chain_id().as_bytes(),
            profile.params_hash().as_bytes(),
            allocations.commitment().as_bytes(),
            state.root().as_bytes(),
            validator_set_id.as_bytes(),
        ],
    );
    let descriptor = GenesisDescriptor::new(profile, cut_id, state.root(), validator_set_id)?;
    let bundle = GenesisStateBundle::new(
        profile,
        descriptor.genesis_id(),
        descriptor,
        state,
        daa_state,
        snapshot,
        members,
    )?;
    utxo_state.verify_state_commitment(state)?;

    Ok(GenesisState {
        bundle,
        nodes: nodes.into_vec(),
    })
}

#[cfg(test)]
#[path = "tests/build.rs"]
mod tests;
