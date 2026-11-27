use super::{
    AppliedSlash, EpochAttendanceSummary, PosState, PosStateError, PosStateOverlay, PosStateUpdate,
    StakePositionKind, StakePositionRecord, ValidatorInactivityError, ValidatorPositionIndex,
    ValidatorPositionIndexError, ValidatorPositionIndexUpdate, ValidatorRecord,
    ValidatorUpdateError, activate_scheduled_validator_updates, apply_validator_inactivity,
};
use crate::ordered_index::OrderedIndexNodeReader;
use crate::{
    ConsensusProfile, ValidatorOverlayEndpoint, patricia::NodeReader,
    state::staged_node_reader::StagedNodeReader,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use tenrai_primitives::{
    Hash384,
    params::staking::{MAX_STAKE_POSITIONS, MAX_VALIDATOR_RECORDS},
};
use thiserror::Error;

/// Stages validator and position updates together while a cut is executing.
pub(crate) struct PosStage<'a, V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader> {
    base: PosState,
    current: PosState,
    validator_reader: &'a V,
    position_reader: &'a P,
    pending_exit_reader: &'a Q,
    validator_nodes: BTreeMap<Hash384, Vec<u8>>,
    position_nodes: BTreeMap<Hash384, Vec<u8>>,
    pending_exit_nodes: BTreeMap<Hash384, Vec<u8>>,
    consensus_key_owners: RefCell<Option<ConsensusKeyOwners>>,
    endpoint_identity_owners: RefCell<Option<EndpointIdentityOwners>>,
    updates: Vec<PosStateUpdate>,
}

type ConsensusKeyOwners = BTreeMap<[u8; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES], Vec<Hash384>>;

#[derive(Clone, Default)]
struct EndpointIdentityOwners {
    peer_ids: BTreeMap<Vec<u8>, Vec<Hash384>>,
    node_auth_identities: BTreeMap<Vec<u8>, Vec<Hash384>>,
}

fn insert_endpoint_owner(
    owners: &mut EndpointIdentityOwners,
    endpoint: &ValidatorOverlayEndpoint,
    validator_id: Hash384,
) {
    owners
        .peer_ids
        .entry(endpoint.peer_id().to_vec())
        .or_default()
        .push(validator_id);
    owners
        .node_auth_identities
        .entry(endpoint.node_auth_identity().to_vec())
        .or_default()
        .push(validator_id);
}

fn identity_is_reserved(owners: Option<&[Hash384]>, except_validator: Option<Hash384>) -> bool {
    owners.is_some_and(|owners| owners.iter().any(|owner| Some(*owner) != except_validator))
}

impl<'a, V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader> Clone for PosStage<'a, V, P, Q> {
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            current: self.current.clone(),
            validator_reader: self.validator_reader,
            position_reader: self.position_reader,
            pending_exit_reader: self.pending_exit_reader,
            validator_nodes: self.validator_nodes.clone(),
            position_nodes: self.position_nodes.clone(),
            pending_exit_nodes: self.pending_exit_nodes.clone(),
            consensus_key_owners: self.consensus_key_owners.clone(),
            endpoint_identity_owners: self.endpoint_identity_owners.clone(),
            updates: self.updates.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct PreparedPosStageUpdate {
    next: PosState,
    update: PosStateUpdate,
    slashed_principal: u128,
    applied_slash: Option<AppliedSlash>,
}

#[derive(Debug, Error)]
pub(crate) enum PosStageError {
    #[error("a staged PoS node conflicts with an existing node ID")]
    NodeConflict,
    #[error("a validator-position index update does not start at the validator's committed root")]
    StaleValidatorPositionIndex,
    #[error("a validator update did not commit the supplied position-index root")]
    UncommittedValidatorPositionIndex,
    #[error(transparent)]
    ValidatorPositionIndex(#[from] ValidatorPositionIndexError),
    #[error(transparent)]
    State(#[from] PosStateError),
    #[error(transparent)]
    ValidatorUpdate(#[from] ValidatorUpdateError),
    #[error(transparent)]
    StakeRelease(#[from] super::StakeReleaseError),
    #[error(transparent)]
    Inactivity(#[from] ValidatorInactivityError),
}

impl<'a, V: NodeReader, P: NodeReader, Q: OrderedIndexNodeReader> PosStage<'a, V, P, Q> {
    pub(crate) fn new(
        base: PosState,
        validator_reader: &'a V,
        position_reader: &'a P,
        pending_exit_reader: &'a Q,
    ) -> Self {
        Self {
            current: base.clone(),
            base,
            validator_reader,
            position_reader,
            pending_exit_reader,
            validator_nodes: BTreeMap::new(),
            position_nodes: BTreeMap::new(),
            pending_exit_nodes: BTreeMap::new(),
            consensus_key_owners: RefCell::new(None),
            endpoint_identity_owners: RefCell::new(None),
            updates: Vec::new(),
        }
    }

    pub(crate) const fn pending_exit_root(&self) -> Hash384 {
        self.current.pending_exit_root()
    }

    pub(crate) const fn base_pending_exit_root(&self) -> Hash384 {
        self.base.pending_exit_root()
    }

    pub(crate) const fn validator_root(&self) -> Hash384 {
        self.current.validator_registry_root()
    }

    pub(crate) const fn base_validator_root(&self) -> Hash384 {
        self.base.validator_registry_root()
    }

    pub(crate) const fn stake_root(&self) -> Hash384 {
        self.current.stake_state_root()
    }

    pub(crate) const fn base_stake_root(&self) -> Hash384 {
        self.base.stake_state_root()
    }

    pub(crate) fn validator(
        &self,
        validator_id: Hash384,
    ) -> Result<Option<ValidatorRecord>, PosStageError> {
        let reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        Ok(self.current.validator(&reader, validator_id)?)
    }

    pub(crate) fn validator_count(&self) -> Result<u128, PosStageError> {
        let reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        Ok(self.current.validator_count(&reader)?)
    }

    pub(crate) fn consensus_key_is_reserved(
        &self,
        public_key: &[u8; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        except_validator: Option<Hash384>,
        max_validator_records: u32,
    ) -> Result<bool, PosStageError> {
        let mut cached = self.consensus_key_owners.borrow_mut();
        if cached.is_none() {
            let reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
            let validators = self.current.validator_records(
                &reader,
                super::validator_position_walk_limits(max_validator_records)?,
            )?;
            let mut owners = ConsensusKeyOwners::new();
            for validator in validators {
                owners
                    .entry(*validator.consensus_public_key())
                    .or_default()
                    .push(validator.validator_id());
                if let Some(pending) = validator.pending_consensus_key() {
                    owners
                        .entry(*pending.public_key())
                        .or_default()
                        .push(validator.validator_id());
                }
            }
            *cached = Some(owners);
        }
        Ok(cached
            .as_ref()
            .and_then(|owners| owners.get(public_key))
            .is_some_and(|owners| owners.iter().any(|owner| Some(*owner) != except_validator)))
    }

    pub(crate) fn endpoint_is_reserved(
        &self,
        endpoint: &ValidatorOverlayEndpoint,
        except_validator: Option<Hash384>,
        max_validator_records: u32,
    ) -> Result<bool, PosStageError> {
        let mut cached = self.endpoint_identity_owners.borrow_mut();
        if cached.is_none() {
            let reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
            let validators = self.current.validator_records(
                &reader,
                super::validator_position_walk_limits(max_validator_records)?,
            )?;
            let mut owners = EndpointIdentityOwners::default();
            for validator in validators {
                insert_endpoint_owner(&mut owners, validator.endpoint(), validator.validator_id());
                if let Some(pending) = validator.pending_consensus_key() {
                    insert_endpoint_owner(
                        &mut owners,
                        pending.endpoint(),
                        validator.validator_id(),
                    );
                }
                if let Some(pending) = validator.pending_endpoint() {
                    insert_endpoint_owner(
                        &mut owners,
                        pending.endpoint(),
                        validator.validator_id(),
                    );
                }
            }
            *cached = Some(owners);
        }
        let owners = cached
            .as_ref()
            .expect("endpoint identity owners are initialized");
        Ok(identity_is_reserved(
            owners.peer_ids.get(endpoint.peer_id()).map(Vec::as_slice),
            except_validator,
        ) || identity_is_reserved(
            owners
                .node_auth_identities
                .get(endpoint.node_auth_identity())
                .map(Vec::as_slice),
            except_validator,
        ))
    }

    pub(crate) fn position(
        &self,
        position_id: Hash384,
    ) -> Result<Option<StakePositionRecord>, PosStageError> {
        let reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        Ok(self.current.position(&reader, position_id)?)
    }

    pub(crate) fn position_count(&self) -> Result<u32, PosStageError> {
        let reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        Ok(self.current.position_count(&reader)?)
    }

    /// Reads validator-position indexes from the same staged nodes as positions.
    pub(crate) fn position_index_reader(&self) -> StagedNodeReader<'_, P> {
        StagedNodeReader::new(self.position_reader, &self.position_nodes)
    }

    pub(crate) fn prepare<F>(&self, mutate: F) -> Result<PreparedPosStageUpdate, PosStageError>
    where
        F: FnOnce(
            &mut PosStateOverlay<
                '_,
                StagedNodeReader<'_, V>,
                StagedNodeReader<'_, P>,
                StagedNodeReader<'_, Q>,
            >,
        ) -> Result<(), PosStateError>,
    {
        self.prepare_with_validator_position_updates(Vec::new(), mutate)
    }

    pub(crate) fn prepare_with_validator_position_updates<F>(
        &self,
        validator_position_updates: Vec<ValidatorPositionIndexUpdate>,
        mutate: F,
    ) -> Result<PreparedPosStageUpdate, PosStageError>
    where
        F: FnOnce(
            &mut PosStateOverlay<
                '_,
                StagedNodeReader<'_, V>,
                StagedNodeReader<'_, P>,
                StagedNodeReader<'_, Q>,
            >,
        ) -> Result<(), PosStateError>,
    {
        for index_update in &validator_position_updates {
            if self
                .validator(index_update.validator_id())?
                .is_some_and(|validator| {
                    validator.live_position_index_root() != index_update.base_root()
                })
            {
                return Err(PosStageError::StaleValidatorPositionIndex);
            }
        }
        let validator_reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        let position_reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        let pending_exit_reader =
            StagedNodeReader::new(self.pending_exit_reader, &self.pending_exit_nodes);
        let mut overlay =
            self.current
                .overlay(&validator_reader, &position_reader, &pending_exit_reader);
        mutate(&mut overlay)?;
        let update = overlay
            .finish()?
            .with_validator_position_updates(validator_position_updates);
        let next = self.current.apply(&update)?;
        self.ensure_nodes_are_consistent(&update)?;
        let mut validator_nodes = self.validator_nodes.clone();
        for (id, bytes) in update.validator_nodes() {
            validator_nodes.entry(id).or_insert_with(|| bytes.to_vec());
        }
        let mut position_nodes = self.position_nodes.clone();
        for (id, bytes) in update
            .stake_nodes()
            .chain(update.validator_position_nodes())
        {
            position_nodes.entry(id).or_insert_with(|| bytes.to_vec());
        }
        let validator_reader = StagedNodeReader::new(self.validator_reader, &validator_nodes);
        let position_reader = StagedNodeReader::new(self.position_reader, &position_nodes);
        for index_update in update.validator_position_updates() {
            let Some(validator) = next.validator(&validator_reader, index_update.validator_id())?
            else {
                return Err(PosStateError::ExpectedValidatorMissing.into());
            };
            if validator.live_position_index_root() != index_update.root() {
                return Err(PosStageError::UncommittedValidatorPositionIndex);
            }
            let index =
                ValidatorPositionIndex::from_root(index_update.validator_id(), index_update.root());
            let position_ids = index.position_ids(
                &position_reader,
                super::validator_position_walk_limits(MAX_STAKE_POSITIONS / MAX_VALIDATOR_RECORDS)?,
            )?;
            if position_ids.len() != validator.live_position_count() as usize
                || position_ids
                    .binary_search(&validator.self_bond_position_id())
                    .is_err()
            {
                return Err(PosStageError::UncommittedValidatorPositionIndex);
            }
            for position_id in position_ids {
                let Some(position) = next.position(&position_reader, position_id)? else {
                    return Err(PosStageError::UncommittedValidatorPositionIndex);
                };
                if position.validator_id() != validator.validator_id()
                    || position.validator_generation() != validator.penalty_generation()
                    || (position_id == validator.self_bond_position_id()
                        && (position.kind() != StakePositionKind::SelfBond
                            || position.owner_lock() != validator.owner_lock()))
                    || (position_id != validator.self_bond_position_id()
                        && position.kind() != StakePositionKind::Delegated)
                {
                    return Err(PosStageError::UncommittedValidatorPositionIndex);
                }
            }
        }
        if next.validator_count(&validator_reader)? > self.validator_count()?
            && update.validator_position_updates().is_empty()
        {
            // Registration must stage the self-bond index in the same transition.
            return Err(PosStageError::UncommittedValidatorPositionIndex);
        }
        Ok(PreparedPosStageUpdate {
            next,
            update,
            slashed_principal: 0,
            applied_slash: None,
        })
    }

    pub(crate) fn commit(&mut self, prepared: PreparedPosStageUpdate) {
        for (id, bytes) in prepared.update.validator_nodes() {
            self.validator_nodes
                .entry(id)
                .or_insert_with(|| bytes.to_vec());
        }
        for (id, bytes) in prepared.update.stake_nodes() {
            self.position_nodes
                .entry(id)
                .or_insert_with(|| bytes.to_vec());
        }
        for (id, bytes) in prepared.update.validator_position_nodes() {
            self.position_nodes
                .entry(id)
                .or_insert_with(|| bytes.to_vec());
        }
        for (id, bytes) in prepared.update.pending_exit_nodes() {
            self.pending_exit_nodes
                .entry(id)
                .or_insert_with(|| bytes.to_vec());
        }
        self.current = prepared.next;
        *self.consensus_key_owners.get_mut() = None;
        *self.endpoint_identity_owners.get_mut() = None;
        self.updates.push(prepared.update);
    }

    /// Applies scheduled validator changes after cut work has been staged.
    pub(crate) fn activate_scheduled_validator_updates(
        &mut self,
        profile: ConsensusProfile,
        finalized_height: u64,
    ) -> Result<(), PosStageError> {
        let validator_reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        let position_reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        let pending_exit_reader =
            StagedNodeReader::new(self.pending_exit_reader, &self.pending_exit_nodes);
        let Some(update) = activate_scheduled_validator_updates(
            profile,
            finalized_height,
            &self.current,
            &validator_reader,
            &position_reader,
            &pending_exit_reader,
        )?
        .into_update() else {
            return Ok(());
        };
        let next = self.current.apply(&update)?;
        self.ensure_nodes_are_consistent(&update)?;
        self.commit(PreparedPosStageUpdate {
            next,
            update,
            slashed_principal: 0,
            applied_slash: None,
        });
        Ok(())
    }

    /// Applies the latest closed QC-attendance result after transparent work.
    pub(crate) fn apply_validator_inactivity(
        &mut self,
        execution_epoch: u64,
        summary: Option<&EpochAttendanceSummary>,
        jail_epochs: u64,
    ) -> Result<(), PosStageError> {
        let Some(summary) = summary else {
            return Ok(());
        };
        let validator_reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        let position_reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        let pending_exit_reader =
            StagedNodeReader::new(self.pending_exit_reader, &self.pending_exit_nodes);
        let Some(update) = apply_validator_inactivity(
            &self.current,
            &validator_reader,
            &position_reader,
            &pending_exit_reader,
            execution_epoch,
            summary,
            jail_epochs,
        )?
        .into_update() else {
            return Ok(());
        };
        let next = self.current.apply(&update)?;
        self.ensure_nodes_are_consistent(&update)?;
        self.commit(PreparedPosStageUpdate {
            next,
            update,
            slashed_principal: 0,
            applied_slash: None,
        });
        Ok(())
    }

    pub(crate) fn release_retired_exit_positions(
        &mut self,
        profile: ConsensusProfile,
        active_snapshot_source_height: u64,
        effective_exit_height: u64,
    ) -> Result<(), PosStageError> {
        let validator_reader = StagedNodeReader::new(self.validator_reader, &self.validator_nodes);
        let position_reader = StagedNodeReader::new(self.position_reader, &self.position_nodes);
        let pending_exit_reader =
            StagedNodeReader::new(self.pending_exit_reader, &self.pending_exit_nodes);
        let Some(update) = super::release_retired_exit_positions(
            profile,
            active_snapshot_source_height,
            effective_exit_height,
            &self.current,
            &validator_reader,
            &position_reader,
            &pending_exit_reader,
        )?
        .into_update() else {
            return Ok(());
        };
        let next = self.current.apply(&update)?;
        self.ensure_nodes_are_consistent(&update)?;
        self.commit(PreparedPosStageUpdate {
            next,
            update,
            slashed_principal: 0,
            applied_slash: None,
        });
        Ok(())
    }

    pub(crate) fn into_updates(
        self,
    ) -> (
        Hash384,
        Hash384,
        Hash384,
        Hash384,
        Hash384,
        Hash384,
        Vec<PosStateUpdate>,
    ) {
        (
            self.base.validator_registry_root(),
            self.current.validator_registry_root(),
            self.base.stake_state_root(),
            self.current.stake_state_root(),
            self.base.pending_exit_root(),
            self.current.pending_exit_root(),
            self.updates,
        )
    }

    fn ensure_nodes_are_consistent(&self, update: &PosStateUpdate) -> Result<(), PosStageError> {
        let mut pending = BTreeMap::new();
        for (id, bytes) in update
            .validator_nodes()
            .chain(update.stake_nodes())
            .chain(update.validator_position_nodes())
            .chain(update.pending_exit_nodes())
        {
            for existing in [
                self.validator_nodes.get(&id),
                self.position_nodes.get(&id),
                self.pending_exit_nodes.get(&id),
            ]
            .into_iter()
            .flatten()
            {
                if existing.as_slice() != bytes {
                    return Err(PosStageError::NodeConflict);
                }
            }
            match pending.entry(id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(bytes);
                }
                std::collections::btree_map::Entry::Occupied(entry) if *entry.get() == bytes => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(PosStageError::NodeConflict);
                }
            }
        }
        Ok(())
    }
}

impl PreparedPosStageUpdate {
    pub(crate) const fn slashed_principal(&self) -> u128 {
        self.slashed_principal
    }

    pub(crate) const fn applied_slash(&self) -> Option<AppliedSlash> {
        self.applied_slash
    }

    pub(crate) fn with_applied_slash(mut self, slash: AppliedSlash) -> Self {
        self.slashed_principal = slash.burned_principal_atoms();
        self.applied_slash = Some(slash);
        self
    }

    pub(crate) fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.update
            .validator_nodes()
            .chain(self.update.stake_nodes())
            .chain(self.update.validator_position_nodes())
            .chain(self.update.pending_exit_nodes())
    }
}
