use super::{CutStateError, CutStateReceipt};
#[cfg(test)]
use crate::ValueRoot;
use crate::pos::AppliedSlash;
#[cfg(test)]
use crate::pos::PosMemoryNodeStore;
use crate::state::staged_node_reader::StagedNodeReader;
use crate::{
    KeyRegistry, KeyRegistryUpdate, PaymentError, PaymentFee, PosState, PosStateUpdate, UtxoMap,
    UtxoNodeReader, UtxoUpdate,
};
#[cfg(test)]
use crate::{KeyRegistryMemoryNodeStore, UtxoMemoryNodeStore};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

/// Staged transparent roots and writes for one atomic cut commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutStateBatchUpdate {
    pub(super) utxo_base_root: Hash384,
    pub(super) utxo_root: Hash384,
    pub(super) key_registry_base_root: Hash384,
    pub(super) key_registry_root: Hash384,
    pub(super) validator_base_root: Hash384,
    pub(super) validator_registry_root: Hash384,
    pub(super) stake_base_root: Hash384,
    pub(super) stake_state_root: Hash384,
    pub(super) pending_exit_base_root: Hash384,
    pub(super) pending_exit_root: Hash384,
    pub(super) utxo_updates: Vec<UtxoUpdate>,
    pub(super) key_registry_updates: Vec<KeyRegistryUpdate>,
    pub(super) pos_updates: Vec<PosStateUpdate>,
    pub(super) receipts: Vec<CutStateReceipt>,
    pub(super) totals: PaymentFee,
    pub(super) slashed_principal: u128,
    pub(super) burned_outputs: u128,
    pub(super) applied_slashes: Vec<AppliedSlash>,
    pub(super) system_transitions_applied: bool,
}

/// The checked state bundle ready for the enclosing durable write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedCutStateBatch {
    utxos: UtxoMap,
    key_registry: KeyRegistry,
    stakes: PosState,
    state_nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl CutStateBatchUpdate {
    pub const fn utxo_root(&self) -> Hash384 {
        self.utxo_root
    }

    pub const fn key_registry_root(&self) -> Hash384 {
        self.key_registry_root
    }

    pub const fn validator_registry_root(&self) -> Hash384 {
        self.validator_registry_root
    }

    pub const fn stake_state_root(&self) -> Hash384 {
        self.stake_state_root
    }

    pub const fn pending_exit_root(&self) -> Hash384 {
        self.pending_exit_root
    }

    pub fn utxo_updates(&self) -> &[UtxoUpdate] {
        &self.utxo_updates
    }

    pub fn key_registry_updates(&self) -> &[KeyRegistryUpdate] {
        &self.key_registry_updates
    }

    pub fn pos_updates(&self) -> &[PosStateUpdate] {
        &self.pos_updates
    }

    pub fn receipts(&self) -> &[CutStateReceipt] {
        &self.receipts
    }

    pub const fn totals(&self) -> PaymentFee {
        self.totals
    }

    /// Self-bond principal slashed in this cut; the producer adds it to burned supply.
    pub const fn slashed_principal(&self) -> u128 {
        self.slashed_principal
    }

    /// Amounts paid to the burn lock in this cut; the producer adds them to burned supply.
    pub const fn burned_outputs(&self) -> u128 {
        self.burned_outputs
    }

    pub(crate) fn applied_slashes(&self) -> &[AppliedSlash] {
        &self.applied_slashes
    }

    pub(crate) fn require_system_transitions(&self) -> Result<(), CutStateError> {
        self.system_transitions_applied
            .then_some(())
            .ok_or(CutStateError::SystemTransitionsMissing)
    }

    pub fn state_nodes(&self) -> Result<Vec<(Hash384, Vec<u8>)>, CutStateError> {
        let mut nodes = BTreeMap::new();
        for update in &self.utxo_updates {
            merge_nodes(&mut nodes, update.nodes())?;
        }
        for update in &self.key_registry_updates {
            merge_nodes(&mut nodes, update.nodes())?;
        }
        for update in &self.pos_updates {
            merge_nodes(&mut nodes, update.validator_nodes())?;
            merge_nodes(&mut nodes, update.stake_nodes())?;
            merge_nodes(&mut nodes, update.validator_position_nodes())?;
            merge_nodes(&mut nodes, update.pending_exit_nodes())?;
        }
        Ok(nodes.into_iter().collect())
    }

    pub(crate) fn prepare<U: UtxoNodeReader>(
        &self,
        base_utxos: &UtxoMap,
        base_key_registry: &KeyRegistry,
        base_stakes: &PosState,
        utxo_reader: &U,
    ) -> Result<PreparedCutStateBatch, CutStateError> {
        if base_utxos.root() != self.utxo_base_root {
            return Err(CutStateError::UtxoBaseRoot);
        }
        if base_key_registry.root() != self.key_registry_base_root {
            return Err(CutStateError::KeyRegistryBaseRoot);
        }
        if base_stakes.validator_registry_root() != self.validator_base_root {
            return Err(CutStateError::ValidatorBaseRoot);
        }
        if base_stakes.stake_state_root() != self.stake_base_root {
            return Err(CutStateError::StakeBaseRoot);
        }
        if base_stakes.pending_exit_root() != self.pending_exit_base_root {
            return Err(CutStateError::PendingExitBaseRoot);
        }

        let mut utxos = base_utxos.clone();
        let mut key_registry = base_key_registry.clone();
        let mut stakes = base_stakes.clone();
        let mut state_nodes = BTreeMap::new();
        for update in &self.utxo_updates {
            utxos = utxos.apply(update).map_err(PaymentError::from)?;
            merge_nodes(&mut state_nodes, update.nodes())?;
        }
        for update in &self.key_registry_updates {
            key_registry = key_registry.apply(update).map_err(PaymentError::from)?;
            merge_nodes(&mut state_nodes, update.nodes())?;
        }
        for update in &self.pos_updates {
            stakes = stakes
                .apply(update)
                .map_err(crate::StakeExecutionError::from)?;
            merge_nodes(&mut state_nodes, update.validator_nodes())?;
            merge_nodes(&mut state_nodes, update.stake_nodes())?;
            merge_nodes(&mut state_nodes, update.validator_position_nodes())?;
            merge_nodes(&mut state_nodes, update.pending_exit_nodes())?;
        }
        if utxos.root() != self.utxo_root
            || key_registry.root() != self.key_registry_root
            || stakes.validator_registry_root() != self.validator_registry_root
            || stakes.stake_state_root() != self.stake_state_root
            || stakes.pending_exit_root() != self.pending_exit_root
        {
            return Err(CutStateError::UpdateRoot);
        }
        let reader = StagedNodeReader::new(utxo_reader, &state_nodes);
        let commitment = utxos.commitment(&reader).map_err(PaymentError::from)?;
        if commitment.root() != self.utxo_root {
            return Err(CutStateError::UpdateRoot);
        }

        Ok(PreparedCutStateBatch {
            utxos,
            key_registry,
            stakes,
            state_nodes,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_to_memory_stores(
        &self,
        base_utxos: &UtxoMap,
        base_key_registry: &KeyRegistry,
        base_stakes: &PosState,
        utxo_store: &mut UtxoMemoryNodeStore,
        key_registry_store: &mut KeyRegistryMemoryNodeStore,
        stake_store: &mut PosMemoryNodeStore,
    ) -> Result<(UtxoMap, KeyRegistry, PosState), CutStateError> {
        self.prepare(base_utxos, base_key_registry, base_stakes, utxo_store)?;

        let mut staged_utxos = utxo_store.clone();
        let mut staged_keys = key_registry_store.clone();
        let mut staged_stakes = stake_store.clone();
        let mut utxos = base_utxos.clone();
        let mut key_registry = base_key_registry.clone();
        let mut stakes = base_stakes.clone();
        for update in &self.utxo_updates {
            utxos = utxos
                .apply_to_memory_store(&mut staged_utxos, update)
                .map_err(PaymentError::from)?;
        }
        for update in &self.key_registry_updates {
            key_registry = key_registry
                .apply_to_memory_store(&mut staged_keys, update)
                .map_err(PaymentError::from)?;
        }
        for update in &self.pos_updates {
            stakes = stakes
                .apply_to_memory_store(&mut staged_stakes, update)
                .map_err(crate::StakeExecutionError::from)?;
        }
        if utxos.root() != self.utxo_root
            || key_registry.root() != self.key_registry_root
            || stakes.validator_registry_root() != self.validator_registry_root
            || stakes.stake_state_root() != self.stake_state_root
            || stakes.pending_exit_root() != self.pending_exit_root
        {
            return Err(CutStateError::UpdateRoot);
        }
        *utxo_store = staged_utxos;
        *key_registry_store = staged_keys;
        *stake_store = staged_stakes;
        Ok((utxos, key_registry, stakes))
    }
}

impl PreparedCutStateBatch {
    pub(crate) const fn utxos(&self) -> &UtxoMap {
        &self.utxos
    }

    pub(crate) const fn key_registry(&self) -> &KeyRegistry {
        &self.key_registry
    }

    pub(crate) const fn stakes(&self) -> &PosState {
        &self.stakes
    }

    /// Reads `base` with the nodes this batch wrote in front of it, without copying them.
    pub(crate) const fn staged_reader<'a, R>(&'a self, base: &'a R) -> StagedNodeReader<'a, R> {
        StagedNodeReader::new(base, &self.state_nodes)
    }

    #[cfg(test)]
    pub(crate) fn commitment<R: UtxoNodeReader>(
        &self,
        base: &R,
    ) -> Result<ValueRoot, CutStateError> {
        let reader = self.staged_reader(base);
        Ok(self.utxos.commitment(&reader).map_err(PaymentError::from)?)
    }

    pub(crate) fn state_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.state_nodes
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
    }
}

fn merge_nodes<'a>(
    destination: &mut BTreeMap<Hash384, Vec<u8>>,
    nodes: impl Iterator<Item = (Hash384, &'a [u8])>,
) -> Result<(), CutStateError> {
    for (id, bytes) in nodes {
        match destination.entry(id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(bytes.to_vec());
            }
            std::collections::btree_map::Entry::Occupied(entry)
                if entry.get().as_slice() == bytes => {}
            std::collections::btree_map::Entry::Occupied(_) => {
                return Err(CutStateError::StateNodeConflict);
            }
        }
    }
    Ok(())
}
