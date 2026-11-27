use crate::{
    EmissionPolicy, OutPoint, StateCommitment, UtxoMap, UtxoMapError, UtxoMemoryNodeStore,
    UtxoNodeReader, UtxoRecord, UtxoRecordError, UtxoSource, ValueRoot,
    patricia::{MapError, ValidationLimits},
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{AuthProfile, Hash384, SpendLock, sha384_domain_hash};
use thiserror::Error;

pub const MAX_GENESIS_ALLOCATIONS: usize = 1_024;
pub const GENESIS_MESSAGE: &str = "Non qui parum habet, sed qui plus cupit, pauper est.";

const GENESIS_MESSAGE_DOMAIN: &[u8] = b"TRAI_GENESIS_MESSAGE_V1";
const GENESIS_ALLOCATION_DOMAIN: &[u8] = b"TRAI_GENESIS_ALLOCATION_V1";
const GENESIS_OUTPOINT_DOMAIN: &[u8] = b"TRAI_GENESIS_OUTPOINT_V1";
const GENESIS_ALLOCATION_FORMAT: u16 = 1;
const MAX_GENESIS_ALLOCATION_NODES: usize = 65_536;

/// One deployment-supplied lock and its share of the developer allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenesisAllocation {
    pub lock: SpendLock,
    pub amount: u128,
}

impl GenesisAllocation {
    pub fn new(lock: SpendLock, amount: u128) -> Result<Self, GenesisAllocationError> {
        if amount == 0 {
            return Err(GenesisAllocationError::ZeroAmount);
        }
        if lock.validate().is_err() || lock.auth_profile() == AuthProfile::NativeV1 {
            return Err(GenesisAllocationError::InvalidLock);
        }
        Ok(Self { lock, amount })
    }
}

/// Canonical deployment manifest for the height-zero developer allocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisAllocationManifest {
    allocations: Vec<GenesisAllocation>,
    total_atoms: u128,
    message_commitment: Hash384,
    commitment: Hash384,
}

/// Authenticated UTXO material for a genesis allocation manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenesisUtxoState {
    allocation_commitment: Hash384,
    utxos: UtxoMap,
    value_root: ValueRoot,
    records: Vec<UtxoRecord>,
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum GenesisAllocationError {
    #[error("genesis allocation exceeds the configured entry limit")]
    AllocationLimit,
    #[error("genesis allocation amount must be positive")]
    ZeroAmount,
    #[error("genesis allocation lock is invalid")]
    InvalidLock,
    #[error("genesis allocation repeats a spend lock")]
    DuplicateLock,
    #[error("genesis allocation total overflowed")]
    TotalOverflow,
    #[error("genesis allocation exceeds the policy developer allocation")]
    AllocationExceedsPolicy,
    #[error("genesis allocation total does not match the policy developer allocation")]
    AllocationTotal,
    #[error("derived genesis outpoints collide")]
    OutpointCollision,
    #[error("a genesis self-bond names an allocation the manifest does not have")]
    UnknownBond,
    #[error("genesis UTXO value root is not committed by the supplied state")]
    StateCommitment,
    #[error("genesis state must use finalized height zero")]
    StateHeight,
    #[error("genesis UTXO map has an inconsistent value root")]
    ValueRoot,
    #[error("genesis UTXO map does not contain a canonical allocation record")]
    RecordMismatch,
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
    #[error(transparent)]
    UtxoRecord(#[from] UtxoRecordError),
}

impl GenesisAllocationManifest {
    /// Canonicalizes deployment allocations and binds them to the emission policy.
    pub fn new(
        policy: EmissionPolicy,
        mut allocations: Vec<GenesisAllocation>,
    ) -> Result<Self, GenesisAllocationError> {
        if allocations.len() > MAX_GENESIS_ALLOCATIONS {
            return Err(GenesisAllocationError::AllocationLimit);
        }
        for allocation in &allocations {
            if allocation.amount == 0 {
                return Err(GenesisAllocationError::ZeroAmount);
            }
            if allocation.lock.validate().is_err()
                || allocation.lock.auth_profile() == AuthProfile::NativeV1
            {
                return Err(GenesisAllocationError::InvalidLock);
            }
        }

        allocations.sort_unstable_by_key(|allocation| allocation.lock);
        if allocations
            .windows(2)
            .any(|pair| pair[0].lock == pair[1].lock)
        {
            return Err(GenesisAllocationError::DuplicateLock);
        }

        let total_atoms = allocations.iter().try_fold(0_u128, |total, allocation| {
            total
                .checked_add(allocation.amount)
                .ok_or(GenesisAllocationError::TotalOverflow)
        })?;
        if total_atoms > policy.developer_allocation_atoms() {
            return Err(GenesisAllocationError::AllocationExceedsPolicy);
        }
        if total_atoms != policy.developer_allocation_atoms() {
            return Err(GenesisAllocationError::AllocationTotal);
        }

        let message_commitment = genesis_message_commitment();
        let commitment = allocation_commitment(policy, message_commitment, &allocations);
        Ok(Self {
            allocations,
            total_atoms,
            message_commitment,
            commitment,
        })
    }

    pub fn allocations(&self) -> &[GenesisAllocation] {
        &self.allocations
    }

    pub const fn total_atoms(&self) -> u128 {
        self.total_atoms
    }

    pub const fn message_commitment(&self) -> Hash384 {
        self.message_commitment
    }

    pub const fn commitment(&self) -> Hash384 {
        self.commitment
    }

    /// Derives an independent synthetic outpoint for one canonical allocation.
    pub fn outpoint(&self, allocation_index: usize) -> Option<OutPoint> {
        self.allocations.get(allocation_index)?;
        let index = u32::try_from(allocation_index).ok()?;
        let transaction_id = sha384_domain_hash(
            GENESIS_OUTPOINT_DOMAIN,
            &[self.commitment.as_bytes(), &index.to_be_bytes()],
        );
        Some(OutPoint {
            transaction_id,
            output_index: 0,
        })
    }

    /// Builds only the authenticated UTXO material required by genesis bootstrap.
    pub fn build_utxo_state(&self) -> Result<GenesisUtxoState, GenesisAllocationError> {
        self.build_utxo_state_without(&BTreeSet::new())
    }

    /// The same material without `bonded` allocations, which become stake positions.
    pub fn build_utxo_state_without(
        &self,
        bonded: &BTreeSet<usize>,
    ) -> Result<GenesisUtxoState, GenesisAllocationError> {
        if bonded.iter().any(|index| *index >= self.allocations.len()) {
            return Err(GenesisAllocationError::UnknownBond);
        }
        let mut outpoints = BTreeSet::new();
        let mut unspent = 0_u128;
        let mut records = Vec::with_capacity(self.allocations.len() - bonded.len());
        for (index, allocation) in self.allocations.iter().copied().enumerate() {
            if bonded.contains(&index) {
                continue;
            }
            let outpoint = self
                .outpoint(index)
                .expect("the bounded manifest index always fits in u32");
            if !outpoints.insert(outpoint) {
                return Err(GenesisAllocationError::OutpointCollision);
            }
            unspent = unspent
                .checked_add(allocation.amount)
                .ok_or(GenesisAllocationError::TotalOverflow)?;
            records.push(UtxoRecord::new(
                outpoint,
                allocation.amount,
                allocation.lock,
                0,
                UtxoSource::Genesis,
            )?);
        }

        let empty = UtxoMap::empty();
        let base_nodes = UtxoMemoryNodeStore::default();
        let mut overlay = empty.overlay(&base_nodes);
        for record in &records {
            overlay.insert(*record)?;
        }
        let update = overlay.finish()?;

        let mut nodes = UtxoMemoryNodeStore::default();
        let utxos = empty.apply_to_memory_store(&mut nodes, &update)?;
        utxos.validate_records(
            &nodes,
            ValidationLimits {
                max_nodes: MAX_GENESIS_ALLOCATION_NODES,
            },
        )?;
        let value_root = utxos.commitment(&nodes)?;
        if value_root.subtotal() != unspent {
            return Err(GenesisAllocationError::ValueRoot);
        }

        let nodes = update
            .nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        let state = GenesisUtxoState {
            allocation_commitment: self.commitment,
            utxos,
            value_root,
            records,
            nodes,
        };
        state.verify()?;
        Ok(state)
    }
}

impl GenesisUtxoState {
    pub const fn allocation_commitment(&self) -> Hash384 {
        self.allocation_commitment
    }

    pub const fn utxos(&self) -> &UtxoMap {
        &self.utxos
    }

    pub const fn value_root(&self) -> ValueRoot {
        self.value_root
    }

    pub fn records(&self) -> &[UtxoRecord] {
        &self.records
    }

    /// Entries can be passed to the existing genesis state-node bootstrap.
    pub fn authenticated_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.nodes.iter().map(|(id, bytes)| (*id, bytes.as_slice()))
    }

    pub fn into_authenticated_nodes(self) -> impl Iterator<Item = (Hash384, Vec<u8>)> {
        self.nodes.into_iter()
    }

    /// Rechecks the authenticated map before deployment material is consumed.
    pub fn verify(&self) -> Result<(), GenesisAllocationError> {
        let reader = GenesisNodeReader { nodes: &self.nodes };
        self.utxos.validate_records(
            &reader,
            ValidationLimits {
                max_nodes: MAX_GENESIS_ALLOCATION_NODES,
            },
        )?;
        if self.utxos.commitment(&reader)? != self.value_root {
            return Err(GenesisAllocationError::ValueRoot);
        }
        for record in &self.records {
            if self.utxos.get(&reader, record.outpoint())? != Some(*record) {
                return Err(GenesisAllocationError::RecordMismatch);
            }
        }
        if self.value_root.subtotal()
            != self
                .records
                .iter()
                .try_fold(0_u128, |total, record| total.checked_add(record.amount()))
                .ok_or(GenesisAllocationError::TotalOverflow)?
        {
            return Err(GenesisAllocationError::ValueRoot);
        }
        Ok(())
    }

    /// Ensures a height-zero state commitment uses this authenticated UTXO root.
    pub fn verify_state_commitment(
        &self,
        state: StateCommitment,
    ) -> Result<(), GenesisAllocationError> {
        if state.height() != 0 {
            return Err(GenesisAllocationError::StateHeight);
        }
        if state.utxo() != self.value_root {
            return Err(GenesisAllocationError::StateCommitment);
        }
        Ok(())
    }
}

pub fn genesis_message_commitment() -> Hash384 {
    sha384_domain_hash(GENESIS_MESSAGE_DOMAIN, &[GENESIS_MESSAGE.as_bytes()])
}

fn allocation_commitment(
    policy: EmissionPolicy,
    message_commitment: Hash384,
    allocations: &[GenesisAllocation],
) -> Hash384 {
    let mut bytes = Vec::with_capacity(2 + 48 + 16 * 3 + 4 + allocations.len() * 57);
    bytes.extend_from_slice(&GENESIS_ALLOCATION_FORMAT.to_be_bytes());
    bytes.extend_from_slice(message_commitment.as_bytes());
    bytes.extend_from_slice(&policy.total_supply_atoms().to_be_bytes());
    bytes.extend_from_slice(&policy.developer_allocation_atoms().to_be_bytes());
    bytes.extend_from_slice(&policy.emission_budget_atoms().to_be_bytes());
    bytes.extend_from_slice(&(allocations.len() as u32).to_be_bytes());
    for allocation in allocations {
        bytes.extend_from_slice(allocation.lock.as_bytes());
        bytes.extend_from_slice(&allocation.amount.to_be_bytes());
    }
    sha384_domain_hash(GENESIS_ALLOCATION_DOMAIN, &[&bytes])
}

struct GenesisNodeReader<'a> {
    nodes: &'a BTreeMap<Hash384, Vec<u8>>,
}

impl UtxoNodeReader for GenesisNodeReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

#[cfg(test)]
#[path = "tests/allocation.rs"]
mod tests;
