use super::CutStateBatchUpdate;
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::{BatchMark, NodeReader};
use crate::pos::{AppliedSlash, PosStage, PreparedPosStageUpdate};
use crate::state::{
    KeyRegistryStage, KeyRegistryStageError, PreparedKeyRegistryStageUpdate, UtxoStage,
    UtxoStageError,
};
use crate::{
    KeyRegistry, KeyRegistryNodeReader, KeyRegistryRecord, PaymentError, PaymentFee,
    PaymentOutcome, PaymentReceipt, PaymentRegistration, PosState, ResolvedWorkAnchor,
    StakeExecutionContext, StakeExecutionError, StakeOutcome, StakeReceipt, StakeRegistration,
    UtxoMap, UtxoNodeReader,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod payments;
mod pristine;
mod staking;

/// One pre-admitted transparent transaction in canonical cut execution order.
#[derive(Clone, Copy, Debug)]
pub enum CutStateOperation<'a> {
    Payment {
        registration: &'a PaymentRegistration,
        expected_anchor: ResolvedWorkAnchor,
    },
    Stake {
        registration: &'a StakeRegistration,
        expected_anchor: ResolvedWorkAnchor,
    },
    DuplicatePayment {
        transaction_id: Hash384,
    },
    DuplicateStake {
        transaction_id: Hash384,
    },
}

/// Receipt for one transaction applied by the shared transparent state transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CutStateReceipt {
    Payment(PaymentReceipt),
    Stake(StakeReceipt),
}

impl CutStateReceipt {
    pub const fn transaction_id(self) -> Hash384 {
        match self {
            Self::Payment(receipt) => receipt.transaction_id(),
            Self::Stake(receipt) => receipt.transaction_id(),
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::Payment(receipt) => receipt.code(),
            Self::Stake(receipt) => receipt.outcome().code(),
        }
    }

    /// Returns the fee only when this operation changed state.
    pub const fn effective_fee(self) -> Option<PaymentFee> {
        match self {
            Self::Payment(receipt) => match receipt.outcome() {
                PaymentOutcome::Applied(fee) => Some(fee),
                PaymentOutcome::NoEffect(_) => None,
            },
            Self::Stake(receipt) => match receipt.outcome() {
                StakeOutcome::Applied(fee) => Some(fee),
                StakeOutcome::NoEffect(_) => None,
            },
        }
    }
}

#[derive(Debug, Error)]
pub enum CutStateError {
    #[error("state update starts from another UTXO root")]
    UtxoBaseRoot,
    #[error("state update starts from another key-registry root")]
    KeyRegistryBaseRoot,
    #[error("state update starts from another validator root")]
    ValidatorBaseRoot,
    #[error("state update starts from another stake root")]
    StakeBaseRoot,
    #[error("state update starts from another pending-exit root")]
    PendingExitBaseRoot,
    #[error("state update does not reproduce its committed roots")]
    UpdateRoot,
    #[error("state updates contain conflicting content-addressed nodes")]
    StateNodeConflict,
    #[error("state-batch context does not match the active consensus profile")]
    ProfileContext,
    #[error("transparent work cannot run after the cut's system transitions")]
    TransparentWorkSealed,
    #[error("the cut's system transitions have already run")]
    SystemTransitionsApplied,
    #[error("the cut did not run its mandatory system transitions")]
    SystemTransitionsMissing,
    #[error("a duplicate transaction has no canonical predecessor")]
    DuplicateWithoutFirst,
    #[error("slash accounting does not match its bounded state transition")]
    SlashDescriptor,
    #[error(transparent)]
    Payment(#[from] PaymentError),
    #[error(transparent)]
    Stake(#[from] StakeExecutionError),
}

/// The only transparent staging path for a cut; operations run in committed order.
pub struct CutStateBatch<'u, 'k, 's, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    context: StakeExecutionContext,
    utxos: UtxoStage<'u, U>,
    key_registry: KeyRegistryStage<'k, K>,
    stakes: PosStage<'s, V, P, Q>,
    state_nodes: BTreeMap<Hash384, Vec<u8>>,
    seen_transaction_ids: BTreeSet<Hash384>,
    receipts: Vec<CutStateReceipt>,
    totals: PaymentFee,
    evidence_operations: u8,
    slashed_principal: u128,
    burned_outputs: u128,
    applied_slashes: Vec<AppliedSlash>,
    system_transitions_applied: bool,
}

impl<'u, 'k, 's, U, K, V, P, Q> Clone for CutStateBatch<'u, 'k, 's, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    fn clone(&self) -> Self {
        Self {
            context: self.context,
            utxos: self.utxos.clone(),
            key_registry: self.key_registry.clone(),
            stakes: self.stakes.clone(),
            state_nodes: self.state_nodes.clone(),
            seen_transaction_ids: self.seen_transaction_ids.clone(),
            receipts: self.receipts.clone(),
            totals: self.totals,
            evidence_operations: self.evidence_operations,
            slashed_principal: self.slashed_principal,
            burned_outputs: self.burned_outputs,
            applied_slashes: self.applied_slashes.clone(),
            system_transitions_applied: self.system_transitions_applied,
        }
    }
}

impl<'u, 'k, 's, U, K, V, P, Q> CutStateBatch<'u, 'k, 's, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        context: StakeExecutionContext,
        utxos: UtxoMap,
        key_registry: KeyRegistry,
        stakes: PosState,
        utxo_reader: &'u U,
        key_registry_reader: &'k K,
        validator_reader: &'s V,
        position_reader: &'s P,
        pending_exit_reader: &'s Q,
    ) -> Self {
        Self {
            context,
            utxos: UtxoStage::new(utxos, utxo_reader),
            key_registry: KeyRegistryStage::new(key_registry, key_registry_reader),
            stakes: PosStage::new(
                stakes,
                validator_reader,
                position_reader,
                pending_exit_reader,
            ),
            state_nodes: BTreeMap::new(),
            seen_transaction_ids: BTreeSet::new(),
            receipts: Vec::new(),
            totals: PaymentFee::zero(),
            evidence_operations: 0,
            slashed_principal: 0,
            burned_outputs: 0,
            applied_slashes: Vec::new(),
            system_transitions_applied: false,
        }
    }

    /// Hashes the UTXO changes made so far.
    pub fn utxo_root(&self) -> Hash384 {
        self.utxos.current_root()
    }

    pub const fn base_utxo_root(&self) -> Hash384 {
        self.utxos.base_root()
    }

    pub const fn pending_exit_root(&self) -> Hash384 {
        self.stakes.pending_exit_root()
    }

    pub const fn base_pending_exit_root(&self) -> Hash384 {
        self.stakes.base_pending_exit_root()
    }

    pub const fn key_registry_root(&self) -> Hash384 {
        self.key_registry.current_root()
    }

    pub const fn base_key_registry_root(&self) -> Hash384 {
        self.key_registry.base_root()
    }

    pub const fn validator_registry_root(&self) -> Hash384 {
        self.stakes.validator_root()
    }

    pub const fn base_validator_registry_root(&self) -> Hash384 {
        self.stakes.base_validator_root()
    }

    pub const fn stake_state_root(&self) -> Hash384 {
        self.stakes.stake_root()
    }

    pub const fn base_stake_state_root(&self) -> Hash384 {
        self.stakes.base_stake_root()
    }

    pub const fn finalized_height(&self) -> u64 {
        self.context.finalized_height()
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        self.context.current_epoch()
    }

    pub fn execute(
        &mut self,
        operation: CutStateOperation<'_>,
    ) -> Result<CutStateReceipt, CutStateError> {
        if self.system_transitions_applied {
            return Err(CutStateError::TransparentWorkSealed);
        }
        match operation {
            CutStateOperation::Payment {
                registration,
                expected_anchor,
            } => self
                .execute_payment(registration, expected_anchor)
                .map(CutStateReceipt::Payment),
            CutStateOperation::Stake {
                registration,
                expected_anchor,
            } => self
                .execute_stake(registration, expected_anchor)
                .map(CutStateReceipt::Stake),
            CutStateOperation::DuplicatePayment { transaction_id } => self
                .execute_duplicate_payment(transaction_id)
                .map(CutStateReceipt::Payment),
            CutStateOperation::DuplicateStake { transaction_id } => self
                .execute_duplicate_stake(transaction_id)
                .map(CutStateReceipt::Stake),
        }
    }

    pub fn execute_ordered<'a>(
        &mut self,
        operations: impl IntoIterator<Item = CutStateOperation<'a>>,
    ) -> Result<Vec<CutStateReceipt>, CutStateError> {
        let mut staged = self.clone();
        let receipts = operations
            .into_iter()
            .map(|operation| staged.execute(operation))
            .collect::<Result<Vec<_>, _>>()?;
        *self = staged;
        Ok(receipts)
    }

    /// Hashes the UTXO changes and hands over what every stage wrote.
    pub fn finish(self) -> Result<CutStateBatchUpdate, CutStateError> {
        let (utxo_base_root, utxo_root, utxo_updates) =
            self.utxos.into_updates().map_err(map_payment_utxo_error)?;
        let (key_registry_base_root, key_registry_root, key_registry_updates) =
            self.key_registry.into_updates();
        let (
            validator_base_root,
            validator_registry_root,
            stake_base_root,
            stake_state_root,
            pending_exit_base_root,
            pending_exit_root,
            pos_updates,
        ) = self.stakes.into_updates();
        Ok(CutStateBatchUpdate {
            utxo_base_root,
            utxo_root,
            key_registry_base_root,
            key_registry_root,
            validator_base_root,
            validator_registry_root,
            stake_base_root,
            stake_state_root,
            pending_exit_base_root,
            pending_exit_root,
            utxo_updates,
            key_registry_updates,
            pos_updates,
            receipts: self.receipts,
            totals: self.totals,
            slashed_principal: self.slashed_principal,
            burned_outputs: self.burned_outputs,
            applied_slashes: self.applied_slashes,
            system_transitions_applied: self.system_transitions_applied,
        })
    }

    /// Stages the key records of an operation whose spend is applied already, and takes the
    /// spend back when they cannot be staged.
    fn prepare_keys(
        &mut self,
        records: &[KeyRegistryRecord],
        stakes: Option<&PreparedPosStageUpdate>,
        spent: BatchMark,
    ) -> Result<Option<PreparedKeyRegistryStageUpdate>, CutStateError> {
        let prepared = self
            .key_registry
            .prepare_records(records)
            .map_err(|error| CutStateError::from(map_key_registry_error(error)))
            .and_then(|keys| {
                ensure_prepared_nodes(&self.state_nodes, keys.as_ref(), stakes)?;
                Ok(keys)
            });
        if prepared.is_err() {
            self.utxos.undo(spent);
        }
        prepared
    }

    fn inputs_match(
        &self,
        inputs: &[crate::OutPoint],
        anchor_inputs: &[crate::AnchorInput],
    ) -> Result<bool, CutStateError> {
        let Some(current_inputs) = self
            .utxos
            .current_inputs(inputs)
            .map_err(map_payment_utxo_error)?
        else {
            return Ok(false);
        };
        Ok(current_inputs
            .iter()
            .zip(anchor_inputs)
            .all(|(current, anchor)| {
                current.amount() == anchor.amount && current.lock() == anchor.lock
            }))
    }
}

fn is_valid_at(height: u64, valid_from: u64, valid_until: u64) -> bool {
    height >= valid_from && height <= valid_until
}

/// UTXO nodes have no ID until the batch is finished; the bundle check compares them then.
fn ensure_prepared_nodes(
    existing: &BTreeMap<Hash384, Vec<u8>>,
    keys: Option<&PreparedKeyRegistryStageUpdate>,
    stakes: Option<&PreparedPosStageUpdate>,
) -> Result<(), CutStateError> {
    let mut pending = BTreeMap::new();
    if let Some(keys) = keys {
        check_nodes(existing, &mut pending, keys.nodes())?;
    }
    if let Some(stakes) = stakes {
        check_nodes(existing, &mut pending, stakes.nodes())?;
    }
    Ok(())
}

fn record_prepared_nodes(
    destination: &mut BTreeMap<Hash384, Vec<u8>>,
    keys: Option<&PreparedKeyRegistryStageUpdate>,
    stakes: Option<&PreparedPosStageUpdate>,
) {
    let mut insert = |id, bytes: &[u8]| {
        destination.entry(id).or_insert_with(|| bytes.to_vec());
    };
    if let Some(keys) = keys {
        for (id, bytes) in keys.nodes() {
            insert(id, bytes);
        }
    }
    if let Some(stakes) = stakes {
        for (id, bytes) in stakes.nodes() {
            insert(id, bytes);
        }
    }
}

pub(crate) fn check_nodes<'a>(
    existing: &BTreeMap<Hash384, Vec<u8>>,
    pending: &mut BTreeMap<Hash384, Vec<u8>>,
    nodes: impl Iterator<Item = (Hash384, &'a [u8])>,
) -> Result<(), CutStateError> {
    for (id, bytes) in nodes {
        if existing
            .get(&id)
            .is_some_and(|current| current.as_slice() != bytes)
            || pending
                .get(&id)
                .is_some_and(|current| current.as_slice() != bytes)
        {
            return Err(CutStateError::StateNodeConflict);
        }
        pending.entry(id).or_insert_with(|| bytes.to_vec());
    }
    Ok(())
}

fn map_payment_utxo_error(error: UtxoStageError) -> PaymentError {
    match error {
        UtxoStageError::NodeConflict => PaymentError::StagedNodeConflict,
        UtxoStageError::InputUnavailable => PaymentError::StagingInputUnavailable,
        UtxoStageError::OutputIndexOverflow => PaymentError::OutputIndexOverflow,
        UtxoStageError::Utxo(error) => match error {
            crate::UtxoMapError::DuplicateOutpoint => PaymentError::OutputCollision,
            other => PaymentError::Utxo(other),
        },
    }
}

fn map_key_registry_error(error: KeyRegistryStageError) -> PaymentError {
    match error {
        KeyRegistryStageError::NodeConflict => PaymentError::StagedKeyRegistryNodeConflict,
        KeyRegistryStageError::Registry(error) => PaymentError::KeyRegistry(error),
    }
}
