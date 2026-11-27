use super::batch::{StakeExecutionContext, StakeNoEffect, StakeOutcome, StakeReceipt};
use super::*;
use crate::ordered_index::{OrderedIndexError, OrderedIndexNodeReader};
use crate::{
    CutStateBatch, CutStateBatchUpdate, FeeRules, KeyRegistry, KeyRegistryMemoryNodeStore,
    NativeOperation, OPERATION_CONTEXT, OutPoint, POSSESSION_CONTEXT, PaymentAnchor, PaymentRules,
    SPEND_CONTEXT, TransactionBody, TransactionLimits, TransactionMassRules, TxOutput, UtxoMap,
    UtxoMemoryNodeStore, UtxoRecord, UtxoSource, VALIDATOR_HEARTBEAT_CONTEXT, WireTransaction,
    Witness,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};

#[path = "batch/capacity.rs"]
mod capacity;
#[path = "batch/exits.rs"]
mod exits;

pub(super) const CHAIN_ID: Hash384 = Hash384([7; 48]);
const VERSION: u16 = 1;

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}
pub(super) fn rules() -> PaymentRules {
    let ledger = crate::LedgerRules::new(
        limits(),
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 1,
            output_mass: 1,
            witness_mass: 1,
            operation_byte_mass: 1,
            payload_byte_mass: 1,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    PaymentRules::new(CHAIN_ID, VERSION, ledger).unwrap()
}

pub(super) fn record(marker: u8, key: &MlDsa65KeygenSeed) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        100_000,
        SpendLock::for_mldsa65(key.public_key().as_bytes()),
        0,
        UtxoSource::Genesis,
    )
    .unwrap()
}

pub(super) fn map_with(records: &[UtxoRecord]) -> (UtxoMap, UtxoMemoryNodeStore) {
    let mut map = UtxoMap::empty();
    let mut store = UtxoMemoryNodeStore::default();
    for record in records {
        let update = map.insert(&store, *record).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
    }
    (map, store)
}

fn resolved_anchor() -> crate::ResolvedWorkAnchor {
    crate::ResolvedWorkAnchor::test_anchor(CHAIN_ID, Hash384([9; 48]), 1)
}

fn stake_anchor(utxos: &UtxoMap, stakes: &PosState) -> StakeAnchor {
    StakeAnchor::new(
        PaymentAnchor::new(resolved_anchor(), utxos.root(), KeyRegistry::empty().root()).unwrap(),
        stakes.validator_registry_root(),
        stakes.stake_state_root(),
    )
    .unwrap()
}

pub(super) fn output(amount: u128, key: &MlDsa65KeygenSeed) -> TxOutput {
    TxOutput {
        amount,
        lock: SpendLock::for_mldsa65(key.public_key().as_bytes()),
    }
}

pub(super) fn signed_operation(
    rules: PaymentRules,
    input_key: &MlDsa65KeygenSeed,
    input: UtxoRecord,
    outputs: Vec<TxOutput>,
    operation: NativeOperation,
    owner: Option<&MlDsa65KeygenSeed>,
    consensus: Option<&MlDsa65KeygenSeed>,
) -> WireTransaction {
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        1,
        100,
        vec![input.outpoint()],
        outputs,
        Some(operation.clone()),
        limits(),
    )
    .unwrap();
    let input_message = body.spend_message(0, input.amount(), input.lock()).unwrap();
    let input_signature = input_key
        .sign(
            input_message.as_bytes(),
            SPEND_CONTEXT,
            [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let mut witnesses = vec![Witness::new(
        input_key.public_key().to_bytes(),
        input_signature.to_bytes(),
    )];

    let sign_operation = |seed: &MlDsa65KeygenSeed, role| {
        let signature = seed
            .sign(
                body.operation_authorization_message(role).as_bytes(),
                OPERATION_CONTEXT,
                [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        Witness::new(seed.public_key().to_bytes(), signature.to_bytes())
    };
    let sign_possession = |seed: &MlDsa65KeygenSeed| {
        let signature = seed
            .sign(
                body.proof_of_possession_message().as_bytes(),
                POSSESSION_CONTEXT,
                [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        Witness::new(seed.public_key().to_bytes(), signature.to_bytes())
    };
    match operation {
        NativeOperation::Register { .. } => {
            witnesses.push(sign_operation(owner.unwrap(), 0));
            witnesses.push(sign_possession(consensus.unwrap()));
        }
        NativeOperation::Bond { .. } => witnesses.push(sign_operation(owner.unwrap(), 1)),
        NativeOperation::Exit { .. }
        | NativeOperation::Rotate { .. }
        | NativeOperation::Commission { .. }
        | NativeOperation::Endpoint { .. } => {
            witnesses.push(sign_operation(owner.unwrap(), 0));
            if matches!(
                operation,
                NativeOperation::Rotate { .. } | NativeOperation::Endpoint { .. }
            ) {
                witnesses.push(sign_possession(consensus.unwrap()));
            }
        }
        NativeOperation::Unbond { .. }
        | NativeOperation::Withdraw { .. }
        | NativeOperation::RewardLock { .. } => witnesses.push(sign_operation(owner.unwrap(), 1)),
        NativeOperation::Heartbeat { .. } => {
            let seed = consensus.unwrap();
            let signature = seed
                .sign(
                    body.validator_heartbeat_message().as_bytes(),
                    VALIDATOR_HEARTBEAT_CONTEXT,
                    [4; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            witnesses.push(Witness::new(
                seed.public_key().to_bytes(),
                signature.to_bytes(),
            ));
        }
        NativeOperation::Evidence { .. }
        | NativeOperation::PrivateEnter { .. }
        | NativeOperation::PrivateRegister { .. } => {}
    }
    WireTransaction::new(body, witnesses, limits()).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn apply(
    rules: PaymentRules,
    height: u64,
    utxos: &UtxoMap,
    stakes: &PosState,
    utxo_store: &mut UtxoMemoryNodeStore,
    stake_store: &mut PosMemoryNodeStore,
    transaction: WireTransaction,
) -> (StakeReceipt, UtxoMap, PosState) {
    apply_with_snapshot_limits(
        rules,
        height,
        utxos,
        stakes,
        utxo_store,
        stake_store,
        transaction,
        EpochSnapshotLimits::tenrai(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_with_snapshot_limits(
    rules: PaymentRules,
    height: u64,
    utxos: &UtxoMap,
    stakes: &PosState,
    utxo_store: &mut UtxoMemoryNodeStore,
    stake_store: &mut PosMemoryNodeStore,
    transaction: WireTransaction,
    epoch_snapshot_limits: EpochSnapshotLimits,
) -> (StakeReceipt, UtxoMap, PosState) {
    let (receipt, update) = stage_update(
        rules,
        height,
        utxos,
        stakes,
        utxo_store,
        stake_store,
        transaction,
        epoch_snapshot_limits,
    );
    let key_registry = KeyRegistry::empty();
    let mut key_registry_store = KeyRegistryMemoryNodeStore::default();
    let (utxos, _, stakes) = update
        .apply_to_memory_stores(
            utxos,
            &key_registry,
            stakes,
            utxo_store,
            &mut key_registry_store,
            stake_store,
        )
        .unwrap();
    (receipt, utxos, stakes)
}

#[allow(clippy::too_many_arguments)]
fn stage_update(
    rules: PaymentRules,
    height: u64,
    utxos: &UtxoMap,
    stakes: &PosState,
    utxo_store: &UtxoMemoryNodeStore,
    stake_store: &PosMemoryNodeStore,
    transaction: WireTransaction,
    epoch_snapshot_limits: EpochSnapshotLimits,
) -> (StakeReceipt, CutStateBatchUpdate) {
    let key_registry = KeyRegistry::empty();
    let key_registry_store = KeyRegistryMemoryNodeStore::default();
    let epoch_rules = EpochRules::new(3, 2).unwrap();
    let registration = register_stake_operation_with_evidence_and_policy_at_execution_epoch(
        transaction,
        rules,
        StakeAdmissionPolicy::permissive_for_test(),
        stake_anchor(utxos, stakes),
        utxos,
        stakes,
        utxo_store,
        &key_registry,
        &key_registry_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        epoch_rules.epoch_at_finalized_height(height),
        None,
    )
    .unwrap();
    let context = StakeExecutionContext::for_test(
        rules,
        height,
        UnbondingPolicy::new(2, 1).unwrap(),
        epoch_rules,
        epoch_snapshot_limits,
    )
    .unwrap();
    let mut batch = CutStateBatch::new(
        context,
        utxos.clone(),
        key_registry.clone(),
        stakes.clone(),
        utxo_store,
        &key_registry_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    );
    let receipt = batch
        .execute_stake(&registration, resolved_anchor())
        .unwrap();
    (receipt, batch.finish().unwrap())
}

struct ExportedExitNodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl OrderedIndexNodeReader for ExportedExitNodes {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}
