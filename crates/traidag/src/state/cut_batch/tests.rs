use super::*;
use crate::pos::{
    PosMemoryNodeStore, ValidatorPositionIndex, ValidatorPositionIndexUpdate, verified_for_test,
};
use crate::state::payment_test_support::*;
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, EpochRules, EpochSnapshotLimits,
    EvidenceAdmission, KeyRegistry, KeyRegistryMemoryNodeStore, NativeOperation, OPERATION_CONTEXT,
    POSSESSION_CONTEXT, PaymentOutcome, PendingConsensusKey, PosState, SPEND_CONTEXT, StakeAnchor,
    StakeExecutionContext, StakeNoEffect, StakeOutcome, StakePositionKind, StakePositionLifecycle,
    StakePositionRecord, TransactionBody, UnbondingPolicy, UtxoMap, UtxoMemoryNodeStore,
    ValidatorLifecycle, ValidatorRecord, VerifiedEquivocation, Vote, VoteBody, VotePhase,
    WireTransaction, Witness,
};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

#[path = "evidence_lifecycle_tests.rs"]
mod evidence_lifecycle;

mod evidence;
use evidence::*;
mod operations;

pub(super) fn context(
    rules: crate::PaymentRules,
    height: u64,
    max_validators: u32,
) -> StakeExecutionContext {
    StakeExecutionContext::for_test(
        rules,
        height,
        UnbondingPolicy::new(2, 1).unwrap(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(max_validators, max_validators, max_validators, 4).unwrap(),
    )
    .unwrap()
}

pub(super) fn stake_anchor(
    utxos: &crate::UtxoMap,
    keys: &KeyRegistry,
    stakes: &PosState,
    marker: u8,
) -> StakeAnchor {
    StakeAnchor::new(
        anchor_for(utxos, keys, marker),
        stakes.validator_registry_root(),
        stakes.stake_state_root(),
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn signed_register(
    rules: crate::PaymentRules,
    input_key: &MlDsa65KeygenSeed,
    input: crate::UtxoRecord,
    owner: &MlDsa65KeygenSeed,
    reward: &MlDsa65KeygenSeed,
    consensus: &MlDsa65KeygenSeed,
    referenced_owner: bool,
    marker: u8,
) -> WireTransaction {
    let operation = NativeOperation::Register {
        consensus_public_key: consensus.public_key().to_bytes(),
        endpoint: crate::test_support::validator_endpoint(marker),
        owner_lock: SpendLock::for_mldsa65(owner.public_key().as_bytes()),
        reward_lock: SpendLock::for_mldsa65(reward.public_key().as_bytes()),
        self_bond_amount: 50_000,
        commission_bps: 100,
    };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        operation.transaction_type(),
        1,
        20,
        vec![input.outpoint()],
        vec![output(10_000, input_key)],
        Some(operation),
        limits(),
    )
    .unwrap();
    let input_signature = input_key
        .sign(
            body.spend_message(0, input.amount(), input.lock())
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let owner_signature = owner
        .sign(
            body.operation_authorization_message(0).as_bytes(),
            OPERATION_CONTEXT,
            [marker.wrapping_add(1); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let possession_signature = consensus
        .sign(
            body.proof_of_possession_message().as_bytes(),
            POSSESSION_CONTEXT,
            [marker.wrapping_add(2); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let owner_witness = if referenced_owner {
        Witness::referenced(owner_signature.to_bytes())
    } else {
        Witness::inline(owner.public_key().to_bytes(), owner_signature.to_bytes())
    };
    WireTransaction::new(
        body,
        vec![
            Witness::inline(
                input_key.public_key().to_bytes(),
                input_signature.to_bytes(),
            ),
            owner_witness,
            Witness::inline(
                consensus.public_key().to_bytes(),
                possession_signature.to_bytes(),
            ),
        ],
        limits(),
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_stake(
    transaction: WireTransaction,
    rules: crate::PaymentRules,
    anchor: StakeAnchor,
    utxos: &crate::UtxoMap,
    keys: &KeyRegistry,
    stakes: &PosState,
    utxo_store: &UtxoMemoryNodeStore,
    key_store: &KeyRegistryMemoryNodeStore,
    stake_store: &PosMemoryNodeStore,
) -> crate::StakeRegistration {
    crate::register_stake_operation_with_evidence_and_policy(
        transaction,
        rules,
        crate::StakeAdmissionPolicy::permissive_for_test(),
        anchor,
        utxos,
        stakes,
        utxo_store,
        keys,
        key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        None,
    )
    .unwrap()
}
