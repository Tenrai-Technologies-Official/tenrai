use super::{
    prepare_bond, prepare_commission, prepare_endpoint_update, prepare_evidence, prepare_exit,
    prepare_registration, prepare_rotation, prepare_unbond, prepare_withdraw,
};
use crate::pos::{
    PendingExit, PosMemoryNodeStore, PosStage, PosStageError, StakePositionKind,
    StakePositionLifecycle, ValidatorLifecycle, ValidatorPositionIndex,
    ValidatorPositionIndexUpdate, ValidatorRecord, VerifiedEquivocation, verified_for_test,
};
use crate::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, EpochRules, EpochSnapshotLimits, FeeRules,
    LedgerRules, PaymentRules, PosState, StakeAdmissionPolicy, StakeExecutionContext,
    StakeExecutionError, StakePositionRecord, TransactionLimits, TransactionMassRules,
    UnbondingPolicy, ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute, Vote,
    VoteBody, VotePhase, stake_position_id, validator_id,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{
    Hash384, SpendLock,
    params::staking::{MIN_DELEGATION_ATOMS, MIN_VALIDATOR_SELF_BOND_ATOMS},
};

mod limits;
mod stake_floors;

const CHAIN: Hash384 = Hash384([3; 48]);

fn endpoint(node_marker: u8, peer_marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([peer_marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![node_marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, peer_marker]),
                4_000 + u16::from(peer_marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn rules() -> PaymentRules {
    let ledger = LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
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
    PaymentRules::new(CHAIN, 1, ledger).unwrap()
}

fn context() -> StakeExecutionContext {
    context_at(10)
}

fn context_at(finalized_height: u64) -> StakeExecutionContext {
    StakeExecutionContext::for_test(
        rules(),
        finalized_height,
        UnbondingPolicy::new(2, 1).unwrap(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(1, 4, 4, 4).unwrap(),
    )
    .unwrap()
}

fn production_stake_context() -> StakeExecutionContext {
    StakeExecutionContext::for_test_with_stake_admission(
        rules(),
        10,
        UnbondingPolicy::new(2, 1).unwrap(),
        StakeAdmissionPolicy::tenrai(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(1, 4, 4, 4).unwrap(),
    )
    .unwrap()
}

fn multi_validator_context() -> StakeExecutionContext {
    StakeExecutionContext::for_test(
        rules(),
        10,
        UnbondingPolicy::new(2, 1).unwrap(),
        EpochRules::new(3, 2).unwrap(),
        EpochSnapshotLimits::new(4, 8, 8, 4).unwrap(),
    )
    .unwrap()
}

fn indexed_state() -> (PosState, PosMemoryNodeStore, Hash384, Hash384) {
    let validator_id = Hash384([21; 48]);
    let position_id = Hash384([22; 48]);
    let owner = SpendLock::key_mldsa65([23; 40]).unwrap();
    let mut store = PosMemoryNodeStore::default();
    let index_update = ValidatorPositionIndex::empty(validator_id)
        .insert(store.position_reader(), position_id, 4)
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator_id,
        owner,
        0,
        0,
        [24; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES],
        endpoint(24, 24),
        position_id,
        index_update.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        owner,
        owner,
        validator_id,
        0,
        10_000,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let state = PosState::empty();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![ValidatorPositionIndexUpdate::new(
            validator_id,
            index_update,
        )]);
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    (state, store, validator_id, position_id)
}
