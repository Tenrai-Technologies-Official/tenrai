use super::*;
use crate::pos::{
    PosMemoryNodeStore, StakePositionKind, StakePositionLifecycle, ValidatorLifecycle,
};
use crate::{
    PendingConsensusKey, StakePositionRecord, ValidatorOverlayHost, ValidatorOverlayRoute,
    ValidatorRecord,
};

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

#[test]
fn stake_floors_reject_undersized_native_operations() {
    let policy = StakeAdmissionPolicy::tenrai();
    let owner = SpendLock::key_mldsa65([1; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([2; 40]).unwrap();
    let register = NativeOperation::Register {
        consensus_public_key: [3; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: endpoint(3, 3),
        owner_lock: owner,
        reward_lock: reward,
        self_bond_amount: policy.minimum_self_bond_atoms() - 1,
        commission_bps: 100,
    };
    assert_eq!(
        validate_stake_admission(&register, policy),
        Err(StakeAdmissionError::SelfBondMinimum)
    );

    let bond = NativeOperation::Bond {
        validator_id: Hash384([4; 48]),
        owner_lock: owner,
        reward_lock: reward,
        amount: policy.minimum_delegation_atoms() - 1,
    };
    assert_eq!(
        validate_stake_admission(&bond, policy),
        Err(StakeAdmissionError::DelegationMinimum)
    );
}

#[test]
fn heartbeat_requires_a_later_execution_epoch() {
    let heartbeat = NativeOperation::Heartbeat {
        validator_id: Hash384([1; 48]),
        expected_consensus_key_version: 2,
        expected_heartbeat_epoch: 7,
    };
    assert_eq!(
        validate_heartbeat_execution_epoch(&heartbeat, None),
        Err(StakeAdmissionError::HeartbeatExecutionEpochRequired)
    );
    assert_eq!(
        validate_heartbeat_execution_epoch(&heartbeat, Some(7)),
        Err(StakeAdmissionError::HeartbeatNotAdvanceable)
    );
    assert!(validate_heartbeat_execution_epoch(&heartbeat, Some(8)).is_ok());
}

#[test]
fn detached_delegation_withdrawal_requires_the_delegator_lock() {
    let validator_id = Hash384([3; 48]);
    let position_id = Hash384([4; 48]);
    let owner = SpendLock::key_mldsa65([5; 40]).unwrap();
    let reward = SpendLock::key_mldsa65([6; 40]).unwrap();
    let position = StakePositionRecord::new(
        position_id,
        owner,
        reward,
        validator_id,
        0,
        100,
        7,
        StakePositionKind::Delegated,
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 1,
            detached_at_height: 3,
            withdrawable_after_finalized_cut: 3,
        },
    )
    .unwrap();
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();
    let operation = NativeOperation::Withdraw {
        position_id,
        expected_position_nonce: 7,
    };

    let (target, reserved, released) = operation_terms(
        &operation,
        Hash384([7; 48]),
        Hash384([8; 48]),
        &state,
        store.validator_reader(),
        store.position_reader(),
    )
    .unwrap();

    assert_eq!(target, Some(OperationAuthorityTarget::Position(owner)));
    assert_eq!(reserved, 0);
    assert_eq!(released, 100);
    assert_eq!(operation_authority_locks(&operation, target), vec![owner]);
}

#[test]
fn admission_rejects_endpoint_identities_from_active_and_pending_records() {
    let owner = SpendLock::key_mldsa65([1; 40]).unwrap();
    let active_endpoint = endpoint(2, 2);
    let pending_endpoint = endpoint(3, 3);
    let validator = ValidatorRecord::new(
        Hash384([4; 48]),
        owner,
        0,
        0,
        [5; MLDSA65_PUBLIC_KEY_BYTES],
        active_endpoint.clone(),
        Hash384([6; 48]),
        ValidatorLifecycle::Eligible,
        0,
        Some(PendingConsensusKey::new(
            [7; MLDSA65_PUBLIC_KEY_BYTES],
            pending_endpoint.clone(),
            1,
        )),
    )
    .unwrap();
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    for endpoint in [
        endpoint(2, 9),
        endpoint(9, 2),
        endpoint(3, 10),
        endpoint(10, 3),
    ] {
        let operation = NativeOperation::Register {
            consensus_public_key: [11; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint,
            owner_lock: owner,
            reward_lock: owner,
            self_bond_amount: 1,
            commission_bps: 100,
        };
        assert_eq!(
            operation_terms(
                &operation,
                Hash384([12; 48]),
                Hash384([13; 48]),
                &state,
                store.validator_reader(),
                store.position_reader(),
            ),
            Err(StakeAdmissionError::DuplicateValidatorEndpoint)
        );
    }

    let rotate = NativeOperation::Rotate {
        validator_id: Hash384([4; 48]),
        expected_owner_nonce: 0,
        new_consensus_public_key: [14; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: active_endpoint,
    };
    assert!(
        operation_terms(
            &rotate,
            Hash384([12; 48]),
            Hash384([15; 48]),
            &state,
            store.validator_reader(),
            store.position_reader(),
        )
        .is_ok()
    );
}

#[test]
fn endpoint_update_requires_the_anchored_key_and_version() {
    let validator_id = Hash384([21; 48]);
    let owner = SpendLock::key_mldsa65([22; 40]).unwrap();
    let consensus_public_key = [23; MLDSA65_PUBLIC_KEY_BYTES];
    let validator = ValidatorRecord::new(
        validator_id,
        owner,
        7,
        8,
        consensus_public_key,
        endpoint(24, 24),
        Hash384([25; 48]),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let state = PosState::empty();
    let mut store = PosMemoryNodeStore::default();
    let mut overlay = state.overlay(
        store.validator_reader(),
        store.position_reader(),
        store.pending_exit_reader(),
    );
    overlay.insert_validator(validator).unwrap();
    let update = overlay.finish().unwrap();
    let state = state.apply_to_memory_store(&mut store, &update).unwrap();

    let next_endpoint = endpoint(26, 26);
    let valid = NativeOperation::Endpoint {
        validator_id,
        expected_owner_nonce: 7,
        expected_consensus_key_version: 8,
        consensus_public_key,
        endpoint: next_endpoint.clone(),
    };
    let terms = operation_terms(
        &valid,
        Hash384([27; 48]),
        Hash384([28; 48]),
        &state,
        store.validator_reader(),
        store.position_reader(),
    )
    .unwrap();
    assert_eq!(
        terms,
        (Some(OperationAuthorityTarget::Registry(owner)), 0, 0)
    );
    assert_eq!(
        operation_authority_locks(&valid, terms.0),
        vec![owner, SpendLock::for_mldsa65(&consensus_public_key)]
    );

    let stale_version = NativeOperation::Endpoint {
        validator_id,
        expected_owner_nonce: 7,
        expected_consensus_key_version: 7,
        consensus_public_key,
        endpoint: next_endpoint.clone(),
    };
    assert_eq!(
        operation_terms(
            &stale_version,
            Hash384([27; 48]),
            Hash384([28; 48]),
            &state,
            store.validator_reader(),
            store.position_reader(),
        ),
        Err(StakeAdmissionError::ConsensusKeyVersionMismatch)
    );

    let stale_key = NativeOperation::Endpoint {
        validator_id,
        expected_owner_nonce: 7,
        expected_consensus_key_version: 8,
        consensus_public_key: [29; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: next_endpoint,
    };
    assert_eq!(
        operation_terms(
            &stale_key,
            Hash384([27; 48]),
            Hash384([28; 48]),
            &state,
            store.validator_reader(),
            store.position_reader(),
        ),
        Err(StakeAdmissionError::ConsensusPublicKeyMismatch)
    );
}
