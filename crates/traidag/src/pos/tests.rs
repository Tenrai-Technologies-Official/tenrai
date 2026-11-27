use super::*;
use crate::{
    MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES, ValidatorOverlayEndpoint, ValidatorOverlayHost,
    ValidatorOverlayRoute,
};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, params::staking::UNBONDING_DAYS,
};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn peer_id(marker: u8) -> Vec<u8> {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    peer_id
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id(marker.wrapping_add(1)),
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn position(lifecycle: StakePositionLifecycle) -> StakePositionRecord {
    StakePositionRecord::new(
        Hash384([1; 48]),
        lock(2),
        lock(3),
        Hash384([4; 48]),
        0,
        10,
        7,
        StakePositionKind::Delegated,
        lifecycle,
    )
    .unwrap()
}

fn validator(pending: Option<PendingConsensusKey>) -> ValidatorRecord {
    ValidatorRecord::new(
        Hash384([1; 48]),
        lock(2),
        3,
        4,
        [5; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint(5),
        Hash384([6; 48]),
        ValidatorLifecycle::Eligible,
        0,
        pending,
    )
    .unwrap()
}

#[test]
fn object_identifiers_bind_chain_transaction_and_position_index() {
    let chain = Hash384([1; 48]);
    let transaction = Hash384([2; 48]);

    assert_ne!(
        validator_id(chain, transaction),
        validator_id(Hash384([3; 48]), transaction)
    );
    assert_ne!(
        stake_position_id(chain, transaction, 0),
        stake_position_id(chain, transaction, 1)
    );
    assert_ne!(
        stake_position_id(chain, transaction, 0),
        stake_position_id(chain, Hash384([4; 48]), 0)
    );
}

#[test]
fn unbonding_uses_finalized_cuts_without_a_wall_clock() {
    let policy = UnbondingPolicy::tenrai_days(17).unwrap();
    let schedule = policy.schedule(41, 41).unwrap();

    assert_eq!(policy.delay_finalized_cuts(), UNBONDING_DAYS * 17);
    assert_eq!(policy.evidence_window_finalized_cuts(), 17);
    assert_eq!(schedule.exit_request_height(), 41);
    assert_eq!(schedule.effective_exit_height(), 41);
    assert_eq!(schedule.withdrawable_after_finalized_cut(), 211);
    assert!(!schedule.is_withdrawable_at(210));
    assert!(schedule.is_withdrawable_at(211));
    assert_eq!(
        UnbondingSchedule::from_bytes(&schedule.to_bytes()),
        Ok(schedule)
    );
}

#[test]
fn delayed_effective_exit_extends_the_withdrawal_lock() {
    let policy = UnbondingPolicy::new(10, 3).unwrap();
    let schedule = policy.schedule(5, 40).unwrap();

    assert_eq!(schedule.withdrawable_after_finalized_cut(), 43);
    assert!(!schedule.is_withdrawable_at(42));
    assert!(schedule.is_withdrawable_at(43));
}

#[test]
fn unbonding_rejects_zero_duration_overflow_and_noncanonical_schedule() {
    assert_eq!(
        UnbondingPolicy::new(0, 1),
        Err(UnbondingError::ZeroDuration)
    );
    assert_eq!(
        UnbondingPolicy::new(1, 0),
        Err(UnbondingError::ZeroEvidenceWindow)
    );
    assert_eq!(
        UnbondingSchedule::new(u64::MAX, u64::MAX, 1, 1),
        Err(UnbondingError::FinalizedCutOverflow)
    );
    assert_eq!(
        UnbondingPolicy::tenrai_days(u64::MAX),
        Err(UnbondingError::FinalizedCutOverflow)
    );
    assert_eq!(
        UnbondingSchedule::from_heights(9, 8, 10),
        Err(UnbondingError::InvalidSchedule)
    );
}

#[test]
fn stake_position_round_trips_with_a_canonical_unbonding_schedule() {
    let schedule = UnbondingPolicy::new(10, 1)
        .unwrap()
        .schedule(50, 50)
        .unwrap();
    let record = position(StakePositionLifecycle::Unbonding(schedule));
    let bytes = record.to_bytes();

    assert_eq!(bytes.len(), STAKE_POSITION_RECORD_BYTES);
    assert_eq!(StakePositionRecord::from_bytes(&bytes), Ok(record));
    assert!(!record.is_bonded_for_new_snapshot());
    assert_eq!(record.reward_exit_height(), Some(50));
    assert!(!record.is_withdrawable_at(59));
    assert!(record.is_withdrawable_at(60));
}

#[test]
fn mature_delegation_detaches_without_changing_its_withdrawal_terms() {
    let schedule = UnbondingPolicy::new(10, 1)
        .unwrap()
        .schedule(50, 50)
        .unwrap();
    let record = position(StakePositionLifecycle::Unbonding(schedule));

    assert_eq!(
        record.detach_from_validator(59),
        Err(StakePositionError::NotWithdrawable)
    );
    let detached = record.detach_from_validator(60).unwrap();
    assert_eq!(detached.position_nonce(), record.position_nonce());
    assert_eq!(
        detached.lifecycle(),
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 50,
            detached_at_height: 60,
            withdrawable_after_finalized_cut: 60,
        }
    );
    assert!(
        StakePositionRecord::new(
            record.position_id(),
            record.owner_lock(),
            record.reward_lock(),
            record.validator_id(),
            record.validator_generation(),
            record.principal_atoms(),
            record.position_nonce(),
            record.kind(),
            StakePositionLifecycle::DetachedUnbonding {
                exit_request_height: 50,
                detached_at_height: 59,
                withdrawable_after_finalized_cut: 60,
            },
        )
        .is_ok()
    );
    assert_eq!(
        StakePositionRecord::from_bytes(&detached.to_bytes()),
        Ok(detached)
    );
    assert!(detached.can_outlive_validator());
    assert!(detached.is_withdrawable_at(60));
}

#[test]
fn slash_detaches_a_delegation_and_preserves_its_owner_withdrawal_right() {
    let policy = UnbondingPolicy::new(10, 1).unwrap();
    let record = position(StakePositionLifecycle::Bonded);

    let detached = record.slash_and_detach(1, 50, policy).unwrap();
    assert_eq!(detached.principal_atoms(), 9);
    assert_eq!(detached.position_nonce(), record.position_nonce());
    assert_eq!(
        detached.lifecycle(),
        StakePositionLifecycle::DetachedUnbonding {
            exit_request_height: 50,
            detached_at_height: 50,
            withdrawable_after_finalized_cut: 60,
        }
    );
    assert!(!detached.is_withdrawable_at(59));
    assert!(detached.is_withdrawable_at(60));
    assert!(detached.can_outlive_validator());
}

#[test]
fn stake_position_exit_is_snapshot_gated_and_nonce_bound() {
    let record = position(StakePositionLifecycle::Bonded);
    let policy = UnbondingPolicy::new(10, 1).unwrap();
    let next = record.request_exit(7, 50).unwrap();

    assert_eq!(next.position_id(), record.position_id());
    assert_eq!(next.owner_lock(), record.owner_lock());
    assert_eq!(next.reward_lock(), record.reward_lock());
    assert_eq!(next.position_nonce(), 8);
    assert_eq!(
        next.lifecycle(),
        StakePositionLifecycle::ExitRequested {
            exit_request_height: 50
        }
    );
    assert_eq!(next.reward_exit_height(), Some(50));
    assert_eq!(
        next.request_exit(7, 50),
        Err(StakePositionError::PositionNonceMismatch)
    );
    assert_eq!(next.request_exit(8, 50), Err(StakePositionError::NotBonded));
    assert_eq!(next.release(49, 49, policy), Ok(None));
    let released = next.release(50, 50, policy).unwrap().unwrap();
    assert_eq!(
        released.lifecycle(),
        StakePositionLifecycle::Unbonding(policy.schedule(50, 50).unwrap())
    );
    assert_eq!(released.reward_exit_height(), Some(50));
}

#[test]
fn stake_position_decoder_rejects_noncanonical_or_removed_lifecycle_bytes() {
    let record = position(StakePositionLifecycle::Bonded);
    assert!(record.is_bonded_for_new_snapshot());
    let mut bytes = record.to_bytes();
    let lifecycle_offset = STAKE_POSITION_RECORD_BYTES - 25;
    bytes[lifecycle_offset + 1] = 1;

    assert_eq!(
        StakePositionRecord::from_bytes(&bytes),
        Err(StakePositionError::Lifecycle)
    );

    let mut bytes = record.to_bytes();
    bytes[lifecycle_offset] = 4;
    assert_eq!(
        StakePositionRecord::from_bytes(&bytes),
        Err(StakePositionError::Lifecycle)
    );

    let mut bytes = record.to_bytes();
    bytes[lifecycle_offset] = 2;
    bytes[lifecycle_offset + 9] = 1;
    assert_eq!(
        StakePositionRecord::from_bytes(&bytes),
        Err(StakePositionError::Lifecycle),
        "an exit request must not carry a withdrawable height"
    );

    let mut bytes = record.to_bytes();
    bytes[lifecycle_offset] = 2;
    bytes[lifecycle_offset + 17] = 1;
    assert_eq!(
        StakePositionRecord::from_bytes(&bytes),
        Err(StakePositionError::Lifecycle),
        "an exit request must not carry an effective exit height"
    );

    let mut bytes = record.to_bytes();
    bytes[lifecycle_offset] = 2;
    let decoded = StakePositionRecord::from_bytes(&bytes).unwrap();
    assert!(!decoded.is_bonded_for_new_snapshot());
    assert!(decoded.principal_is_bonded());
    assert!(!decoded.is_withdrawable_at(u64::MAX));
}

#[test]
fn validator_record_round_trips_and_binds_pending_key_state() {
    let pending = PendingConsensusKey::new([7; MLDSA65_PUBLIC_KEY_BYTES], endpoint(7), 12);
    let record = validator(Some(pending)).with_eligible_after_epoch(9);
    let bytes = record.to_bytes();

    assert_eq!(bytes.len(), VALIDATOR_RECORD_BYTES);
    assert_eq!(ValidatorRecord::from_bytes(&bytes), Ok(record.clone()));
    assert_eq!(
        record
            .pending_consensus_key()
            .unwrap()
            .activate_after_epoch(),
        12
    );
    assert_eq!(record.eligible_after_epoch(), 9);
    assert_eq!(
        record.consensus_public_key_for_epoch(11),
        Ok(&[5; MLDSA65_PUBLIC_KEY_BYTES])
    );
    assert_eq!(
        record.consensus_public_key_for_epoch(12),
        Ok(&[7; MLDSA65_PUBLIC_KEY_BYTES])
    );
    assert_eq!(record.endpoint_for_epoch(11), Ok(record.endpoint()));
    assert_eq!(
        record.endpoint_for_epoch(12),
        Ok(record.pending_consensus_key().unwrap().endpoint())
    );
}

#[test]
fn validator_rotation_cannot_replace_an_existing_pending_key() {
    let scheduled = validator(None)
        .schedule_key_rotation(3, [7; MLDSA65_PUBLIC_KEY_BYTES], endpoint(7), 12)
        .unwrap();

    assert_eq!(scheduled.owner_nonce(), 4);
    assert_eq!(
        scheduled.schedule_key_rotation(4, [8; MLDSA65_PUBLIC_KEY_BYTES], endpoint(8), 13),
        Err(ValidatorRecordError::PendingKeyAlreadyScheduled)
    );
    assert_eq!(
        scheduled.schedule_endpoint_update(4, endpoint(8), 13),
        Err(ValidatorRecordError::PendingKeyAlreadyScheduled)
    );
}

#[test]
fn validator_endpoint_update_activates_without_rotating_the_consensus_key() {
    let active = validator(None);
    let active_key = *active.consensus_public_key();
    let active_version = active.consensus_key_version();
    let scheduled = active.schedule_endpoint_update(3, endpoint(7), 12).unwrap();

    assert_eq!(scheduled.owner_nonce(), 4);
    assert_eq!(scheduled.endpoint(), active.endpoint());
    assert_eq!(
        scheduled.pending_endpoint().unwrap().activate_after_epoch(),
        12
    );
    assert_eq!(scheduled.endpoint_for_epoch(11), Ok(active.endpoint()));
    assert_eq!(
        scheduled.endpoint_for_epoch(12),
        Ok(scheduled.pending_endpoint().unwrap().endpoint())
    );
    assert_eq!(scheduled.activate_pending_endpoint(11), Ok(None));

    let activated = scheduled.activate_pending_endpoint(12).unwrap().unwrap();
    assert_eq!(activated.endpoint(), &endpoint(7));
    assert_eq!(activated.consensus_public_key(), &active_key);
    assert_eq!(activated.consensus_key_version(), active_version);
    assert_eq!(activated.pending_endpoint(), None);
    assert_eq!(
        ValidatorRecord::from_bytes(&scheduled.to_bytes()),
        Ok(scheduled.clone())
    );
    assert_eq!(
        scheduled.schedule_key_rotation(4, [8; MLDSA65_PUBLIC_KEY_BYTES], endpoint(8), 13),
        Err(ValidatorRecordError::PendingEndpointAlreadyScheduled)
    );
    assert_eq!(
        scheduled.schedule_endpoint_update(4, endpoint(8), 13),
        Err(ValidatorRecordError::PendingEndpointAlreadyScheduled)
    );
    assert_eq!(
        scheduled.activate_pending_endpoint(13),
        Err(ValidatorRecordError::StalePendingEndpoint)
    );
    assert_eq!(scheduled.request_exit(4).unwrap().pending_endpoint(), None);
}

#[test]
fn validator_commission_activates_once_and_exit_cancels_it() {
    let scheduled = validator(None)
        .schedule_commission(3, 250, 14, StakeAdmissionPolicy::tenrai())
        .unwrap();

    assert_eq!(scheduled.owner_nonce(), 4);
    assert_eq!(scheduled.commission_bps(), MIN_VALIDATOR_COMMISSION_BPS);
    assert_eq!(
        scheduled
            .pending_commission()
            .unwrap()
            .activate_after_epoch(),
        14
    );
    assert_eq!(scheduled.activate_pending_commission(13), Ok(None));
    let activated = scheduled.activate_pending_commission(14).unwrap().unwrap();
    assert_eq!(activated.commission_bps(), 250);
    assert_eq!(activated.pending_commission(), None);
    assert_eq!(
        ValidatorRecord::from_bytes(&scheduled.to_bytes()),
        Ok(scheduled.clone())
    );

    let exit = scheduled.request_exit(4).unwrap();
    assert_eq!(exit.pending_commission(), None);
    assert_eq!(
        validator(None).schedule_commission(3, 99, 14, StakeAdmissionPolicy::tenrai()),
        Err(ValidatorRecordError::CommissionBps)
    );
}

#[test]
fn validator_jail_does_not_cancel_a_scheduled_commission() {
    let scheduled = validator(None)
        .schedule_commission(3, 250, 14, StakeAdmissionPolicy::tenrai())
        .unwrap();
    let jailed = scheduled
        .record_attendance(5, false, VALIDATOR_JAIL_EPOCHS)
        .unwrap()
        .unwrap();

    assert_eq!(
        jailed.pending_commission().unwrap().activate_after_epoch(),
        14
    );
    let activated = jailed.activate_pending_commission(14).unwrap().unwrap();
    assert_eq!(activated.commission_bps(), 250);
    assert_eq!(activated.pending_commission(), None);
}

#[test]
fn validator_rejects_a_pending_key_without_an_activation_epoch() {
    assert_eq!(
        ValidatorRecord::new(
            Hash384([1; 48]),
            lock(2),
            3,
            4,
            [5; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(5),
            Hash384([6; 48]),
            ValidatorLifecycle::Eligible,
            0,
            Some(PendingConsensusKey::new(
                [7; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint(7),
                0,
            )),
        ),
        Err(ValidatorRecordError::ZeroActivationEpoch)
    );
}

#[test]
fn validator_position_count_is_canonical_and_bounded() {
    let record = validator(None);
    assert_eq!(record.live_position_count(), 1);

    let with_delegation = record
        .add_live_position(record.live_position_index_root(), 2)
        .unwrap();
    assert_eq!(with_delegation.live_position_count(), 2);
    assert_eq!(
        with_delegation.add_live_position(with_delegation.live_position_index_root(), 2),
        Err(ValidatorRecordError::PositionCountLimit)
    );
    assert_eq!(
        record.remove_delegated_position(record.live_position_index_root()),
        Err(ValidatorRecordError::FinalPositionRemoval)
    );
    assert_eq!(
        with_delegation
            .remove_delegated_position(with_delegation.live_position_index_root())
            .unwrap(),
        record
    );
}

#[test]
fn validator_liveness_is_epoch_bound_and_key_versioned() {
    let record = validator(None).with_last_heartbeat_epoch(4);
    assert!(record.is_live_for_epoch(6, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    assert!(!record.is_live_for_epoch(7, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    let delayed = record
        .clone()
        .with_last_heartbeat_epoch(5)
        .with_eligible_after_epoch(7);
    assert!(!delayed.is_active_for_epoch(6, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    assert!(delayed.is_active_for_epoch(7, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    assert_eq!(
        record.record_heartbeat(4, 4, 4),
        None,
        "a heartbeat cannot claim the same epoch twice"
    );
    assert_eq!(record.record_heartbeat(5, 4, 5), None);

    let refreshed = record.record_heartbeat(4, 4, 7).unwrap();
    assert_eq!(refreshed.last_heartbeat_epoch(), 7);
    assert!(refreshed.is_live_for_epoch(9, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    assert!(!refreshed.is_live_for_epoch(10, VALIDATOR_HEARTBEAT_GRACE_EPOCHS));
    assert!(
        !refreshed
            .request_exit(3)
            .unwrap()
            .is_live_for_epoch(7, VALIDATOR_HEARTBEAT_GRACE_EPOCHS)
    );
    assert_eq!(
        ValidatorRecord::from_bytes(&refreshed.to_bytes()),
        Ok(refreshed)
    );
}

#[test]
fn validator_decoder_rejects_noncanonical_empty_pending_key() {
    let record = validator(None);
    let mut bytes = record.to_bytes();
    let pending_endpoint_bytes = 1 + 8 + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
    let pending_offset = VALIDATOR_RECORD_BYTES
        - pending_endpoint_bytes
        - (1 + 2 + 8)
        - (1 + 8 + MLDSA65_PUBLIC_KEY_BYTES + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES);
    bytes[pending_offset + 1] = 1;

    assert_eq!(
        ValidatorRecord::from_bytes(&bytes),
        Err(ValidatorRecordError::NonCanonicalEmptyPendingKey)
    );
}

#[test]
fn validator_decoder_rejects_noncanonical_empty_pending_commission() {
    let mut bytes = validator(None).to_bytes();
    let pending_endpoint_bytes = 1 + 8 + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
    let pending_offset = VALIDATOR_RECORD_BYTES - pending_endpoint_bytes - (1 + 2 + 8);
    bytes[pending_offset + 1] = 1;

    assert_eq!(
        ValidatorRecord::from_bytes(&bytes),
        Err(ValidatorRecordError::NonCanonicalEmptyPendingCommission)
    );
}

#[test]
fn validator_decoder_rejects_noncanonical_empty_pending_endpoint() {
    let mut bytes = validator(None).to_bytes();
    let pending_offset =
        VALIDATOR_RECORD_BYTES - (1 + 8 + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES);
    bytes[pending_offset + 1] = 1;

    assert_eq!(
        ValidatorRecord::from_bytes(&bytes),
        Err(ValidatorRecordError::NonCanonicalEmptyPendingEndpoint)
    );
}

#[test]
fn validator_decoder_rejects_retired_lifecycle_encoding() {
    let mut bytes = validator(None).to_bytes();
    let pending_key_bytes =
        1 + 8 + MLDSA65_PUBLIC_KEY_BYTES + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
    let pending_endpoint_bytes = 1 + 8 + 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
    let lifecycle_offset =
        VALIDATOR_RECORD_BYTES - pending_endpoint_bytes - (1 + 2 + 8) - pending_key_bytes - 8 - 1;
    bytes[lifecycle_offset] = 2;

    assert_eq!(
        ValidatorRecord::from_bytes(&bytes),
        Err(ValidatorRecordError::Lifecycle)
    );
}

#[test]
fn validator_rejects_a_repeated_pending_key() {
    assert_eq!(
        ValidatorRecord::new(
            Hash384([1; 48]),
            lock(2),
            3,
            4,
            [5; MLDSA65_PUBLIC_KEY_BYTES],
            endpoint(5),
            Hash384([6; 48]),
            ValidatorLifecycle::Eligible,
            0,
            Some(PendingConsensusKey::new(
                [5; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint(5),
                12,
            )),
        ),
        Err(ValidatorRecordError::RepeatedPendingKey)
    );
}
