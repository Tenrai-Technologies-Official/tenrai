use super::admission_policy::StakeAdmissionPolicy;
use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SpendLock,
    params::rule_set::RuleSetParameters,
};
use tenrai_wire::{
    MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES, ValidatorOverlayEndpoint, ValidatorOverlayEndpointError,
};
use thiserror::Error;

mod codec;
use codec::*;

pub const VALIDATOR_RECORD_VERSION: u16 = 2;
pub const VALIDATOR_RECORD_BYTES: usize = 7_678;

const VALIDATOR_ENDPOINT_SLOT_BYTES: usize = 2 + MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
const EMPTY_ENDPOINT_SLOT: [u8; VALIDATOR_ENDPOINT_SLOT_BYTES] = [0; VALIDATOR_ENDPOINT_SLOT_BYTES];
const VALIDATOR_FIXED_BYTES: usize =
    2 + 48 + SPEND_LOCK_BYTES + 8 + 8 + 8 + 8 + 8 + 8 + 2 + VALIDATOR_ENDPOINT_SLOT_BYTES;
const VALIDATOR_KEY_BYTES: usize = MLDSA65_PUBLIC_KEY_BYTES;
const VALIDATOR_TAIL_BYTES: usize = 48
    + 48
    + 4
    + 1
    + 8
    + 1
    + 8
    + MLDSA65_PUBLIC_KEY_BYTES
    + VALIDATOR_ENDPOINT_SLOT_BYTES
    + 1
    + 2
    + 8
    + 1
    + 8
    + VALIDATOR_ENDPOINT_SLOT_BYTES;

const _: () = assert!(
    VALIDATOR_FIXED_BYTES + VALIDATOR_KEY_BYTES + VALIDATOR_TAIL_BYTES == VALIDATOR_RECORD_BYTES
);

const NO_ATTENDANCE_EPOCH: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ValidatorLifecycle {
    Eligible = 0,
    ExitRequested = 1,
}

impl ValidatorLifecycle {
    fn from_byte(value: u8) -> Result<Self, ValidatorRecordError> {
        match value {
            0 => Ok(Self::Eligible),
            1 => Ok(Self::ExitRequested),
            _ => Err(ValidatorRecordError::Lifecycle),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingConsensusKey {
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    endpoint: ValidatorOverlayEndpoint,
    activate_after_epoch: u64,
}

impl PendingConsensusKey {
    pub fn new(
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        activate_after_epoch: u64,
    ) -> Self {
        Self {
            public_key,
            endpoint,
            activate_after_epoch,
        }
    }

    pub const fn public_key(&self) -> &[u8; MLDSA65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub const fn endpoint(&self) -> &ValidatorOverlayEndpoint {
        &self.endpoint
    }

    pub const fn activate_after_epoch(&self) -> u64 {
        self.activate_after_epoch
    }
}

/// A commission change waiting for its fixed epoch boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingCommission {
    commission_bps: u16,
    activate_after_epoch: u64,
}

impl PendingCommission {
    pub fn new(
        commission_bps: u16,
        activate_after_epoch: u64,
    ) -> Result<Self, ValidatorRecordError> {
        let pending = Self {
            commission_bps,
            activate_after_epoch,
        };
        pending.validate()?;
        Ok(pending)
    }

    pub const fn commission_bps(self) -> u16 {
        self.commission_bps
    }

    pub const fn activate_after_epoch(self) -> u64 {
        self.activate_after_epoch
    }

    fn validate(self) -> Result<(), ValidatorRecordError> {
        if !valid_record_commission_bps(self.commission_bps) {
            return Err(ValidatorRecordError::CommissionBps);
        }
        if self.activate_after_epoch == 0 {
            return Err(ValidatorRecordError::ZeroActivationEpoch);
        }
        Ok(())
    }
}

/// An endpoint change waiting for its scheduled validator-update boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingEndpoint {
    endpoint: ValidatorOverlayEndpoint,
    activate_after_epoch: u64,
}

impl PendingEndpoint {
    pub fn new(
        endpoint: ValidatorOverlayEndpoint,
        activate_after_epoch: u64,
    ) -> Result<Self, ValidatorRecordError> {
        if activate_after_epoch == 0 {
            return Err(ValidatorRecordError::ZeroActivationEpoch);
        }
        endpoint.validate()?;
        Ok(Self {
            endpoint,
            activate_after_epoch,
        })
    }

    pub const fn endpoint(&self) -> &ValidatorOverlayEndpoint {
        &self.endpoint
    }

    pub const fn activate_after_epoch(&self) -> u64 {
        self.activate_after_epoch
    }
}

/// Registry state that is independent from the epoch snapshot currently allowed to vote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorRecord {
    validator_id: Hash384,
    owner_lock: SpendLock,
    owner_nonce: u64,
    consensus_key_version: u64,
    last_heartbeat_epoch: u64,
    eligible_after_epoch: u64,
    last_attendance_epoch: u64,
    jailed_until_epoch: u64,
    commission_bps: u16,
    consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    endpoint: ValidatorOverlayEndpoint,
    self_bond_position_id: Hash384,
    live_position_index_root: Hash384,
    live_position_count: u32,
    lifecycle: ValidatorLifecycle,
    penalty_generation: u64,
    pending_consensus_key: Option<PendingConsensusKey>,
    pending_commission: Option<PendingCommission>,
    pending_endpoint: Option<PendingEndpoint>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidatorRecordError {
    #[error("validator record has the wrong length")]
    WrongLength,
    #[error("validator record has an unsupported version")]
    UnsupportedVersion,
    #[error("validator record has an invalid owner lock")]
    Lock,
    #[error("validator record has an invalid lifecycle")]
    Lifecycle,
    #[error("validator record has an invalid pending-key tag")]
    PendingKeyTag,
    #[error("validator record has an invalid pending-commission tag")]
    PendingCommissionTag,
    #[error("validator record has an invalid pending-endpoint tag")]
    PendingEndpointTag,
    #[error("validator identifier must not be zero")]
    ZeroValidatorId,
    #[error("validator self-bond position identifier must not be zero")]
    ZeroSelfBondPositionId,
    #[error("validator live-position index root must not be zero")]
    ZeroLivePositionIndexRoot,
    #[error("validator must retain its self-bond position")]
    ZeroLivePositionCount,
    #[error("validator position count overflowed")]
    PositionCountOverflow,
    #[error("validator position count is already at its consensus limit")]
    PositionCountLimit,
    #[error("validator cannot remove its final position without leaving the registry")]
    FinalPositionRemoval,
    #[error("a pending consensus key must differ from the active key")]
    RepeatedPendingKey,
    #[error("validator already has a scheduled consensus-key rotation")]
    PendingKeyAlreadyScheduled,
    #[error("validator already has a scheduled endpoint update")]
    PendingEndpointAlreadyScheduled,
    #[error("validator cannot schedule a key rotation and endpoint update together")]
    ConflictingPendingValidatorUpdate,
    #[error("validator owner nonce does not match the transaction")]
    OwnerNonceMismatch,
    #[error("validator owner nonce overflowed")]
    OwnerNonceOverflow,
    #[error("validator is not eligible for this transition")]
    LifecycleTransition,
    #[error("a scheduled validator change must activate in a future epoch")]
    ZeroActivationEpoch,
    #[error("a pending consensus key was not activated at its scheduled epoch")]
    StalePendingKey,
    #[error("validator consensus-key version overflowed")]
    ConsensusKeyVersionOverflow,
    #[error("validator commission is outside the consensus range")]
    CommissionBps,
    #[error("validator already has a scheduled commission change")]
    PendingCommissionAlreadyScheduled,
    #[error("a scheduled commission must differ from the active commission")]
    RepeatedPendingCommission,
    #[error("a scheduled endpoint must differ from the active endpoint")]
    RepeatedPendingEndpoint,
    #[error("a pending commission was not activated at its scheduled epoch")]
    StalePendingCommission,
    #[error("a pending endpoint was not activated at its scheduled epoch")]
    StalePendingEndpoint,
    #[error("validator attendance epoch regressed")]
    AttendanceEpochRegression,
    #[error("validator attendance epoch reached its reserved sentinel")]
    AttendanceEpochReserved,
    #[error("validator jail epoch overflowed")]
    JailEpochOverflow,
    #[error("a validator without attendance cannot have a jail term")]
    JailWithoutAttendance,
    #[error("validator record has noncanonical empty pending-key fields")]
    NonCanonicalEmptyPendingKey,
    #[error("validator record has noncanonical empty pending-commission fields")]
    NonCanonicalEmptyPendingCommission,
    #[error("validator record has noncanonical empty pending-key endpoint fields")]
    NonCanonicalEmptyPendingKeyEndpoint,
    #[error("validator record has noncanonical empty pending-endpoint fields")]
    NonCanonicalEmptyPendingEndpoint,
    #[error("validator record endpoint exceeds its fixed slot")]
    EndpointSlotLength,
    #[error("validator record endpoint slot has nonzero padding")]
    EndpointPadding,
    #[error(transparent)]
    Endpoint(#[from] ValidatorOverlayEndpointError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl ValidatorRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        validator_id: Hash384,
        owner_lock: SpendLock,
        owner_nonce: u64,
        consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        self_bond_position_id: Hash384,
        lifecycle: ValidatorLifecycle,
        penalty_generation: u64,
        pending_consensus_key: Option<PendingConsensusKey>,
    ) -> Result<Self, ValidatorRecordError> {
        let live_position_index_root =
            crate::patricia::StateMap::new(crate::patricia::maps::VALIDATOR_POSITION_INDEX_MAP)
                .root();
        Self::new_with_position_index_and_live_position_count_and_commission(
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            1,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            RuleSetParameters::v1().minimum_validator_commission_bps(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// The supplied root already contains the self-bond; persist its index nodes in the same update.
    pub fn new_with_position_index(
        validator_id: Hash384,
        owner_lock: SpendLock,
        owner_nonce: u64,
        consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        self_bond_position_id: Hash384,
        live_position_index_root: Hash384,
        lifecycle: ValidatorLifecycle,
        penalty_generation: u64,
        pending_consensus_key: Option<PendingConsensusKey>,
    ) -> Result<Self, ValidatorRecordError> {
        Self::new_with_position_index_and_live_position_count_and_commission(
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            1,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            RuleSetParameters::v1().minimum_validator_commission_bps(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_position_index_and_commission(
        validator_id: Hash384,
        owner_lock: SpendLock,
        owner_nonce: u64,
        consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        self_bond_position_id: Hash384,
        live_position_index_root: Hash384,
        lifecycle: ValidatorLifecycle,
        penalty_generation: u64,
        pending_consensus_key: Option<PendingConsensusKey>,
        commission_bps: u16,
    ) -> Result<Self, ValidatorRecordError> {
        Self::new_with_position_index_and_live_position_count_and_commission(
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            1,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            commission_bps,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_position_index_and_live_position_count(
        validator_id: Hash384,
        owner_lock: SpendLock,
        owner_nonce: u64,
        consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        self_bond_position_id: Hash384,
        live_position_index_root: Hash384,
        live_position_count: u32,
        lifecycle: ValidatorLifecycle,
        penalty_generation: u64,
        pending_consensus_key: Option<PendingConsensusKey>,
    ) -> Result<Self, ValidatorRecordError> {
        Self::new_with_position_index_and_live_position_count_and_commission(
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            live_position_count,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            RuleSetParameters::v1().minimum_validator_commission_bps(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_position_index_and_live_position_count_and_commission(
        validator_id: Hash384,
        owner_lock: SpendLock,
        owner_nonce: u64,
        consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        self_bond_position_id: Hash384,
        live_position_index_root: Hash384,
        live_position_count: u32,
        lifecycle: ValidatorLifecycle,
        penalty_generation: u64,
        pending_consensus_key: Option<PendingConsensusKey>,
        commission_bps: u16,
    ) -> Result<Self, ValidatorRecordError> {
        let record = Self {
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            last_heartbeat_epoch: 0,
            eligible_after_epoch: 0,
            last_attendance_epoch: NO_ATTENDANCE_EPOCH,
            jailed_until_epoch: 0,
            commission_bps,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            live_position_count,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            pending_commission: None,
            pending_endpoint: None,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ValidatorRecordError> {
        let bytes: [u8; VALIDATOR_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| ValidatorRecordError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != VALIDATOR_RECORD_VERSION {
            return Err(ValidatorRecordError::UnsupportedVersion);
        }
        let validator_id = decoder.hash384()?;
        let owner_lock =
            SpendLock::from_bytes(decoder.fixed()?).map_err(|_| ValidatorRecordError::Lock)?;
        let owner_nonce = decoder.u64()?;
        let consensus_key_version = decoder.u64()?;
        let last_heartbeat_epoch = decoder.u64()?;
        let eligible_after_epoch = decoder.u64()?;
        let last_attendance_epoch = decoder.u64()?;
        let jailed_until_epoch = decoder.u64()?;
        let commission_bps = decoder.u16()?;
        let consensus_public_key = decoder.fixed()?;
        let endpoint = decode_endpoint_slot(&mut decoder)?;
        let self_bond_position_id = decoder.hash384()?;
        let live_position_index_root = decoder.hash384()?;
        let live_position_count = decoder.u32()?;
        let lifecycle = ValidatorLifecycle::from_byte(decoder.u8()?)?;
        let penalty_generation = decoder.u64()?;
        let pending_consensus_key = decode_pending_key(&mut decoder)?;
        let pending_commission = decode_pending_commission(&mut decoder)?;
        let pending_endpoint = decode_pending_endpoint(&mut decoder)?;
        decoder.ensure_finished()?;
        let mut record = Self::new_with_position_index_and_live_position_count_and_commission(
            validator_id,
            owner_lock,
            owner_nonce,
            consensus_key_version,
            consensus_public_key,
            endpoint,
            self_bond_position_id,
            live_position_index_root,
            live_position_count,
            lifecycle,
            penalty_generation,
            pending_consensus_key,
            commission_bps,
        )?;
        record.last_heartbeat_epoch = last_heartbeat_epoch;
        record.eligible_after_epoch = eligible_after_epoch;
        record.last_attendance_epoch = last_attendance_epoch;
        record.jailed_until_epoch = jailed_until_epoch;
        record.pending_commission = pending_commission;
        record.pending_endpoint = pending_endpoint;
        record.validate()?;
        Ok(record)
    }
}
