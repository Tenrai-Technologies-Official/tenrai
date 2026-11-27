use super::EMPTY_PAID_WORK_RECEIPT_ROOT;
use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const SETTLEMENT_STATE_DOMAIN: &[u8] = b"TRAI_SETTLEMENT_STATE_V1";
pub const SETTLEMENT_STATE_RECORD_VERSION: u16 = 2;
pub const SETTLEMENT_STATE_RECORD_BYTES: usize =
    2 + 48 + 48 + 48 + 48 + 48 + 48 + 8 + 8 + 8 + 4 + 4 + 4 + 4 + 16 + 48 + 8;

/// Fixed commitment payload for all live settlement indexes and cursors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettlementStateRecord {
    limits_id: Hash384,
    anchor_map_root: Hash384,
    ready_queue_root: Hash384,
    stake_pool_map_root: Hash384,
    slash_forfeiture_map_root: Hash384,
    slash_forfeiture_expiry_root: Hash384,
    next_anchor_to_schedule: u64,
    next_anchor_to_close: u64,
    next_interval_to_close: u64,
    next_closed_bucket_index: u32,
    ready_payment_count: u32,
    open_stake_pool_count: u32,
    slash_forfeiture_count: u32,
    stake_carry_atoms: u128,
    paid_work_receipt_root: Hash384,
    paid_work_receipt_count: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SettlementStateRecordError {
    #[error("settlement state record has the wrong length")]
    WrongLength,
    #[error("settlement state record has an unsupported version")]
    UnsupportedVersion,
    #[error("settlement state record has an empty limits identifier")]
    ZeroLimitsId,
    #[error("settlement state record has an empty anchor-map root")]
    ZeroAnchorMapRoot,
    #[error("settlement state record has an empty ready-queue root")]
    ZeroReadyQueueRoot,
    #[error("settlement state record has an empty stake-pool map root")]
    ZeroStakePoolMapRoot,
    #[error("settlement state record has an empty slash-forfeiture map root")]
    ZeroSlashForfeitureMapRoot,
    #[error("settlement state record has an empty slash-forfeiture expiry root")]
    ZeroSlashForfeitureExpiryRoot,
    #[error("settlement state close cursor is ahead of its schedule cursor")]
    CursorOrder,
    #[error("settlement paid-work receipt root and count disagree")]
    ReceiptAccumulator,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl SettlementStateRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        limits_id: Hash384,
        anchor_map_root: Hash384,
        ready_queue_root: Hash384,
        stake_pool_map_root: Hash384,
        slash_forfeiture_map_root: Hash384,
        slash_forfeiture_expiry_root: Hash384,
        next_anchor_to_schedule: u64,
        next_anchor_to_close: u64,
        next_interval_to_close: u64,
        next_closed_bucket_index: u32,
        ready_payment_count: u32,
        open_stake_pool_count: u32,
        slash_forfeiture_count: u32,
    ) -> Result<Self, SettlementStateRecordError> {
        let record = Self {
            limits_id,
            anchor_map_root,
            ready_queue_root,
            stake_pool_map_root,
            slash_forfeiture_map_root,
            slash_forfeiture_expiry_root,
            next_anchor_to_schedule,
            next_anchor_to_close,
            next_interval_to_close,
            next_closed_bucket_index,
            ready_payment_count,
            open_stake_pool_count,
            slash_forfeiture_count,
            stake_carry_atoms: 0,
            paid_work_receipt_root: EMPTY_PAID_WORK_RECEIPT_ROOT,
            paid_work_receipt_count: 0,
        };
        record.validate()?;
        Ok(record)
    }

    /// The same indexes and cursors under the limits of rules that take over.
    pub(crate) const fn with_limits_id(self, limits_id: Hash384) -> Self {
        Self { limits_id, ..self }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SettlementStateRecordError> {
        let bytes: [u8; SETTLEMENT_STATE_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| SettlementStateRecordError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != SETTLEMENT_STATE_RECORD_VERSION {
            return Err(SettlementStateRecordError::UnsupportedVersion);
        }
        let record = Self {
            limits_id: decoder.hash384()?,
            anchor_map_root: decoder.hash384()?,
            ready_queue_root: decoder.hash384()?,
            stake_pool_map_root: decoder.hash384()?,
            slash_forfeiture_map_root: decoder.hash384()?,
            slash_forfeiture_expiry_root: decoder.hash384()?,
            next_anchor_to_schedule: decoder.u64()?,
            next_anchor_to_close: decoder.u64()?,
            next_interval_to_close: decoder.u64()?,
            next_closed_bucket_index: decoder.u32()?,
            ready_payment_count: decoder.u32()?,
            open_stake_pool_count: decoder.u32()?,
            slash_forfeiture_count: decoder.u32()?,
            stake_carry_atoms: decoder.u128()?,
            paid_work_receipt_root: decoder.hash384()?,
            paid_work_receipt_count: decoder.u64()?,
        };
        decoder.ensure_finished()?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_bytes(self) -> [u8; SETTLEMENT_STATE_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(SETTLEMENT_STATE_RECORD_VERSION);
        encoder.hash384(self.limits_id);
        encoder.hash384(self.anchor_map_root);
        encoder.hash384(self.ready_queue_root);
        encoder.hash384(self.stake_pool_map_root);
        encoder.hash384(self.slash_forfeiture_map_root);
        encoder.hash384(self.slash_forfeiture_expiry_root);
        encoder.u64(self.next_anchor_to_schedule);
        encoder.u64(self.next_anchor_to_close);
        encoder.u64(self.next_interval_to_close);
        encoder.u32(self.next_closed_bucket_index);
        encoder.u32(self.ready_payment_count);
        encoder.u32(self.open_stake_pool_count);
        encoder.u32(self.slash_forfeiture_count);
        encoder.u128(self.stake_carry_atoms);
        encoder.hash384(self.paid_work_receipt_root);
        encoder.u64(self.paid_work_receipt_count);
        encoder
            .finish()
            .try_into()
            .expect("fixed settlement state record length")
    }

    pub fn commitment(self) -> Hash384 {
        sha384_domain_hash(SETTLEMENT_STATE_DOMAIN, &[&self.to_bytes()])
    }

    pub const fn limits_id(self) -> Hash384 {
        self.limits_id
    }

    pub const fn anchor_map_root(self) -> Hash384 {
        self.anchor_map_root
    }

    pub const fn ready_queue_root(self) -> Hash384 {
        self.ready_queue_root
    }

    pub const fn stake_pool_map_root(self) -> Hash384 {
        self.stake_pool_map_root
    }

    pub const fn slash_forfeiture_map_root(self) -> Hash384 {
        self.slash_forfeiture_map_root
    }

    pub const fn slash_forfeiture_expiry_root(self) -> Hash384 {
        self.slash_forfeiture_expiry_root
    }

    pub const fn next_interval_to_close(self) -> u64 {
        self.next_interval_to_close
    }

    pub const fn open_stake_pool_count(self) -> u32 {
        self.open_stake_pool_count
    }

    pub const fn slash_forfeiture_count(self) -> u32 {
        self.slash_forfeiture_count
    }

    pub const fn stake_carry_atoms(self) -> u128 {
        self.stake_carry_atoms
    }

    pub const fn paid_work_receipt_root(self) -> Hash384 {
        self.paid_work_receipt_root
    }

    pub const fn paid_work_receipt_count(self) -> u64 {
        self.paid_work_receipt_count
    }

    pub fn with_stake_carry_atoms(
        mut self,
        stake_carry_atoms: u128,
    ) -> Result<Self, SettlementStateRecordError> {
        self.stake_carry_atoms = stake_carry_atoms;
        self.validate()?;
        Ok(self)
    }

    pub(crate) fn with_paid_work_receipts(
        mut self,
        paid_work_receipt_root: Hash384,
        paid_work_receipt_count: u64,
    ) -> Result<Self, SettlementStateRecordError> {
        self.paid_work_receipt_root = paid_work_receipt_root;
        self.paid_work_receipt_count = paid_work_receipt_count;
        self.validate()?;
        Ok(self)
    }

    pub const fn next_anchor_to_schedule(self) -> u64 {
        self.next_anchor_to_schedule
    }

    pub const fn next_anchor_to_close(self) -> u64 {
        self.next_anchor_to_close
    }

    pub const fn next_closed_bucket_index(self) -> u32 {
        self.next_closed_bucket_index
    }

    pub const fn ready_payment_count(self) -> u32 {
        self.ready_payment_count
    }

    pub fn validate(self) -> Result<(), SettlementStateRecordError> {
        if self.limits_id == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroLimitsId);
        }
        if self.anchor_map_root == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroAnchorMapRoot);
        }
        if self.stake_pool_map_root == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroStakePoolMapRoot);
        }
        if self.slash_forfeiture_map_root == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroSlashForfeitureMapRoot);
        }
        if self.slash_forfeiture_expiry_root == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroSlashForfeitureExpiryRoot);
        }
        if self.ready_queue_root == Hash384::ZERO {
            return Err(SettlementStateRecordError::ZeroReadyQueueRoot);
        }
        if self.next_anchor_to_close > self.next_anchor_to_schedule {
            return Err(SettlementStateRecordError::CursorOrder);
        }
        if (self.paid_work_receipt_count == 0)
            != (self.paid_work_receipt_root == EMPTY_PAID_WORK_RECEIPT_ROOT)
        {
            return Err(SettlementStateRecordError::ReceiptAccumulator);
        }
        Ok(())
    }
}
