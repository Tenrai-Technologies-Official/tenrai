use crate::{CanonicalDecodeError, Decoder, Encoder, FinalizedAnchorDescriptor, RegisteredWork};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const ANCHOR_SETTLEMENT_RECORD_DOMAIN: &[u8] = b"TRAI_ANCHOR_SETTLEMENT_RECORD_V1";
pub const ANCHOR_SETTLEMENT_RECORD_VERSION: u16 = 1;
pub const ANCHOR_SETTLEMENT_RECORD_BYTES: usize =
    2 + 8 + 48 + 48 + 48 + 16 + 48 + 4 + 1 + 4 + 16 + 16 + 4;

const OPEN: u8 = 1;
const CLOSED: u8 = 2;

const VERSION_OFFSET: usize = 0;
const ANCHOR_HEIGHT_OFFSET: usize = VERSION_OFFSET + 2;
const ANCHOR_ID_OFFSET: usize = ANCHOR_HEIGHT_OFFSET + 8;
const ANCHOR_WORK_REF_OFFSET: usize = ANCHOR_ID_OFFSET + 48;
const REGISTRATION_PROFILE_OFFSET: usize = ANCHOR_WORK_REF_OFFSET + 48;
const SCHEDULED_WORK_OFFSET: usize = REGISTRATION_PROFILE_OFFSET + 48;
const MEMBER_ROOT_OFFSET: usize = SCHEDULED_WORK_OFFSET + 16;
const MEMBER_COUNT_OFFSET: usize = MEMBER_ROOT_OFFSET + 48;
const LIFECYCLE_OFFSET: usize = MEMBER_COUNT_OFFSET + 4;
const CLOSED_BUCKET_INDEX_OFFSET: usize = LIFECYCLE_OFFSET + 1;
const WORK_RESERVE_CREDIT_OFFSET: usize = CLOSED_BUCKET_INDEX_OFFSET + 4;
const SUBSIDY_PER_MEMBER_OFFSET: usize = WORK_RESERVE_CREDIT_OFFSET + 16;
const SUBSIDY_REMAINDER_OFFSET: usize = SUBSIDY_PER_MEMBER_OFFSET + 16;

const _: () = assert!(SUBSIDY_REMAINDER_OFFSET + 4 == ANCHOR_SETTLEMENT_RECORD_BYTES);

/// Persistent settlement state for one finalized anchor while it remains live.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnchorSettlementRecord {
    anchor_height: u64,
    anchor_id: Hash384,
    anchor_work_ref: Hash384,
    registration_profile_id: Hash384,
    scheduled_work_atoms: u128,
    member_root: Hash384,
    member_count: u32,
    lifecycle: u8,
    closed_bucket_index: u32,
    work_reserve_credit_atoms: u128,
    subsidy_per_member_atoms: u128,
    subsidy_remainder_count: u32,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AnchorSettlementRecordError {
    #[error("anchor settlement record has the wrong length")]
    WrongLength,
    #[error("anchor settlement record has an unsupported version")]
    UnsupportedVersion,
    #[error("anchor settlement record has an unknown lifecycle")]
    Lifecycle,
    #[error("anchor settlement record has an empty anchor identifier")]
    ZeroAnchorId,
    #[error("anchor settlement record has an empty anchor work reference")]
    ZeroAnchorWorkReference,
    #[error("anchor settlement record has an empty registration profile")]
    ZeroRegistrationProfile,
    #[error("anchor settlement record has an empty member root")]
    ZeroMemberRoot,
    #[error("anchor settlement record is already closed")]
    AlreadyClosed,
    #[error("registered work belongs to a different anchor")]
    AnchorMismatch,
    #[error("registered work uses another registration profile")]
    RegistrationProfileMismatch,
    #[error("anchor member count is not the immediate successor")]
    MemberCount,
    #[error("anchor member count overflows")]
    MemberCountOverflow,
    #[error("reported closed member count does not match the committed member index")]
    ClosureCountMismatch,
    #[error("an empty anchor cannot credit the work reserve")]
    EmptyAnchorCredit,
    #[error("open anchor contains settlement fields")]
    OpenSettlementFields,
    #[error("closed anchor distribution is not canonical")]
    InvalidDistribution,
    #[error("member rank is outside the closed anchor distribution")]
    MemberRank,
    #[error("anchor subsidy arithmetic overflowed")]
    Overflow,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl AnchorSettlementRecord {
    pub fn open(
        anchor: FinalizedAnchorDescriptor,
        scheduled_work_atoms: u128,
        empty_member_root: Hash384,
    ) -> Result<Self, AnchorSettlementRecordError> {
        let record = Self {
            anchor_height: anchor.finalized_height(),
            anchor_id: anchor.id(),
            anchor_work_ref: anchor.work_ref(),
            registration_profile_id: anchor.registration_profile_id(),
            scheduled_work_atoms,
            member_root: empty_member_root,
            member_count: 0,
            lifecycle: OPEN,
            closed_bucket_index: 0,
            work_reserve_credit_atoms: 0,
            subsidy_per_member_atoms: 0,
            subsidy_remainder_count: 0,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorSettlementRecordError> {
        let bytes: [u8; ANCHOR_SETTLEMENT_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| AnchorSettlementRecordError::WrongLength)?;
        let mut decoder = Decoder::new(&bytes);
        if decoder.u16()? != ANCHOR_SETTLEMENT_RECORD_VERSION {
            return Err(AnchorSettlementRecordError::UnsupportedVersion);
        }
        let record = Self {
            anchor_height: decoder.u64()?,
            anchor_id: decoder.hash384()?,
            anchor_work_ref: decoder.hash384()?,
            registration_profile_id: decoder.hash384()?,
            scheduled_work_atoms: decoder.u128()?,
            member_root: decoder.hash384()?,
            member_count: decoder.u32()?,
            lifecycle: decoder.u8()?,
            closed_bucket_index: decoder.u32()?,
            work_reserve_credit_atoms: decoder.u128()?,
            subsidy_per_member_atoms: decoder.u128()?,
            subsidy_remainder_count: decoder.u32()?,
        };
        decoder.ensure_finished()?;
        record.validate()?;
        Ok(record)
    }

    pub fn to_bytes(self) -> [u8; ANCHOR_SETTLEMENT_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(ANCHOR_SETTLEMENT_RECORD_VERSION);
        encoder.u64(self.anchor_height);
        encoder.hash384(self.anchor_id);
        encoder.hash384(self.anchor_work_ref);
        encoder.hash384(self.registration_profile_id);
        encoder.u128(self.scheduled_work_atoms);
        encoder.hash384(self.member_root);
        encoder.u32(self.member_count);
        encoder.u8(self.lifecycle);
        encoder.u32(self.closed_bucket_index);
        encoder.u128(self.work_reserve_credit_atoms);
        encoder.u128(self.subsidy_per_member_atoms);
        encoder.u32(self.subsidy_remainder_count);
        encoder
            .finish()
            .try_into()
            .expect("fixed anchor settlement record length")
    }

    pub fn commitment(self) -> Hash384 {
        sha384_domain_hash(ANCHOR_SETTLEMENT_RECORD_DOMAIN, &[&self.to_bytes()])
    }

    pub const fn anchor_height(self) -> u64 {
        self.anchor_height
    }

    pub const fn anchor_id(self) -> Hash384 {
        self.anchor_id
    }

    pub const fn anchor_work_ref(self) -> Hash384 {
        self.anchor_work_ref
    }

    pub const fn registration_profile_id(self) -> Hash384 {
        self.registration_profile_id
    }

    pub const fn scheduled_work_atoms(self) -> u128 {
        self.scheduled_work_atoms
    }

    pub const fn member_root(self) -> Hash384 {
        self.member_root
    }

    pub const fn member_count(self) -> u32 {
        self.member_count
    }

    pub const fn is_open(self) -> bool {
        self.lifecycle == OPEN
    }

    pub const fn is_closed(self) -> bool {
        self.lifecycle == CLOSED
    }

    pub const fn closed_bucket_index(self) -> Option<u32> {
        if self.is_closed() {
            Some(self.closed_bucket_index)
        } else {
            None
        }
    }

    pub const fn work_reserve_credit_atoms(self) -> Option<u128> {
        if self.is_closed() {
            Some(self.work_reserve_credit_atoms)
        } else {
            None
        }
    }

    pub const fn subsidy_per_member_atoms(self) -> Option<u128> {
        if self.is_closed() {
            Some(self.subsidy_per_member_atoms)
        } else {
            None
        }
    }

    pub const fn subsidy_remainder_count(self) -> Option<u32> {
        if self.is_closed() {
            Some(self.subsidy_remainder_count)
        } else {
            None
        }
    }

    /// Confirms that a work registration targets this still-open anchor.
    pub fn check_registration(
        self,
        work: RegisteredWork,
    ) -> Result<(), AnchorSettlementRecordError> {
        if !self.is_open() {
            return Err(AnchorSettlementRecordError::AlreadyClosed);
        }
        if work.anchor_height() != self.anchor_height || work.work_ref() != self.anchor_work_ref {
            return Err(AnchorSettlementRecordError::AnchorMismatch);
        }
        if work.registration_profile_id() != self.registration_profile_id {
            return Err(AnchorSettlementRecordError::RegistrationProfileMismatch);
        }
        Ok(())
    }

    /// Advances the member root by exactly one previously checked block registration.
    pub fn with_member(
        self,
        next_member_root: Hash384,
        next_member_count: u32,
    ) -> Result<Self, AnchorSettlementRecordError> {
        if !self.is_open() {
            return Err(AnchorSettlementRecordError::AlreadyClosed);
        }
        if next_member_root == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroMemberRoot);
        }
        let expected_count = self
            .member_count
            .checked_add(1)
            .ok_or(AnchorSettlementRecordError::MemberCountOverflow)?;
        if next_member_count != expected_count {
            return Err(AnchorSettlementRecordError::MemberCount);
        }
        let next = Self {
            member_root: next_member_root,
            member_count: next_member_count,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    /// Closes the anchor after its authenticated member index has been counted.
    pub fn close(
        self,
        empty_member_root: Hash384,
        closed_bucket_index: u32,
        reported_member_count: u32,
        work_reserve_credit_atoms: u128,
    ) -> Result<Self, AnchorSettlementRecordError> {
        if !self.is_open() {
            return Err(AnchorSettlementRecordError::AlreadyClosed);
        }
        if empty_member_root == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroMemberRoot);
        }
        if reported_member_count != self.member_count {
            return Err(AnchorSettlementRecordError::ClosureCountMismatch);
        }
        if reported_member_count == 0 && work_reserve_credit_atoms != 0 {
            return Err(AnchorSettlementRecordError::EmptyAnchorCredit);
        }

        let (subsidy_per_member_atoms, subsidy_remainder_count) = if reported_member_count == 0 {
            (0, 0)
        } else {
            let count = u128::from(reported_member_count);
            let per_member = work_reserve_credit_atoms / count;
            let remainder = work_reserve_credit_atoms % count;
            (
                per_member,
                u32::try_from(remainder).expect("remainder is smaller than member count"),
            )
        };
        let next = Self {
            member_root: empty_member_root,
            lifecycle: CLOSED,
            closed_bucket_index,
            work_reserve_credit_atoms,
            subsidy_per_member_atoms,
            subsidy_remainder_count,
            ..self
        };
        next.validate()?;
        Ok(next)
    }

    /// The earliest lexical member IDs receive the exact integer remainder.
    pub fn subsidy_claim_for_rank(self, rank: u32) -> Result<u128, AnchorSettlementRecordError> {
        if !self.is_closed() || rank >= self.member_count {
            return Err(AnchorSettlementRecordError::MemberRank);
        }
        let remainder_atom = if rank < self.subsidy_remainder_count {
            1
        } else {
            0
        };
        self.subsidy_per_member_atoms
            .checked_add(remainder_atom)
            .ok_or(AnchorSettlementRecordError::Overflow)
    }

    pub fn validate(self) -> Result<(), AnchorSettlementRecordError> {
        if self.anchor_id == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroAnchorId);
        }
        if self.anchor_work_ref == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroAnchorWorkReference);
        }
        if self.registration_profile_id == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroRegistrationProfile);
        }
        if self.member_root == Hash384::ZERO {
            return Err(AnchorSettlementRecordError::ZeroMemberRoot);
        }
        match self.lifecycle {
            OPEN => {
                if self.closed_bucket_index != 0
                    || self.work_reserve_credit_atoms != 0
                    || self.subsidy_per_member_atoms != 0
                    || self.subsidy_remainder_count != 0
                {
                    return Err(AnchorSettlementRecordError::OpenSettlementFields);
                }
            }
            CLOSED => self.validate_closed_distribution()?,
            _ => return Err(AnchorSettlementRecordError::Lifecycle),
        }
        Ok(())
    }

    fn validate_closed_distribution(self) -> Result<(), AnchorSettlementRecordError> {
        if self.member_count == 0 {
            if self.work_reserve_credit_atoms != 0
                || self.subsidy_per_member_atoms != 0
                || self.subsidy_remainder_count != 0
            {
                return Err(AnchorSettlementRecordError::EmptyAnchorCredit);
            }
            return Ok(());
        }
        if self.subsidy_remainder_count >= self.member_count {
            return Err(AnchorSettlementRecordError::InvalidDistribution);
        }
        let distributed = self
            .subsidy_per_member_atoms
            .checked_mul(u128::from(self.member_count))
            .and_then(|value| value.checked_add(u128::from(self.subsidy_remainder_count)))
            .ok_or(AnchorSettlementRecordError::Overflow)?;
        if distributed != self.work_reserve_credit_atoms {
            return Err(AnchorSettlementRecordError::InvalidDistribution);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/record.rs"]
mod tests;
