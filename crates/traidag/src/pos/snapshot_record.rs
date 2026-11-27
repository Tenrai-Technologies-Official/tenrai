use super::{EpochSnapshot, EpochSnapshotError, EpochSnapshotOrigin};
use crate::{CanonicalDecodeError, Decoder, Encoder, RuleSchedule};
use thiserror::Error;

pub const EPOCH_SNAPSHOT_RECORD_VERSION: u16 = 4;

pub const EPOCH_SNAPSHOT_RECORD_BYTES: usize =
    2 + 1 + 8 + 48 * 2 + 8 + 8 + 48 * 3 + 48 + 16 + 16 + 16 + 4 + 48;
pub const GENESIS_EPOCH_SNAPSHOT_RECORD_BYTES: usize = EPOCH_SNAPSHOT_RECORD_BYTES - 8 - 48 * 2;
pub const MAX_EPOCH_SNAPSHOT_RECORD_BYTES: usize = EPOCH_SNAPSHOT_RECORD_BYTES;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochSnapshotRecordError {
    #[error("epoch snapshot record has an unsupported version")]
    Version,
    #[error("epoch snapshot record length is invalid")]
    Length,
    #[error("epoch snapshot exceeds the active validator limit")]
    ValidatorLimit,
    #[error("epoch snapshot record has an unsupported origin")]
    Origin,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl EpochSnapshot {
    pub fn encode_record(&self) -> Vec<u8> {
        let committee = self.committee();
        let mut encoder = Encoder::default();
        encoder.u16(EPOCH_SNAPSHOT_RECORD_VERSION);
        match self.origin() {
            EpochSnapshotOrigin::Genesis => encoder.u8(0),
            EpochSnapshotOrigin::Finalized {
                height,
                cut_id,
                state_root,
            } => {
                encoder.u8(1);
                encoder.u64(height);
                encoder.hash384(cut_id);
                encoder.hash384(state_root);
            }
        }
        encoder.u64(self.epoch());
        encoder.u64(self.extension_index());
        encoder.hash384(self.validator_registry_root());
        encoder.hash384(self.stake_state_root());
        encoder.hash384(self.attendance_root());
        encoder.hash384(committee.validator_set_id());
        encoder.u128(committee.total_eligible_weight());
        encoder.u128(committee.active_weight());
        encoder.u128(committee.quorum_weight());
        encoder.u32(committee.member_count());
        encoder.hash384(committee.members_root());
        encoder.finish()
    }

    pub fn decode_record(rules: RuleSchedule, bytes: &[u8]) -> Result<Self, EpochSnapshotError> {
        let snapshot = decode(rules, bytes)?;
        if snapshot.encode_record().as_slice() != bytes {
            return Err(EpochSnapshotError::Record(EpochSnapshotRecordError::Length));
        }
        Ok(snapshot)
    }
}

pub(super) fn decode(
    rules: RuleSchedule,
    bytes: &[u8],
) -> Result<EpochSnapshot, EpochSnapshotError> {
    if bytes.len() < GENESIS_EPOCH_SNAPSHOT_RECORD_BYTES
        || bytes.len() > EPOCH_SNAPSHOT_RECORD_BYTES
    {
        return Err(EpochSnapshotRecordError::Length.into());
    }

    let fields = (|| -> Result<_, EpochSnapshotRecordError> {
        let mut decoder = Decoder::new(bytes);
        if decoder.u16()? != EPOCH_SNAPSHOT_RECORD_VERSION {
            return Err(EpochSnapshotRecordError::Version);
        }
        let origin = match decoder.u8()? {
            0 => EpochSnapshotOrigin::Genesis,
            1 => EpochSnapshotOrigin::Finalized {
                height: decoder.u64()?,
                cut_id: decoder.hash384()?,
                state_root: decoder.hash384()?,
            },
            _ => return Err(EpochSnapshotRecordError::Origin),
        };
        let expected = match origin {
            EpochSnapshotOrigin::Genesis => GENESIS_EPOCH_SNAPSHOT_RECORD_BYTES,
            EpochSnapshotOrigin::Finalized { .. } => EPOCH_SNAPSHOT_RECORD_BYTES,
        };
        if bytes.len() != expected {
            return Err(EpochSnapshotRecordError::Length);
        }
        let epoch = decoder.u64()?;
        let extension_index = decoder.u64()?;
        let validator_registry_root = decoder.hash384()?;
        let stake_state_root = decoder.hash384()?;
        let attendance_root = decoder.hash384()?;
        let validator_set_id = decoder.hash384()?;
        let total_eligible_weight = decoder.u128()?;
        let active_weight = decoder.u128()?;
        let quorum_weight = decoder.u128()?;
        let member_count = decoder.u32()?;
        let limits = rules.at_snapshot(origin).epoch_snapshot_limits();
        if member_count > limits.max_validator_records() {
            return Err(EpochSnapshotRecordError::ValidatorLimit);
        }
        let members_root = decoder.hash384()?;
        decoder.ensure_finished()?;
        Ok(DecodedSnapshotFields {
            epoch,
            extension_index,
            origin,
            validator_registry_root,
            stake_state_root,
            attendance_root,
            validator_set_id,
            total_eligible_weight,
            active_weight,
            quorum_weight,
            member_count,
            members_root,
        })
    })()?;

    EpochSnapshot::from_record(rules, fields)
}

pub struct DecodedSnapshotFields {
    pub epoch: u64,
    pub extension_index: u64,
    pub origin: EpochSnapshotOrigin,
    pub validator_registry_root: tenrai_primitives::Hash384,
    pub stake_state_root: tenrai_primitives::Hash384,
    pub attendance_root: tenrai_primitives::Hash384,
    pub validator_set_id: tenrai_primitives::Hash384,
    pub total_eligible_weight: u128,
    pub active_weight: u128,
    pub quorum_weight: u128,
    pub member_count: u32,
    pub members_root: tenrai_primitives::Hash384,
}
