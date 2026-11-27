use super::{AnchorBucket, DaaControllerState, bucket_slot};
use crate::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CanonicalDecodeError, DaaParameters, Decoder,
    Encoder, MaximumSingleBlock, RegistrationBatchLimits, Target, daa_int::I256,
};
use tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const DAA_CONTROLLER_STATE_DOMAIN: &[u8] = b"TRAI_DAA_CONTROLLER_STATE_V1";
pub const DAA_CONTROLLER_STATE_RECORD_VERSION: u16 = 1;

const HASH384_BYTES: usize = 48;
const TARGET_BYTES: usize = 32;
const PARAMETERS_BYTES: usize = TARGET_BYTES * 2 + 8 * 3;
const CAPACITY_BYTES: usize = HASH384_BYTES + 4 + 8 + 8 + 4 + 4 + 8 + 8 + 8 + 4;
const BUCKET_BYTES: usize = 1 + 8 + 4 + 1;
const BUCKETS_BYTES: usize = BUCKET_BYTES * REGISTRATION_WINDOW_HEIGHTS as usize;
const BUCKETS_OFFSET: usize =
    2 + PARAMETERS_BYTES + CAPACITY_BYTES + HASH384_BYTES * 2 + 8 * 3 + TARGET_BYTES * 2;

pub const DAA_CONTROLLER_STATE_RECORD_BYTES: usize = BUCKETS_OFFSET + BUCKETS_BYTES;

/// Fixed-width snapshot of the bounded DAA controller state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaaControllerStateRecord {
    bytes: [u8; DAA_CONTROLLER_STATE_RECORD_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DaaStateRecordError {
    #[error("DAA controller state record has the wrong length")]
    WrongLength,
    #[error("DAA controller state record has an unsupported version")]
    UnsupportedVersion,
    #[error("DAA controller state record contains an invalid target")]
    Target,
    #[error("DAA controller state record contains invalid parameters")]
    Parameters,
    #[error("DAA controller state record contains an invalid capacity profile")]
    Capacity,
    #[error("DAA controller state record contains an invalid controller state")]
    State,
    #[error("DAA controller state record does not match the committed post-cut height")]
    PostStateHeight,
    #[error("DAA controller state record contains an invalid bucket tag")]
    BucketTag,
    #[error("DAA controller state record contains an invalid bucket flag")]
    BucketFlag,
    #[error("DAA controller state record has a noncanonical empty bucket")]
    EmptyBucket,
    #[error("DAA controller state bucket exceeds its registration capacity")]
    BucketCount,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl DaaControllerStateRecord {
    pub fn from_state(state: DaaControllerState) -> Self {
        let mut encoder = Encoder::default();
        encoder.u16(DAA_CONTROLLER_STATE_RECORD_VERSION);

        let parameters = state.parameters;
        encoder.bytes(&parameters.initial_target().to_be_bytes());
        encoder.bytes(&parameters.maximum_target().to_be_bytes());
        encoder.u64(parameters.target_count_numerator());
        encoder.u64(parameters.target_count_denominator());
        encoder.u64(parameters.half_life_blocks());

        let capacity = state.capacity_profile;
        let registration = capacity.registration_limits();
        let queue = capacity.queue_limits();
        let maximum = capacity.maximum_block();
        encoder.hash384(capacity.profile_id());
        encoder.u32(registration.blocks);
        encoder.u64(registration.encoded_bytes);
        encoder.u64(registration.logical_mass);
        encoder.u32(registration.authorizations);
        encoder.u32(queue.blocks);
        encoder.u64(queue.encoded_bytes);
        encoder.u64(maximum.encoded_bytes);
        encoder.u64(maximum.logical_mass);
        encoder.u32(maximum.authorizations);

        encoder.hash384(state.controller_segment_id);
        encoder.hash384(state.capacity_profile_id);
        encoder.u64(state.origin_anchor);
        encoder.u64(state.next_finalized_height);
        encoder.u64(state.next_closed_anchor);
        encoder.bytes(&state.error.to_be_bytes());
        encoder.bytes(&state.target.to_be_bytes());

        for bucket in state.buckets {
            match bucket {
                Some(bucket) => {
                    encoder.u8(1);
                    encoder.u64(bucket.height);
                    encoder.u32(bucket.registered_blocks);
                    encoder.u8(u8::from(bucket.capacity_limited));
                }
                None => {
                    encoder.u8(0);
                    encoder.u64(0);
                    encoder.u32(0);
                    encoder.u8(0);
                }
            }
        }

        let bytes: [u8; DAA_CONTROLLER_STATE_RECORD_BYTES] = encoder
            .finish()
            .try_into()
            .expect("fixed DAA controller encoding length");
        Self { bytes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DaaStateRecordError> {
        let bytes: [u8; DAA_CONTROLLER_STATE_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| DaaStateRecordError::WrongLength)?;
        let record = Self { bytes };
        record.state()?;
        Ok(record)
    }

    pub const fn as_bytes(&self) -> &[u8; DAA_CONTROLLER_STATE_RECORD_BYTES] {
        &self.bytes
    }

    pub fn commitment(self) -> Hash384 {
        sha384_domain_hash(DAA_CONTROLLER_STATE_DOMAIN, &[&self.bytes])
    }

    pub fn require_post_state_height(&self, height: u64) -> Result<(), DaaStateRecordError> {
        let expected = height
            .checked_add(1)
            .ok_or(DaaStateRecordError::PostStateHeight)?;
        (self.state()?.next_finalized_height == expected)
            .then_some(())
            .ok_or(DaaStateRecordError::PostStateHeight)
    }

    pub fn state(&self) -> Result<DaaControllerState, DaaStateRecordError> {
        let mut decoder = Decoder::new(&self.bytes);
        if decoder.u16()? != DAA_CONTROLLER_STATE_RECORD_VERSION {
            return Err(DaaStateRecordError::UnsupportedVersion);
        }

        let initial_target = decode_target(&mut decoder)?;
        let maximum_target = decode_target(&mut decoder)?;
        let parameters = DaaParameters::new(
            initial_target,
            maximum_target,
            decoder.u64()?,
            decoder.u64()?,
            decoder.u64()?,
        )
        .map_err(|_| DaaStateRecordError::Parameters)?;

        let capacity_profile = AdmissionCapacityProfile::new(
            decoder.hash384()?,
            RegistrationBatchLimits {
                blocks: decoder.u32()?,
                encoded_bytes: decoder.u64()?,
                logical_mass: decoder.u64()?,
                authorizations: decoder.u32()?,
            },
            AdmissionQueueLimits {
                blocks: decoder.u32()?,
                encoded_bytes: decoder.u64()?,
            },
            MaximumSingleBlock {
                encoded_bytes: decoder.u64()?,
                logical_mass: decoder.u64()?,
                authorizations: decoder.u32()?,
            },
        )
        .map_err(|_| DaaStateRecordError::Capacity)?;
        let controller_segment_id = decoder.hash384()?;
        let capacity_profile_id = decoder.hash384()?;
        let origin_anchor = decoder.u64()?;
        let next_finalized_height = decoder.u64()?;
        let next_closed_anchor = decoder.u64()?;
        let error = I256::from_be_bytes(decoder.fixed()?);
        let target = decode_target(&mut decoder)?;

        let mut buckets = [None; REGISTRATION_WINDOW_HEIGHTS as usize];
        for (slot, entry) in buckets.iter_mut().enumerate() {
            let tag = decoder.u8()?;
            let height = decoder.u64()?;
            let registered_blocks = decoder.u32()?;
            let capacity_limited = match decoder.u8()? {
                0 => false,
                1 => true,
                _ => return Err(DaaStateRecordError::BucketFlag),
            };
            match tag {
                0 if height == 0 && registered_blocks == 0 && !capacity_limited => {}
                0 => return Err(DaaStateRecordError::EmptyBucket),
                1 => {
                    if bucket_slot(height) != slot {
                        return Err(DaaStateRecordError::State);
                    }
                    if registered_blocks > capacity_profile.registration_limits().blocks {
                        return Err(DaaStateRecordError::BucketCount);
                    }
                    *entry = Some(AnchorBucket {
                        height,
                        registered_blocks,
                        capacity_limited,
                    });
                }
                _ => return Err(DaaStateRecordError::BucketTag),
            }
        }
        decoder.ensure_finished()?;

        let state = DaaControllerState {
            parameters,
            capacity_profile,
            controller_segment_id,
            capacity_profile_id,
            origin_anchor,
            next_finalized_height,
            next_closed_anchor,
            error,
            target,
            buckets,
        };
        validate_state(state)?;
        Ok(state)
    }
}

fn decode_target(decoder: &mut Decoder<'_>) -> Result<Target, DaaStateRecordError> {
    Target::from_be_bytes(decoder.fixed()?).map_err(|_| DaaStateRecordError::Target)
}

fn validate_state(state: DaaControllerState) -> Result<(), DaaStateRecordError> {
    let first_finalized_height = state
        .origin_anchor
        .checked_add(1)
        .ok_or(DaaStateRecordError::State)?;
    // A segment closes its own anchors from its origin onward.
    // It also closes inherited anchors one window after they opened.
    let scheduled = state
        .next_finalized_height
        .saturating_sub(REGISTRATION_WINDOW_HEIGHTS);
    let expected_next_closed_anchor = if state.next_closed_anchor < state.origin_anchor {
        scheduled
    } else {
        scheduled.max(state.origin_anchor)
    };

    if state.controller_segment_id == Hash384::ZERO
        || state.capacity_profile_id != state.capacity_profile.profile_id()
        || state.next_finalized_height < first_finalized_height
        || state.next_closed_anchor != expected_next_closed_anchor
        || state.target > state.parameters.maximum_target()
        || state
            .parameters
            .target_from_error(state.error)
            .map_err(|_| DaaStateRecordError::State)?
            != state.target
    {
        return Err(DaaStateRecordError::State);
    }

    let last_open_anchor_exclusive = state.next_finalized_height - 1;
    for (slot, bucket) in state.buckets.iter().enumerate() {
        let Some(bucket) = bucket else {
            continue;
        };
        if bucket_slot(bucket.height) != slot
            || bucket.height < state.next_closed_anchor
            || bucket.height >= last_open_anchor_exclusive
            || bucket.registered_blocks > state.capacity_profile.registration_limits().blocks
        {
            return Err(DaaStateRecordError::State);
        }
    }

    for height in state.next_closed_anchor..last_open_anchor_exclusive {
        let slot = bucket_slot(height);
        if state.buckets[slot].map(|bucket| bucket.height) != Some(height) {
            return Err(DaaStateRecordError::State);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
