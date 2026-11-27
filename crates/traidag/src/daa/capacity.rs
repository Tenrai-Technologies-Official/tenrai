use tenrai_primitives::Hash384;
use thiserror::Error;

/// Resource caps for registrations accumulated after one finalized cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistrationBatchLimits {
    pub blocks: u32,
    pub encoded_bytes: u64,
    pub logical_mass: u64,
    pub authorizations: u32,
}

/// Resource caps for the deterministic execution queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionQueueLimits {
    pub blocks: u32,
    pub encoded_bytes: u64,
}

/// The resources admitted for one worst-case work block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaximumSingleBlock {
    pub encoded_bytes: u64,
    pub logical_mass: u64,
    pub authorizations: u32,
}

/// Committed registration usage accumulated after one cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistrationBatchUsage {
    pub blocks: u32,
    pub encoded_bytes: u64,
    pub logical_mass: u64,
    pub authorizations: u32,
}

/// Committed queue usage after one cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PostCutQueueUsage {
    pub blocks: u32,
    pub encoded_bytes: u64,
}

/// A pinned admission profile used by the DAA capacity filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionCapacityProfile {
    profile_id: Hash384,
    registration: RegistrationBatchLimits,
    queue: AdmissionQueueLimits,
    maximum_block: MaximumSingleBlock,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CapacityProfileError {
    #[error("admission capacity profile ID must not be zero")]
    ZeroProfileId,
    #[error("admission capacity limits must be positive")]
    ZeroLimit,
    #[error("maximum block does not fit the registration capacity")]
    BlockExceedsRegistrationCapacity,
    #[error("maximum block does not fit the queue capacity")]
    BlockExceedsQueueCapacity,
    #[error("post-cut usage exceeds the admission capacity")]
    UsageExceedsCapacity,
    #[error("admission capacity profile does not match the active profile")]
    ProfileMismatch,
}

impl AdmissionCapacityProfile {
    pub fn new(
        profile_id: Hash384,
        registration: RegistrationBatchLimits,
        queue: AdmissionQueueLimits,
        maximum_block: MaximumSingleBlock,
    ) -> Result<Self, CapacityProfileError> {
        let profile = Self {
            profile_id,
            registration,
            queue,
            maximum_block,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(self) -> Result<(), CapacityProfileError> {
        if self.profile_id == Hash384::ZERO {
            return Err(CapacityProfileError::ZeroProfileId);
        }
        if self.registration.blocks == 0
            || self.registration.encoded_bytes == 0
            || self.registration.logical_mass == 0
            || self.registration.authorizations == 0
            || self.queue.blocks == 0
            || self.queue.encoded_bytes == 0
            || self.maximum_block.encoded_bytes == 0
            || self.maximum_block.logical_mass == 0
            || self.maximum_block.authorizations == 0
        {
            return Err(CapacityProfileError::ZeroLimit);
        }
        if self.maximum_block.encoded_bytes > self.registration.encoded_bytes
            || self.maximum_block.logical_mass > self.registration.logical_mass
            || self.maximum_block.authorizations > self.registration.authorizations
        {
            return Err(CapacityProfileError::BlockExceedsRegistrationCapacity);
        }
        if self.maximum_block.encoded_bytes > self.queue.encoded_bytes {
            return Err(CapacityProfileError::BlockExceedsQueueCapacity);
        }
        Ok(())
    }

    pub const fn profile_id(self) -> Hash384 {
        self.profile_id
    }

    /// The same limits under another identifier, for the rule set an upgrade takes over with.
    pub(crate) const fn with_profile_id(self, profile_id: Hash384) -> Self {
        Self { profile_id, ..self }
    }

    pub const fn registration_limits(self) -> RegistrationBatchLimits {
        self.registration
    }

    pub const fn queue_limits(self) -> AdmissionQueueLimits {
        self.queue
    }

    pub const fn maximum_block(self) -> MaximumSingleBlock {
        self.maximum_block
    }

    pub fn require_profile(self, active_profile_id: Hash384) -> Result<(), CapacityProfileError> {
        (self.profile_id == active_profile_id)
            .then_some(())
            .ok_or(CapacityProfileError::ProfileMismatch)
    }

    /// Returns whether the committed post-cut state lacks room for one maximum block.
    pub fn capacity_limited_after_cut(
        self,
        registration: RegistrationBatchUsage,
        queue: PostCutQueueUsage,
    ) -> Result<bool, CapacityProfileError> {
        self.reject_usage_over_capacity(registration, queue)?;

        Ok(
            would_exceed_u32(registration.blocks, 1, self.registration.blocks)
                || would_exceed_u64(
                    registration.encoded_bytes,
                    self.maximum_block.encoded_bytes,
                    self.registration.encoded_bytes,
                )
                || would_exceed_u64(
                    registration.logical_mass,
                    self.maximum_block.logical_mass,
                    self.registration.logical_mass,
                )
                || would_exceed_u32(
                    registration.authorizations,
                    self.maximum_block.authorizations,
                    self.registration.authorizations,
                )
                || would_exceed_u32(queue.blocks, 1, self.queue.blocks)
                || would_exceed_u64(
                    queue.encoded_bytes,
                    self.maximum_block.encoded_bytes,
                    self.queue.encoded_bytes,
                ),
        )
    }

    fn reject_usage_over_capacity(
        self,
        registration: RegistrationBatchUsage,
        queue: PostCutQueueUsage,
    ) -> Result<(), CapacityProfileError> {
        if registration.blocks > self.registration.blocks
            || registration.encoded_bytes > self.registration.encoded_bytes
            || registration.logical_mass > self.registration.logical_mass
            || registration.authorizations > self.registration.authorizations
            || queue.blocks > self.queue.blocks
            || queue.encoded_bytes > self.queue.encoded_bytes
        {
            return Err(CapacityProfileError::UsageExceedsCapacity);
        }
        Ok(())
    }
}

fn would_exceed_u32(used: u32, additional: u32, limit: u32) -> bool {
    additional > limit - used
}

fn would_exceed_u64(used: u64, additional: u64, limit: u64) -> bool {
    additional > limit - used
}

#[cfg(test)]
#[path = "tests/capacity.rs"]
mod tests;
