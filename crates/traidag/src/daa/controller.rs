use super::{
    AdmissionCapacityProfile, CapacityProfileError, DaaError, DaaParameters, PostCutQueueUsage,
    RegistrationBatchUsage, Target,
};
use crate::daa_int::I256;
use tenrai_primitives::{Hash384, params::consensus::REGISTRATION_WINDOW_HEIGHTS};
use thiserror::Error;

mod state_record;

pub use state_record::{
    DAA_CONTROLLER_STATE_DOMAIN, DAA_CONTROLLER_STATE_RECORD_BYTES,
    DAA_CONTROLLER_STATE_RECORD_VERSION, DaaControllerStateRecord, DaaStateRecordError,
};

const BUCKET_SLOTS: usize = REGISTRATION_WINDOW_HEIGHTS as usize;

/// A registration aggregate already validated against its finalized anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedAnchorRegistration {
    anchor_height: u64,
    controller_segment_id: Hash384,
    capacity_profile_id: Hash384,
    blocks: u32,
}

impl ValidatedAnchorRegistration {
    pub const fn new(
        anchor_height: u64,
        controller_segment_id: Hash384,
        capacity_profile_id: Hash384,
        blocks: u32,
    ) -> Self {
        Self {
            anchor_height,
            controller_segment_id,
            capacity_profile_id,
            blocks,
        }
    }
}

/// Post-transition data used by the controller for one certified cut.
#[derive(Clone, Copy, Debug)]
pub struct FinalizedDaaCut<'a> {
    height: u64,
    controller_segment_id: Hash384,
    capacity_profile_id: Hash384,
    registration_usage: RegistrationBatchUsage,
    queue_usage: PostCutQueueUsage,
    registrations: &'a [ValidatedAnchorRegistration],
}

impl<'a> FinalizedDaaCut<'a> {
    pub const fn new(
        height: u64,
        controller_segment_id: Hash384,
        capacity_profile_id: Hash384,
        registration_usage: RegistrationBatchUsage,
        queue_usage: PostCutQueueUsage,
        registrations: &'a [ValidatedAnchorRegistration],
    ) -> Self {
        Self {
            height,
            controller_segment_id,
            capacity_profile_id,
            registration_usage,
            queue_usage,
            registrations,
        }
    }
}

/// The once-only measurement emitted when an anchor bucket closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClosedDaaAnchor {
    height: u64,
    registered_blocks: u32,
    capacity_limited: bool,
}

impl ClosedDaaAnchor {
    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn registered_blocks(self) -> u32 {
        self.registered_blocks
    }

    pub const fn capacity_limited(self) -> bool {
        self.capacity_limited
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AnchorBucket {
    height: u64,
    registered_blocks: u32,
    capacity_limited: bool,
}

impl AnchorBucket {
    const fn new(height: u64) -> Self {
        Self {
            height,
            registered_blocks: 0,
            capacity_limited: false,
        }
    }
}

/// Bounded, profile-bound difficulty state for one controller segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaaControllerState {
    parameters: DaaParameters,
    capacity_profile: AdmissionCapacityProfile,
    controller_segment_id: Hash384,
    capacity_profile_id: Hash384,
    origin_anchor: u64,
    next_finalized_height: u64,
    next_closed_anchor: u64,
    error: I256,
    target: Target,
    buckets: [Option<AnchorBucket>; BUCKET_SLOTS],
}

impl DaaControllerState {
    pub fn new(
        parameters: DaaParameters,
        capacity_profile: AdmissionCapacityProfile,
        controller_segment_id: Hash384,
        origin_anchor: u64,
    ) -> Result<Self, DaaControllerError> {
        if controller_segment_id == Hash384::ZERO {
            return Err(DaaControllerError::ZeroControllerSegment);
        }
        capacity_profile.validate()?;
        let next_finalized_height = origin_anchor
            .checked_add(1)
            .ok_or(DaaControllerError::HeightOverflow)?;
        Ok(Self {
            parameters,
            capacity_profile_id: capacity_profile.profile_id(),
            capacity_profile,
            controller_segment_id,
            origin_anchor,
            next_finalized_height,
            next_closed_anchor: origin_anchor,
            error: I256::ZERO,
            target: parameters.initial_target(),
            buckets: [None; BUCKET_SLOTS],
        })
    }

    /// The controller of rules that take over after this one: a segment of its own that begins
    /// with the next anchor. Anchors still open stay until they close, so the work registered
    /// against them is paid, but take no more work and no longer move the target, which carries
    /// over.
    pub fn succeed(
        self,
        parameters: DaaParameters,
        capacity_profile: AdmissionCapacityProfile,
        controller_segment_id: Hash384,
    ) -> Result<Self, DaaControllerError> {
        if controller_segment_id == Hash384::ZERO {
            return Err(DaaControllerError::ZeroControllerSegment);
        }
        capacity_profile.validate()?;
        let error =
            parameters.bounded_error(parameters.carried_error(self.parameters, self.error)?)?;
        Ok(Self {
            parameters,
            capacity_profile_id: capacity_profile.profile_id(),
            capacity_profile,
            controller_segment_id,
            origin_anchor: self.next_finalized_height - 1,
            error,
            target: parameters.target_from_error(error)?,
            ..self
        })
    }

    pub const fn controller_segment_id(self) -> Hash384 {
        self.controller_segment_id
    }

    pub const fn parameters(self) -> DaaParameters {
        self.parameters
    }

    pub const fn capacity_profile(self) -> AdmissionCapacityProfile {
        self.capacity_profile
    }

    pub const fn capacity_profile_id(self) -> Hash384 {
        self.capacity_profile_id
    }

    /// Maximum work the controller can observe for one anchor: the committed registration cap.
    pub const fn observation_block_cap(self) -> u32 {
        self.capacity_profile.registration_limits().blocks
    }

    pub const fn origin_anchor(self) -> u64 {
        self.origin_anchor
    }

    pub const fn next_finalized_height(self) -> u64 {
        self.next_finalized_height
    }

    pub const fn next_closed_anchor(self) -> u64 {
        self.next_closed_anchor
    }

    pub const fn error(self) -> I256 {
        self.error
    }

    pub const fn target(self) -> Target {
        self.target
    }

    /// Remaining registered-work capacity for one finalized anchor. An anchor of the segment
    /// before has none.
    pub fn remaining_anchor_registration_capacity(
        self,
        anchor_height: u64,
    ) -> Result<u32, DaaControllerError> {
        if anchor_height < self.origin_anchor {
            return Ok(0);
        }
        let bucket = self.bucket(anchor_height)?;
        self.capacity_profile
            .registration_limits()
            .blocks
            .checked_sub(bucket.registered_blocks)
            .ok_or(DaaControllerError::AnchorRegistrationLimit)
    }

    /// Remaining capacity when building the next certified cut.
    pub fn remaining_anchor_registration_capacity_for_cut(
        self,
        finalized_height: u64,
        anchor_height: u64,
    ) -> Result<u32, DaaControllerError> {
        if finalized_height != self.next_finalized_height {
            return Err(DaaControllerError::NonContiguousFinalizedHeight);
        }
        let opening_anchor = finalized_height
            .checked_sub(1)
            .ok_or(DaaControllerError::NonContiguousFinalizedHeight)?;
        if anchor_height == opening_anchor {
            return Ok(self.capacity_profile.registration_limits().blocks);
        }
        self.remaining_anchor_registration_capacity(anchor_height)
    }

    /// Applies a finalized cut without accepting a caller-supplied saturation flag.
    pub fn apply_finalized_cut(
        self,
        cut: FinalizedDaaCut<'_>,
    ) -> Result<(Self, Option<ClosedDaaAnchor>), DaaControllerError> {
        self.validate_cut(cut)?;
        let mut next = self;
        let capacity_limited = next
            .capacity_profile
            .capacity_limited_after_cut(cut.registration_usage, cut.queue_usage)?;

        next.open_anchor(cut.height - 1)?;
        let filled =
            next.add_registrations(cut.height, cut.registrations, cut.registration_usage.blocks)?;
        next.record_capacity_flag(cut.height, capacity_limited);
        let (closed, contribution) = next.close_due_anchor(cut.height)?;
        let change = filled
            .checked_add(contribution)
            .ok_or(DaaControllerError::Daa(DaaError::Arithmetic))?;
        next.retarget(change)?;
        next.next_finalized_height = cut
            .height
            .checked_add(1)
            .ok_or(DaaControllerError::HeightOverflow)?;
        Ok((next, closed))
    }

    fn validate_cut(self, cut: FinalizedDaaCut<'_>) -> Result<(), DaaControllerError> {
        if cut.height != self.next_finalized_height {
            return Err(DaaControllerError::NonContiguousFinalizedHeight);
        }
        if cut.controller_segment_id != self.controller_segment_id {
            return Err(DaaControllerError::ControllerSegmentMismatch);
        }
        if cut.capacity_profile_id != self.capacity_profile_id {
            return Err(DaaControllerError::CapacityProfileMismatch);
        }
        if cut.registrations.len() > BUCKET_SLOTS {
            return Err(DaaControllerError::TooManyAnchorBuckets);
        }
        if cut.registration_usage.blocks > self.observation_block_cap() {
            return Err(DaaControllerError::ObservedWorkLimit);
        }
        cut.height
            .checked_add(1)
            .ok_or(DaaControllerError::HeightOverflow)?;
        Ok(())
    }

    fn open_anchor(&mut self, height: u64) -> Result<(), DaaControllerError> {
        let slot = bucket_slot(height);
        match self.buckets[slot] {
            None => {
                self.buckets[slot] = Some(AnchorBucket::new(height));
                Ok(())
            }
            Some(bucket) if bucket.height == height => {
                Err(DaaControllerError::DuplicateAnchorBucket)
            }
            Some(_) => Err(DaaControllerError::BucketSlotConflict),
        }
    }

    /// Returns what the anchors filled by this cut add to the error.
    fn add_registrations(
        &mut self,
        finalized_height: u64,
        registrations: &[ValidatedAnchorRegistration],
        expected_count: u32,
    ) -> Result<I256, DaaControllerError> {
        let minimum_anchor = finalized_height
            .saturating_sub(REGISTRATION_WINDOW_HEIGHTS)
            .max(self.origin_anchor);
        let mut previous_anchor = None;
        let mut total = 0_u32;

        for registration in registrations {
            self.validate_registration(
                *registration,
                finalized_height,
                minimum_anchor,
                previous_anchor,
            )?;
            total = total
                .checked_add(registration.blocks)
                .ok_or(DaaControllerError::RegistrationCountOverflow)?;
            if registration.blocks
                > self.remaining_anchor_registration_capacity(registration.anchor_height)?
            {
                return Err(DaaControllerError::AnchorRegistrationLimit);
            }
            previous_anchor = Some(registration.anchor_height);
        }
        if total != expected_count {
            return Err(DaaControllerError::RegistrationUsageMismatch);
        }

        let cap = self.observation_block_cap();
        let extra = self.parameters.full_run_contribution(cap)?;
        let mut filled = I256::ZERO;
        for registration in registrations {
            let bucket = self.bucket_mut(registration.anchor_height)?;
            bucket.registered_blocks = bucket
                .registered_blocks
                .checked_add(registration.blocks)
                .ok_or(DaaControllerError::BucketCountOverflow)?;
            let reached = bucket.registered_blocks == cap;
            if let Some(contribution) =
                extra.filter(|_| reached && self.previous_full(registration.anchor_height, cap))
            {
                filled = filled
                    .checked_add(contribution)
                    .ok_or(DaaControllerError::Daa(DaaError::Arithmetic))?;
            }
        }
        Ok(filled)
    }

    /// Whether the anchor before `height` belongs to this segment, is still open and full.
    fn previous_full(&self, height: u64, cap: u32) -> bool {
        height
            .checked_sub(1)
            .filter(|previous| *previous >= self.origin_anchor)
            .and_then(|previous| self.bucket(previous).ok())
            .is_some_and(|bucket| bucket.registered_blocks == cap)
    }

    fn validate_registration(
        self,
        registration: ValidatedAnchorRegistration,
        finalized_height: u64,
        minimum_anchor: u64,
        previous_anchor: Option<u64>,
    ) -> Result<(), DaaControllerError> {
        if registration.controller_segment_id != self.controller_segment_id {
            return Err(DaaControllerError::ControllerSegmentMismatch);
        }
        if registration.capacity_profile_id != self.capacity_profile_id {
            return Err(DaaControllerError::CapacityProfileMismatch);
        }
        if registration.blocks == 0 {
            return Err(DaaControllerError::ZeroRegistrationCount);
        }
        if registration.blocks > self.observation_block_cap() {
            return Err(DaaControllerError::AnchorObservationLimit);
        }
        if registration.anchor_height < minimum_anchor
            || registration.anchor_height >= finalized_height
        {
            return Err(DaaControllerError::RegistrationOutsideWindow);
        }
        if previous_anchor.is_some_and(|previous| registration.anchor_height <= previous) {
            return Err(DaaControllerError::UnorderedAnchorRegistrations);
        }
        Ok(())
    }

    fn bucket_mut(&mut self, height: u64) -> Result<&mut AnchorBucket, DaaControllerError> {
        let slot = bucket_slot(height);
        match self.buckets[slot].as_mut() {
            Some(bucket) if bucket.height == height => Ok(bucket),
            _ => Err(DaaControllerError::MissingAnchorBucket),
        }
    }

    fn bucket(&self, height: u64) -> Result<&AnchorBucket, DaaControllerError> {
        let slot = bucket_slot(height);
        match self.buckets[slot].as_ref() {
            Some(bucket) if bucket.height == height => Ok(bucket),
            _ => Err(DaaControllerError::MissingAnchorBucket),
        }
    }

    /// One full batch can be a single slow cut, so it marks only the newest anchor; when the
    /// next batch is full as well, blocks are waiting and no open anchor's shortfall counts.
    fn record_capacity_flag(&mut self, finalized_height: u64, capacity_limited: bool) {
        if !capacity_limited {
            return;
        }
        let newest = finalized_height - 1;
        let origin = self.origin_anchor;
        let sustained = newest
            .checked_sub(1)
            .filter(|previous| *previous >= origin)
            .and_then(|previous| self.bucket(previous).ok())
            .is_some_and(|bucket| bucket.capacity_limited);
        for bucket in self.buckets.iter_mut().flatten() {
            if bucket.height >= origin
                && is_in_registration_window(bucket.height, finalized_height)
                && (sustained || bucket.height == newest)
            {
                bucket.capacity_limited = true;
            }
        }
    }

    fn close_due_anchor(
        &mut self,
        finalized_height: u64,
    ) -> Result<(Option<ClosedDaaAnchor>, I256), DaaControllerError> {
        let Some(anchor_height) = finalized_height
            .checked_sub(REGISTRATION_WINDOW_HEIGHTS)
            .filter(|anchor| *anchor >= self.next_closed_anchor)
        else {
            return Ok((None, I256::ZERO));
        };
        if anchor_height != self.next_closed_anchor {
            return Err(DaaControllerError::NonContiguousAnchorClosure);
        }
        let slot = bucket_slot(anchor_height);
        let bucket = self.buckets[slot]
            .take()
            .filter(|bucket| bucket.height == anchor_height)
            .ok_or(DaaControllerError::MissingAnchorBucket)?;
        // This anchor was measured under the previous segment's rate.
        let contribution = if anchor_height < self.origin_anchor {
            I256::ZERO
        } else {
            self.parameters
                .contribution(u64::from(bucket.registered_blocks), bucket.capacity_limited)?
        };
        self.next_closed_anchor = anchor_height
            .checked_add(1)
            .ok_or(DaaControllerError::HeightOverflow)?;
        let closed = ClosedDaaAnchor {
            height: anchor_height,
            registered_blocks: bucket.registered_blocks,
            capacity_limited: bucket.capacity_limited,
        };
        Ok((Some(closed), contribution))
    }

    fn retarget(&mut self, change: I256) -> Result<(), DaaControllerError> {
        let error = self
            .error
            .checked_add(change)
            .ok_or(DaaControllerError::Daa(DaaError::Arithmetic))?;
        self.error = self.parameters.bounded_error(error)?;
        self.target = self.parameters.target_from_error(self.error)?;
        Ok(())
    }
}

const fn bucket_slot(height: u64) -> usize {
    (height % REGISTRATION_WINDOW_HEIGHTS) as usize
}

const fn is_in_registration_window(anchor_height: u64, finalized_height: u64) -> bool {
    finalized_height > anchor_height
        && finalized_height - anchor_height <= REGISTRATION_WINDOW_HEIGHTS
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DaaControllerError {
    #[error("controller segment ID must not be zero")]
    ZeroControllerSegment,
    #[error("controller segment does not match the active segment")]
    ControllerSegmentMismatch,
    #[error("capacity profile does not match the active controller segment")]
    CapacityProfileMismatch,
    #[error("finalized heights are not contiguous")]
    NonContiguousFinalizedHeight,
    #[error("anchor closure order is not contiguous")]
    NonContiguousAnchorClosure,
    #[error("finalized height overflows the protocol range")]
    HeightOverflow,
    #[error("too many anchor buckets were supplied for one cut")]
    TooManyAnchorBuckets,
    #[error("registered work exceeds the committed observation cap")]
    ObservedWorkLimit,
    #[error("registration count must be positive")]
    ZeroRegistrationCount,
    #[error("one anchor exceeds the committed observation cap")]
    AnchorObservationLimit,
    #[error("registration aggregates are not strictly ordered by anchor height")]
    UnorderedAnchorRegistrations,
    #[error("registration references an anchor outside its open window")]
    RegistrationOutsideWindow,
    #[error("registration aggregate count overflows")]
    RegistrationCountOverflow,
    #[error("registration aggregates do not match the committed block count")]
    RegistrationUsageMismatch,
    #[error("anchor registration exceeds its fixed aggregate capacity")]
    AnchorRegistrationLimit,
    #[error("anchor bucket count overflows")]
    BucketCountOverflow,
    #[error("anchor bucket is missing from the bounded controller state")]
    MissingAnchorBucket,
    #[error("anchor bucket already exists")]
    DuplicateAnchorBucket,
    #[error("anchor bucket slot was not released before reuse")]
    BucketSlotConflict,
    #[error(transparent)]
    Capacity(#[from] CapacityProfileError),
    #[error(transparent)]
    Daa(#[from] DaaError),
}
