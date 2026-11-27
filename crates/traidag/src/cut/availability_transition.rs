use super::availability::{add_usage, exceeds_single_registration_capacity};
use super::{
    AvailabilityDescriptor, AvailabilityQueue, AvailabilityQueueEntry, AvailabilityQueueError,
    AvailabilityQueueLimits, AvailabilitySelection, AvailabilitySelectionContext,
    AvailabilitySelectionError, ResolvedWorkAnchor, VerifiedWork,
};
use crate::daa::{DaaControllerError, RegistrationBatchLimits, RegistrationBatchUsage};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Limits for work admitted into availability in one cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityBatchLimits {
    pub max_entries: u32,
    pub max_encoded_bytes: u64,
    pub max_logical_mass: u64,
    pub max_authorizations: u32,
}

/// The deterministic availability update built for one cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityTransition {
    predecessor_queue_root: Hash384,
    selection: AvailabilitySelection,
    admitted: Vec<AvailabilityQueueEntry>,
    post_queue: AvailabilityQueue,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityTransitionError {
    #[error("availability admission references an unknown finalized anchor")]
    UnknownAnchor,
    #[error("availability admission does not match its finalized anchor")]
    AnchorMismatch,
    #[error("availability anchor registration window overflows the height range")]
    RegistrationWindowOverflow,
    #[error("availability admission has no remaining registration height")]
    NoRemainingRegistrationHeight,
    #[error("availability admission becomes valid after its registration window")]
    TransactionValidityAfterWindow,
    #[error("availability admission has another certified height")]
    AvailabilityHeight,
    #[error("availability transition does not match its predecessor queue")]
    PredecessorQueueMismatch,
    #[error("availability admission cannot fit a registration batch")]
    DescriptorExceedsRegistrationCapacity,
    #[error("availability admission targets a saturated anchor")]
    AnchorSaturated,
    #[error("availability admission repeats a pending work block")]
    DuplicateBlock,
    #[error("availability batch resource accounting overflowed")]
    Accounting,
    #[error("availability batch exceeds its resource limits")]
    BatchLimit,
    #[error(transparent)]
    Selection(#[from] AvailabilitySelectionError),
    #[error(transparent)]
    Queue(#[from] AvailabilityQueueError),
    #[error(transparent)]
    Descriptor(#[from] super::AvailabilityDescriptorError),
    #[error(transparent)]
    Entry(#[from] super::AvailabilityQueueEntryError),
    #[error(transparent)]
    Daa(#[from] DaaControllerError),
}

impl AvailabilityTransition {
    pub fn build(
        previous: &AvailabilityQueue,
        context: AvailabilitySelectionContext<'_>,
        verified: Vec<VerifiedWork>,
        queue_limits: AvailabilityQueueLimits,
        batch_limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityTransitionError> {
        let admitted = verified
            .into_iter()
            .map(|work| {
                let descriptor = AvailabilityDescriptor::from_verified(work)?;
                Ok(AvailabilityQueueEntry::new(descriptor, context.height)?)
            })
            .collect::<Result<Vec<_>, AvailabilityTransitionError>>()?;
        Self::from_entries(previous, context, admitted, queue_limits, batch_limits)
    }

    /// Builds with the longest prefix of `verified` the post queue has room for and returns how
    /// many it kept. Admission can change which older entries register, so queue use is not
    /// monotone across prefixes. The bounded scan therefore checks every prefix from the end.
    pub fn build_fitting(
        previous: &AvailabilityQueue,
        context: AvailabilitySelectionContext<'_>,
        verified: &[VerifiedWork],
        queue_limits: AvailabilityQueueLimits,
        batch_limits: AvailabilityBatchLimits,
    ) -> Result<(Self, usize), AvailabilityTransitionError> {
        let build = |count: usize| {
            Self::build(
                previous,
                context,
                verified[..count].to_vec(),
                queue_limits,
                batch_limits,
            )
        };
        for count in (0..=verified.len()).rev() {
            let attempt = build(count);
            if overflows_queue(&attempt) {
                continue;
            }
            return attempt.map(|transition| (transition, count));
        }
        let fallback = build(0)?;
        Ok((fallback, 0))
    }

    /// Rebuilds an availability update from entries already checked with their work artifacts.
    pub fn from_entries(
        previous: &AvailabilityQueue,
        context: AvailabilitySelectionContext<'_>,
        admitted_entries: Vec<AvailabilityQueueEntry>,
        queue_limits: AvailabilityQueueLimits,
        batch_limits: AvailabilityBatchLimits,
    ) -> Result<Self, AvailabilityTransitionError> {
        let predecessor_queue_root = previous.root()?;
        // Admission reserves anchor capacity against what this queue alone would register, so a
        // proposal can name work before the cut's own selection is known.
        let mut reserved_by_anchor =
            selected_capacity_reservations(&previous.select_registration_candidates(context)?)?;
        let mut blocked: BTreeSet<Hash384> = previous
            .entries()
            .iter()
            .map(|entry| entry.descriptor().block_id())
            .collect();
        let mut admitted = Vec::with_capacity(admitted_entries.len());
        let mut usage = RegistrationBatchUsage {
            blocks: 0,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        };

        for entry in admitted_entries {
            if entry.available_at_height() != context.height {
                return Err(AvailabilityTransitionError::AvailabilityHeight);
            }
            let descriptor = entry.descriptor();
            if !blocked.insert(descriptor.block_id()) {
                return Err(AvailabilityTransitionError::DuplicateBlock);
            }
            let anchor_height = validate_admission(descriptor, context)?;
            reserve_anchor_capacity(context, anchor_height, &mut reserved_by_anchor)?;
            usage = add_usage(usage, descriptor)
                .map_err(|_| AvailabilityTransitionError::Accounting)?;
            if usage.blocks > batch_limits.max_entries
                || usage.encoded_bytes > batch_limits.max_encoded_bytes
                || usage.logical_mass > batch_limits.max_logical_mass
                || usage.authorizations > batch_limits.max_authorizations
            {
                return Err(AvailabilityTransitionError::BatchLimit);
            }
            admitted.push(entry);
        }
        admitted.sort_unstable_by_key(|entry| entry.canonical_key());

        let selection = previous.select_registration_candidates_with(&admitted, context)?;
        let mut leaving: BTreeSet<Hash384> = selection
            .candidates()
            .iter()
            .map(|entry| entry.descriptor().block_id())
            .collect();
        leaving.extend(selection.retired_block_ids().iter().copied());
        let next: Vec<_> = previous
            .entries()
            .iter()
            .chain(&admitted)
            .copied()
            .filter(|entry| !leaving.contains(&entry.descriptor().block_id()))
            .collect();

        Ok(Self {
            predecessor_queue_root,
            selection,
            admitted,
            post_queue: AvailabilityQueue::build(next, queue_limits)?,
        })
    }

    pub const fn predecessor_queue_root(&self) -> Hash384 {
        self.predecessor_queue_root
    }

    pub fn verify_predecessor_queue(
        &self,
        predecessor: &AvailabilityQueue,
    ) -> Result<(), AvailabilityTransitionError> {
        if predecessor.root()? != self.predecessor_queue_root {
            return Err(AvailabilityTransitionError::PredecessorQueueMismatch);
        }
        Ok(())
    }

    pub fn selection(&self) -> &AvailabilitySelection {
        &self.selection
    }

    pub fn admitted(&self) -> &[AvailabilityQueueEntry] {
        &self.admitted
    }

    pub fn selected(&self) -> &[AvailabilityQueueEntry] {
        self.selection.candidates()
    }

    pub fn retired_block_ids(&self) -> &[Hash384] {
        self.selection.retired_block_ids()
    }

    pub fn post_queue(&self) -> &AvailabilityQueue {
        &self.post_queue
    }
}

/// Checks whether mined work can enter availability at this height.
pub fn validate_availability_admission(
    work: VerifiedWork,
    availability_height: u64,
    anchor: ResolvedWorkAnchor,
    registration_limits: RegistrationBatchLimits,
) -> Result<(), AvailabilityTransitionError> {
    let descriptor = AvailabilityDescriptor::from_verified(work)?;
    validate_descriptor_against_anchor(
        descriptor,
        availability_height,
        anchor.work_ref(),
        anchor.finalized_height(),
        anchor.registration_profile_id(),
        anchor.registration_window_heights(),
        registration_limits,
    )
}

fn overflows_queue(result: &Result<AvailabilityTransition, AvailabilityTransitionError>) -> bool {
    matches!(
        result,
        Err(AvailabilityTransitionError::Queue(
            AvailabilityQueueError::EntryLimit
                | AvailabilityQueueError::EncodedBytesLimit
                | AvailabilityQueueError::LogicalMassLimit
                | AvailabilityQueueError::AuthorizationLimit
        ))
    )
}

fn selected_capacity_reservations(
    selection: &AvailabilitySelection,
) -> Result<BTreeMap<u64, u32>, AvailabilityTransitionError> {
    let mut reserved_by_anchor = BTreeMap::new();
    for entry in selection.candidates() {
        let reservation = reserved_by_anchor
            .entry(entry.descriptor().anchor_height())
            .or_insert(0_u32);
        *reservation = reservation
            .checked_add(1)
            .ok_or(AvailabilityTransitionError::Accounting)?;
    }
    Ok(reserved_by_anchor)
}

fn reserve_anchor_capacity(
    context: AvailabilitySelectionContext<'_>,
    anchor_height: u64,
    reserved_by_anchor: &mut BTreeMap<u64, u32>,
) -> Result<(), AvailabilityTransitionError> {
    let remaining = context
        .daa
        .remaining_anchor_registration_capacity_for_cut(context.height, anchor_height)?;
    let reservation = reserved_by_anchor.entry(anchor_height).or_insert(0_u32);
    if *reservation >= remaining {
        return Err(AvailabilityTransitionError::AnchorSaturated);
    }
    *reservation = reservation
        .checked_add(1)
        .ok_or(AvailabilityTransitionError::Accounting)?;
    Ok(())
}

fn validate_admission(
    descriptor: AvailabilityDescriptor,
    context: AvailabilitySelectionContext<'_>,
) -> Result<u64, AvailabilityTransitionError> {
    let anchor = context
        .anchors
        .get(descriptor.work_ref())
        .ok_or(AvailabilityTransitionError::UnknownAnchor)?;
    if !anchor.matches(descriptor) {
        return Err(AvailabilityTransitionError::AnchorMismatch);
    }
    validate_descriptor_against_anchor(
        descriptor,
        context.height,
        anchor.work_ref(),
        anchor.anchor_height(),
        anchor.registration_profile_id(),
        anchor.registration_window_heights(),
        context.registration_limits,
    )?;
    Ok(anchor.anchor_height())
}

fn validate_descriptor_against_anchor(
    descriptor: AvailabilityDescriptor,
    availability_height: u64,
    work_ref: Hash384,
    anchor_height: u64,
    registration_profile_id: Hash384,
    registration_window_heights: u64,
    registration_limits: RegistrationBatchLimits,
) -> Result<(), AvailabilityTransitionError> {
    if descriptor.work_ref() != work_ref
        || descriptor.anchor_height() != anchor_height
        || descriptor.registration_profile_id() != registration_profile_id
    {
        return Err(AvailabilityTransitionError::AnchorMismatch);
    }
    let window_end = anchor_height
        .checked_add(registration_window_heights)
        .ok_or(AvailabilityTransitionError::RegistrationWindowOverflow)?;
    if availability_height >= window_end {
        return Err(AvailabilityTransitionError::NoRemainingRegistrationHeight);
    }
    if descriptor.registration_not_before() > window_end {
        return Err(AvailabilityTransitionError::TransactionValidityAfterWindow);
    }
    if exceeds_single_registration_capacity(descriptor, registration_limits) {
        return Err(AvailabilityTransitionError::DescriptorExceedsRegistrationCapacity);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/availability_transition.rs"]
mod tests;
