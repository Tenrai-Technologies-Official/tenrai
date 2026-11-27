use super::queue::registration_priority;
use crate::collection::{CollectionRootError, collection_root};
use crate::daa::{
    AdmissionCapacityProfile, DaaControllerError, DaaControllerState, RegistrationBatchLimits,
    RegistrationBatchUsage,
};
use crate::{QueueEntry, QueueLimits, RegisteredWork, VerifiedWork, WorkHeader};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

mod registration;
pub(in crate::cut) use registration::*;

pub const AVAILABILITY_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_DESCRIPTOR_V1";
pub const AVAILABILITY_QUEUE_ROOT_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_QUEUE_V1";
pub const AVAILABILITY_DESCRIPTOR_BYTES: usize = 48 + 48 + 8 + 48 + 8 + 8 + 8 + 4;
pub const AVAILABILITY_QUEUE_ENTRY_BYTES: usize = AVAILABILITY_DESCRIPTOR_BYTES + 8;

/// Immutable work facts certified before registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityDescriptor {
    block_id: Hash384,
    work_ref: Hash384,
    anchor_height: u64,
    registration_profile_id: Hash384,
    registration_not_before: u64,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
}

/// A descriptor with the cut that certified its data availability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityQueueEntry {
    descriptor: AvailabilityDescriptor,
    available_at_height: u64,
}

/// A finalized anchor needed to derive registration eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityAnchor {
    work_ref: Hash384,
    anchor_height: u64,
    registration_profile_id: Hash384,
    registration_window_heights: u64,
}

/// An unambiguous view of predecessor anchors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityAnchors(BTreeMap<Hash384, AvailabilityAnchor>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailabilityQueueLimits {
    pub max_entries: u32,
    pub max_encoded_bytes: u64,
    pub max_logical_mass: u64,
    pub max_authorizations: u32,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityQueueLimitsError {
    #[error("availability queue logical-mass capacity overflowed")]
    LogicalMassOverflow,
    #[error("availability queue authorization capacity overflowed")]
    AuthorizationOverflow,
}

/// Finalized inputs used to derive one registration prefix.
#[derive(Clone, Copy, Debug)]
pub struct AvailabilitySelectionContext<'a> {
    pub height: u64,
    pub previous_cut_id: Hash384,
    pub anchors: &'a AvailabilityAnchors,
    pub daa: &'a DaaControllerState,
    pub retained_queue: &'a [QueueEntry],
    pub registration_limits: RegistrationBatchLimits,
    pub queue_limits: QueueLimits,
}

/// Canonically ordered work whose availability was certified but not registered.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AvailabilityQueue(Vec<AvailabilityQueueEntry>);

/// The deterministic registration set and stale entries at one height.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilitySelection {
    candidates: Vec<AvailabilityQueueEntry>,
    retired_block_ids: Vec<Hash384>,
    usage: RegistrationBatchUsage,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityDescriptorError {
    #[error("availability descriptor has the wrong length")]
    WrongLength,
    #[error("availability descriptor block ID must be nonzero")]
    ZeroBlockId,
    #[error("availability descriptor work reference must be nonzero")]
    ZeroWorkReference,
    #[error("availability descriptor registration profile ID must be nonzero")]
    ZeroRegistrationProfile,
    #[error("availability descriptor encoded byte count must be positive")]
    ZeroEncodedBytes,
    #[error("availability descriptor logical mass must be positive")]
    ZeroLogicalMass,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityQueueEntryError {
    #[error("availability queue entry has the wrong fixed length")]
    WrongLength,
    #[error("availability was certified no later than its anchor")]
    AvailabilityBeforeAnchor,
    #[error(transparent)]
    Descriptor(#[from] AvailabilityDescriptorError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityAnchorError {
    #[error("availability anchor work reference must be nonzero")]
    ZeroWorkReference,
    #[error("availability anchor registration profile ID must be nonzero")]
    ZeroRegistrationProfile,
    #[error("availability anchor registration window must be positive")]
    ZeroRegistrationWindow,
    #[error("availability anchors repeat a work reference")]
    DuplicateWorkReference,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityQueueError {
    #[error("serialized availability queue has a noncanonical length")]
    WrongQueueLength,
    #[error("availability queue is not in canonical order")]
    NonCanonicalOrder,
    #[error("availability queue repeats a block ID")]
    DuplicateBlock,
    #[error("availability queue entry count exceeds its limit")]
    EntryLimit,
    #[error("availability queue encoded bytes exceed their limit")]
    EncodedBytesLimit,
    #[error("availability queue logical mass exceeds its limit")]
    LogicalMassLimit,
    #[error("availability queue authorizations exceed their limit")]
    AuthorizationLimit,
    #[error("availability queue accounting overflowed")]
    Arithmetic,
    #[error("availability queue root does not match the canonical queue")]
    RootMismatch,
    #[error(transparent)]
    Entry(#[from] AvailabilityQueueEntryError),
    #[error(transparent)]
    Collection(#[from] CollectionRootError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilitySelectionError {
    #[error("availability selection is not aligned with the next finalized height")]
    DaaHeight,
    #[error("availability queue references an unknown predecessor anchor")]
    UnknownAnchor,
    #[error("availability descriptor does not match its predecessor anchor")]
    AnchorMismatch,
    #[error("availability anchor registration window overflows the height range")]
    RegistrationWindowOverflow,
    #[error("work admitted in this cut must become available at its height")]
    AdmittedHeight,
    #[error("work admitted in this cut is already queued for availability")]
    AdmittedTwice,
    #[error("availability selection accounting overflowed")]
    Arithmetic,
    #[error(transparent)]
    Daa(#[from] DaaControllerError),
    #[error(transparent)]
    Queue(#[from] AvailabilityQueueError),
}

impl AvailabilityDescriptor {
    #[allow(clippy::too_many_arguments)]
    fn new(
        block_id: Hash384,
        work_ref: Hash384,
        anchor_height: u64,
        registration_profile_id: Hash384,
        registration_not_before: u64,
        encoded_bytes: u64,
        logical_mass: u64,
        authorizations: u32,
    ) -> Result<Self, AvailabilityDescriptorError> {
        if block_id == Hash384::ZERO {
            return Err(AvailabilityDescriptorError::ZeroBlockId);
        }
        if work_ref == Hash384::ZERO {
            return Err(AvailabilityDescriptorError::ZeroWorkReference);
        }
        if registration_profile_id == Hash384::ZERO {
            return Err(AvailabilityDescriptorError::ZeroRegistrationProfile);
        }
        if encoded_bytes == 0 {
            return Err(AvailabilityDescriptorError::ZeroEncodedBytes);
        }
        if logical_mass == 0 {
            return Err(AvailabilityDescriptorError::ZeroLogicalMass);
        }

        Ok(Self {
            block_id,
            work_ref,
            anchor_height,
            registration_profile_id,
            registration_not_before,
            encoded_bytes,
            logical_mass,
            authorizations,
        })
    }

    pub(super) fn from_verified(work: VerifiedWork) -> Result<Self, AvailabilityDescriptorError> {
        Self::new(
            work.block_id(),
            work.work_ref(),
            work.anchor_height(),
            work.registration_profile_id(),
            work.registration_not_before_height(),
            work.encoded_bytes(),
            work.logical_mass(),
            work.authorizations(),
        )
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AvailabilityDescriptorError> {
        let bytes: &[u8; AVAILABILITY_DESCRIPTOR_BYTES] = bytes
            .try_into()
            .map_err(|_| AvailabilityDescriptorError::WrongLength)?;
        Self::new(
            Hash384(
                bytes[0..48]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            Hash384(
                bytes[48..96]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            u64::from_be_bytes(
                bytes[96..104]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            Hash384(
                bytes[104..152]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            u64::from_be_bytes(
                bytes[152..160]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            u64::from_be_bytes(
                bytes[160..168]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            u64::from_be_bytes(
                bytes[168..176]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
            u32::from_be_bytes(
                bytes[176..180]
                    .try_into()
                    .expect("fixed availability descriptor field"),
            ),
        )
    }

    pub fn encode(self) -> [u8; AVAILABILITY_DESCRIPTOR_BYTES] {
        let mut bytes = [0; AVAILABILITY_DESCRIPTOR_BYTES];
        bytes[0..48].copy_from_slice(self.block_id.as_bytes());
        bytes[48..96].copy_from_slice(self.work_ref.as_bytes());
        bytes[96..104].copy_from_slice(&self.anchor_height.to_be_bytes());
        bytes[104..152].copy_from_slice(self.registration_profile_id.as_bytes());
        bytes[152..160].copy_from_slice(&self.registration_not_before.to_be_bytes());
        bytes[160..168].copy_from_slice(&self.encoded_bytes.to_be_bytes());
        bytes[168..176].copy_from_slice(&self.logical_mass.to_be_bytes());
        bytes[176..180].copy_from_slice(&self.authorizations.to_be_bytes());
        bytes
    }

    pub fn id(self) -> Hash384 {
        sha384_domain_hash(AVAILABILITY_DESCRIPTOR_DOMAIN, &[&self.encode()])
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }

    pub const fn work_ref(self) -> Hash384 {
        self.work_ref
    }

    pub const fn anchor_height(self) -> u64 {
        self.anchor_height
    }

    pub const fn registration_profile_id(self) -> Hash384 {
        self.registration_profile_id
    }

    /// Zero means the work has no additional transaction-validity floor.
    pub const fn registration_not_before(self) -> u64 {
        self.registration_not_before
    }

    pub const fn encoded_bytes(self) -> u64 {
        self.encoded_bytes
    }

    pub const fn logical_mass(self) -> u64 {
        self.logical_mass
    }

    pub const fn authorizations(self) -> u32 {
        self.authorizations
    }

    pub fn matches_registration(
        self,
        registration: RegisteredWork,
        header: &WorkHeader,
        registration_height: u64,
    ) -> bool {
        header.block_id() == self.block_id
            && header.work_ref() == self.work_ref
            && registration.block_id() == self.block_id
            && registration.work_ref() == self.work_ref
            && registration.anchor_height() == self.anchor_height
            && registration.registration_profile_id() == self.registration_profile_id
            && registration.registration_height() == registration_height
            && registration.encoded_bytes() == self.encoded_bytes
            && registration.logical_mass() == self.logical_mass
            && registration.authorizations() == self.authorizations
    }
}

impl AvailabilityQueueLimits {
    pub fn from_admission(
        admission: AdmissionCapacityProfile,
    ) -> Result<Self, AvailabilityQueueLimitsError> {
        let queue = admission.queue_limits();
        let maximum = admission.maximum_block();
        Ok(Self {
            max_entries: queue.blocks,
            max_encoded_bytes: queue.encoded_bytes,
            max_logical_mass: u64::from(queue.blocks)
                .checked_mul(maximum.logical_mass)
                .ok_or(AvailabilityQueueLimitsError::LogicalMassOverflow)?,
            max_authorizations: queue
                .blocks
                .checked_mul(maximum.authorizations)
                .ok_or(AvailabilityQueueLimitsError::AuthorizationOverflow)?,
        })
    }
}

impl AvailabilityQueueEntry {
    pub(super) fn new(
        descriptor: AvailabilityDescriptor,
        available_at_height: u64,
    ) -> Result<Self, AvailabilityQueueEntryError> {
        if available_at_height <= descriptor.anchor_height() {
            return Err(AvailabilityQueueEntryError::AvailabilityBeforeAnchor);
        }
        Ok(Self {
            descriptor,
            available_at_height,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AvailabilityQueueEntryError> {
        let bytes: &[u8; AVAILABILITY_QUEUE_ENTRY_BYTES] = bytes
            .try_into()
            .map_err(|_| AvailabilityQueueEntryError::WrongLength)?;
        let descriptor =
            AvailabilityDescriptor::from_bytes(&bytes[..AVAILABILITY_DESCRIPTOR_BYTES])?;
        let available_at_height = u64::from_be_bytes(
            bytes[AVAILABILITY_DESCRIPTOR_BYTES..]
                .try_into()
                .expect("fixed availability queue entry field"),
        );
        Self::new(descriptor, available_at_height)
    }

    pub fn encode(self) -> [u8; AVAILABILITY_QUEUE_ENTRY_BYTES] {
        let mut bytes = [0; AVAILABILITY_QUEUE_ENTRY_BYTES];
        bytes[..AVAILABILITY_DESCRIPTOR_BYTES].copy_from_slice(&self.descriptor.encode());
        bytes[AVAILABILITY_DESCRIPTOR_BYTES..]
            .copy_from_slice(&self.available_at_height.to_be_bytes());
        bytes
    }

    pub const fn descriptor(self) -> AvailabilityDescriptor {
        self.descriptor
    }

    pub const fn available_at_height(self) -> u64 {
        self.available_at_height
    }

    pub(super) fn canonical_key(self) -> (u64, u64, Hash384, Hash384, Hash384, u64) {
        let descriptor = self.descriptor;
        (
            descriptor.anchor_height(),
            descriptor.registration_not_before(),
            descriptor.work_ref(),
            descriptor.registration_profile_id(),
            descriptor.block_id(),
            self.available_at_height,
        )
    }

    fn registration_key(self, previous_cut_id: Hash384) -> (u64, Hash384, Hash384) {
        let descriptor = self.descriptor;
        (
            descriptor.anchor_height,
            registration_priority(previous_cut_id, descriptor.block_id),
            descriptor.block_id,
        )
    }
}

impl AvailabilityAnchor {
    pub fn new(
        work_ref: Hash384,
        anchor_height: u64,
        registration_profile_id: Hash384,
        registration_window_heights: u64,
    ) -> Result<Self, AvailabilityAnchorError> {
        if work_ref == Hash384::ZERO {
            return Err(AvailabilityAnchorError::ZeroWorkReference);
        }
        if registration_profile_id == Hash384::ZERO {
            return Err(AvailabilityAnchorError::ZeroRegistrationProfile);
        }
        if registration_window_heights == 0 {
            return Err(AvailabilityAnchorError::ZeroRegistrationWindow);
        }
        Ok(Self {
            work_ref,
            anchor_height,
            registration_profile_id,
            registration_window_heights,
        })
    }

    pub const fn work_ref(self) -> Hash384 {
        self.work_ref
    }

    pub const fn anchor_height(self) -> u64 {
        self.anchor_height
    }

    pub const fn registration_profile_id(self) -> Hash384 {
        self.registration_profile_id
    }

    pub const fn registration_window_heights(self) -> u64 {
        self.registration_window_heights
    }

    pub(super) fn matches(self, descriptor: AvailabilityDescriptor) -> bool {
        descriptor.work_ref == self.work_ref
            && descriptor.anchor_height == self.anchor_height
            && descriptor.registration_profile_id == self.registration_profile_id
    }
}

#[cfg(test)]
#[path = "tests/availability.rs"]
mod tests;
