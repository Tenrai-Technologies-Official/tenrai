use super::{QUEUE_ENTRY_BYTES, QueueEntry, RegisteredWork};
use crate::collection::{CollectionRootError, collection_root};
use crate::daa::{RegistrationBatchLimits, RegistrationBatchUsage};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const REGISTRATION_BATCH_ENTRY_BYTES: usize = QUEUE_ENTRY_BYTES;
pub const REGISTRATION_COLLECTION_DOMAIN: &[u8] = b"TRAI_REGISTRATION_V1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationBatch {
    height: u64,
    previous_cut_id: Hash384,
    registrations: Vec<RegisteredWork>,
    usage: RegistrationBatchUsage,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RegistrationBatchError {
    #[error("registration batch is not in canonical order")]
    NonCanonicalOrder,
    #[error("registration batch repeats a block ID")]
    DuplicateBlock,
    #[error("registration belongs to another cut height")]
    RegistrationHeightMismatch,
    #[error("registration batch entry count overflows")]
    EntryCountOverflow,
    #[error("registration batch resource accounting overflows")]
    ResourceOverflow,
    #[error("registration batch exceeds its resource limits")]
    ResourceLimit,
    #[error(transparent)]
    Collection(#[from] CollectionRootError),
    #[error("registration root does not match the canonical batch")]
    RootMismatch,
}

impl RegistrationBatch {
    pub fn build(
        height: u64,
        previous_cut_id: Hash384,
        mut registrations: Vec<RegisteredWork>,
        limits: RegistrationBatchLimits,
    ) -> Result<Self, RegistrationBatchError> {
        registrations
            .sort_unstable_by_key(|registration| registration_key(*registration, previous_cut_id));
        Self::from_canonical(height, previous_cut_id, registrations, limits)
    }

    pub fn validate(
        height: u64,
        previous_cut_id: Hash384,
        registrations: Vec<RegisteredWork>,
        limits: RegistrationBatchLimits,
        expected_root: Hash384,
    ) -> Result<Self, RegistrationBatchError> {
        let batch = Self::from_canonical(height, previous_cut_id, registrations, limits)?;
        batch.verify_root(expected_root)?;
        Ok(batch)
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn previous_cut_id(&self) -> Hash384 {
        self.previous_cut_id
    }

    pub fn registrations(&self) -> &[RegisteredWork] {
        &self.registrations
    }

    pub const fn usage(&self) -> RegistrationBatchUsage {
        self.usage
    }

    pub fn root(&self) -> Result<Hash384, RegistrationBatchError> {
        let entries = self.entry_encodings();
        let references: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();
        Ok(collection_root(
            REGISTRATION_COLLECTION_DOMAIN,
            &references,
        )?)
    }

    pub fn verify_root(&self, expected_root: Hash384) -> Result<(), RegistrationBatchError> {
        (self.root()? == expected_root)
            .then_some(())
            .ok_or(RegistrationBatchError::RootMismatch)
    }

    fn from_canonical(
        height: u64,
        previous_cut_id: Hash384,
        registrations: Vec<RegisteredWork>,
        limits: RegistrationBatchLimits,
    ) -> Result<Self, RegistrationBatchError> {
        let usage = derive_usage(&registrations)?;
        if registrations
            .iter()
            .any(|registration| registration.registration_height() != height)
        {
            return Err(RegistrationBatchError::RegistrationHeightMismatch);
        }
        if usage.blocks > limits.blocks
            || usage.encoded_bytes > limits.encoded_bytes
            || usage.logical_mass > limits.logical_mass
            || usage.authorizations > limits.authorizations
        {
            return Err(RegistrationBatchError::ResourceLimit);
        }

        let mut seen = std::collections::BTreeSet::new();
        for registration in &registrations {
            if !seen.insert(registration.block_id()) {
                return Err(RegistrationBatchError::DuplicateBlock);
            }
        }
        for pair in registrations.windows(2) {
            let current = registration_key(pair[0], previous_cut_id);
            let next = registration_key(pair[1], previous_cut_id);
            if current > next {
                return Err(RegistrationBatchError::NonCanonicalOrder);
            }
        }

        Ok(Self {
            height,
            previous_cut_id,
            registrations,
            usage,
        })
    }

    fn entry_encodings(&self) -> Vec<[u8; REGISTRATION_BATCH_ENTRY_BYTES]> {
        self.registrations
            .iter()
            .map(|registration| QueueEntry::from_registered(*registration).encode())
            .collect()
    }
}

fn derive_usage(
    registrations: &[RegisteredWork],
) -> Result<RegistrationBatchUsage, RegistrationBatchError> {
    let mut usage = RegistrationBatchUsage {
        blocks: u32::try_from(registrations.len())
            .map_err(|_| RegistrationBatchError::EntryCountOverflow)?,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    };
    for registration in registrations {
        usage.encoded_bytes = usage
            .encoded_bytes
            .checked_add(registration.encoded_bytes())
            .ok_or(RegistrationBatchError::ResourceOverflow)?;
        usage.logical_mass = usage
            .logical_mass
            .checked_add(registration.logical_mass())
            .ok_or(RegistrationBatchError::ResourceOverflow)?;
        usage.authorizations = usage
            .authorizations
            .checked_add(registration.authorizations())
            .ok_or(RegistrationBatchError::ResourceOverflow)?;
    }
    Ok(usage)
}

fn registration_key(
    registration: RegisteredWork,
    previous_cut_id: Hash384,
) -> (u64, Hash384, Hash384) {
    (
        registration.anchor_height(),
        registration.registration_priority(previous_cut_id),
        registration.block_id(),
    )
}

#[cfg(test)]
#[path = "tests/registration.rs"]
mod tests;
