use super::ResolvedWorkAnchor;
use crate::daa::{PostCutQueueUsage, RegistrationBatchUsage};
use crate::{
    ExecutionRules, ExecutionRulesError, TenQCache, TenQError, WorkBody, WorkBodyError, WorkHeader,
    collection_root,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const REGISTRATION_PRIORITY_DOMAIN: &[u8] = b"TRAI_REG_PRIORITY_V1";
pub const QUEUE_ROOT_DOMAIN: &[u8] = b"TRAI_QUEUE_V1";
pub const QUEUE_ENTRY_BYTES: usize = 48 + 48 + 8 + 48 + 8 + 8 + 4 + 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisteredWork {
    block_id: Hash384,
    work_ref: Hash384,
    anchor_height: u64,
    registration_profile_id: Hash384,
    registration_height: u64,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
}

/// Work checked against one anchor; the registering cut supplies the height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedWork {
    block_id: Hash384,
    work_ref: Hash384,
    anchor_height: u64,
    registration_profile_id: Hash384,
    registration_not_before: Option<(u64, Hash384)>,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TestRegisteredWork {
    pub(crate) block_id: Hash384,
    pub(crate) work_ref: Hash384,
    pub(crate) anchor_height: u64,
    pub(crate) registration_profile_id: Hash384,
    pub(crate) registration_height: u64,
    pub(crate) encoded_bytes: u64,
    pub(crate) logical_mass: u64,
    pub(crate) authorizations: u32,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TestVerifiedWork {
    pub(crate) block_id: Hash384,
    pub(crate) work_ref: Hash384,
    pub(crate) anchor_height: u64,
    pub(crate) registration_profile_id: Hash384,
    pub(crate) registration_not_before: Option<(u64, Hash384)>,
    pub(crate) encoded_bytes: u64,
    pub(crate) logical_mass: u64,
    pub(crate) authorizations: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueEntry {
    registered: RegisteredWork,
    registration_height: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueLimits {
    pub max_entries: u32,
    pub max_encoded_bytes: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RegistrationQueue(Vec<QueueEntry>);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkRegistrationError {
    #[error("registration height is outside the finalized anchor window")]
    RegistrationOutsideWindow,
    #[error("finalized anchor registration window overflows the height range")]
    RegistrationWindowOverflow,
    #[error("registered work does not match the finalized anchor")]
    AnchorMismatch,
    #[error(
        "transaction {transaction_id} is valid from height {valid_from_height}, after registration height {registration_height}"
    )]
    TransactionNotYetValid {
        transaction_id: Hash384,
        valid_from_height: u64,
        registration_height: u64,
    },
    #[error("work body has too many authorizations to account")]
    AuthorizationCountOverflow,
    #[error(transparent)]
    Body(#[from] WorkBodyError),
    #[error(transparent)]
    Rules(#[from] ExecutionRulesError),
    #[error(transparent)]
    TenQ(#[from] TenQError),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QueueError {
    #[error("queue entry has the wrong fixed length")]
    WrongEntryLength,
    #[error("serialized registration queue has a noncanonical length")]
    WrongQueueLength,
    #[error("serialized registration queue does not match its committed root")]
    RootMismatch,
    #[error("registration batch repeats a block ID")]
    DuplicateRegistration,
    #[error("registration batch includes a queued block ID")]
    AlreadyQueued,
    #[error("queue execution count exceeds the committed queue")]
    InvalidExecutionPrefix,
    #[error("registered work belongs to another registration height")]
    RegistrationHeightMismatch,
    #[error("queue entry count exceeds the manifest limit")]
    EntryLimit,
    #[error("queue byte total exceeds the manifest limit")]
    ByteLimit,
    #[error("queue accounting overflow")]
    Arithmetic,
}

impl RegisteredWork {
    pub fn admit(
        registration_height: u64,
        header: &WorkHeader,
        body: &WorkBody,
        anchor: ResolvedWorkAnchor,
        rules: ExecutionRules,
        tenq_cache: &TenQCache,
    ) -> Result<Self, WorkRegistrationError> {
        validate_registration_height(registration_height, anchor)?;
        VerifiedWork::admit(header, body, anchor, rules, tenq_cache)?
            .register_at(registration_height, anchor)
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

    pub const fn registration_height(self) -> u64 {
        self.registration_height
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

    pub fn registration_priority(self, previous_cut_id: Hash384) -> Hash384 {
        registration_priority(previous_cut_id, self.block_id)
    }

    #[cfg(test)]
    pub(crate) const fn test_registered(committed: TestRegisteredWork) -> Self {
        Self {
            block_id: committed.block_id,
            work_ref: committed.work_ref,
            anchor_height: committed.anchor_height,
            registration_profile_id: committed.registration_profile_id,
            registration_height: committed.registration_height,
            encoded_bytes: committed.encoded_bytes,
            logical_mass: committed.logical_mass,
            authorizations: committed.authorizations,
        }
    }

    fn encode(self, bytes: &mut [u8; QUEUE_ENTRY_BYTES], offset: &mut usize) {
        write(bytes, offset, self.block_id.as_bytes());
        write(bytes, offset, self.work_ref.as_bytes());
        write(bytes, offset, &self.anchor_height.to_be_bytes());
        write(bytes, offset, self.registration_profile_id.as_bytes());
        write(bytes, offset, &self.encoded_bytes.to_be_bytes());
        write(bytes, offset, &self.logical_mass.to_be_bytes());
        write(bytes, offset, &self.authorizations.to_be_bytes());
    }
}

pub(crate) fn registration_priority(previous_cut_id: Hash384, block_id: Hash384) -> Hash384 {
    sha384_domain_hash(
        REGISTRATION_PRIORITY_DOMAIN,
        &[previous_cut_id.as_bytes(), block_id.as_bytes()],
    )
}

impl VerifiedWork {
    pub fn admit(
        header: &WorkHeader,
        body: &WorkBody,
        anchor: ResolvedWorkAnchor,
        rules: ExecutionRules,
        tenq_cache: &TenQCache,
    ) -> Result<Self, WorkRegistrationError> {
        body.validate(rules.work_body())?;
        body.validate_header(header, rules.work_mass())?;
        let tenq_anchor = rules.tenq_anchor(anchor)?;
        tenq_cache.verify(header, tenq_anchor)?;

        let authorizations = body
            .transactions()
            .iter()
            .try_fold(0_u32, |total, transaction| {
                total
                    .checked_add(transaction.signature_check_count())
                    .ok_or(WorkRegistrationError::AuthorizationCountOverflow)
            })?;
        let registration_not_before = body
            .transactions()
            .iter()
            .map(|transaction| {
                (
                    transaction.body().valid_from_height(),
                    transaction.transaction_id(),
                )
            })
            .max();

        Ok(Self {
            block_id: header.block_id(),
            work_ref: header.work_ref(),
            anchor_height: anchor.finalized_height(),
            registration_profile_id: anchor.registration_profile_id(),
            registration_not_before,
            encoded_bytes: u64::from(header.payload_length()),
            logical_mass: header.payload_mass(),
            authorizations,
        })
    }

    /// Checks whether this work may enter the registration queue at `registration_height`.
    pub fn validate_registration_at(
        self,
        registration_height: u64,
        anchor: ResolvedWorkAnchor,
    ) -> Result<(), WorkRegistrationError> {
        validate_registration_height(registration_height, anchor)?;
        if self.work_ref != anchor.work_ref()
            || self.anchor_height != anchor.finalized_height()
            || self.registration_profile_id != anchor.registration_profile_id()
        {
            return Err(WorkRegistrationError::AnchorMismatch);
        }
        if let Some((valid_from_height, transaction_id)) = self.registration_not_before
            && valid_from_height > registration_height
        {
            return Err(WorkRegistrationError::TransactionNotYetValid {
                transaction_id,
                valid_from_height,
                registration_height,
            });
        }
        Ok(())
    }

    /// Creates the height-bound record that a certified cut commits to.
    pub fn register_at(
        self,
        registration_height: u64,
        anchor: ResolvedWorkAnchor,
    ) -> Result<RegisteredWork, WorkRegistrationError> {
        self.validate_registration_at(registration_height, anchor)?;

        Ok(RegisteredWork {
            block_id: self.block_id,
            work_ref: self.work_ref,
            anchor_height: self.anchor_height,
            registration_profile_id: self.registration_profile_id,
            registration_height,
            encoded_bytes: self.encoded_bytes,
            logical_mass: self.logical_mass,
            authorizations: self.authorizations,
        })
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }

    pub const fn work_ref(self) -> Hash384 {
        self.work_ref
    }

    pub(crate) const fn anchor_height(self) -> u64 {
        self.anchor_height
    }

    pub(crate) const fn registration_profile_id(self) -> Hash384 {
        self.registration_profile_id
    }

    pub(crate) const fn registration_not_before_height(self) -> u64 {
        match self.registration_not_before {
            Some((height, _)) => height,
            None => 0,
        }
    }

    pub const fn encoded_bytes(self) -> u64 {
        self.encoded_bytes
    }

    pub(crate) const fn logical_mass(self) -> u64 {
        self.logical_mass
    }

    pub(crate) const fn authorizations(self) -> u32 {
        self.authorizations
    }

    #[cfg(test)]
    pub(crate) const fn test_verified(committed: TestVerifiedWork) -> Self {
        Self {
            block_id: committed.block_id,
            work_ref: committed.work_ref,
            anchor_height: committed.anchor_height,
            registration_profile_id: committed.registration_profile_id,
            registration_not_before: committed.registration_not_before,
            encoded_bytes: committed.encoded_bytes,
            logical_mass: committed.logical_mass,
            authorizations: committed.authorizations,
        }
    }
}

fn validate_registration_height(
    registration_height: u64,
    anchor: ResolvedWorkAnchor,
) -> Result<(), WorkRegistrationError> {
    let window_end = anchor
        .finalized_height()
        .checked_add(anchor.registration_window_heights())
        .ok_or(WorkRegistrationError::RegistrationWindowOverflow)?;
    if registration_height <= anchor.finalized_height() || registration_height > window_end {
        return Err(WorkRegistrationError::RegistrationOutsideWindow);
    }
    Ok(())
}

impl QueueEntry {
    pub const fn new(registered: RegisteredWork, registration_height: u64) -> Self {
        Self {
            registered,
            registration_height,
        }
    }

    pub const fn registered(self) -> RegisteredWork {
        self.registered
    }

    pub const fn registration_height(self) -> u64 {
        self.registration_height
    }

    pub fn encode(self) -> [u8; QUEUE_ENTRY_BYTES] {
        let mut bytes = [0; QUEUE_ENTRY_BYTES];
        let mut offset = 0;
        self.registered.encode(&mut bytes, &mut offset);
        write(
            &mut bytes,
            &mut offset,
            &self.registration_height.to_be_bytes(),
        );
        debug_assert_eq!(offset, QUEUE_ENTRY_BYTES);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, QueueError> {
        let bytes: &[u8; QUEUE_ENTRY_BYTES] =
            bytes.try_into().map_err(|_| QueueError::WrongEntryLength)?;
        let mut offset = 0;
        let block_id = Hash384(read(bytes, &mut offset));
        let work_ref = Hash384(read(bytes, &mut offset));
        let anchor_height = u64::from_be_bytes(read(bytes, &mut offset));
        let registration_profile_id = Hash384(read(bytes, &mut offset));
        let encoded_bytes = u64::from_be_bytes(read(bytes, &mut offset));
        let logical_mass = u64::from_be_bytes(read(bytes, &mut offset));
        let authorizations = u32::from_be_bytes(read(bytes, &mut offset));
        let registration_height = u64::from_be_bytes(read(bytes, &mut offset));
        debug_assert_eq!(offset, QUEUE_ENTRY_BYTES);
        Ok(Self {
            registered: RegisteredWork {
                block_id,
                work_ref,
                anchor_height,
                registration_profile_id,
                registration_height,
                encoded_bytes,
                logical_mass,
                authorizations,
            },
            registration_height,
        })
    }

    pub(crate) const fn from_registered(registered: RegisteredWork) -> Self {
        Self {
            registration_height: registered.registration_height(),
            registered,
        }
    }
}

impl RegistrationQueue {
    pub(crate) fn new(entries: Vec<QueueEntry>, limits: QueueLimits) -> Result<Self, QueueError> {
        let queue = Self(entries);
        queue.validate(limits)?;
        Ok(queue)
    }

    pub fn entries(&self) -> &[QueueEntry] {
        &self.0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in &self.0 {
            bytes.extend_from_slice(&entry.encode());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8], limits: QueueLimits) -> Result<Self, QueueError> {
        if !bytes.len().is_multiple_of(QUEUE_ENTRY_BYTES) {
            return Err(QueueError::WrongQueueLength);
        }

        let count = bytes.len() / QUEUE_ENTRY_BYTES;
        let maximum = usize::try_from(limits.max_entries).map_err(|_| QueueError::EntryLimit)?;
        if count > maximum {
            return Err(QueueError::EntryLimit);
        }

        let mut entries = Vec::with_capacity(count);
        for entry in bytes.as_chunks::<QUEUE_ENTRY_BYTES>().0 {
            entries.push(QueueEntry::from_bytes(entry)?);
        }
        Self::new(entries, limits)
    }

    pub fn load(
        bytes: &[u8],
        limits: QueueLimits,
        expected_root: Hash384,
    ) -> Result<Self, QueueError> {
        let queue = Self::from_bytes(bytes, limits)?;
        if queue.root() != expected_root {
            return Err(QueueError::RootMismatch);
        }
        Ok(queue)
    }

    pub fn total_encoded_bytes(&self) -> Result<u64, QueueError> {
        self.0.iter().try_fold(0_u64, |total, entry| {
            total
                .checked_add(entry.registered().encoded_bytes())
                .ok_or(QueueError::Arithmetic)
        })
    }

    pub fn post_cut_usage(&self) -> Result<PostCutQueueUsage, QueueError> {
        Ok(PostCutQueueUsage {
            blocks: u32::try_from(self.0.len()).map_err(|_| QueueError::EntryLimit)?,
            encoded_bytes: self.total_encoded_bytes()?,
        })
    }

    pub fn registration_usage(
        registrations: &[RegisteredWork],
    ) -> Result<RegistrationBatchUsage, QueueError> {
        let mut usage = RegistrationBatchUsage {
            blocks: u32::try_from(registrations.len()).map_err(|_| QueueError::EntryLimit)?,
            encoded_bytes: 0,
            logical_mass: 0,
            authorizations: 0,
        };
        for registered in registrations {
            usage.encoded_bytes = usage
                .encoded_bytes
                .checked_add(registered.encoded_bytes())
                .ok_or(QueueError::Arithmetic)?;
            usage.logical_mass = usage
                .logical_mass
                .checked_add(registered.logical_mass())
                .ok_or(QueueError::Arithmetic)?;
            usage.authorizations = usage
                .authorizations
                .checked_add(registered.authorizations())
                .ok_or(QueueError::Arithmetic)?;
        }
        Ok(usage)
    }

    pub fn root(&self) -> Hash384 {
        let entries: Vec<[u8; QUEUE_ENTRY_BYTES]> =
            self.0.iter().copied().map(QueueEntry::encode).collect();
        let items: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();
        collection_root(QUEUE_ROOT_DOMAIN, &items)
            .expect("validated registration queue fits the collection root encoding")
    }

    pub fn after_execution_and_registration(
        &self,
        execution_count: usize,
        previous_cut_id: Hash384,
        registration_height: u64,
        registrations: Vec<RegisteredWork>,
        limits: QueueLimits,
    ) -> Result<Self, QueueError> {
        if execution_count > self.0.len() {
            return Err(QueueError::InvalidExecutionPrefix);
        }
        if registrations
            .iter()
            .any(|registered| registered.registration_height() != registration_height)
        {
            return Err(QueueError::RegistrationHeightMismatch);
        }
        let mut entries = self.0[execution_count..].to_vec();
        let mut seen: std::collections::BTreeSet<Hash384> = entries
            .iter()
            .map(|entry| entry.registered().block_id())
            .collect();

        let mut ordered = registrations;
        ordered.sort_unstable_by_key(|entry| {
            (
                entry.anchor_height(),
                entry.registration_priority(previous_cut_id),
                entry.block_id(),
            )
        });
        for registered in ordered {
            if !seen.insert(registered.block_id()) {
                return Err(QueueError::DuplicateRegistration);
            }
            entries.push(QueueEntry::from_registered(registered));
        }
        Self::new(entries, limits)
    }

    fn validate(&self, limits: QueueLimits) -> Result<(), QueueError> {
        if self.0.len() > usize::try_from(limits.max_entries).map_err(|_| QueueError::EntryLimit)? {
            return Err(QueueError::EntryLimit);
        }
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.0 {
            if entry.registered().registration_height() != entry.registration_height() {
                return Err(QueueError::RegistrationHeightMismatch);
            }
            if !seen.insert(entry.registered().block_id()) {
                return Err(QueueError::AlreadyQueued);
            }
        }
        if self.total_encoded_bytes()? > limits.max_encoded_bytes {
            return Err(QueueError::ByteLimit);
        }
        Ok(())
    }
}

fn write(bytes: &mut [u8; QUEUE_ENTRY_BYTES], offset: &mut usize, value: &[u8]) {
    let end = *offset + value.len();
    bytes[*offset..end].copy_from_slice(value);
    *offset = end;
}

fn read<const N: usize>(bytes: &[u8], offset: &mut usize) -> [u8; N] {
    let end = *offset + N;
    let value = bytes[*offset..end]
        .try_into()
        .expect("fixed queue entry layout");
    *offset = end;
    value
}

#[cfg(test)]
#[path = "tests/queue.rs"]
mod tests;
