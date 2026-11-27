use crate::{CutRegistrationRecord, CutRegistrationRecordError};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AVAILABILITY_QUEUE_ENTRY_BYTES, AvailabilityQueueEntry, AvailabilityQueueEntryError,
    AvailabilityQueueError, AvailabilityTransition, ConsensusProfile, CutCandidate,
    DecodedFinalizedHeadRecord, ExecutionRules, FinalizedHead, ResolvedWorkAnchor, RuleSchedule,
    TenQCache, VerifiedWork, WORK_HEADER_BYTES, WorkBody, WorkBodyError, WorkHeader,
    WorkHeaderError, WorkRegistrationError,
};
use thiserror::Error;

pub const AVAILABLE_WORK_RECORD_VERSION: u16 = 1;
pub const AVAILABLE_WORK_RECORD_PREFIX_BYTES: usize =
    2 + AVAILABILITY_QUEUE_ENTRY_BYTES + WORK_HEADER_BYTES + 4;
pub const CUT_AVAILABILITY_RECORD_VERSION: u16 = 1;
pub const CUT_AVAILABILITY_RECORD_ID_BYTES: usize = 48;
pub const CUT_AVAILABILITY_RECORD_PREFIX_BYTES: usize = 2 + 8 + 6 * 48 + 3 * 4;
pub const MAX_CUT_AVAILABILITY_RECORD_IDS: u32 = 1_024;

/// Raw work retained for a certified availability entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailableWorkRecord {
    entry: AvailabilityQueueEntry,
    header: WorkHeader,
    body: WorkBody,
}

/// Per-cut availability identifiers retained for replay and audit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutAvailabilityRecord {
    finalized_height: u64,
    finalized_cut_id: Hash384,
    candidate_id: Hash384,
    previous_cut_id: Hash384,
    registration_root: Hash384,
    predecessor_availability_queue_root: Hash384,
    post_availability_queue_root: Hash384,
    admitted_block_ids: Vec<Hash384>,
    selected_block_ids: Vec<Hash384>,
    retired_block_ids: Vec<Hash384>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutAvailabilityRecordLimits {
    pub max_admitted: u32,
    pub max_selected: u32,
    pub max_retired: u32,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailableWorkRecordError {
    #[error("available work record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("available work record has the wrong length")]
    WrongLength,
    #[error("available work record body exceeds the active limit")]
    BodyLimit,
    #[error("available work record body is not in canonical form")]
    NonCanonicalBody,
    #[error("available work record does not match its storage key")]
    BlockIdMismatch,
    #[error("available work record header belongs to another chain")]
    ChainMismatch,
    #[error("available work record header has another protocol version")]
    ProtocolMismatch,
    #[error("available work record entry names another block")]
    EntryBlockMismatch,
    #[error("available work record entry names another work reference")]
    EntryWorkReferenceMismatch,
    #[error("available work record entry has another payload length")]
    EntryPayloadLengthMismatch,
    #[error("available work record entry has another payload mass")]
    EntryPayloadMassMismatch,
    #[error("available work record entry has another authorization count")]
    EntryAuthorizationMismatch,
    #[error("available work record entry has another transaction-validity floor")]
    EntryValidityMismatch,
    #[error("available work record entry does not match the resolved anchor")]
    EntryAnchorMismatch,
    #[error("available work record authorization count overflowed")]
    AuthorizationOverflow,
    #[error(transparent)]
    Entry(#[from] AvailabilityQueueEntryError),
    #[error(transparent)]
    Header(#[from] WorkHeaderError),
    #[error(transparent)]
    Body(#[from] WorkBodyError),
    #[error(transparent)]
    Registration(#[from] WorkRegistrationError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutAvailabilityRecordError {
    #[error("cut availability record has an unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("cut availability record has the wrong length")]
    WrongLength,
    #[error("cut availability record limits exceed the protocol maximum")]
    InvalidLimit,
    #[error("cut availability record identifier count cannot be represented")]
    CountOverflow,
    #[error("cut availability record admitted count exceeds its limit")]
    AdmittedLimit,
    #[error("cut availability record selected count exceeds its limit")]
    SelectedLimit,
    #[error("cut availability record retired count exceeds its limit")]
    RetiredLimit,
    #[error("cut availability record identifiers are not strictly sorted")]
    NonCanonicalOrder,
    #[error("cut availability record repeats a block identifier")]
    DuplicateBlock,
    #[error("cut availability record contains a zero block identifier")]
    ZeroBlockId,
    #[error("cut availability record predecessor queue root must not be zero")]
    ZeroPredecessorQueueRoot,
    #[error("cut availability record post queue root must not be zero")]
    ZeroPostQueueRoot,
    #[error("cut availability record does not match the finalized candidate")]
    FinalizedCutMismatch,
    #[error("cut availability record does not match the predecessor availability queue")]
    PredecessorQueueMismatch,
    #[error("cut availability record post queue differs from the reconstructed transition")]
    PostQueueMismatch,
    #[error("cut availability record identifiers differ from the reconstructed transition")]
    TransitionMismatch,
    #[error("cut availability selected identifiers differ from the registration record")]
    RegistrationSetMismatch,
    #[error(transparent)]
    Registration(#[from] CutRegistrationRecordError),
    #[error(transparent)]
    Queue(#[from] AvailabilityQueueError),
}

impl AvailableWorkRecord {
    pub fn new(
        entry: AvailabilityQueueEntry,
        header: WorkHeader,
        body: WorkBody,
        rules: RuleSchedule,
    ) -> Result<Self, AvailableWorkRecordError> {
        let record = Self {
            entry,
            header,
            body,
        };
        record.validate(record.rules(rules))?;
        Ok(record)
    }

    /// The block follows the rules of the cut that made it available.
    fn rules(&self, rules: RuleSchedule) -> ExecutionRules {
        rules.at(self.entry.available_at_height()).execution_rules()
    }

    pub fn decode(bytes: &[u8], rules: RuleSchedule) -> Result<Self, AvailableWorkRecordError> {
        if bytes.len() < AVAILABLE_WORK_RECORD_PREFIX_BYTES {
            return Err(AvailableWorkRecordError::WrongLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed record field"));
        if version != AVAILABLE_WORK_RECORD_VERSION {
            return Err(AvailableWorkRecordError::UnsupportedVersion(version));
        }
        let entry_end = 2 + AVAILABILITY_QUEUE_ENTRY_BYTES;
        let header_end = entry_end + WORK_HEADER_BYTES;
        let body_length = usize::try_from(u32::from_be_bytes(
            bytes[header_end..AVAILABLE_WORK_RECORD_PREFIX_BYTES]
                .try_into()
                .expect("fixed record field"),
        ))
        .map_err(|_| AvailableWorkRecordError::BodyLimit)?;
        let entry = AvailabilityQueueEntry::from_bytes(&bytes[2..entry_end])?;
        let limits = rules
            .at(entry.available_at_height())
            .execution_rules()
            .work_body();
        if body_length > limits.max_body_bytes {
            return Err(AvailableWorkRecordError::BodyLimit);
        }
        let expected = AVAILABLE_WORK_RECORD_PREFIX_BYTES
            .checked_add(body_length)
            .ok_or(AvailableWorkRecordError::BodyLimit)?;
        if bytes.len() != expected {
            return Err(AvailableWorkRecordError::WrongLength);
        }

        let header = WorkHeader::from_bytes(&bytes[entry_end..header_end])?;
        let body_bytes = &bytes[AVAILABLE_WORK_RECORD_PREFIX_BYTES..];
        let body = WorkBody::from_bytes(body_bytes, limits)?;
        if body.encode() != body_bytes {
            return Err(AvailableWorkRecordError::NonCanonicalBody);
        }
        Self::new(entry, header, body, rules)
    }

    pub fn decode_for_block(
        block_id: Hash384,
        bytes: &[u8],
        rules: RuleSchedule,
    ) -> Result<Self, AvailableWorkRecordError> {
        let record = Self::decode(bytes, rules)?;
        if record.block_id() != block_id {
            return Err(AvailableWorkRecordError::BlockIdMismatch);
        }
        Ok(record)
    }

    pub fn encode(&self) -> Vec<u8> {
        let body = self.body.encode();
        let mut bytes = Vec::with_capacity(AVAILABLE_WORK_RECORD_PREFIX_BYTES + body.len());
        bytes.extend_from_slice(&AVAILABLE_WORK_RECORD_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.entry.encode());
        bytes.extend_from_slice(&self.header.encode());
        bytes.extend_from_slice(
            &u32::try_from(body.len())
                .expect("available work body fits the active wire range")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&body);
        bytes
    }

    pub fn encoded_len(&self) -> usize {
        AVAILABLE_WORK_RECORD_PREFIX_BYTES + self.body.encode().len()
    }

    pub const fn block_id(&self) -> Hash384 {
        self.entry.descriptor().block_id()
    }

    pub const fn entry(&self) -> AvailabilityQueueEntry {
        self.entry
    }

    pub fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub fn body(&self) -> &WorkBody {
        &self.body
    }

    pub fn verify_against_anchor(
        &self,
        anchor: ResolvedWorkAnchor,
        rules: RuleSchedule,
        tenq_cache: &TenQCache,
    ) -> Result<VerifiedWork, AvailableWorkRecordError> {
        let rules = self.rules(rules);
        self.validate(rules)?;
        let descriptor = self.entry.descriptor();
        if descriptor.work_ref() != anchor.work_ref()
            || descriptor.anchor_height() != anchor.finalized_height()
            || descriptor.registration_profile_id() != anchor.registration_profile_id()
        {
            return Err(AvailableWorkRecordError::EntryAnchorMismatch);
        }
        Ok(VerifiedWork::admit(
            &self.header,
            &self.body,
            anchor,
            rules,
            tenq_cache,
        )?)
    }

    fn validate(&self, rules: ExecutionRules) -> Result<(), AvailableWorkRecordError> {
        if self.header.chain_id() != rules.chain_id() {
            return Err(AvailableWorkRecordError::ChainMismatch);
        }
        self.body.validate(rules.work_body())?;
        self.body.validate_header(&self.header, rules.work_mass())?;

        let descriptor = self.entry.descriptor();
        if descriptor.block_id() != self.header.block_id() {
            return Err(AvailableWorkRecordError::EntryBlockMismatch);
        }
        if descriptor.work_ref() != self.header.work_ref() {
            return Err(AvailableWorkRecordError::EntryWorkReferenceMismatch);
        }
        if descriptor.encoded_bytes() != u64::from(self.header.payload_length()) {
            return Err(AvailableWorkRecordError::EntryPayloadLengthMismatch);
        }
        if descriptor.logical_mass() != self.header.payload_mass() {
            return Err(AvailableWorkRecordError::EntryPayloadMassMismatch);
        }

        let authorizations =
            self.body
                .transactions()
                .iter()
                .try_fold(0_u32, |total, transaction| {
                    total
                        .checked_add(transaction.signature_check_count())
                        .ok_or(AvailableWorkRecordError::AuthorizationOverflow)
                })?;
        if descriptor.authorizations() != authorizations {
            return Err(AvailableWorkRecordError::EntryAuthorizationMismatch);
        }
        let valid_from = self
            .body
            .transactions()
            .iter()
            .map(|transaction| transaction.body().valid_from_height())
            .max()
            .unwrap_or(0);
        if descriptor.registration_not_before() != valid_from {
            return Err(AvailableWorkRecordError::EntryValidityMismatch);
        }
        Ok(())
    }
}

impl CutAvailabilityRecordLimits {
    pub fn new(
        max_admitted: u32,
        max_selected: u32,
        max_retired: u32,
    ) -> Result<Self, CutAvailabilityRecordError> {
        let limits = Self {
            max_admitted,
            max_selected,
            max_retired,
        };
        limits.validate()?;
        Ok(limits)
    }

    pub fn from_profile(profile: ConsensusProfile) -> Result<Self, CutAvailabilityRecordError> {
        let availability = profile.availability_queue_limits().max_entries;
        let batch = profile.availability_batch_limits();
        Self::new(batch.max_entries, batch.max_entries, availability)
    }

    fn validate(self) -> Result<(), CutAvailabilityRecordError> {
        if self.max_admitted > MAX_CUT_AVAILABILITY_RECORD_IDS
            || self.max_selected > MAX_CUT_AVAILABILITY_RECORD_IDS
            || self.max_retired > MAX_CUT_AVAILABILITY_RECORD_IDS
        {
            return Err(CutAvailabilityRecordError::InvalidLimit);
        }
        Ok(())
    }
}

impl CutAvailabilityRecord {
    pub fn from_transition(
        finalized: DecodedFinalizedHeadRecord,
        candidate: CutCandidate,
        predecessor_availability_queue_root: Hash384,
        transition: &AvailabilityTransition,
        registration: &CutRegistrationRecord,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<Self, CutAvailabilityRecordError> {
        let record = Self::from_finalized_cut(
            finalized,
            candidate,
            predecessor_availability_queue_root,
            transition
                .admitted()
                .iter()
                .map(|entry| entry.descriptor().block_id())
                .collect(),
            transition
                .selected()
                .iter()
                .map(|entry| entry.descriptor().block_id())
                .collect(),
            transition.retired_block_ids().to_vec(),
            limits,
        )?;
        record.require_transition(
            finalized,
            candidate,
            predecessor_availability_queue_root,
            transition,
            registration,
            limits,
        )?;
        Ok(record)
    }

    fn from_finalized_cut(
        finalized: DecodedFinalizedHeadRecord,
        candidate: CutCandidate,
        predecessor_availability_queue_root: Hash384,
        admitted_block_ids: Vec<Hash384>,
        selected_block_ids: Vec<Hash384>,
        retired_block_ids: Vec<Hash384>,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<Self, CutAvailabilityRecordError> {
        let commitment = candidate.commitment();
        let mut record = Self {
            finalized_height: finalized.height(),
            finalized_cut_id: finalized.cut_id(),
            candidate_id: candidate.id(),
            previous_cut_id: commitment.previous_cut_id(),
            registration_root: commitment.registration_root(),
            predecessor_availability_queue_root,
            post_availability_queue_root: candidate.state().availability_queue_root(),
            admitted_block_ids,
            selected_block_ids,
            retired_block_ids,
        };
        record.canonicalize(limits)?;
        record.require_finalized_cut(finalized, candidate, predecessor_availability_queue_root)?;
        Ok(record)
    }

    pub fn decode(
        bytes: &[u8],
        limits: CutAvailabilityRecordLimits,
    ) -> Result<Self, CutAvailabilityRecordError> {
        limits.validate()?;
        if bytes.len() < CUT_AVAILABILITY_RECORD_PREFIX_BYTES {
            return Err(CutAvailabilityRecordError::WrongLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed record field"));
        if version != CUT_AVAILABILITY_RECORD_VERSION {
            return Err(CutAvailabilityRecordError::UnsupportedVersion(version));
        }
        let finalized_height =
            u64::from_be_bytes(bytes[2..10].try_into().expect("fixed record field"));
        let finalized_cut_id = hash_at(bytes, 10);
        let candidate_id = hash_at(bytes, 58);
        let previous_cut_id = hash_at(bytes, 106);
        let registration_root = hash_at(bytes, 154);
        let predecessor_availability_queue_root = hash_at(bytes, 202);
        let post_availability_queue_root = hash_at(bytes, 250);
        let admitted_count = count_at(bytes, 298)?;
        let selected_count = count_at(bytes, 302)?;
        let retired_count = count_at(bytes, 306)?;
        let total_count = admitted_count
            .checked_add(selected_count)
            .and_then(|count| count.checked_add(retired_count))
            .ok_or(CutAvailabilityRecordError::CountOverflow)?;
        let expected = CUT_AVAILABILITY_RECORD_PREFIX_BYTES
            .checked_add(
                total_count
                    .checked_mul(CUT_AVAILABILITY_RECORD_ID_BYTES)
                    .ok_or(CutAvailabilityRecordError::CountOverflow)?,
            )
            .ok_or(CutAvailabilityRecordError::CountOverflow)?;
        if bytes.len() != expected {
            return Err(CutAvailabilityRecordError::WrongLength);
        }

        let mut offset = CUT_AVAILABILITY_RECORD_PREFIX_BYTES;
        let admitted_block_ids = read_ids(bytes, &mut offset, admitted_count)?;
        let selected_block_ids = read_ids(bytes, &mut offset, selected_count)?;
        let retired_block_ids = read_ids(bytes, &mut offset, retired_count)?;
        let record = Self {
            finalized_height,
            finalized_cut_id,
            candidate_id,
            previous_cut_id,
            registration_root,
            predecessor_availability_queue_root,
            post_availability_queue_root,
            admitted_block_ids,
            selected_block_ids,
            retired_block_ids,
        };
        record.validate(limits)?;
        Ok(record)
    }

    pub fn decode_for_finalized_cut(
        bytes: &[u8],
        finalized: DecodedFinalizedHeadRecord,
        candidate: CutCandidate,
        predecessor_availability_queue_root: Hash384,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<Self, CutAvailabilityRecordError> {
        let record = Self::decode(bytes, limits)?;
        record.require_finalized_cut(finalized, candidate, predecessor_availability_queue_root)?;
        Ok(record)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        bytes.extend_from_slice(&CUT_AVAILABILITY_RECORD_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.finalized_height.to_be_bytes());
        for hash in [
            self.finalized_cut_id,
            self.candidate_id,
            self.previous_cut_id,
            self.registration_root,
            self.predecessor_availability_queue_root,
            self.post_availability_queue_root,
        ] {
            bytes.extend_from_slice(hash.as_bytes());
        }
        for count in [
            self.admitted_block_ids.len(),
            self.selected_block_ids.len(),
            self.retired_block_ids.len(),
        ] {
            bytes.extend_from_slice(
                &u32::try_from(count)
                    .expect("validated availability identifier count")
                    .to_be_bytes(),
            );
        }
        for ids in [
            &self.admitted_block_ids,
            &self.selected_block_ids,
            &self.retired_block_ids,
        ] {
            for id in ids {
                bytes.extend_from_slice(id.as_bytes());
            }
        }
        bytes
    }

    pub fn require_finalized_cut(
        &self,
        finalized: DecodedFinalizedHeadRecord,
        candidate: CutCandidate,
        predecessor_availability_queue_root: Hash384,
    ) -> Result<(), CutAvailabilityRecordError> {
        if self.predecessor_availability_queue_root != predecessor_availability_queue_root {
            return Err(CutAvailabilityRecordError::PredecessorQueueMismatch);
        }
        let commitment = candidate.commitment();
        if FinalizedHead::from_candidate(candidate).encode() != finalized.encode()
            || self.finalized_height != finalized.height()
            || self.finalized_cut_id != finalized.cut_id()
            || self.candidate_id != candidate.id()
            || self.previous_cut_id != commitment.previous_cut_id()
            || self.registration_root != commitment.registration_root()
            || self.post_availability_queue_root != candidate.state().availability_queue_root()
        {
            return Err(CutAvailabilityRecordError::FinalizedCutMismatch);
        }
        Ok(())
    }

    pub fn require_transition(
        &self,
        finalized: DecodedFinalizedHeadRecord,
        candidate: CutCandidate,
        predecessor_availability_queue_root: Hash384,
        transition: &AvailabilityTransition,
        registration: &CutRegistrationRecord,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<(), CutAvailabilityRecordError> {
        self.validate(limits)?;
        self.require_finalized_cut(finalized, candidate, predecessor_availability_queue_root)?;
        if transition.post_queue().root()? != self.post_availability_queue_root {
            return Err(CutAvailabilityRecordError::PostQueueMismatch);
        }
        if self.admitted_block_ids
            != canonical_ids(
                transition
                    .admitted()
                    .iter()
                    .map(|entry| entry.descriptor().block_id()),
            )?
            || self.selected_block_ids
                != canonical_ids(
                    transition
                        .selected()
                        .iter()
                        .map(|entry| entry.descriptor().block_id()),
                )?
            || self.retired_block_ids
                != canonical_ids(transition.retired_block_ids().iter().copied())?
        {
            return Err(CutAvailabilityRecordError::TransitionMismatch);
        }
        registration.require_finalized_cut(finalized, candidate.commitment())?;
        if self.selected_block_ids
            != canonical_ids(
                registration
                    .entries()
                    .iter()
                    .map(|entry| entry.registered().block_id()),
            )?
        {
            return Err(CutAvailabilityRecordError::RegistrationSetMismatch);
        }
        Ok(())
    }

    pub const fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub const fn finalized_cut_id(&self) -> Hash384 {
        self.finalized_cut_id
    }

    pub const fn candidate_id(&self) -> Hash384 {
        self.candidate_id
    }

    pub const fn previous_cut_id(&self) -> Hash384 {
        self.previous_cut_id
    }

    pub const fn registration_root(&self) -> Hash384 {
        self.registration_root
    }

    pub const fn predecessor_availability_queue_root(&self) -> Hash384 {
        self.predecessor_availability_queue_root
    }

    pub const fn post_availability_queue_root(&self) -> Hash384 {
        self.post_availability_queue_root
    }

    pub fn admitted_block_ids(&self) -> &[Hash384] {
        &self.admitted_block_ids
    }

    pub fn selected_block_ids(&self) -> &[Hash384] {
        &self.selected_block_ids
    }

    pub fn retired_block_ids(&self) -> &[Hash384] {
        &self.retired_block_ids
    }

    pub fn encoded_len(&self) -> usize {
        CUT_AVAILABILITY_RECORD_PREFIX_BYTES
            + (self.admitted_block_ids.len()
                + self.selected_block_ids.len()
                + self.retired_block_ids.len())
                * CUT_AVAILABILITY_RECORD_ID_BYTES
    }

    fn canonicalize(
        &mut self,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<(), CutAvailabilityRecordError> {
        self.admitted_block_ids.sort_unstable();
        self.selected_block_ids.sort_unstable();
        self.retired_block_ids.sort_unstable();
        self.validate(limits)
    }

    fn validate(
        &self,
        limits: CutAvailabilityRecordLimits,
    ) -> Result<(), CutAvailabilityRecordError> {
        limits.validate()?;
        if self.predecessor_availability_queue_root == Hash384::ZERO {
            return Err(CutAvailabilityRecordError::ZeroPredecessorQueueRoot);
        }
        if self.post_availability_queue_root == Hash384::ZERO {
            return Err(CutAvailabilityRecordError::ZeroPostQueueRoot);
        }
        validate_ids(
            &self.admitted_block_ids,
            limits.max_admitted,
            CutAvailabilityList::Admitted,
        )?;
        validate_ids(
            &self.selected_block_ids,
            limits.max_selected,
            CutAvailabilityList::Selected,
        )?;
        validate_ids(
            &self.retired_block_ids,
            limits.max_retired,
            CutAvailabilityList::Retired,
        )?;
        ensure_disjoint(
            &self.admitted_block_ids,
            &self.selected_block_ids,
            &self.retired_block_ids,
        )
    }
}

#[derive(Clone, Copy)]
enum CutAvailabilityList {
    Admitted,
    Selected,
    Retired,
}

fn hash_at(bytes: &[u8], offset: usize) -> Hash384 {
    Hash384(
        bytes[offset..offset + CUT_AVAILABILITY_RECORD_ID_BYTES]
            .try_into()
            .expect("fixed record hash"),
    )
}

fn count_at(bytes: &[u8], offset: usize) -> Result<usize, CutAvailabilityRecordError> {
    usize::try_from(u32::from_be_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("fixed record count"),
    ))
    .map_err(|_| CutAvailabilityRecordError::CountOverflow)
}

fn read_ids(
    bytes: &[u8],
    offset: &mut usize,
    count: usize,
) -> Result<Vec<Hash384>, CutAvailabilityRecordError> {
    let length = count
        .checked_mul(CUT_AVAILABILITY_RECORD_ID_BYTES)
        .ok_or(CutAvailabilityRecordError::CountOverflow)?;
    let end = offset
        .checked_add(length)
        .ok_or(CutAvailabilityRecordError::CountOverflow)?;
    let encoded = bytes
        .get(*offset..end)
        .ok_or(CutAvailabilityRecordError::WrongLength)?;
    *offset = end;
    Ok(encoded
        .as_chunks::<CUT_AVAILABILITY_RECORD_ID_BYTES>()
        .0
        .iter()
        .map(|chunk| Hash384(*chunk))
        .collect())
}

fn validate_ids(
    ids: &[Hash384],
    maximum: u32,
    list: CutAvailabilityList,
) -> Result<(), CutAvailabilityRecordError> {
    let count = u32::try_from(ids.len()).map_err(|_| CutAvailabilityRecordError::CountOverflow)?;
    if count > maximum {
        return Err(match list {
            CutAvailabilityList::Admitted => CutAvailabilityRecordError::AdmittedLimit,
            CutAvailabilityList::Selected => CutAvailabilityRecordError::SelectedLimit,
            CutAvailabilityList::Retired => CutAvailabilityRecordError::RetiredLimit,
        });
    }
    if ids.contains(&Hash384::ZERO) {
        return Err(CutAvailabilityRecordError::ZeroBlockId);
    }
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CutAvailabilityRecordError::NonCanonicalOrder);
    }
    Ok(())
}

/// A cut may register work it admits, so admitted and selected may share a block. Retired work
/// comes from the queue before the cut and shares none with either.
fn ensure_disjoint(
    admitted: &[Hash384],
    selected: &[Hash384],
    retired: &[Hash384],
) -> Result<(), CutAvailabilityRecordError> {
    let mut seen: std::collections::BTreeSet<_> = admitted.iter().chain(selected).collect();
    for id in retired {
        if !seen.insert(id) {
            return Err(CutAvailabilityRecordError::DuplicateBlock);
        }
    }
    Ok(())
}

fn canonical_ids(
    ids: impl IntoIterator<Item = Hash384>,
) -> Result<Vec<Hash384>, CutAvailabilityRecordError> {
    let mut canonical = ids.into_iter().collect::<Vec<_>>();
    canonical.sort_unstable();
    if canonical.contains(&Hash384::ZERO) {
        return Err(CutAvailabilityRecordError::ZeroBlockId);
    }
    if canonical.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(CutAvailabilityRecordError::DuplicateBlock);
    }
    Ok(canonical)
}

#[cfg(test)]
#[path = "tests/availability_record.rs"]
mod tests;
