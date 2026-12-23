use crate::{
    AvailableWorkRecord, AvailableWorkRecordError, CutRegistrationRecord,
    CutRegistrationRecordError, RETAINED_HEADER_BYTES, RawCertifiedCutRecord,
    RawCertifiedCutRecordError, RetainedWork, RetainedWorkError,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityQueueEntry, BootstrapContinuation, BootstrapContinuationRecordKind, CommitteeError,
    CommitteeMembers, CutCandidate, DaaControllerStateRecord, DaaStateRecordError, QueueEntry,
    RuleSchedule, SettlementStateRecord, SettlementStateRecordError, SnapshotStateNodeLimits,
    WorkBody, WorkHeader,
};
use thiserror::Error;

const HASH_KEY_BYTES: usize = 48;
pub const RETAINED_WORK_CONTINUATION_VERSION: u16 = 1;
const RETAINED_WORK_CONTINUATION_PREFIX_BYTES: usize = 2 + 4 + 4;

/// Typed continuation data held before a trusted bootstrap install.
///
/// Parsing never writes RocksDB and does not establish finality. The caller must
/// still derive the exact closure from trusted state and verify the finality path.
#[derive(Debug)]
pub struct BootstrapContinuationModel {
    certified_cuts: BTreeMap<Hash384, ContinuationCut>,
    daa_states: BTreeMap<Hash384, DaaControllerStateRecord>,
    state_nodes: BTreeMap<Hash384, Vec<u8>>,
    committee_members: BTreeMap<Hash384, CommitteeMembers>,
    registrations: BTreeMap<Hash384, CutRegistrationRecord>,
    retained_work: BTreeMap<Hash384, BootstrapRetainedWork>,
    available_work: BTreeMap<Hash384, AvailableWorkRecord>,
    settlement_states: BTreeMap<Hash384, SettlementStateRecord>,
    private_anchors: BTreeMap<Hash384, CutCandidate>,
    private_values: BTreeMap<Hash384, Vec<u8>>,
    _metadata_reservation: crate::BootstrapMetadataReservation,
}

/// The exact continuation closure derived from a trusted snapshot and its anchors.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BootstrapContinuationClosure {
    certified_cuts: BTreeSet<Hash384>,
    daa_states: BTreeSet<Hash384>,
    state_nodes: BTreeSet<Hash384>,
    committee_members: BTreeSet<Hash384>,
    registrations: BTreeSet<Hash384>,
    retained_work: BTreeSet<Hash384>,
    available_work: BTreeSet<Hash384>,
    settlement_states: BTreeSet<Hash384>,
    private_anchors: BTreeSet<Hash384>,
    private_values: BTreeSet<Hash384>,
}

/// One retained block in a continuation-specific, length-framed envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapRetainedWork {
    header: WorkHeader,
    body: WorkBody,
    registration_height: u64,
}

#[derive(Debug, Error)]
pub enum BootstrapContinuationModelError {
    #[error("reading a stored continuation record: {0}")]
    Read(#[from] std::io::Error),
    #[error("bootstrap metadata admission: {0}")]
    MetadataAdmission(#[from] crate::BootstrapMetadataAdmissionError),
    #[error("bootstrap continuation {kind:?} key has {actual} bytes; expected 48")]
    KeyLength {
        kind: BootstrapContinuationRecordKind,
        actual: usize,
    },
    #[error("bootstrap continuation repeats a {kind:?} key")]
    DuplicateKey {
        kind: BootstrapContinuationRecordKind,
    },
    #[error("bootstrap continuation state-node bytes exceed the local snapshot limit")]
    StateNodeBytes,
    #[error("bootstrap continuation state-node count exceeds the local snapshot limit")]
    StateNodeCount,
    #[error("bootstrap continuation state-node byte count overflowed")]
    StateNodeByteOverflow,
    #[error("bootstrap continuation DAA state does not match the active profile")]
    DaaProfile,
    #[error("bootstrap continuation DAA-state key does not match its content")]
    DaaKeyMismatch,
    #[error("bootstrap continuation settlement-state key does not match its content")]
    SettlementKeyMismatch,
    #[error("bootstrap continuation committee-members key does not match its content")]
    CommitteeKeyMismatch,
    #[error("bootstrap continuation private anchor is malformed or under another key")]
    PrivateAnchorKeyMismatch,
    #[error("bootstrap continuation registration key does not match its finalized cut")]
    RegistrationKeyMismatch,
    #[error("bootstrap continuation registration does not match its certified cut")]
    RegistrationCutMismatch,
    #[error("bootstrap continuation retained work is absent from its registration record")]
    RetainedWorkRegistrationMismatch,
    #[error("bootstrap continuation lacks retained work for live block {block_id}")]
    LiveRetainedWorkMissing { block_id: Hash384 },
    #[error("bootstrap continuation retained work does not match live block {block_id}")]
    LiveRetainedWorkMismatch { block_id: Hash384 },
    #[error("bootstrap continuation lacks available work for live block {block_id}")]
    LiveAvailableWorkMissing { block_id: Hash384 },
    #[error("bootstrap continuation available work does not match live block {block_id}")]
    LiveAvailableWorkMismatch { block_id: Hash384 },
    #[error("bootstrap snapshot repeats live block {block_id} across work queues")]
    LiveWorkQueueOverlap { block_id: Hash384 },
    #[error("bootstrap continuation retained-work envelope has the wrong length")]
    RetainedWorkLength,
    #[error("bootstrap continuation retained-work envelope has an unsupported version {0}")]
    RetainedWorkVersion(u16),
    #[error("bootstrap continuation {kind:?} records differ from the derived closure")]
    ClosureMismatch {
        kind: BootstrapContinuationRecordKind,
    },
    #[error(transparent)]
    CertifiedCut(#[from] RawCertifiedCutRecordError),
    #[error(transparent)]
    DaaState(#[from] DaaStateRecordError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Registration(#[from] CutRegistrationRecordError),
    #[error(transparent)]
    RetainedWork(#[from] RetainedWorkError),
    #[error(transparent)]
    AvailableWork(#[from] AvailableWorkRecordError),
    #[error(transparent)]
    SettlementState(#[from] SettlementStateRecordError),
}

#[derive(Debug)]
pub struct ContinuationCut(CutSource);

#[derive(Debug)]
enum CutSource {
    Memory(Box<RawCertifiedCutRecord>),
    File(Box<(CutCandidate, tenrai_traidag::BootstrapContinuationRecord)>),
}

impl ContinuationCut {
    pub fn candidate(&self) -> CutCandidate {
        match &self.0 {
            CutSource::Memory(cut) => cut.candidate(),
            CutSource::File(data) => data.0,
        }
    }

    pub(super) fn decode(
        &self,
        rules: RuleSchedule,
    ) -> Result<std::borrow::Cow<'_, RawCertifiedCutRecord>, BootstrapContinuationModelError> {
        use std::borrow::Cow;
        match &self.0 {
            CutSource::Memory(cut) => Ok(Cow::Borrowed(cut)),
            CutSource::File(data) => Ok(Cow::Owned(RawCertifiedCutRecord::decode_with_limits(
                &data.1.value()?,
                rules.widest_committee_limits().max_active_validators,
                rules.widest().availability_batch_limits(),
                Some(data.0.id()),
            )?)),
        }
    }
}

impl BootstrapContinuationModel {
    pub fn stored_cut_bytes(&self) -> u64 {
        self.certified_cuts
            .values()
            .map(|cut| match &cut.0 {
                CutSource::Memory(_) => 0,
                CutSource::File(data) => data.1.value_len() as u64,
            })
            .sum()
    }
    pub fn parse(
        continuation: &BootstrapContinuation,
        rules: RuleSchedule,
        state_node_limits: SnapshotStateNodeLimits,
    ) -> Result<Self, BootstrapContinuationModelError> {
        let bytes = continuation
            .resident_bytes()
            .checked_mul(4)
            .and_then(|n| {
                n.checked_add(
                    continuation
                        .records()
                        .iter()
                        .filter(|r| r.kind() == BootstrapContinuationRecordKind::CertifiedCut)
                        .count() as u64
                        * 2048,
                )
            })
            .and_then(|n| {
                n.checked_add(
                    continuation
                        .records()
                        .iter()
                        .filter(|r| r.is_stored())
                        .map(|r| r.value_len() as u64 * 4)
                        .max()
                        .unwrap_or(0),
                )
            })
            .and_then(|bytes| {
                bytes.checked_add((continuation.records().len() as u64).checked_mul(512)?)
            })
            .ok_or(crate::BootstrapMetadataAdmissionError::Overflow)?;
        let admission = crate::BootstrapMetadataReservation::try_reserve(bytes)?;
        let mut certified_cuts = BTreeMap::new();
        let mut daa_states = BTreeMap::new();
        let mut state_nodes = BTreeMap::new();
        let mut committee_members = BTreeMap::new();
        let mut registrations = BTreeMap::new();
        let mut retained_work = BTreeMap::new();
        let mut available_work = BTreeMap::new();
        let mut settlement_states = BTreeMap::new();
        let mut private_anchors = BTreeMap::new();
        let mut private_values = BTreeMap::new();
        let mut state_node_bytes = 0_usize;

        for record in continuation.records() {
            let kind = record.kind();
            let key = hash_key(kind, record.key())?;
            let payload = record.value()?;
            let value = payload.as_ref();
            match kind {
                BootstrapContinuationRecordKind::CertifiedCut => {
                    let parsed = RawCertifiedCutRecord::decode_with_limits(
                        value,
                        rules.widest_committee_limits().max_active_validators,
                        rules.widest().availability_batch_limits(),
                        Some(key),
                    )?;
                    insert_unique(
                        &mut certified_cuts,
                        key,
                        ContinuationCut(if record.is_stored() {
                            CutSource::File(Box::new((parsed.candidate(), record.clone())))
                        } else {
                            CutSource::Memory(Box::new(parsed))
                        }),
                        kind,
                    )?;
                }
                BootstrapContinuationRecordKind::DaaState => {
                    let parsed = DaaControllerStateRecord::from_bytes(value)?;
                    if parsed.commitment() != key {
                        return Err(BootstrapContinuationModelError::DaaKeyMismatch);
                    }
                    let state = parsed.state()?;
                    let produced = rules.at(state.next_finalized_height().saturating_sub(1));
                    if state.parameters() != produced.daa()
                        || state.capacity_profile() != produced.admission()
                        || state.controller_segment_id() != produced.controller_segment_id()
                    {
                        return Err(BootstrapContinuationModelError::DaaProfile);
                    }
                    insert_unique(&mut daa_states, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::StateNode => {
                    if value.is_empty()
                        || value.len() > tenrai_traidag::MAX_SNAPSHOT_FRAME_VALUE_BYTES
                    {
                        return Err(BootstrapContinuationModelError::StateNodeBytes);
                    }
                    if state_nodes.len() >= state_node_limits.max_nodes() {
                        return Err(BootstrapContinuationModelError::StateNodeCount);
                    }
                    state_node_bytes = state_node_bytes
                        .checked_add(value.len())
                        .ok_or(BootstrapContinuationModelError::StateNodeByteOverflow)?;
                    if state_node_bytes > state_node_limits.max_total_bytes() {
                        return Err(BootstrapContinuationModelError::StateNodeBytes);
                    }
                    insert_unique(&mut state_nodes, key, value.to_vec(), kind)?;
                }
                BootstrapContinuationRecordKind::CommitteeMembers => {
                    let parsed = CommitteeMembers::decode(
                        value,
                        rules.widest_committee_limits().max_active_validators,
                    )?;
                    if parsed.root()? != key {
                        return Err(BootstrapContinuationModelError::CommitteeKeyMismatch);
                    }
                    insert_unique(&mut committee_members, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::Registration => {
                    let widest = rules.widest().admission().registration_limits();
                    let parsed = CutRegistrationRecord::decode(value, widest, widest.blocks)?;
                    if parsed.finalized_cut_id() != key {
                        return Err(BootstrapContinuationModelError::RegistrationKeyMismatch);
                    }
                    insert_unique(&mut registrations, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::RetainedWork => {
                    let parsed = BootstrapRetainedWork::decode(key, value, rules)?;
                    insert_unique(&mut retained_work, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::AvailableWork => {
                    let parsed = AvailableWorkRecord::decode_for_block(key, value, rules)?;
                    insert_unique(&mut available_work, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::SettlementState => {
                    let parsed = SettlementStateRecord::from_bytes(value)?;
                    if parsed.commitment() != key {
                        return Err(BootstrapContinuationModelError::SettlementKeyMismatch);
                    }
                    insert_unique(&mut settlement_states, key, parsed, kind)?;
                }
                BootstrapContinuationRecordKind::PrivateAnchor => {
                    let parsed = CutCandidate::from_bytes(value)
                        .filter(|candidate| candidate.id() == key)
                        .ok_or(BootstrapContinuationModelError::PrivateAnchorKeyMismatch)?;
                    insert_unique(&mut private_anchors, key, parsed, kind)?;
                }
                // The closure reads each value through the root of the anchor that names it.
                BootstrapContinuationRecordKind::PrivateValue => {
                    insert_unique(&mut private_values, key, value.to_vec(), kind)?;
                }
            }
        }

        let model = Self {
            _metadata_reservation: admission,
            certified_cuts,
            daa_states,
            state_nodes,
            committee_members,
            registrations,
            retained_work,
            available_work,
            settlement_states,
            private_anchors,
            private_values,
        };
        model.require_direct_bindings()?;
        Ok(model)
    }

    /// Rejects missing and surplus data after the trusted installer derives its closure.
    pub fn require_exact_closure(
        &self,
        closure: &BootstrapContinuationClosure,
    ) -> Result<(), BootstrapContinuationModelError> {
        require_keys(
            self.certified_cuts.keys(),
            &closure.certified_cuts,
            BootstrapContinuationRecordKind::CertifiedCut,
        )?;
        require_keys(
            self.daa_states.keys(),
            &closure.daa_states,
            BootstrapContinuationRecordKind::DaaState,
        )?;
        require_keys(
            self.state_nodes.keys(),
            &closure.state_nodes,
            BootstrapContinuationRecordKind::StateNode,
        )?;
        require_keys(
            self.committee_members.keys(),
            &closure.committee_members,
            BootstrapContinuationRecordKind::CommitteeMembers,
        )?;
        require_keys(
            self.registrations.keys(),
            &closure.registrations,
            BootstrapContinuationRecordKind::Registration,
        )?;
        require_keys(
            self.retained_work.keys(),
            &closure.retained_work,
            BootstrapContinuationRecordKind::RetainedWork,
        )?;
        require_keys(
            self.available_work.keys(),
            &closure.available_work,
            BootstrapContinuationRecordKind::AvailableWork,
        )?;
        require_keys(
            self.settlement_states.keys(),
            &closure.settlement_states,
            BootstrapContinuationRecordKind::SettlementState,
        )?;
        require_keys(
            self.private_anchors.keys(),
            &closure.private_anchors,
            BootstrapContinuationRecordKind::PrivateAnchor,
        )?;
        require_keys(
            self.private_values.keys(),
            &closure.private_values,
            BootstrapContinuationRecordKind::PrivateValue,
        )
    }

    pub fn certified_cuts(&self) -> &BTreeMap<Hash384, ContinuationCut> {
        &self.certified_cuts
    }

    pub fn private_anchors(&self) -> &BTreeMap<Hash384, CutCandidate> {
        &self.private_anchors
    }

    pub fn private_values(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        &self.private_values
    }

    pub fn settlement_states(&self) -> &BTreeMap<Hash384, SettlementStateRecord> {
        &self.settlement_states
    }

    pub fn daa_states(&self) -> &BTreeMap<Hash384, DaaControllerStateRecord> {
        &self.daa_states
    }

    pub fn state_nodes(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        &self.state_nodes
    }

    pub fn committee_members(&self) -> &BTreeMap<Hash384, CommitteeMembers> {
        &self.committee_members
    }

    pub fn registrations(&self) -> &BTreeMap<Hash384, CutRegistrationRecord> {
        &self.registrations
    }

    pub fn retained_work(&self) -> &BTreeMap<Hash384, BootstrapRetainedWork> {
        &self.retained_work
    }

    pub fn available_work(&self) -> &BTreeMap<Hash384, AvailableWorkRecord> {
        &self.available_work
    }

    /// Requires payloads for every work item still named by the live queues.
    pub fn require_live_work_artifacts(
        &self,
        registrations: &[QueueEntry],
        availability: &[AvailabilityQueueEntry],
    ) -> Result<(), BootstrapContinuationModelError> {
        let mut registered = BTreeSet::new();
        for entry in registrations {
            let expected = entry.registered();
            let block_id = expected.block_id();
            registered.insert(block_id);
            let Some(work) = self.retained_work.get(&block_id) else {
                return Err(BootstrapContinuationModelError::LiveRetainedWorkMissing { block_id });
            };
            if !retained_matches_registration(work, *entry) {
                return Err(BootstrapContinuationModelError::LiveRetainedWorkMismatch { block_id });
            }
        }

        for entry in availability {
            let block_id = entry.descriptor().block_id();
            if registered.contains(&block_id) {
                return Err(BootstrapContinuationModelError::LiveWorkQueueOverlap { block_id });
            }
            let Some(work) = self.available_work.get(&block_id) else {
                return Err(BootstrapContinuationModelError::LiveAvailableWorkMissing { block_id });
            };
            if work.entry() != *entry {
                return Err(BootstrapContinuationModelError::LiveAvailableWorkMismatch {
                    block_id,
                });
            }
        }
        Ok(())
    }

    fn require_direct_bindings(&self) -> Result<(), BootstrapContinuationModelError> {
        let mut registered_work = BTreeMap::new();
        for registration in self.registrations.values() {
            let Some(cut) = self.certified_cuts.get(&registration.finalized_cut_id()) else {
                return Err(BootstrapContinuationModelError::RegistrationCutMismatch);
            };
            let commitment = cut.candidate().commitment();
            if commitment.height() != registration.finalized_height()
                || commitment.previous_cut_id() != registration.previous_cut_id()
                || commitment.registration_root() != registration.registration_root()
            {
                return Err(BootstrapContinuationModelError::RegistrationCutMismatch);
            }
            for (block_id, height) in registration.registrations() {
                if registered_work.insert(block_id, height).is_some() {
                    return Err(BootstrapContinuationModelError::RegistrationCutMismatch);
                }
            }
        }

        for (block_id, work) in &self.retained_work {
            if registered_work.get(block_id) != Some(&work.registration_height) {
                return Err(BootstrapContinuationModelError::RetainedWorkRegistrationMismatch);
            }
        }

        for cut in self.certified_cuts.values() {
            let root = cut.candidate().state().daa_root();
            if let Some(daa) = self.daa_states.get(&root) {
                daa.require_post_state_height(cut.candidate().commitment().height())?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_with_live_work(
        retained_work: BTreeMap<Hash384, BootstrapRetainedWork>,
        available_work: BTreeMap<Hash384, AvailableWorkRecord>,
    ) -> Self {
        Self {
            _metadata_reservation: crate::BootstrapMetadataReservation::for_test(u64::MAX),
            certified_cuts: BTreeMap::new(),
            daa_states: BTreeMap::new(),
            state_nodes: BTreeMap::new(),
            committee_members: BTreeMap::new(),
            registrations: BTreeMap::new(),
            retained_work,
            available_work,
            settlement_states: BTreeMap::new(),
            private_anchors: BTreeMap::new(),
            private_values: BTreeMap::new(),
        }
    }
}

impl BootstrapContinuationClosure {
    pub fn include_certified_cut(&mut self, key: Hash384) {
        self.certified_cuts.insert(key);
    }

    pub fn include_daa_state(&mut self, key: Hash384) {
        self.daa_states.insert(key);
    }

    pub fn include_state_node(&mut self, key: Hash384) {
        self.state_nodes.insert(key);
    }

    pub fn include_committee_members(&mut self, key: Hash384) {
        self.committee_members.insert(key);
    }

    pub fn include_registration(&mut self, key: Hash384) {
        self.registrations.insert(key);
    }

    pub fn include_retained_work(&mut self, key: Hash384) {
        self.retained_work.insert(key);
    }

    pub fn include_available_work(&mut self, key: Hash384) {
        self.available_work.insert(key);
    }

    pub fn include_private_anchor(&mut self, key: Hash384) {
        self.private_anchors.insert(key);
    }

    pub fn include_private_value(&mut self, key: Hash384) {
        self.private_values.insert(key);
    }

    pub fn include_settlement_state(&mut self, key: Hash384) {
        self.settlement_states.insert(key);
    }
}

impl BootstrapRetainedWork {
    pub fn from_retained_work(
        retained: &RetainedWork,
        rules: RuleSchedule,
    ) -> Result<Self, BootstrapContinuationModelError> {
        let (header, body, registration_height) = RetainedWork::decode(
            retained.block_id(),
            retained.header(),
            retained.body(),
            rules,
        )?;
        Ok(Self {
            header,
            body,
            registration_height,
        })
    }

    fn decode(
        block_id: Hash384,
        bytes: &[u8],
        rules: RuleSchedule,
    ) -> Result<Self, BootstrapContinuationModelError> {
        if bytes.len() < RETAINED_WORK_CONTINUATION_PREFIX_BYTES {
            return Err(BootstrapContinuationModelError::RetainedWorkLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed version field"));
        if version != RETAINED_WORK_CONTINUATION_VERSION {
            return Err(BootstrapContinuationModelError::RetainedWorkVersion(
                version,
            ));
        }
        let header_length =
            u32::from_be_bytes(bytes[2..6].try_into().expect("fixed header-length field")) as usize;
        let body_length =
            u32::from_be_bytes(bytes[6..10].try_into().expect("fixed body-length field")) as usize;
        let header_end = RETAINED_WORK_CONTINUATION_PREFIX_BYTES
            .checked_add(header_length)
            .ok_or(BootstrapContinuationModelError::RetainedWorkLength)?;
        let body_end = header_end
            .checked_add(body_length)
            .ok_or(BootstrapContinuationModelError::RetainedWorkLength)?;
        if header_length != RETAINED_HEADER_BYTES || body_end != bytes.len() {
            return Err(BootstrapContinuationModelError::RetainedWorkLength);
        }
        let (header, body, registration_height) = RetainedWork::decode(
            block_id,
            &bytes[RETAINED_WORK_CONTINUATION_PREFIX_BYTES..header_end],
            &bytes[header_end..body_end],
            rules,
        )?;
        Ok(Self {
            header,
            body,
            registration_height,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut header = Vec::with_capacity(RETAINED_HEADER_BYTES);
        header.extend_from_slice(&self.registration_height.to_be_bytes());
        header.extend_from_slice(&self.header.encode());
        let body = self.body.encode();
        let mut bytes =
            Vec::with_capacity(RETAINED_WORK_CONTINUATION_PREFIX_BYTES + header.len() + body.len());
        bytes.extend_from_slice(&RETAINED_WORK_CONTINUATION_VERSION.to_be_bytes());
        bytes.extend_from_slice(
            &u32::try_from(header.len())
                .expect("retained work header has a fixed continuation size")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(
            &u32::try_from(body.len())
                .expect("retained work body fits the work protocol limit")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&body);
        bytes
    }

    pub fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub fn body(&self) -> &WorkBody {
        &self.body
    }

    pub const fn registration_height(&self) -> u64 {
        self.registration_height
    }
}

fn retained_matches_registration(work: &BootstrapRetainedWork, entry: QueueEntry) -> bool {
    let registered = entry.registered();
    let authorizations = work
        .body()
        .transactions()
        .iter()
        .try_fold(0_u32, |total, transaction| {
            total.checked_add(transaction.signature_check_count())
        });
    work.registration_height() == entry.registration_height()
        && work.registration_height() == registered.registration_height()
        && work.header().block_id() == registered.block_id()
        && work.header().work_ref() == registered.work_ref()
        && u64::from(work.header().payload_length()) == registered.encoded_bytes()
        && work.header().payload_mass() == registered.logical_mass()
        && authorizations == Some(registered.authorizations())
}

fn hash_key(
    kind: BootstrapContinuationRecordKind,
    bytes: &[u8],
) -> Result<Hash384, BootstrapContinuationModelError> {
    let key: [u8; HASH_KEY_BYTES] =
        bytes
            .try_into()
            .map_err(|_| BootstrapContinuationModelError::KeyLength {
                kind,
                actual: bytes.len(),
            })?;
    Ok(Hash384(key))
}

fn insert_unique<T>(
    records: &mut BTreeMap<Hash384, T>,
    key: Hash384,
    value: T,
    kind: BootstrapContinuationRecordKind,
) -> Result<(), BootstrapContinuationModelError> {
    if records.insert(key, value).is_some() {
        return Err(BootstrapContinuationModelError::DuplicateKey { kind });
    }
    Ok(())
}

fn require_keys<'a>(
    actual: impl Iterator<Item = &'a Hash384>,
    expected: &BTreeSet<Hash384>,
    kind: BootstrapContinuationRecordKind,
) -> Result<(), BootstrapContinuationModelError> {
    actual
        .copied()
        .eq(expected.iter().copied())
        .then_some(())
        .ok_or(BootstrapContinuationModelError::ClosureMismatch { kind })
}
