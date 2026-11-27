use crate::{
    AvailabilityQueue, AvailabilityQueueError, CommitteeError, CommitteeMembers,
    DaaControllerStateRecord, DaaStateRecordError, EmissionAccountingRecord,
    EmissionAccountingRecordError, EmissionStateRecord, EmissionStateRecordError, QueueError,
    RegistrationQueue, RuleSchedule, RuleSetId, SegmentDescriptor, SettlementError,
    SettlementLimits, SettlementLimitsError, SettlementState, SettlementStateRecord,
    SettlementStateRecordError, SnapshotFrameError, SnapshotFrameKind, SnapshotFrameVisitError,
    SnapshotNamespace, SnapshotPayloadError, SnapshotPayloadLayout, SnapshotSegment,
    SnapshotSegmentError, StateSnapshotManifest, visit_segment_frames,
};
use thiserror::Error;

/// Record checks layered on top of the structural snapshot layout.
#[derive(Debug)]
pub struct SnapshotRecordLayout<'a> {
    rules: RuleSchedule,
    manifest: &'a StateSnapshotManifest,
    payload: SnapshotPayloadLayout<'a>,
    records: DirectRecordPresence,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotRecordError {
    #[error("snapshot records do not match the active consensus profile")]
    ProfileMismatch,
    #[error("snapshot {namespace:?} record does not match its committed root")]
    Commitment { namespace: SnapshotNamespace },
    #[error("snapshot is missing its required {namespace:?} record")]
    MissingRecord { namespace: SnapshotNamespace },
    #[error("snapshot emission accounting is at another finalized height")]
    AccountingHeight,
    #[error("snapshot DAA record does not match the active profile")]
    DaaProfileMismatch,
    #[error("snapshot committee-member frame does not match its key")]
    CommitteeMembersRoot,
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    AvailabilityQueue(#[from] AvailabilityQueueError),
    #[error(transparent)]
    Emission(#[from] EmissionStateRecordError),
    #[error(transparent)]
    Daa(#[from] DaaStateRecordError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error(transparent)]
    SettlementRecord(#[from] SettlementStateRecordError),
    #[error(transparent)]
    SettlementLimits(#[from] SettlementLimitsError),
    #[error(transparent)]
    Accounting(#[from] EmissionAccountingRecordError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
    #[error(transparent)]
    Payload(#[from] SnapshotPayloadError),
    #[error(transparent)]
    Segment(#[from] SnapshotSegmentError),
    #[error(transparent)]
    Frame(#[from] SnapshotFrameError),
}

#[derive(Clone, Copy, Debug, Default)]
struct DirectRecordPresence {
    queue: bool,
    availability_queue: bool,
    emission: bool,
    daa: bool,
    settlement: bool,
    accounting: bool,
}

impl<'a> SnapshotRecordLayout<'a> {
    pub fn new(
        rules: RuleSchedule,
        manifest: &'a StateSnapshotManifest,
    ) -> Result<Self, SnapshotRecordError> {
        if !rules_match(rules, manifest) {
            return Err(SnapshotRecordError::ProfileMismatch);
        }
        Ok(Self {
            rules,
            manifest,
            payload: SnapshotPayloadLayout::new(manifest),
            records: DirectRecordPresence::default(),
        })
    }

    /// Accepts one complete segment without advancing either layout on failure.
    pub fn accept_segment(&mut self, segment: &SnapshotSegment) -> Result<(), SnapshotRecordError> {
        let descriptor = self
            .payload
            .next_descriptor()
            .ok_or(SnapshotRecordError::Payload(
                SnapshotPayloadError::UnexpectedSegment,
            ))?;
        segment.require_descriptor(descriptor)?;

        let mut records = self.records;
        validate_segment_records(self.rules, self.manifest, descriptor, segment, &mut records)?;
        self.payload.accept_segment(segment)?;
        self.records = records;
        Ok(())
    }

    /// Confirms the complete payload and all required direct records.
    pub fn finish(self) -> Result<(), SnapshotRecordError> {
        self.payload.finish()?;
        self.records.require_complete(self.manifest)
    }
}

impl DirectRecordPresence {
    fn require_complete(self, manifest: &StateSnapshotManifest) -> Result<(), SnapshotRecordError> {
        if !self.queue && manifest.state().queue_root() != RegistrationQueue::default().root() {
            return Err(SnapshotRecordError::MissingRecord {
                namespace: SnapshotNamespace::RegistrationQueue,
            });
        }
        if !self.availability_queue
            && manifest.state().availability_queue_root() != AvailabilityQueue::empty_root()
        {
            return Err(SnapshotRecordError::MissingRecord {
                namespace: SnapshotNamespace::AvailabilityQueue,
            });
        }
        for (present, namespace) in [
            (self.emission, SnapshotNamespace::Emission),
            (self.daa, SnapshotNamespace::Daa),
            (self.settlement, SnapshotNamespace::Settlement),
            (self.accounting, SnapshotNamespace::EmissionAccounting),
        ] {
            if !present {
                return Err(SnapshotRecordError::MissingRecord { namespace });
            }
        }
        Ok(())
    }
}

/// A snapshot carries the rules of its own height.
fn rules_match(rules: RuleSchedule, manifest: &StateSnapshotManifest) -> bool {
    rules.network() == manifest.network()
        && rules.chain_id() == manifest.chain_id()
        && rules.expects(
            manifest.anchor_height(),
            RuleSetId {
                protocol_version: manifest.protocol_version(),
                params_hash: manifest.params_hash(),
            },
        )
}

fn validate_segment_records(
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    descriptor: SegmentDescriptor,
    segment: &SnapshotSegment,
    records: &mut DirectRecordPresence,
) -> Result<(), SnapshotRecordError> {
    let profile = rules.at(manifest.anchor_height());
    let namespace = descriptor.namespace();
    if !namespace.frames_in_key_order() {
        return Ok(());
    }
    let root = descriptor.namespace_root();
    visit_segment_frames(namespace, segment.bytes(), |kind, key, value| {
        match (namespace, kind) {
            (SnapshotNamespace::RegistrationQueue, SnapshotFrameKind::DirectValue) => {
                RegistrationQueue::load(value, profile.queue_limits(), root)?;
                records.queue = true;
            }
            (SnapshotNamespace::AvailabilityQueue, SnapshotFrameKind::DirectValue) => {
                AvailabilityQueue::load(value, profile.availability_queue_limits(), root)?;
                records.availability_queue = true;
            }
            (SnapshotNamespace::Emission, SnapshotFrameKind::EmissionRecord) => {
                let record = EmissionStateRecord::from_bytes(value)?;
                require_root(namespace, record.commitment(), root)?;
                record.state(profile.emission())?;
                record.require_height(manifest.anchor_height())?;
                records.emission = true;
            }
            (SnapshotNamespace::Daa, SnapshotFrameKind::DaaRecord) => {
                let record = DaaControllerStateRecord::from_bytes(value)?;
                require_root(namespace, record.commitment(), root)?;
                let state = record.state()?;
                if state.parameters() != profile.daa()
                    || state.capacity_profile() != profile.admission()
                    || state.controller_segment_id() != profile.controller_segment_id()
                    || state.capacity_profile_id() != profile.admission().profile_id()
                {
                    return Err(SnapshotRecordError::DaaProfileMismatch);
                }
                record.require_post_state_height(manifest.anchor_height())?;
                records.daa = true;
            }
            (SnapshotNamespace::Settlement, SnapshotFrameKind::DirectValue) => {
                let record = SettlementStateRecord::from_bytes(value)?;
                require_root(namespace, record.commitment(), root)?;
                SettlementState::from_record(SettlementLimits::from_profile(profile)?, record)?;
                records.settlement = true;
            }
            (SnapshotNamespace::EmissionAccounting, SnapshotFrameKind::DirectValue) => {
                let record = EmissionAccountingRecord::from_bytes(value)?;
                require_root(namespace, record.commitment(), root)?;
                let accounting = record.accounting(profile.emission(), manifest.chain_id())?;
                if accounting.last_applied_schedule_height() != manifest.anchor_height() {
                    return Err(SnapshotRecordError::AccountingHeight);
                }
                records.accounting = true;
            }
            (SnapshotNamespace::EpochState, SnapshotFrameKind::CommitteeMembers) => {
                let members = CommitteeMembers::decode(
                    value,
                    rules.widest_committee_limits().max_active_validators,
                )?;
                if members.root()? != key {
                    return Err(SnapshotRecordError::CommitteeMembersRoot);
                }
            }
            _ => {}
        }
        Ok(())
    })
    .map_err(map_visit_error)
}

fn require_root(
    namespace: SnapshotNamespace,
    actual: tenrai_primitives::Hash384,
    expected: tenrai_primitives::Hash384,
) -> Result<(), SnapshotRecordError> {
    if actual != expected {
        return Err(SnapshotRecordError::Commitment { namespace });
    }
    Ok(())
}

fn map_visit_error(error: SnapshotFrameVisitError<SnapshotRecordError>) -> SnapshotRecordError {
    match error {
        SnapshotFrameVisitError::Frame(error) => SnapshotRecordError::Frame(error),
        SnapshotFrameVisitError::Visitor(error) => error,
    }
}

#[cfg(test)]
#[path = "tests/snapshot_records.rs"]
mod tests;
