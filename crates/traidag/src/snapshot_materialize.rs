use crate::anchor_changes::{AnchorChange, AnchorChangeOrder};
use crate::patricia::{Child, Key, MapValue, Node, StateMap, WalkLimits, walk::TreeWalk};
use crate::snapshot_semantic::{SnapshotSemanticError, SnapshotSemanticLimits};
use crate::tsp2::chain::Tsp2CommittedValues;
use crate::tsp2::recipient_record_log::Tsp2RecordLogReplay;
use crate::tsp2::{Tsp2NoteLogReplay, Tsp2NoteNullifier, Tsp2NullifierSet};
use crate::{
    AttendanceState, AvailabilityQueue, BlockStatus, CommitteeMembers, ConsensusProfile,
    EpochSnapshot, EpochState, KeyRegistry, PosState, ProposerPriorityState, RegistrationQueue,
    RuleSchedule, SettlementLimits, SettlementState, SettlementStateRecord, SnapshotFrameKind,
    SnapshotFrameVisitError, SnapshotNamespace, SnapshotRecordLayout, SnapshotSegment,
    SnapshotStateNodeError, SnapshotStateNodes, StateSnapshotManifest, UtxoMap,
    disabled_compute_root, ordered_index::OrderedIndexNodeReader, patricia::NodeReader,
    snapshot_walked_map, visit_segment_frames,
};
use crate::{ordered_index::OrderedIndexValidationLimits, patricia::ValidationLimits};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod private_recovery;
mod segments;
use segments::*;

/// The values one compute root names.
const PRIVATE_VALUES: usize = 4;

/// Reads state nodes from an isolated snapshot artifact.
pub trait SnapshotStateNodeReader: NodeReader + OrderedIndexNodeReader {}

impl<T> SnapshotStateNodeReader for T where T: NodeReader + OrderedIndexNodeReader {}

/// Receives snapshot nodes before their authenticated closure is checked.
pub trait SnapshotStateNodeSink: SnapshotStateNodeReader {
    type Error: StdError + 'static;

    fn insert_state_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Takes a node of a map whose walk has already checked it. Walks reach each node once, so
    /// the sink need not look for it, and it is outside the closure check.
    fn insert_walked_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Takes the next row of the record log. The log as a whole is checked at the end.
    fn insert_record_row(&mut self, index: u64, row: &[u8]) -> Result<(), Self::Error>;

    /// Takes the next change that leads from the snapshot's state down to an anchor state, in the
    /// order checked on arrival. Recovery applies them once the snapshot itself is whole.
    fn insert_anchor_change(
        &mut self,
        index: u64,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), Self::Error>;

    /// Takes a canonical note or spend recovery row, rejecting duplicate raw nullifiers.
    fn insert_private_recovery_row(
        &mut self,
        namespace: SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), Self::Error>;

    /// Visits raw spends with bounded memory after all state nodes have been flushed.
    fn visit_private_spend_rows(
        &self,
        visit: &mut dyn FnMut(Hash384, &[u8]),
    ) -> Result<(), Self::Error>;

    fn begin_closure_check(&self) -> Result<(), Self::Error>;

    fn require_complete_closure(&self) -> Result<(), Self::Error>;
}

/// Errors from generic snapshot-node storage during semantic validation.
#[derive(Debug, Error)]
pub enum SnapshotPayloadSinkError<E: StdError + 'static> {
    #[error(transparent)]
    Semantic(#[from] SnapshotSemanticError),
    #[error("snapshot state-node sink rejected a node")]
    Insert(#[source] E),
    #[error("snapshot state-node sink could not begin closure validation")]
    BeginClosure(#[source] E),
    #[error("snapshot state-node closure is incomplete")]
    Closure(#[source] E),
}

/// Snapshot records independent of the state-node backing store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedSnapshotMetadata {
    manifest_commitment: Hash384,
    state: crate::StateCommitment,
    active_committee: crate::ActiveCommittee,
    /// Every committee the state's epoch snapshots record, each checked against the state.
    committees: Vec<crate::ActiveCommittee>,
    registration_queue: Option<Vec<u8>>,
    availability_queue: Option<Vec<u8>>,
    proposer_priority: Vec<u8>,
    settlement: Vec<u8>,
    emission: Vec<u8>,
    daa: Vec<u8>,
    emission_accounting: Vec<u8>,
    committee_members: BTreeMap<Hash384, Vec<u8>>,
    private_values: BTreeMap<Hash384, Vec<u8>>,
}

/// Snapshot records ready to be installed into an isolated recovery store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedSnapshotPayload {
    metadata: ValidatedSnapshotMetadata,
    state_nodes: BTreeMap<Hash384, Vec<u8>>,
    record_rows: BTreeMap<u64, Vec<u8>>,
    private_recovery_rows: BTreeMap<(SnapshotNamespace, Hash384), Vec<u8>>,
    anchor_changes: Vec<(Hash384, Vec<u8>)>,
}

#[derive(Debug, Default)]
struct CapturedFrames {
    node_count: usize,
    node_bytes: usize,
    walking: Option<WalkedMap>,
    walked: BTreeSet<SnapshotNamespace>,
    queue: Option<Vec<u8>>,
    availability_queue: Option<Vec<u8>>,
    proposer_priority: Option<Vec<u8>>,
    settlement: Option<Vec<u8>>,
    emission: Option<Vec<u8>>,
    daa: Option<Vec<u8>>,
    emission_accounting: Option<Vec<u8>>,
    committees: BTreeMap<Hash384, (CommitteeMembers, Vec<u8>)>,
    private_values: BTreeMap<Hash384, Vec<u8>>,
    record_log: Tsp2RecordLogReplay,
    note_log: Tsp2NoteLogReplay,
    private_nullifier_leaves: u64,
    private_spend_rows: u64,
    anchor_order: Option<AnchorChangeOrder>,
    anchor_changes: u64,
}

/// The walk of one map whose nodes arrive in its order, with every check a walk of a store makes.
#[derive(Debug)]
struct WalkedMap {
    namespace: SnapshotNamespace,
    map: Option<StateMap>,
    limits: WalkLimits,
    walk: Option<TreeWalk>,
    leaves: u64,
}

impl WalkedMap {
    fn accept(&mut self, key: Hash384, value: &[u8]) -> Result<(), SnapshotSemanticError> {
        let namespace = self.namespace;
        let disordered = || SnapshotSemanticError::WalkedNodes { namespace };
        let walk = match &mut self.walk {
            Some(walk) => walk,
            None => {
                let map = self.map.as_ref().ok_or_else(disordered)?;
                if key != map.root() {
                    return Err(disordered());
                }
                // The root commits to the sum of its leaves.
                let total = Node::decode(map.config(), key, value)
                    .and_then(|node| node.subtotal())
                    .map_err(SnapshotSemanticError::WalkedMap)?;
                self.walk.insert(
                    TreeWalk::new(map.config(), Child::new(key, total), self.limits)
                        .map_err(SnapshotSemanticError::WalkedMap)?,
                )
            }
        };
        let next = walk.next_node().map_err(SnapshotSemanticError::WalkedMap)?;
        if next != Some(key) {
            return Err(disordered());
        }
        let leaf = walk
            .accept_node(value)
            .map_err(SnapshotSemanticError::WalkedMap)?;
        if let Some((key, value)) = leaf {
            check_walked_leaf(namespace, key, &value)?;
            self.leaves += 1;
        }
        Ok(())
    }

    /// The whole map came: a walk with no node left, or an empty map that never needed one.
    fn finish(mut self) -> Result<(), SnapshotSemanticError> {
        let incomplete = SnapshotSemanticError::WalkedNodes {
            namespace: self.namespace,
        };
        let Some(mut walk) = self.walk.take() else {
            return match &self.map {
                Some(map) if !map.is_empty() => Err(incomplete),
                _ => Ok(()),
            };
        };
        if walk
            .next_node()
            .map_err(SnapshotSemanticError::WalkedMap)?
            .is_some()
        {
            return Err(incomplete);
        }
        walk.finish().map_err(SnapshotSemanticError::WalkedMap)?;
        Ok(())
    }
}

/// What a leaf of a walked map must hold, the same as a walk of the map in a store checks.
fn check_walked_leaf(
    namespace: SnapshotNamespace,
    key: Key,
    value: &MapValue,
) -> Result<(), SnapshotSemanticError> {
    match namespace {
        SnapshotNamespace::Utxo => UtxoMap::check_leaf(key, value)?,
        SnapshotNamespace::KeyRegistry => KeyRegistry::check_leaf(key, value)?,
        SnapshotNamespace::BlockStatus => BlockStatus::check_leaf(key, value)?,
        SnapshotNamespace::PrivateNullifiers => Tsp2CommittedValues::check_nullifier_leaf(value)?,
        SnapshotNamespace::PrivateRecipients => Tsp2CommittedValues::check_recipient_leaf(value)?,
        _ => return Err(SnapshotSemanticError::WalkedNodes { namespace }),
    }
    Ok(())
}

/// Incrementally validates a manifest-bound snapshot with a caller-owned node sink.
#[derive(Debug)]
pub struct SnapshotPayloadSinkVerifier<'a, S: SnapshotStateNodeSink> {
    rules: RuleSchedule,
    manifest: &'a StateSnapshotManifest,
    limits: SnapshotSemanticLimits,
    records: SnapshotRecordLayout<'a>,
    captured: CapturedFrames,
    sink: S,
    encoded_bytes: u64,
}

/// Compatibility wrapper that retains snapshot state nodes in memory.
#[derive(Debug)]
pub struct SnapshotPayloadVerifier<'a> {
    inner: SnapshotPayloadSinkVerifier<'a, SnapshotStateNodes>,
}

impl SnapshotStateNodeSink for SnapshotStateNodes {
    type Error = SnapshotStateNodeError;

    fn insert_state_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.insert(id, bytes)
    }

    fn insert_walked_node(&mut self, id: Hash384, bytes: &[u8]) -> Result<(), Self::Error> {
        self.insert_walked(id, bytes)
    }

    fn insert_record_row(&mut self, index: u64, row: &[u8]) -> Result<(), Self::Error> {
        self.insert_record_row(index, row);
        Ok(())
    }

    fn insert_anchor_change(
        &mut self,
        _index: u64,
        key: Hash384,
        value: &[u8],
    ) -> Result<(), Self::Error> {
        self.insert_anchor_change(key, value);
        Ok(())
    }

    fn insert_private_recovery_row(
        &mut self,
        namespace: SnapshotNamespace,
        key: Hash384,
        row: &[u8],
    ) -> Result<(), Self::Error> {
        self.insert_private_recovery_row(namespace, key, row)
    }

    fn visit_private_spend_rows(
        &self,
        visit: &mut dyn FnMut(Hash384, &[u8]),
    ) -> Result<(), Self::Error> {
        for ((namespace, key), row) in self.private_recovery_rows() {
            if *namespace == SnapshotNamespace::PrivateSpendLog {
                visit(*key, row);
            }
        }
        Ok(())
    }

    fn begin_closure_check(&self) -> Result<(), Self::Error> {
        self.clear_visited();
        Ok(())
    }

    fn require_complete_closure(&self) -> Result<(), Self::Error> {
        Self::require_complete_closure(self)
    }
}

/// Validates a snapshot and retains only records needed by recovery.
pub fn materialize_snapshot_payload(
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    segments: &[SnapshotSegment],
    limits: SnapshotSemanticLimits,
) -> Result<ValidatedSnapshotPayload, SnapshotSemanticError> {
    let mut verifier = SnapshotPayloadVerifier::new(rules, manifest, limits)?;
    for segment in segments {
        verifier = verifier.accept_segment(segment)?;
    }
    verifier.finish()
}

impl<'a, S: SnapshotStateNodeSink> SnapshotPayloadSinkVerifier<'a, S> {
    pub fn new(
        rules: RuleSchedule,
        manifest: &'a StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
        sink: S,
    ) -> Result<Self, SnapshotPayloadSinkError<S::Error>> {
        Ok(Self {
            rules,
            manifest,
            limits,
            records: SnapshotRecordLayout::new(rules, manifest)
                .map_err(SnapshotSemanticError::from)?,
            captured: CapturedFrames::default(),
            sink,
            encoded_bytes: 0,
        })
    }

    /// Accepts the next complete segment. An error rejects this stream.
    pub fn accept_segment(
        mut self,
        segment: &SnapshotSegment,
    ) -> Result<Self, SnapshotPayloadSinkError<S::Error>> {
        let encoded_bytes = self
            .encoded_bytes
            .checked_add(u64::try_from(segment.bytes().len()).expect("segment length fits u64"))
            .ok_or(SnapshotSemanticError::EncodedBytesOverflow)?;
        if encoded_bytes > self.limits.max_encoded_bytes() {
            return Err(SnapshotSemanticError::EncodedBytesLimit.into());
        }
        self.records
            .accept_segment(segment)
            .map_err(SnapshotSemanticError::from)?;
        self.captured.accept_segment(
            segment,
            self.rules,
            self.manifest,
            self.limits,
            &mut self.sink,
        )?;
        self.encoded_bytes = encoded_bytes;
        Ok(self)
    }

    /// Completes semantic validation and returns the verified sink.
    pub fn finish(
        mut self,
    ) -> Result<(S, ValidatedSnapshotMetadata), SnapshotPayloadSinkError<S::Error>> {
        self.records.finish().map_err(SnapshotSemanticError::from)?;
        self.captured.require_all_walked()?;
        self.sink
            .begin_closure_check()
            .map_err(SnapshotPayloadSinkError::BeginClosure)?;
        let metadata =
            self.captured
                .validate(self.rules, self.manifest, self.limits, &self.sink)?;
        self.sink
            .require_complete_closure()
            .map_err(SnapshotPayloadSinkError::Closure)?;
        Ok((self.sink, metadata))
    }
}

impl<'a> SnapshotPayloadVerifier<'a> {
    pub fn new(
        rules: RuleSchedule,
        manifest: &'a StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
    ) -> Result<Self, SnapshotSemanticError> {
        let source = SnapshotStateNodes::empty(limits.state_nodes());
        Ok(Self {
            inner: SnapshotPayloadSinkVerifier::new(rules, manifest, limits, source)
                .map_err(map_memory_sink_error)?,
        })
    }

    /// Accepts the next complete segment. An error rejects this stream.
    pub fn accept_segment(
        mut self,
        segment: &SnapshotSegment,
    ) -> Result<Self, SnapshotSemanticError> {
        self.inner = self
            .inner
            .accept_segment(segment)
            .map_err(map_memory_sink_error)?;
        Ok(self)
    }

    /// Completes semantic validation after the final segment.
    pub fn finish(self) -> Result<ValidatedSnapshotPayload, SnapshotSemanticError> {
        let (source, metadata) = self.inner.finish().map_err(map_memory_sink_error)?;
        Ok(ValidatedSnapshotPayload::from_verified_parts(
            metadata, source,
        ))
    }
}

impl ValidatedSnapshotMetadata {
    pub const fn manifest_commitment(&self) -> Hash384 {
        self.manifest_commitment
    }

    pub const fn state(&self) -> crate::StateCommitment {
        self.state
    }

    pub const fn active_committee(&self) -> &crate::ActiveCommittee {
        &self.active_committee
    }

    /// The checked committee with this validator set, if the state still records it: the
    /// active one, the one before it and the incoming one.
    pub fn committee(&self, validator_set_id: Hash384) -> Option<&crate::ActiveCommittee> {
        self.committees
            .iter()
            .find(|committee| committee.validator_set_id() == validator_set_id)
    }

    pub fn matches_manifest(&self, manifest: &StateSnapshotManifest) -> bool {
        self.manifest_commitment == manifest.commitment() && self.state == manifest.state()
    }

    pub fn registration_queue(&self) -> Option<&[u8]> {
        self.registration_queue.as_deref()
    }

    pub fn availability_queue(&self) -> Option<&[u8]> {
        self.availability_queue.as_deref()
    }

    pub fn proposer_priority(&self) -> &[u8] {
        &self.proposer_priority
    }

    pub fn settlement(&self) -> &[u8] {
        &self.settlement
    }

    pub fn emission(&self) -> &[u8] {
        &self.emission
    }

    pub fn daa(&self) -> &[u8] {
        &self.daa
    }

    pub fn emission_accounting(&self) -> &[u8] {
        &self.emission_accounting
    }

    pub fn committee_members(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        &self.committee_members
    }

    /// The values the compute root names, by root; empty where no private rules run.
    pub fn private_values(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        &self.private_values
    }
}

impl ValidatedSnapshotPayload {
    pub(crate) fn from_verified_parts(
        metadata: ValidatedSnapshotMetadata,
        state_nodes: SnapshotStateNodes,
    ) -> Self {
        let (state_nodes, record_rows, private_recovery_rows, anchor_changes) =
            state_nodes.into_parts();
        Self {
            metadata,
            state_nodes,
            record_rows,
            private_recovery_rows,
            anchor_changes,
        }
    }

    pub fn metadata(&self) -> &ValidatedSnapshotMetadata {
        &self.metadata
    }

    pub const fn manifest_commitment(&self) -> Hash384 {
        self.metadata.manifest_commitment()
    }

    pub const fn state(&self) -> crate::StateCommitment {
        self.metadata.state()
    }

    pub const fn active_committee(&self) -> &crate::ActiveCommittee {
        self.metadata.active_committee()
    }

    pub fn matches_manifest(&self, manifest: &StateSnapshotManifest) -> bool {
        self.metadata.matches_manifest(manifest)
    }

    pub fn state_nodes(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        &self.state_nodes
    }

    /// The rows of the record log by index.
    pub fn record_rows(&self) -> &BTreeMap<u64, Vec<u8>> {
        &self.record_rows
    }

    /// Compact recovery rows that were checked against the snapshot's private roots.
    pub fn private_recovery_rows(&self) -> &BTreeMap<(SnapshotNamespace, Hash384), Vec<u8>> {
        &self.private_recovery_rows
    }

    /// The frames of the anchor changes, key and value, in the order they travelled in.
    pub fn anchor_changes(&self) -> &[(Hash384, Vec<u8>)] {
        &self.anchor_changes
    }

    pub fn registration_queue(&self) -> Option<&[u8]> {
        self.metadata.registration_queue()
    }

    pub fn availability_queue(&self) -> Option<&[u8]> {
        self.metadata.availability_queue()
    }

    pub fn proposer_priority(&self) -> &[u8] {
        self.metadata.proposer_priority()
    }

    pub fn settlement(&self) -> &[u8] {
        self.metadata.settlement()
    }

    pub fn emission(&self) -> &[u8] {
        self.metadata.emission()
    }

    pub fn daa(&self) -> &[u8] {
        self.metadata.daa()
    }

    pub fn emission_accounting(&self) -> &[u8] {
        self.metadata.emission_accounting()
    }

    pub fn committee_members(&self) -> &BTreeMap<Hash384, Vec<u8>> {
        self.metadata.committee_members()
    }
}

#[cfg(test)]
#[path = "tests/snapshot_materialize.rs"]
mod tests;
