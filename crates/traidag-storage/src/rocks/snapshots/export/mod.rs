use super::package_map_walk::PackageMapWalk;
use super::pending_snapshot_artifacts::SealedPendingSnapshotArtifact;
use super::{
    BootstrapContinuationExportError, CommitteeMembersStoreError, FinalizedStateLocator,
    FinalizedStateStoreError, FinalizedStateView, PendingSnapshotArtifactLimits, ReadView,
    SnapshotArtifactStoreError, SnapshotNodeSpool, SnapshotNodeSpoolError,
    SnapshotNodeSpoolVisitError, StateHistoryPin, TraiDagStore,
    finalized_state::StateNodeScanReader, schema,
};
use crate::{
    BootstrapBundlePackage, BootstrapBundlePackageError, BootstrapBundlePackageLimits,
    BootstrapBundlePackageWriter,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityQueue, EpochState, EpochStateError, GenesisDescriptor,
    MAX_SNAPSHOT_FRAMES_PER_SEGMENT, MAX_SNAPSHOT_SEGMENT_BYTES, RegistrationQueue, RuleSchedule,
    SegmentDescriptor, SegmentDescriptorError, SnapshotFrame, SnapshotFrameError,
    SnapshotFrameKind, SnapshotNamespace, SnapshotSegment, SnapshotSegmentError,
    SnapshotSemanticLimits, SnapshotStateNodeLimits, StateSnapshotManifest,
    StateSnapshotManifestError, collect_finalized_snapshot_nodes, encode_segment_frames,
    patricia::{MapError, NodeReader, StateMap, WalkError, WalkLimits},
    snapshot_walked_map,
    tsp2::{chain::Tsp2CommittedValues, snapshot_record_row_key},
    write_finalized_snapshot_nodes,
};
use thiserror::Error;

mod private_recovery;
mod records;

/// Local bounds for one detached, finalized-state snapshot export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotExportLimits {
    pending: PendingSnapshotArtifactLimits,
    semantic: SnapshotSemanticLimits,
}

/// A semantically checked detached snapshot. It does not authorize state restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportedSnapshotArtifact {
    inner: SealedPendingSnapshotArtifact,
    segments: Vec<SnapshotSegment>,
}

#[derive(Debug, Error)]
pub enum SnapshotExportError {
    #[error("snapshot segment index overflowed")]
    SegmentIndex,
    #[error("this node does not hold the row {0} of the record log")]
    RecordRowMissing(u64),
    #[error("snapshot private recovery history is missing or inconsistent")]
    PrivateRecovery,
    #[error(
        "this node keeps no anchor changes at height {height}; it writes packages once its own cuts cover the anchor window"
    )]
    AnchorChangesMissing { height: u64 },
    #[error(transparent)]
    StateHistory(#[from] super::StateHistoryError),
    #[error(transparent)]
    Store(#[from] super::StoreError),
    #[error("snapshot committee frames disagree for one committed root")]
    CommitteeConflict,
    #[error("a map the snapshot carries fails its walk: {0}")]
    WalkedMap(MapError),
    #[error("the node stops, and the package export ends unpublished")]
    Stopping,
    #[error(transparent)]
    Artifact(#[from] SnapshotArtifactStoreError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    CommitteeMembers(#[from] CommitteeMembersStoreError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    Nodes(#[from] tenrai_traidag::SnapshotStateNodeCollectionError),
    #[error(transparent)]
    AvailabilityQueue(#[from] tenrai_traidag::AvailabilityQueueError),
    #[error(transparent)]
    Frame(#[from] SnapshotFrameError),
    #[error(transparent)]
    Segment(#[from] SnapshotSegmentError),
    #[error(transparent)]
    Descriptor(#[from] SegmentDescriptorError),
    #[error(transparent)]
    Manifest(#[from] StateSnapshotManifestError),
    #[error(transparent)]
    Spool(#[from] SnapshotNodeSpoolError),
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
}

/// The limits, the earlier package and the directories of one package export.
pub struct SnapshotPackageJob<'a> {
    pub limits: SnapshotSemanticLimits,
    pub package_limits: BootstrapBundlePackageLimits,
    pub earlier: Option<&'a BootstrapBundlePackage>,
    pub scratch: &'a Path,
    pub root: &'a Path,
}

/// Failures while writing a snapshot package.
#[derive(Debug, Error)]
pub enum SnapshotPackageWriteError {
    #[error(transparent)]
    Snapshot(#[from] SnapshotExportError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Spool(#[from] SnapshotNodeSpoolError),
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationExportError),
}

impl SnapshotExportLimits {
    pub fn new(
        max_pending_artifacts: usize,
        max_artifact_bytes: u64,
        max_total_pending_bytes: u64,
        semantic: SnapshotSemanticLimits,
    ) -> Result<Self, SnapshotArtifactStoreError> {
        Ok(Self {
            pending: PendingSnapshotArtifactLimits::new(
                max_pending_artifacts,
                max_artifact_bytes,
                max_total_pending_bytes,
            )?,
            semantic,
        })
    }
}

impl ExportedSnapshotArtifact {
    pub const fn commitment(&self) -> Hash384 {
        self.inner.id().commitment()
    }

    pub const fn locator(&self) -> FinalizedStateLocator {
        self.inner.locator()
    }

    pub const fn manifest(&self) -> &StateSnapshotManifest {
        self.inner.manifest()
    }

    pub fn segments(&self) -> &[SnapshotSegment] {
        &self.segments
    }
}

impl TraiDagStore {
    /// Exports one finalized state into a detached, semantically sealed artifact.
    pub fn export_finalized_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        limits: SnapshotExportLimits,
    ) -> Result<ExportedSnapshotArtifact, SnapshotExportError> {
        let _guard = self
            .snapshot_export_lock
            .lock()
            .map_err(|_| SnapshotArtifactStoreError::LockPoisoned)?;
        for pending in self.incomplete_pending_snapshot_locators(genesis)? {
            if pending != locator {
                self.export_finalized_snapshot_inner(genesis, rules, pending, limits)?;
            }
        }
        self.export_finalized_snapshot_inner(genesis, rules, locator, limits)
    }

    /// Builds the snapshot of one finalized state for a package file without keeping a copy in
    /// this store; the package written from it is the only copy.
    pub fn export_package_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        limits: SnapshotSemanticLimits,
    ) -> Result<(StateSnapshotManifest, Vec<SnapshotSegment>), SnapshotExportError> {
        self.build_finalized_snapshot(genesis, rules, locator, limits)
    }

    fn export_finalized_snapshot_inner(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        limits: SnapshotExportLimits,
    ) -> Result<ExportedSnapshotArtifact, SnapshotExportError> {
        let (manifest, segments) =
            self.build_finalized_snapshot(genesis, rules, locator, limits.semantic)?;
        self.seal_exported_snapshot(genesis, rules, locator, limits, manifest, segments)
    }

    fn build_finalized_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        limits: SnapshotSemanticLimits,
    ) -> Result<(StateSnapshotManifest, Vec<SnapshotSegment>), SnapshotExportError> {
        let finalized = self.finalized_state_at(genesis, rules, locator)?;
        let records = self.snapshot_records(genesis, rules, locator, &finalized)?;
        let reader = finalized.state_nodes();
        let state_nodes = collect_finalized_snapshot_nodes(
            rules,
            records.state,
            finalized.settlement_record()?,
            &reader,
            limits.state_nodes(),
        )?;
        let mut segments = Vec::new();
        let manifest = records.write_segments(
            |segment| {
                segments.push(segment);
                Ok(())
            },
            |_, map, push| {
                walk_map_frames(map, &reader, limits.state_nodes(), push)
                    .map(|stats| stats.leaf_count())
            },
            |count, push| self.record_row_frames(count, None, push),
            |namespace, count, push| {
                self.private_recovery_frames(
                    namespace,
                    records.committed.as_ref(),
                    count,
                    locator,
                    None,
                    push,
                )
            },
            |push| {
                for (id, bytes) in state_nodes {
                    push(SnapshotFrame::new(SnapshotFrameKind::StateNode, id, bytes)?)?;
                }
                Ok(())
            },
            |push| {
                let lowest = self.anchor_change_floor_of(genesis, rules, locator)?;
                self.anchor_change_frames(lowest, locator, None, push)
                    .map(|_| ())
            },
        )?;
        Ok((manifest, segments))
    }

    fn snapshot_records(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        finalized: &FinalizedStateView<'_>,
    ) -> Result<SnapshotRecords, SnapshotExportError> {
        let state = finalized.state();
        let private = finalized.tsp2_values()?;
        Ok(SnapshotRecords {
            genesis,
            locator,
            state,
            queue: finalized.registration_queue()?,
            availability_queue: finalized.availability_queue()?,
            priority: finalized.proposer_priority_state()?.to_bytes(),
            committees: self.snapshot_committee_frames(
                genesis,
                rules,
                state,
                &finalized.state_nodes(),
            )?,
            emission: finalized.emission_record()?.as_bytes().to_vec(),
            daa: finalized.daa_record()?.as_bytes().to_vec(),
            settlement: finalized.settlement_record()?.to_bytes().to_vec(),
            accounting: finalized.emission_accounting_record()?.as_bytes().to_vec(),
            private: private.iter().flat_map(|values| values.values()).collect(),
            committed: private,
        })
    }

    /// Export finalized maps with bounded memory and reuse nodes from an earlier package.
    /// Hold `kept` until remaining reads use a store view. The caller cleans `root` and
    /// `scratch` if export fails.
    pub fn write_snapshot_package(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        job: SnapshotPackageJob<'_>,
        kept: StateHistoryPin<'_>,
    ) -> Result<BootstrapBundlePackage, SnapshotPackageWriteError> {
        let SnapshotPackageJob {
            limits,
            package_limits,
            earlier,
            scratch,
            root,
        } = job;
        self.export_goes_on()?;
        let finalized = self.finalized_state_at(genesis, rules, locator)?;
        let records = self.snapshot_records(genesis, rules, locator, &finalized)?;
        let lowest_change = self
            .anchor_change_floor_of(genesis, rules, locator)
            .map_err(SnapshotExportError::from)?;
        let began = Instant::now();
        let mut spool = SnapshotNodeSpool::create(scratch)?;
        write_finalized_snapshot_nodes(
            rules,
            records.state,
            finalized.settlement_record()?,
            &StateNodeScanReader {
                store: self,
                view: None,
            },
            limits.state_nodes(),
            &mut spool,
        )
        .map_err(SnapshotExportError::from)?;
        spool.seal()?;
        let spooled = began.elapsed();
        tracing::info!(
            height = locator.height(),
            seconds = spooled.as_secs(),
            "snapshot package: the nodes outside the walked maps are sorted"
        );
        self.export_goes_on()?;
        // The anchors below the snapshot are read while `kept` still holds their states.
        let continuation = self.export_bootstrap_continuation_with_snapshot_nodes(
            genesis,
            rules,
            locator,
            &spool,
            limits.state_nodes(),
            package_limits.continuation(),
        )?;
        let continued = began.elapsed();
        self.note_package_anchors_read(locator.height());
        // Export walks use this pinned view. Release old history at the node's
        // normal pace during the export to avoid a cleanup burst afterward.
        let view = self.read_view();
        drop(kept);
        #[cfg(any(test, feature = "test-support"))]
        self.run_package_view_hook();
        let reader = StateNodeScanReader {
            store: self,
            view: Some(&view),
        };

        let mut package =
            BootstrapBundlePackageWriter::begin(root, genesis, rules, package_limits)?;
        let manifest = records.write_segments(
            |segment| {
                self.export_goes_on()?;
                package.write_segment_beside(&segment, earlier)?;
                Ok(())
            },
            |namespace, map, push| {
                let height = locator.height();
                let walk = PackageMapWalk {
                    map,
                    namespace,
                    limits: limits.state_nodes(),
                    earlier,
                };
                walk.run(&reader, height, push)
                    .map(|stats| stats.leaf_count())
            },
            |count, push| self.record_row_frames(count, Some(&view), push),
            |namespace, count, push| {
                self.private_recovery_frames(
                    namespace,
                    records.committed.as_ref(),
                    count,
                    locator,
                    Some(&view),
                    push,
                )
            },
            |push| {
                spool
                    .for_each_node(|id, bytes| {
                        push(SnapshotFrame::new(
                            SnapshotFrameKind::StateNode,
                            id,
                            bytes.to_vec(),
                        )?)
                    })
                    .map_err(|error| match error {
                        SnapshotNodeSpoolVisitError::Spool(error) => error.into(),
                        SnapshotNodeSpoolVisitError::Visitor(error) => error,
                    })
            },
            |push| {
                let started = Instant::now();
                let changes =
                    self.anchor_change_frames(lowest_change, locator, Some(&view), push)?;
                tracing::info!(
                    height = locator.height(),
                    changes,
                    seconds = started.elapsed().as_secs(),
                    "snapshot package: anchor changes written"
                );
                Ok(())
            },
        )?;
        tracing::info!(
            height = locator.height(),
            segments = manifest.segments().len(),
            segments_seconds = (began.elapsed() - continued).as_secs(),
            continuation_seconds = (continued - spooled).as_secs(),
            continuation_bytes = continuation.encoded_bytes(),
            "snapshot package: written"
        );
        spool.close_and_remove()?;
        Ok(package.finish(&manifest, &continuation, finalized.head())?)
    }

    /// Check for shutdown before the next export phase or segment.
    fn export_goes_on(&self) -> Result<(), SnapshotExportError> {
        if self.walks_stopped() {
            return Err(SnapshotExportError::Stopping);
        }
        Ok(())
    }

    /// The anchor changes from just below the snapshot down to its lowest anchor `lowest`, one
    /// record of this store per height; how many there were.
    fn anchor_change_frames(
        &self,
        lowest: u64,
        locator: FinalizedStateLocator,
        view: Option<&ReadView<'_>>,
        push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
    ) -> Result<u64, SnapshotExportError> {
        let mut count = 0_u64;
        for height in (lowest..locator.height()).rev() {
            let changes = self
                .anchor_changes_at(height, view)?
                .ok_or(SnapshotExportError::AnchorChangesMissing { height })?;
            for change in changes {
                push(SnapshotFrame::new(
                    SnapshotFrameKind::AnchorChange,
                    Hash384(change.key()),
                    change.encode_value(),
                )?)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// The record log up to `count`, row by row in index order. Every node holds it whole.
    fn record_row_frames(
        &self,
        count: u64,
        view: Option<&ReadView<'_>>,
        push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        for index in 0..count {
            let row = self
                .get_value_uncached(schema::CF_TSP2_HISTORY_META, &index.to_be_bytes(), view)
                .map_err(FinalizedStateStoreError::from)?
                .ok_or(SnapshotExportError::RecordRowMissing(index))?;
            push(SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                snapshot_record_row_key(index),
                row,
            )?)?;
        }
        Ok(())
    }

    fn seal_exported_snapshot(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        limits: SnapshotExportLimits,
        manifest: StateSnapshotManifest,
        segments: Vec<SnapshotSegment>,
    ) -> Result<ExportedSnapshotArtifact, SnapshotExportError> {
        let id = self.begin_pending_snapshot_artifact(
            genesis,
            rules,
            locator,
            manifest,
            limits.pending,
        )?;
        match self.seal_pending_snapshot_artifact(genesis, rules, id) {
            Ok(()) => {}
            Err(SnapshotArtifactStoreError::SegmentMissing) => {
                for segment in &segments {
                    self.append_pending_snapshot_segment(genesis, id, segment)?;
                }
                self.seal_pending_snapshot_artifact(genesis, rules, id)?;
            }
            Err(error) => return Err(error.into()),
        }
        self.seal_pending_snapshot_artifact_semantics(genesis, rules, id, limits.semantic)?;
        let inner = self.load_semantically_sealed_pending_snapshot_artifact(genesis, rules, id)?;
        Ok(ExportedSnapshotArtifact { inner, segments })
    }

    fn snapshot_committee_frames(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        state: tenrai_traidag::StateCommitment,
        reader: &super::StateNodeReader<'_>,
    ) -> Result<BTreeMap<Hash384, Vec<u8>>, SnapshotExportError> {
        let snapshots = EpochState::from_root(state.epoch_state_root())
            .snapshots_for_finalized_height(rules, reader, state.height())?;
        let mut frames = BTreeMap::new();
        for snapshot in snapshots {
            let root = snapshot.committee_members_root();
            let encoded = self
                .resolve_committee_members_read_only(genesis, rules, &snapshot)?
                .encode();
            if let Some(existing) = frames.insert(root, encoded.clone())
                && existing != encoded
            {
                return Err(SnapshotExportError::CommitteeConflict);
            }
        }
        Ok(frames)
    }
}

struct SnapshotRecords {
    genesis: GenesisDescriptor,
    locator: FinalizedStateLocator,
    state: tenrai_traidag::StateCommitment,
    queue: RegistrationQueue,
    availability_queue: AvailabilityQueue,
    priority: Vec<u8>,
    committees: BTreeMap<Hash384, Vec<u8>>,
    emission: Vec<u8>,
    daa: Vec<u8>,
    settlement: Vec<u8>,
    accounting: Vec<u8>,
    private: BTreeMap<Hash384, Vec<u8>>,
    committed: Option<Tsp2CommittedValues>,
}

/// Hands out the nodes of a walked map in the order of its walk, with what stayed unchanged taken
/// from the same map in an earlier package.
pub(super) fn walk_map_frames_beside<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: SnapshotStateNodeLimits,
    earlier: impl FnMut() -> Option<(Hash384, Vec<u8>)>,
    push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
) -> Result<(tenrai_traidag::patricia::WalkStats, u64), SnapshotExportError> {
    map.visit_reachable_nodes_beside(
        reader,
        WalkLimits::new(limits.max_nodes(), limits.max_nodes()),
        earlier,
        |id, bytes| push(SnapshotFrame::new(SnapshotFrameKind::StateNode, id, bytes)?),
    )
    .map_err(|error| match error {
        WalkError::Map(error) => SnapshotExportError::WalkedMap(error),
        WalkError::Visitor(error) => error,
    })
}

/// Hands out the nodes of a walked map in the order of its walk.
pub(super) fn walk_map_frames<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: SnapshotStateNodeLimits,
    push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
) -> Result<tenrai_traidag::patricia::WalkStats, SnapshotExportError> {
    map.visit_reachable_nodes(
        reader,
        WalkLimits::new(limits.max_nodes(), limits.max_nodes()),
        |id, bytes| push(SnapshotFrame::new(SnapshotFrameKind::StateNode, id, bytes)?),
    )
    .map_err(|error| match error {
        WalkError::Map(error) => SnapshotExportError::WalkedMap(error),
        WalkError::Visitor(error) => error,
    })
}
