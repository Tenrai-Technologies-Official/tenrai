use super::package_map_walk::PackageMapWalk;
use super::pending_snapshot_artifacts::SealedPendingSnapshotArtifact;
use super::{
    BootstrapContinuationExportError, CommitteeMembersStoreError, FinalizedStateLocator,
    FinalizedStateStoreError, FinalizedStateView, PackageExportHold, PendingSnapshotArtifactLimits,
    ReadView, SnapshotArtifactStoreError, SnapshotNodeSpool, SnapshotNodeSpoolError,
    SnapshotNodeSpoolVisitError, StateHistoryPin, TraiDagStore,
    finalized_state::StateNodeScanReader, schema,
};
use crate::{
    BootstrapBundlePackage, BootstrapBundlePackageError, BootstrapBundlePackageLimits,
    BootstrapBundlePackageWriter,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    AvailabilityQueue, EpochState, EpochStateError, GenesisDescriptor,
    MAX_SNAPSHOT_FRAMES_PER_SEGMENT, MAX_SNAPSHOT_SEGMENT_BYTES, RegistrationQueue, RuleSchedule,
    SegmentDescriptor, SegmentDescriptorError, SnapshotFrame, SnapshotFrameError,
    SnapshotFrameKind, SnapshotNamespace, SnapshotSegment, SnapshotSegmentError,
    SnapshotSemanticLimits, SnapshotStateNodeLimits, StateSnapshotManifest,
    StateSnapshotManifestError, collect_finalized_snapshot_nodes, encode_segment_frames,
    patricia::{
        MapError, NodeReader, StateMap, WalkError, WalkLimits,
        walk::{ResumedWalk, WalkMark},
    },
    snapshot_walked_map,
    tsp2::{chain::Tsp2CommittedValues, snapshot_record_row_key},
    write_finalized_snapshot_nodes,
};
use thiserror::Error;

mod private_recovery;
mod progress;
mod records;

use progress::ExportProgress;
use records::SegmentStart;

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
    #[error("the package export could not note how far it came: {0}")]
    Progress(std::io::Error),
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
    /// Progress file for the staged snapshot.
    pub progress: &'a Path,
    /// Ends this export at its next read once set; the store and its other walks go on.
    pub stop: &'a AtomicBool,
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
            |segment, _| {
                segments.push(segment);
                Ok(())
            },
            |_, map, push| {
                walk_map_frames(map, &reader, limits.state_nodes(), &mut |frame| {
                    push(frame, None)
                })
                .map(|stats| stats.leaf_count())
            },
            |count, push| self.record_row_frames(count, None, push),
            |namespace, count, push| {
                self.private_recovery_frames(
                    namespace,
                    records.committed.as_ref(),
                    count,
                    locator,
                    &StateNodeScanReader {
                        store: self,
                        view: None,
                        paced: false,
                        stop: None,
                    },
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
            start: SegmentStart::FRESH,
        })
    }

    /// Export finalized maps with bounded memory from this store. `kept` holds the states the
    /// export reads until the export's hold keeps them, also across a restart; the hold stays
    /// for the caller to release. On stopping, retain the package and progress file for
    /// resumption. The caller cleans up staging and scratch files on other errors.
    pub fn write_snapshot_package(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
        job: SnapshotPackageJob<'_>,
        kept: StateHistoryPin<'_>,
    ) -> Result<BootstrapBundlePackage, SnapshotPackageWriteError> {
        let stop = job.stop;
        match self.write_package(genesis, rules, locator, job, kept) {
            // Preserve progress on shutdown.
            Err(_) if self.walks_stopped() || stop.load(Ordering::Acquire) => {
                Err(SnapshotExportError::Stopping.into())
            }
            written => written,
        }
    }

    fn write_package(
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
            progress,
            stop,
        } = job;
        self.export_goes_on(stop)?;
        let finalized = self.finalized_state_at(genesis, rules, locator)?;
        let mut records = self.snapshot_records(genesis, rules, locator, &finalized)?;
        let lowest_change = self
            .anchor_change_floor_of(genesis, rules, locator)
            .map_err(SnapshotExportError::from)?;
        let floor = self
            .snapshot_state_floor(genesis, rules, locator)
            .map_err(SnapshotExportError::from)?
            .min(lowest_change);
        let began = Instant::now();
        let mut spool = SnapshotNodeSpool::create(scratch)?;
        write_finalized_snapshot_nodes(
            rules,
            records.state,
            finalized.settlement_record()?,
            &StateNodeScanReader {
                store: self,
                view: None,
                paced: false,
                stop: Some(stop),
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
        self.export_goes_on(stop)?;
        // The anchors below the snapshot are read while `kept` still holds their states.
        let continuation = self.export_bootstrap_continuation_with_snapshot_nodes(
            genesis,
            rules,
            locator,
            &spool,
            limits.state_nodes(),
            package_limits.continuation(),
            Some((
                scratch
                    .parent()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
                    .map_err(crate::BootstrapBundlePackageError::Io)?,
                stop,
            )),
        )?;
        let continued = began.elapsed();
        let hold = PackageExportHold::new(
            locator,
            floor,
            package_frames(&records.committees, continuation.commitment()),
        );
        // A hold that names the same start lets the export go on where it stopped.
        let resumable = self
            .package_export_hold()
            .map_err(SnapshotExportError::from)?
            == Some(hold);
        if !resumable {
            // What an export left under another hold is never gone on from under this one, also
            // after a crash right after the hold is written.
            if fs::symlink_metadata(progress).is_ok() {
                fs::remove_file(progress).map_err(SnapshotExportError::Progress)?;
            }
            if fs::symlink_metadata(root).is_ok() {
                fs::remove_dir_all(root).map_err(SnapshotExportError::Progress)?;
            }
            self.hold_package_export(hold)
                .map_err(SnapshotExportError::from)?;
        }
        self.note_package_anchors_read(locator.height());
        // The hold keeps what the export reads from here on, so the store releases the rest at
        // its own pace and keeps no view of its old files.
        drop(kept);
        #[cfg(any(test, feature = "test-support"))]
        self.run_package_view_hook();
        let reader = StateNodeScanReader {
            store: self,
            view: None,
            paced: true,
            stop: Some(stop),
        };

        let PackageStart {
            mut package,
            mut noted,
            mut from,
            kept: kept_segments,
        } = self.start_package(PackageAt {
            genesis,
            rules,
            locator,
            state: records.state,
            package_limits,
            root,
            progress,
            reader: &reader,
            limits: limits.state_nodes(),
            resumable,
        })?;
        let mut segments = kept_segments.len();
        let mut bytes: u64 = kept_segments
            .iter()
            .map(|descriptor| u64::from(descriptor.encoded_bytes()))
            .sum();
        tracing::info!(
            "exporting the snapshot package of cut {}{}{}",
            locator.height(),
            if segments > 0 {
                format!(", going on after {segments} segments an earlier run wrote")
            } else {
                String::new()
            },
            earlier
                .map(|package| format!(
                    "; the newest package here has {}",
                    crate::size_text(package.total_bytes())
                ))
                .unwrap_or_default()
        );
        let writing = Instant::now();
        let (mut told, written_before) = (writing, bytes);
        records.start = SegmentStart {
            kept: kept_segments,
            max_bytes: self.package_segment_bytes(),
        };
        #[cfg(any(test, feature = "test-support"))]
        let mut noted_here = 0_usize;
        let manifest = records.write_segments(
            |segment, mark| {
                self.export_goes_on(stop)?;
                package.write_segment_beside(&segment, earlier)?;
                segments += 1;
                bytes += segment.bytes().len() as u64;
                if told.elapsed() >= crate::BACKGROUND_PROGRESS_EVERY {
                    told = Instant::now();
                    tracing::info!(
                        "exporting the snapshot package of cut {}: {segments} segments with {}, {} written in this run",
                        locator.height(),
                        crate::size_text(bytes),
                        crate::amount_in(bytes - written_before, writing.elapsed())
                    );
                }
                if let Some(mark) = mark {
                    package.sync_segment_names()?;
                    noted
                        .record(&segment, mark)
                        .map_err(SnapshotExportError::Progress)?;
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        noted_here += 1;
                        if noted_here
                            == self
                                .package_test
                                .stop_after
                                .load(std::sync::atomic::Ordering::Acquire)
                        {
                            stop.store(true, Ordering::Release);
                        }
                    }
                }
                Ok(())
            },
            |namespace, map, push| {
                let height = locator.height();
                let walk = PackageMapWalk {
                    map,
                    namespace,
                    limits: limits.state_nodes(),
                    earlier,
                    from: match namespace {
                        SnapshotNamespace::Utxo => from.take(),
                        _ => None,
                    },
                };
                walk.run(&reader, height, &mut |frame, mark| push(frame, Some(mark)))
                    .map(|stats| stats.leaf_count())
            },
            |count, push| self.record_row_frames(count, None, push),
            |namespace, count, push| {
                self.private_recovery_frames(
                    namespace,
                    records.committed.as_ref(),
                    count,
                    locator,
                    &reader,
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
                let changes = self.anchor_change_frames(lowest_change, locator, None, push)?;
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
        Ok(package.finish_with_stop(&manifest, &continuation, finalized.head(), stop)?)
    }

    /// Reuse verified segments from the same snapshot when possible.
    fn start_package(&self, at: PackageAt<'_>) -> Result<PackageStart, SnapshotPackageWriteError> {
        let PackageAt {
            genesis,
            rules,
            locator,
            state,
            package_limits,
            root,
            progress,
            reader,
            limits,
            resumable,
        } = at;
        if resumable
            && let Some(mut found) = ExportProgress::found(progress, genesis, locator, state)
        {
            let resumed = BootstrapBundlePackageWriter::resume(
                root,
                genesis,
                rules,
                package_limits,
                &found.kept,
                &mut || {
                    self.step_aside_for_cuts();
                    !reader.stopped()
                },
            );
            let gone_on = match resumed {
                Ok((package, whole)) => {
                    found.keep(whole);
                    match found.mark() {
                        Some(mark) => snapshot_walked_map(SnapshotNamespace::Utxo, state, None)
                            .expect("every state carries the outputs map")
                            .resume_walk_after(reader, walk_limits(limits), mark)
                            .map(|from| (from, package))
                            .map_err(|error| error.to_string()),
                        None => Err("none of its segments holds what its notes name".to_owned()),
                    }
                }
                Err(error) => Err(error.to_string()),
            };
            match gone_on {
                Ok((from, package)) => {
                    let noted = ExportProgress::resume(progress, genesis, locator, &found)
                        .map_err(SnapshotExportError::Progress)?;
                    tracing::info!(
                        height = locator.height(),
                        segments = found.kept.len(),
                        "snapshot package: goes on after the segments of the outputs map a stopped export wrote; the node checks the package in full before it serves it"
                    );
                    #[cfg(any(test, feature = "test-support"))]
                    self.package_test
                        .went_on_after
                        .store(found.kept.len(), std::sync::atomic::Ordering::Release);
                    return Ok(PackageStart {
                        package,
                        noted,
                        from: Some(from),
                        kept: found.kept,
                    });
                }
                // Preserve progress if shutdown interrupts validation or traversal setup.
                Err(_) if reader.stopped() => return Err(SnapshotExportError::Stopping.into()),
                Err(error) => tracing::warn!(
                    height = locator.height(),
                    %error,
                    "snapshot package: what a stopped export left does not hold up; the export starts again"
                ),
            }
        }
        if fs::symlink_metadata(root).is_ok() {
            fs::remove_dir_all(root).map_err(SnapshotExportError::Progress)?;
        }
        let package = BootstrapBundlePackageWriter::begin(root, genesis, rules, package_limits)?;
        let noted = ExportProgress::create(progress, genesis, locator)
            .map_err(SnapshotExportError::Progress)?;
        #[cfg(any(test, feature = "test-support"))]
        self.package_test
            .went_on_after
            .store(0, std::sync::atomic::Ordering::Release);
        Ok(PackageStart {
            package,
            noted,
            from: None,
            kept: Vec::new(),
        })
    }

    /// How large a package segment may grow.
    fn package_segment_bytes(&self) -> usize {
        #[cfg(any(test, feature = "test-support"))]
        match self
            .package_test
            .segment_bytes
            .load(std::sync::atomic::Ordering::Acquire)
        {
            0 => {}
            bytes => return bytes,
        }
        MAX_SNAPSHOT_SEGMENT_BYTES as usize
    }

    /// Check for shutdown or the export's stop before the next export phase or segment.
    fn export_goes_on(&self, stop: &AtomicBool) -> Result<(), SnapshotExportError> {
        if self.walks_stopped() || stop.load(Ordering::Acquire) {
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

/// Snapshot and output paths for one export.
struct PackageAt<'a> {
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    locator: FinalizedStateLocator,
    state: tenrai_traidag::StateCommitment,
    package_limits: BootstrapBundlePackageLimits,
    root: &'a Path,
    progress: &'a Path,
    reader: &'a StateNodeScanReader<'a>,
    limits: SnapshotStateNodeLimits,
    /// The stored hold names this start, so what a stopped export left may be gone on from.
    resumable: bool,
}

/// Package writer, progress log and optional resumed walk.
struct PackageStart {
    package: BootstrapBundlePackageWriter,
    noted: ExportProgress,
    from: Option<ResumedWalk>,
    kept: Vec<SegmentDescriptor>,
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
    /// Start from scratch or continue after the verified prefix.
    start: SegmentStart,
}

const PACKAGE_FRAMES_DOMAIN: &[u8] = b"TRAI_PACKAGE_EXPORT_FRAMES";

/// What a package export read at its start beside the state its hold keeps: the committees it
/// carries and its continuation. A resumed export finds the same or starts again.
fn package_frames(committees: &BTreeMap<Hash384, Vec<u8>>, continuation: Hash384) -> Hash384 {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(1 + 2 * committees.len());
    parts.push(continuation.as_bytes());
    for (root, encoded) in committees {
        parts.push(root.as_bytes());
        parts.push(encoded);
    }
    sha384_domain_hash(PACKAGE_FRAMES_DOMAIN, &parts)
}

/// Takes the next node of a walked map as a frame, with how to mark it as the node a later walk
/// goes on after.
pub(super) type MarkedFramePush<'a> =
    dyn FnMut(SnapshotFrame, &dyn Fn() -> WalkMark) -> Result<(), SnapshotExportError> + 'a;

/// Hands out the nodes of a walked map in the order of its walk, from where `from` found an
/// earlier walk again when it is given, with what stayed unchanged taken from the same map in an
/// earlier package. Each node comes with how to mark it as the node a later walk goes on after.
pub(super) fn walk_map_frames_from<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: SnapshotStateNodeLimits,
    from: Option<ResumedWalk>,
    earlier: impl FnMut() -> Option<(Hash384, Vec<u8>)>,
    push: &mut MarkedFramePush<'_>,
) -> Result<(tenrai_traidag::patricia::WalkStats, u64), SnapshotExportError> {
    map.visit_reachable_nodes_beside_from(
        reader,
        walk_limits(limits),
        from,
        earlier,
        |id, bytes, mark| {
            push(
                SnapshotFrame::new(SnapshotFrameKind::StateNode, id, bytes)?,
                mark,
            )
        },
    )
    .map_err(|error| match error {
        WalkError::Map(error) => SnapshotExportError::WalkedMap(error),
        WalkError::Visitor(error) => error,
    })
}

/// The bounds of one walk of a map a snapshot carries.
pub(super) const fn walk_limits(limits: SnapshotStateNodeLimits) -> WalkLimits {
    WalkLimits::new(limits.max_nodes(), limits.max_nodes())
}

/// Hands out the nodes of a walked map in the order of its walk.
pub(super) fn walk_map_frames<R: NodeReader>(
    map: &StateMap,
    reader: &R,
    limits: SnapshotStateNodeLimits,
    push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
) -> Result<tenrai_traidag::patricia::WalkStats, SnapshotExportError> {
    map.visit_reachable_nodes(reader, walk_limits(limits), |id, bytes| {
        push(SnapshotFrame::new(SnapshotFrameKind::StateNode, id, bytes)?)
    })
    .map_err(|error| match error {
        WalkError::Map(error) => SnapshotExportError::WalkedMap(error),
        WalkError::Visitor(error) => error,
    })
}
