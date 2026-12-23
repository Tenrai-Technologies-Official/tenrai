use super::*;

pub(super) trait RecoveryWrite {
    fn put(
        &mut self,
        column: &'static str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), BootstrapInstallError>;

    fn delete(&mut self, column: &'static str, key: &[u8]) -> Result<(), BootstrapInstallError>;
}

pub(super) struct RecoveryWriteBatch<'a> {
    pub(super) store: &'a TraiDagStore,
    pub(super) batch: &'a mut WriteBatch,
}

impl<'a> RecoveryWriteBatch<'a> {
    pub(super) fn new(store: &'a TraiDagStore, batch: &'a mut WriteBatch) -> Self {
        Self { store, batch }
    }
}

impl RecoveryWrite for RecoveryWriteBatch<'_> {
    fn put(
        &mut self,
        column: &'static str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), BootstrapInstallError> {
        put_recovery_value(self.store, self.batch, column, key, value)
    }

    fn delete(&mut self, column: &'static str, key: &[u8]) -> Result<(), BootstrapInstallError> {
        self.batch.delete_cf(&self.store.cf(column)?, key);
        Ok(())
    }
}

pub(super) struct BoundedRecoveryWriteBatch<'a> {
    pub(super) store: &'a TraiDagStore,
    pub(super) batch: WriteBatch,
    pub(super) encoded_bytes: usize,
    pub(super) has_entries: bool,
    pub(super) logged: bool,
}

impl<'a> BoundedRecoveryWriteBatch<'a> {
    pub(super) fn new(store: &'a TraiDagStore) -> Self {
        Self {
            store,
            batch: WriteBatch::default(),
            encoded_bytes: 0,
            has_entries: false,
            logged: true,
        }
    }

    /// For what the caller flushes before the commit that makes it count, so that a state does
    /// not go through the log on its way to the tables. A crash before that commit leaves an
    /// unfinished recovery, which starts over.
    fn without_log(store: &'a TraiDagStore) -> Self {
        Self {
            logged: false,
            ..Self::new(store)
        }
    }

    pub(super) fn finish(mut self) -> Result<(), BootstrapInstallError> {
        self.flush()
    }

    pub(super) fn flush(&mut self) -> Result<(), BootstrapInstallError> {
        if !self.has_entries {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.batch);
        if self.logged {
            self.store.write_sync(batch)?;
        } else {
            let mut options = rocksdb::WriteOptions::default();
            options.disable_wal(true);
            self.store
                .db
                .write_opt(batch, &options)
                .map_err(StoreError::from)?;
            crash_point("install-nodes");
        }
        self.encoded_bytes = 0;
        self.has_entries = false;
        Ok(())
    }

    pub(super) fn reserve(&mut self, encoded_bytes: usize) -> Result<(), BootstrapInstallError> {
        let next = self
            .encoded_bytes
            .checked_add(encoded_bytes)
            .ok_or(BootstrapInstallError::BatchBytesOverflow)?;
        if self.has_entries && next > RECOVERY_INSTALL_BATCH_BYTES {
            self.flush()?;
        }
        self.encoded_bytes = self
            .encoded_bytes
            .checked_add(encoded_bytes)
            .ok_or(BootstrapInstallError::BatchBytesOverflow)?;
        self.has_entries = true;
        Ok(())
    }
}

impl RecoveryWrite for BoundedRecoveryWriteBatch<'_> {
    fn put(
        &mut self,
        column: &'static str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), BootstrapInstallError> {
        let encoded_bytes = self
            .store
            .stored_value_len(column, value.len())?
            .checked_add(key.len())
            .ok_or(BootstrapInstallError::BatchBytesOverflow)?;
        self.reserve(encoded_bytes)?;
        put_recovery_value(self.store, &mut self.batch, column, key, value)
    }

    fn delete(&mut self, column: &'static str, key: &[u8]) -> Result<(), BootstrapInstallError> {
        self.reserve(key.len())?;
        self.batch.delete_cf(&self.store.cf(column)?, key);
        Ok(())
    }
}

fn put_recovery_value(
    store: &TraiDagStore,
    batch: &mut WriteBatch,
    column: &'static str,
    key: &[u8],
    value: &[u8],
) -> Result<(), BootstrapInstallError> {
    // Keep recovery framing identical to live installs, including private capsules.
    // put_value leaves every family outside the centralized mask policy clear.
    store.put_value(batch, column, key, value)?;
    Ok(())
}

fn canonical_cuts(
    continuation: &BootstrapContinuationModel,
) -> Result<
    BTreeMap<u64, &super::super::bootstrap_continuation_model::ContinuationCut>,
    BootstrapInstallError,
> {
    let mut cuts = BTreeMap::new();
    for record in continuation.certified_cuts().values() {
        let height = record.candidate().commitment().height();
        if height == 0 {
            return Err(BootstrapInstallError::GenesisCut);
        }
        if cuts.insert(height, record).is_some() {
            return Err(BootstrapInstallError::DuplicateCutHeight { height });
        }
    }
    Ok(cuts)
}

pub(super) fn require_current_snapshot_cut(
    head: FinalizedHead,
    metadata: &ValidatedSnapshotMetadata,
    continuation: &BootstrapContinuationModel,
) -> Result<(), BootstrapInstallError> {
    let current = continuation
        .certified_cuts()
        .get(&head.cut_id())
        .ok_or(BootstrapInstallError::CurrentCutMissing)?;
    if FinalizedHead::from_candidate(current.candidate()) != head
        || current.candidate().state() != metadata.state()
    {
        return Err(BootstrapInstallError::CurrentCutMismatch);
    }
    Ok(())
}

pub(super) fn append_recovery_static<W: RecoveryWrite>(
    writer: &mut W,
    rules: RuleSchedule,
    metadata: &ValidatedSnapshotMetadata,
    continuation: &BootstrapContinuationModel,
) -> Result<(), BootstrapInstallError> {
    for (height, record) in canonical_cuts(continuation)? {
        let candidate = record.candidate();
        let finalized = FinalizedHead::from_candidate(candidate);
        let record_bytes = record
            .decode(rules)
            .map_err(std::io::Error::other)?
            .encode();
        let finalized_bytes = finalized.encode();
        let state_bytes = candidate.state().encode();
        writer.put(schema::CF_CUT, candidate.id().as_bytes(), &record_bytes)?;
        writer.put(
            schema::CF_VERIFIED_FINALITY,
            candidate.id().as_bytes(),
            &finalized_bytes,
        )?;
        writer.put(
            schema::CF_CUT_HEIGHT,
            &height.to_be_bytes(),
            candidate.id().as_bytes(),
        )?;
        writer.put(
            schema::CF_CUT_STATE,
            candidate.id().as_bytes(),
            &state_bytes,
        )?;
    }

    for (root, record) in continuation.daa_states() {
        writer.put(schema::CF_DAA_STATE, root.as_bytes(), record.as_bytes())?;
    }
    for (id, bytes) in continuation.state_nodes() {
        writer.put(schema::CF_STATE_NODE, id.as_bytes(), bytes)?;
    }
    for (root, members) in continuation.committee_members() {
        let bytes = members.encode();
        writer.put(schema::CF_COMMITTEE_MEMBERS, root.as_bytes(), &bytes)?;
    }
    for (root, record) in continuation.settlement_states() {
        writer.put(schema::CF_STATE_VALUE, root.as_bytes(), &record.to_bytes())?;
    }
    for candidate in continuation.private_anchors().values() {
        writer.put(
            schema::CF_TSP2_HISTORY_META,
            &super::super::tsp2_rows::tsp2_anchor_key(candidate.commitment().height()),
            &candidate.encode(),
        )?;
    }
    for (root, bytes) in continuation.private_values() {
        writer.put(schema::CF_STATE_VALUE, root.as_bytes(), bytes)?;
    }

    append_snapshot_metadata(writer, metadata)?;

    for (cut_id, record) in continuation.registrations() {
        let bytes = record.encode();
        writer.put(schema::CF_WORK_REGISTRATION, cut_id.as_bytes(), &bytes)?;
    }
    for (block_id, work) in continuation.retained_work() {
        let retained = crate::RetainedWork::new(
            work.header(),
            work.body(),
            work.registration_height(),
            rules,
        )?;
        if retained.block_id() != *block_id {
            return Err(BootstrapInstallError::LiveArtifactMissing {
                block_id: *block_id,
            });
        }
        writer.put(
            schema::CF_WORK_HEADER,
            block_id.as_bytes(),
            retained.header(),
        )?;
        writer.put(schema::CF_WORK_BODY, block_id.as_bytes(), retained.body())?;
    }
    for (block_id, work) in continuation.available_work() {
        let bytes = work.encode();
        writer.put(schema::CF_WORK_AVAILABILITY, block_id.as_bytes(), &bytes)?;
    }
    Ok(())
}

fn append_snapshot_metadata<W: RecoveryWrite>(
    writer: &mut W,
    metadata: &ValidatedSnapshotMetadata,
) -> Result<(), BootstrapInstallError> {
    let state = metadata.state();
    // Keep these nodes on the normal state-retirement path.
    for root in [
        state.emission_root(),
        state.daa_root(),
        state.proposer_priority_root(),
        state.settlement_root(),
        state.emission_accounting_root(),
        state.queue_root(),
        state.availability_queue_root(),
    ] {
        writer.put(
            schema::CF_STATE_RELEASE,
            &value_use_key(root),
            &state.height().to_be_bytes(),
        )?;
    }
    writer.put(
        schema::CF_EMISSION_STATE,
        state.emission_root().as_bytes(),
        metadata.emission(),
    )?;
    writer.put(
        schema::CF_DAA_STATE,
        state.daa_root().as_bytes(),
        metadata.daa(),
    )?;
    writer.put(
        schema::CF_STATE_VALUE,
        state.proposer_priority_root().as_bytes(),
        metadata.proposer_priority(),
    )?;
    writer.put(
        schema::CF_STATE_VALUE,
        state.settlement_root().as_bytes(),
        metadata.settlement(),
    )?;
    writer.put(
        schema::CF_STATE_VALUE,
        state.emission_accounting_root().as_bytes(),
        metadata.emission_accounting(),
    )?;
    if let Some(queue) = metadata.registration_queue() {
        writer.put(schema::CF_STATE_VALUE, state.queue_root().as_bytes(), queue)?;
    }
    if let Some(queue) = metadata.availability_queue() {
        writer.put(
            schema::CF_STATE_VALUE,
            state.availability_queue_root().as_bytes(),
            queue,
        )?;
    }
    for (root, bytes) in metadata.committee_members() {
        writer.put(schema::CF_COMMITTEE_MEMBERS, root.as_bytes(), bytes)?;
    }
    for (root, bytes) in metadata.private_values() {
        writer.put(schema::CF_STATE_VALUE, root.as_bytes(), bytes)?;
    }
    writer.put(
        schema::CF_RETENTION,
        super::super::tsp2_nullifier_keys::TSP2_NULLIFIER_KEYS_READY_KEY,
        &super::super::tsp2_nullifier_keys::snapshot_ready(state.height()),
    )?;
    // Manifest v7 validates and imports complete compact recovery logs before commit.
    if Tsp2CommittedValues::read(state.compute_root(), |root| {
        metadata.private_values().get(&root).cloned()
    })
    .is_ok()
    {
        let kept = Tsp2RowsKept::default();
        writer.put(schema::CF_RETENTION, PRIVATE_ROWS_FROM_KEY, &kept.encode())?;
    }
    Ok(())
}

/// The lowest height the anchor changes of a recovered snapshot lead down to.
pub(super) fn snapshot_anchor_floor(
    rules: RuleSchedule,
    height: u64,
    registration_queue: &RegistrationQueue,
    availability_queue: &AvailabilityQueue,
) -> u64 {
    super::super::bootstrap_recovery::anchor_change_floor(
        rules,
        height,
        registration_queue
            .entries()
            .iter()
            .map(|entry| entry.registered().anchor_height())
            .chain(
                availability_queue
                    .entries()
                    .iter()
                    .map(|entry| entry.descriptor().anchor_height()),
            ),
    )
}

/// The anchor changes a snapshot brought, kept as this store keeps its own: one record for each
/// height from `lowest` up to just below the snapshot, so this node writes packages before its own
/// cuts cover its anchors. The recovery checked them already.
pub(super) fn append_anchor_change_records<W: RecoveryWrite>(
    store: &TraiDagStore,
    writer: &mut W,
    snapshot_height: u64,
    lowest: u64,
    visit_changes: &mut dyn FnMut(&mut AnchorChangeVisit<'_>) -> Result<(), AnchorChangeError>,
) -> Result<(), BootstrapInstallError> {
    let mut records = AnchorRecords {
        store,
        writer,
        below: snapshot_height,
        height: None,
        changes: Vec::new(),
        failure: None,
    };
    let visited = visit_changes(&mut |key, value| {
        let change = AnchorChange::decode(key, value)?;
        records.take(change).map_err(|error| {
            let message = error.to_string();
            records.failure = Some(error);
            AnchorChangeError::Store(message)
        })
    });
    if let Some(error) = records.failure.take() {
        return Err(error);
    }
    visited?;
    records.flush()?;
    records.write_empty_down_to(lowest)
}

struct AnchorRecords<'a, W> {
    store: &'a TraiDagStore,
    writer: &'a mut W,
    /// Every height from here up to the snapshot has its record written or gathered.
    below: u64,
    height: Option<u64>,
    changes: Vec<AnchorChange>,
    failure: Option<BootstrapInstallError>,
}

impl<W: RecoveryWrite> AnchorRecords<'_, W> {
    fn take(&mut self, change: AnchorChange) -> Result<(), BootstrapInstallError> {
        if self.height != Some(change.height()) {
            self.flush()?;
            self.write_empty_down_to(change.height() + 1)?;
            self.height = Some(change.height());
            self.below = change.height();
        }
        self.changes.push(change);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BootstrapInstallError> {
        if let Some(height) = self.height.take() {
            self.write(height)?;
            self.changes.clear();
        }
        Ok(())
    }

    /// Heights whose cut changed nothing of the anchor maps still get their record.
    fn write_empty_down_to(&mut self, lowest: u64) -> Result<(), BootstrapInstallError> {
        while self.below > lowest {
            self.below -= 1;
            self.write(self.below)?;
        }
        Ok(())
    }

    fn write(&mut self, height: u64) -> Result<(), BootstrapInstallError> {
        let (key, record) = self.store.anchor_change_record(height, &self.changes)?;
        self.writer.put(schema::CF_STATE_RELEASE, &key, &record)
    }
}

/// The rebuilt anchor nodes no state above them holds, kept as released by the cuts above them, so
/// they go once the floor passes those cuts, as on a node that ran them.
pub(super) fn append_rebuilt_releases<W: RecoveryWrite>(
    store: &TraiDagStore,
    writer: &mut W,
    state_nodes: &RocksSnapshotStateNodeSink,
) -> Result<(), BootstrapInstallError> {
    let mut height = None;
    let mut ids = Vec::new();
    let flush = |height: u64, ids: &mut Vec<Hash384>, writer: &mut W| {
        let record = store.rebuilt_release_record(height, ids);
        ids.clear();
        match record {
            Some((key, record)) => writer.put(schema::CF_STATE_RELEASE, &key, &record),
            None => Ok(()),
        }
    };
    let visited = state_nodes.for_each_anchor_release(|released_at, id| {
        if height.is_some_and(|height| height != released_at) {
            flush(height.unwrap_or_default(), &mut ids, writer)?;
        }
        height = Some(released_at);
        ids.push(id);
        Ok::<_, BootstrapInstallError>(())
    });
    match visited {
        Ok(()) => {}
        Err(RocksSnapshotStateNodeVisitError::Sink(error)) => return Err(error.into()),
        Err(RocksSnapshotStateNodeVisitError::Visitor(error)) => return Err(error),
    }
    if let Some(height) = height {
        flush(height, &mut ids, writer)?;
    }
    Ok(())
}

pub(super) fn append_snapshot_nodes_from_sink(
    store: &TraiDagStore,
    state_nodes: &RocksSnapshotStateNodeSink,
) -> Result<(), BootstrapInstallError> {
    let mut writer = BoundedRecoveryWriteBatch::without_log(store);
    let mut progress = state_nodes
        .node_bytes()
        .ok()
        .map(|total| crate::JobProgress::new(total, 0, crate::PROGRESS_EVERY));
    if let Some(progress) = &progress {
        tracing::info!(
            "copying the checked snapshot state into the store: {}",
            progress.size()
        );
    }
    let mut copied_nodes = 0_u64;
    let copied = state_nodes.for_each_state_node(|id, bytes| {
        writer.put(schema::CF_STATE_NODE, id.as_bytes(), bytes)?;
        copied_nodes += 1;
        if let Some(progress) = progress.as_mut() {
            progress.add(bytes.len() as u64);
            if copied_nodes.is_multiple_of(4_096) && progress.due() {
                tracing::info!(
                    "copying the checked snapshot state into the store: {}",
                    progress.line()
                );
            }
        }
        Ok(())
    });
    match copied {
        Ok(()) => writer.finish()?,
        Err(RocksSnapshotStateNodeVisitError::Sink(error)) => return Err(error.into()),
        Err(RocksSnapshotStateNodeVisitError::Visitor(error)) => return Err(error),
    }
    tracing::info!("writing the copied snapshot state to disk");
    let nodes = store.cf(schema::CF_STATE_NODE)?;
    store.db.flush_cf(&nodes).map_err(StoreError::from)?;
    Ok(())
}

pub(super) fn append_recovery_commit<W: RecoveryWrite>(
    writer: &mut W,
    head: FinalizedHead,
    manifest_commitment: Hash384,
) -> Result<(), BootstrapInstallError> {
    let history_floor = head
        .height()
        .checked_add(1)
        .ok_or(BootstrapInstallError::RecoveryHistoryFloorOverflow)?;
    let head_record = head.encode();
    let marker = RecoveredSnapshotMarker {
        manifest_commitment,
        head_record,
    }
    .encode();
    writer.delete(schema::CF_META, ARCHIVE_VERIFICATION_CHECKPOINT_KEY)?;
    writer.put(schema::CF_META, FINALIZED_HEAD_KEY, &head_record)?;
    writer.put(schema::CF_META, RECOVERED_SNAPSHOT_KEY, &marker)?;
    writer.put(
        schema::CF_RETENTION,
        BODY_HISTORY_FLOOR_KEY,
        &history_floor.to_be_bytes(),
    )?;
    writer.put(
        schema::CF_RETENTION,
        AVAILABILITY_HISTORY_FLOOR_KEY,
        &history_floor.to_be_bytes(),
    )?;
    writer.put(
        schema::CF_RETENTION,
        CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
        &history_floor.to_be_bytes(),
    )?;
    writer.put(
        schema::CF_RETENTION,
        HISTORY_SERVING_ANCHOR_FLOOR_KEY,
        &head.height().to_be_bytes(),
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "recovery/tests.rs"]
mod tests;
