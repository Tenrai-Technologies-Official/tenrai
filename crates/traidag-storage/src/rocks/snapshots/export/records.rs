use super::*;

impl SnapshotRecords {
    /// The frames of one namespace, but for the state nodes.
    fn frames(
        &self,
        namespace: SnapshotNamespace,
    ) -> Result<Vec<SnapshotFrame>, SnapshotExportError> {
        let state = self.state;
        let frames = match namespace {
            SnapshotNamespace::RegistrationQueue
                if self.queue.root() != RegistrationQueue::default().root() =>
            {
                vec![SnapshotFrame::new(
                    SnapshotFrameKind::DirectValue,
                    state.queue_root(),
                    self.queue.encode(),
                )]
            }
            SnapshotNamespace::AvailabilityQueue
                if self.availability_queue.root()? != AvailabilityQueue::empty_root() =>
            {
                vec![SnapshotFrame::new(
                    SnapshotFrameKind::DirectValue,
                    state.availability_queue_root(),
                    self.availability_queue.encode(),
                )]
            }
            SnapshotNamespace::ProposerPriority => vec![SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                state.proposer_priority_root(),
                self.priority.clone(),
            )],
            SnapshotNamespace::EpochState => self
                .committees
                .iter()
                .map(|(root, bytes)| {
                    SnapshotFrame::new(SnapshotFrameKind::CommitteeMembers, *root, bytes.clone())
                })
                .collect(),
            SnapshotNamespace::Emission => vec![SnapshotFrame::new(
                SnapshotFrameKind::EmissionRecord,
                state.emission_root(),
                self.emission.clone(),
            )],
            SnapshotNamespace::Daa => vec![SnapshotFrame::new(
                SnapshotFrameKind::DaaRecord,
                state.daa_root(),
                self.daa.clone(),
            )],
            SnapshotNamespace::Settlement => vec![SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                state.settlement_root(),
                self.settlement.clone(),
            )],
            SnapshotNamespace::EmissionAccounting => vec![SnapshotFrame::new(
                SnapshotFrameKind::DirectValue,
                state.emission_accounting_root(),
                self.accounting.clone(),
            )],
            SnapshotNamespace::Compute => self
                .private
                .iter()
                .map(|(root, bytes)| {
                    SnapshotFrame::new(SnapshotFrameKind::DirectValue, *root, bytes.clone())
                })
                .collect(),
            _ => Vec::new(),
        };
        frames
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Emit remaining segments in manifest order and return the manifest.
    /// Walked maps use traversal order and restart marks. Other nodes use ascending ID order.
    pub(super) fn write_segments(
        &self,
        mut emit: impl FnMut(SnapshotSegment, Option<WalkMark>) -> Result<(), SnapshotExportError>,
        mut walked: impl FnMut(
            SnapshotNamespace,
            &StateMap,
            &mut dyn FnMut(
                SnapshotFrame,
                Option<&dyn Fn() -> WalkMark>,
            ) -> Result<(), SnapshotExportError>,
        ) -> Result<usize, SnapshotExportError>,
        rows: impl FnOnce(
            u64,
            &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
        ) -> Result<(), SnapshotExportError>,
        mut recovery: impl FnMut(
            SnapshotNamespace,
            usize,
            &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
        ) -> Result<(), SnapshotExportError>,
        nodes: impl FnOnce(
            &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
        ) -> Result<(), SnapshotExportError>,
        anchors: impl FnOnce(
            &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
        ) -> Result<(), SnapshotExportError>,
    ) -> Result<StateSnapshotManifest, SnapshotExportError> {
        let (state, start) = (self.state, &self.start);
        let mut descriptors = start.kept.clone();
        let mut send = |segment: SnapshotSegment, mark: Option<WalkMark>| {
            descriptors.push(SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).expect("snapshot segment length is bounded"),
            )?);
            emit(segment, mark)
        };
        let mut nodes = Some(nodes);
        let mut rows = Some(rows);
        let mut anchors = Some(anchors);
        let mut nullifiers = 0;
        for namespace in SnapshotNamespace::ALL {
            let mut builder = SegmentBuilder::new(namespace, start.max_bytes);
            // Only the outputs map takes long enough to go on with after a stop.
            let marked = namespace == SnapshotNamespace::Utxo;
            if marked {
                builder.index = u32::try_from(start.kept.len())
                    .map_err(|_| SnapshotExportError::SegmentIndex)?;
            }
            if let Some(map) = snapshot_walked_map(namespace, state, self.committed.as_ref()) {
                let leaves = walked(namespace, &map, &mut |frame, mark| {
                    builder.push(frame, mark.filter(|_| marked), &mut send)
                })?;
                if namespace == SnapshotNamespace::PrivateNullifiers {
                    nullifiers = leaves;
                }
            } else if namespace == SnapshotNamespace::StateNodes {
                if let Some(nodes) = nodes.take() {
                    nodes(&mut |frame| builder.push(frame, None, &mut send))?;
                }
            } else if namespace == SnapshotNamespace::AnchorChanges {
                if let Some(anchors) = anchors.take() {
                    anchors(&mut |frame| builder.push(frame, None, &mut send))?;
                }
            } else if namespace == SnapshotNamespace::PrivateRecordLog {
                let count = self
                    .committed
                    .as_ref()
                    .map_or(0, Tsp2CommittedValues::record_count);
                let count = u64::try_from(count).map_err(|_| SnapshotExportError::SegmentIndex)?;
                if let Some(rows) = rows.take() {
                    rows(count, &mut |frame| builder.push(frame, None, &mut send))?;
                }
            } else if matches!(
                namespace,
                SnapshotNamespace::PrivateNoteLog | SnapshotNamespace::PrivateSpendLog
            ) {
                recovery(namespace, nullifiers, &mut |frame| {
                    builder.push(frame, None, &mut send)
                })?;
            } else {
                for frame in self.frames(namespace)? {
                    builder.push(frame, None, &mut send)?;
                }
            }
            builder.finish(&mut send)?;
        }
        Ok(StateSnapshotManifest::new(
            self.genesis,
            self.locator.cut_id(),
            state,
            descriptors,
        )?)
    }
}

/// Initial segment indices and size limit.
pub(super) struct SegmentStart {
    /// Complete output segments retained from the previous export.
    pub(super) kept: Vec<SegmentDescriptor>,
    pub(super) max_bytes: usize,
}

impl SegmentStart {
    pub(super) const FRESH: Self = Self {
        kept: Vec::new(),
        max_bytes: MAX_SNAPSHOT_SEGMENT_BYTES as usize,
    };
}

/// Fills one namespace's segments. A namespace without frames still has one empty segment.
struct SegmentBuilder {
    namespace: SnapshotNamespace,
    index: u32,
    frames: Vec<SnapshotFrame>,
    bytes: usize,
    max_bytes: usize,
}

impl SegmentBuilder {
    const fn new(namespace: SnapshotNamespace, max_bytes: usize) -> Self {
        Self {
            namespace,
            index: 0,
            frames: Vec::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// If the frame starts a new segment, its mark closes the previous one.
    fn push(
        &mut self,
        frame: SnapshotFrame,
        mark: Option<&dyn Fn() -> WalkMark>,
        emit: &mut impl FnMut(SnapshotSegment, Option<WalkMark>) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        let encoded = frame.encoded_len();
        let next = self
            .bytes
            .checked_add(encoded)
            .ok_or(SnapshotExportError::SegmentIndex)?;
        if !self.frames.is_empty()
            && (self.frames.len() == MAX_SNAPSHOT_FRAMES_PER_SEGMENT || next > self.max_bytes)
        {
            self.flush(mark.map(|mark| mark()), emit)?;
            self.index = self
                .index
                .checked_add(1)
                .ok_or(SnapshotExportError::SegmentIndex)?;
        }
        self.bytes = self
            .bytes
            .checked_add(encoded)
            .ok_or(SnapshotExportError::SegmentIndex)?;
        self.frames.push(frame);
        Ok(())
    }

    fn flush(
        &mut self,
        mark: Option<WalkMark>,
        emit: &mut impl FnMut(SnapshotSegment, Option<WalkMark>) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        let segment = SnapshotSegment::new(
            self.namespace,
            self.index,
            encode_segment_frames(self.namespace, &self.frames)?,
        )?;
        self.frames.clear();
        self.bytes = 0;
        emit(segment, mark)
    }

    fn finish(
        mut self,
        emit: &mut impl FnMut(SnapshotSegment, Option<WalkMark>) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        self.flush(None, emit)
    }
}
