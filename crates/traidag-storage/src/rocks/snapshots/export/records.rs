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

    /// Hands out every segment of the snapshot in manifest order and returns its manifest.
    /// `walked` feeds the nodes of a walked map in the order of its walk, `nodes` the other state
    /// nodes in ascending id order.
    pub(super) fn write_segments(
        &self,
        mut emit: impl FnMut(SnapshotSegment) -> Result<(), SnapshotExportError>,
        mut walked: impl FnMut(
            SnapshotNamespace,
            &StateMap,
            &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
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
        let state = self.state;
        let mut descriptors = Vec::new();
        let mut send = |segment: SnapshotSegment| {
            descriptors.push(SegmentDescriptor::new(
                segment.namespace(),
                segment.index(),
                segment.namespace().state_root(state),
                segment.commitment(),
                u32::try_from(segment.bytes().len()).expect("snapshot segment length is bounded"),
            )?);
            emit(segment)
        };
        let mut nodes = Some(nodes);
        let mut rows = Some(rows);
        let mut anchors = Some(anchors);
        let mut nullifiers = 0;
        for namespace in SnapshotNamespace::ALL {
            let mut builder = SegmentBuilder::new(namespace);
            if let Some(map) = snapshot_walked_map(namespace, state, self.committed.as_ref()) {
                let leaves = walked(namespace, &map, &mut |frame| builder.push(frame, &mut send))?;
                if namespace == SnapshotNamespace::PrivateNullifiers {
                    nullifiers = leaves;
                }
            } else if namespace == SnapshotNamespace::StateNodes {
                if let Some(nodes) = nodes.take() {
                    nodes(&mut |frame| builder.push(frame, &mut send))?;
                }
            } else if namespace == SnapshotNamespace::AnchorChanges {
                if let Some(anchors) = anchors.take() {
                    anchors(&mut |frame| builder.push(frame, &mut send))?;
                }
            } else if namespace == SnapshotNamespace::PrivateRecordLog {
                let count = self
                    .committed
                    .as_ref()
                    .map_or(0, Tsp2CommittedValues::record_count);
                let count = u64::try_from(count).map_err(|_| SnapshotExportError::SegmentIndex)?;
                if let Some(rows) = rows.take() {
                    rows(count, &mut |frame| builder.push(frame, &mut send))?;
                }
            } else if matches!(
                namespace,
                SnapshotNamespace::PrivateNoteLog | SnapshotNamespace::PrivateSpendLog
            ) {
                recovery(namespace, nullifiers, &mut |frame| {
                    builder.push(frame, &mut send)
                })?;
            } else {
                for frame in self.frames(namespace)? {
                    builder.push(frame, &mut send)?;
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

/// Fills one namespace's segments. A namespace without frames still has one empty segment.
struct SegmentBuilder {
    namespace: SnapshotNamespace,
    index: u32,
    frames: Vec<SnapshotFrame>,
    bytes: usize,
}

impl SegmentBuilder {
    const fn new(namespace: SnapshotNamespace) -> Self {
        Self {
            namespace,
            index: 0,
            frames: Vec::new(),
            bytes: 0,
        }
    }

    fn push(
        &mut self,
        frame: SnapshotFrame,
        emit: &mut impl FnMut(SnapshotSegment) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        let encoded = frame.encoded_len();
        let next = self
            .bytes
            .checked_add(encoded)
            .ok_or(SnapshotExportError::SegmentIndex)?;
        if !self.frames.is_empty()
            && (self.frames.len() == MAX_SNAPSHOT_FRAMES_PER_SEGMENT
                || next > MAX_SNAPSHOT_SEGMENT_BYTES as usize)
        {
            self.flush(emit)?;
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
        emit: &mut impl FnMut(SnapshotSegment) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        let segment = SnapshotSegment::new(
            self.namespace,
            self.index,
            encode_segment_frames(self.namespace, &self.frames)?,
        )?;
        self.frames.clear();
        self.bytes = 0;
        emit(segment)
    }

    fn finish(
        mut self,
        emit: &mut impl FnMut(SnapshotSegment) -> Result<(), SnapshotExportError>,
    ) -> Result<(), SnapshotExportError> {
        self.flush(emit)
    }
}
