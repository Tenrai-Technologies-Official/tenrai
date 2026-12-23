use super::*;

/// The closure binds every continuation cut by its ID from trusted state; the certificate is
/// the one part the ID does not cover. It must carry a quorum of the committee that finalized
/// the cut, as the snapshot or the path to its head records that committee.
pub(super) fn require_continuation_certificates(
    metadata: &ValidatedSnapshotMetadata,
    committees: &[ActiveCommittee],
    continuation: &BootstrapContinuationModel,
    rules: RuleSchedule,
) -> Result<(), BootstrapRecoveryError> {
    for cut in continuation.certified_cuts().values() {
        let record = cut.decode(rules)?;
        let candidate = record.candidate();
        let commitment = candidate.commitment();
        let height = commitment.height();
        let set = commitment.validator_set_id();
        let committee = metadata
            .committee(set)
            .or_else(|| {
                committees
                    .iter()
                    .find(|known| known.validator_set_id() == set)
            })
            .ok_or(BootstrapRecoveryError::CutCommitteeUnknown { height })?;
        // The cut commits to the pool transition.
        // The incoming committee signs the first cut of the day, which sets the pool source.
        let transition = record.transition_proof();
        if transition.transition_id() != commitment.transition_id() {
            return Err(BootstrapRecoveryError::CutHandoff { height });
        }
        if let CutTransitionProof::EpochHandoff(proof) = transition {
            if proof.descriptor().incoming_validator_set_id() != set {
                return Err(BootstrapRecoveryError::CutHandoff { height });
            }
            proof
                .verify(committee)
                .map_err(|source| BootstrapRecoveryError::CutHandoffProof { height, source })?;
        }
        let certificate = record.certificate();
        let expected = VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            set,
            height,
            certificate.body().view(),
            VotePhase::Precommit,
            candidate.id(),
        );
        certificate
            .verify_expected(committee, expected)
            .map_err(|source| BootstrapRecoveryError::CutCertificate { height, source })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RequiredCut {
    pub(super) cut_id: Hash384,
    pub(super) state_root: Option<Hash384>,
}

/// Checks the minimum, exact history needed to reopen the snapshot safely, and returns the nodes
/// of the anchor states it rebuilt with those no state above them holds, by releasing height.
#[allow(clippy::too_many_arguments)]
pub(in crate::rocks) fn require_snapshot_closure(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    payload: &ValidatedSnapshotPayload,
    continuation: &BootstrapContinuationModel,
    registration_queue: &RegistrationQueue,
    availability_queue: &AvailabilityQueue,
    limits: SnapshotSemanticLimits,
) -> Result<RebuiltAnchors, BootstrapRecoveryError> {
    let nodes = SnapshotStateNodes::new(
        payload
            .state_nodes()
            .iter()
            .map(|(key, value)| (*key, value.clone())),
        limits.state_nodes(),
    )?
    .with_anchor_changes(payload.anchor_changes().to_vec());
    require_snapshot_closure_from_source(
        genesis,
        rules,
        manifest,
        payload.metadata(),
        &nodes,
        continuation,
        registration_queue,
        availability_queue,
        limits.state_nodes(),
    )?;
    Ok(RebuiltAnchors {
        nodes: nodes.take_anchor_nodes(),
        released: nodes.take_anchor_released(),
    })
}

/// The nodes of the anchor states a recovery rebuilt in memory, and of those the ones no state
/// above them holds, by the height of the cut that released them.
#[derive(Debug, Default)]
pub(in crate::rocks) struct RebuiltAnchors {
    pub(in crate::rocks) nodes: BTreeMap<Hash384, Vec<u8>>,
    pub(in crate::rocks) released: BTreeMap<u64, Vec<Hash384>>,
}

/// Checks the continuation against a snapshot that owns its own node source.
#[allow(clippy::too_many_arguments)]
pub(in crate::rocks) fn require_snapshot_closure_from_source<R: SnapshotAnchorNodes>(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    metadata: &ValidatedSnapshotMetadata,
    nodes: &R,
    continuation: &BootstrapContinuationModel,
    registration_queue: &RegistrationQueue,
    availability_queue: &AvailabilityQueue,
    state_node_limits: tenrai_traidag::SnapshotStateNodeLimits,
) -> Result<(), BootstrapRecoveryError> {
    let state = metadata.state();
    let mut required_cuts = BTreeMap::new();
    let mut anchor_heights = BTreeSet::new();
    let mut closure = BootstrapContinuationClosure::default();

    add_required_cut(
        &mut required_cuts,
        state.height(),
        manifest.anchor_cut_id(),
        Some(state.root()),
    )?;
    anchor_heights.insert(state.height());
    anchor_heights.extend(anchor_heights_below(rules, state.height()));
    let lowest = anchor_change_floor(
        rules,
        state.height(),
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
    );
    add_anchor_chain(
        lowest,
        state.height(),
        manifest.anchor_cut_id(),
        continuation,
        &mut required_cuts,
    )?;

    let snapshots = EpochState::from_root(state.epoch_state_root())
        .snapshots_for_finalized_height(rules, nodes, state.height())?;
    let committees = snapshots
        .iter()
        .map(|snapshot| snapshot.committee_members_root())
        .collect::<BTreeSet<_>>();
    for snapshot in snapshots {
        if let EpochSnapshotOrigin::Finalized {
            height,
            cut_id,
            state_root,
        } = snapshot.origin()
        {
            add_required_cut(&mut required_cuts, height, cut_id, Some(state_root))?;
        }
    }

    for entry in registration_queue.entries() {
        let registered = entry.registered();
        add_required_cut(
            &mut required_cuts,
            registered.anchor_height(),
            registered.work_ref(),
            None,
        )?;
        anchor_heights.insert(registered.anchor_height());
        require_registration_record(continuation, *entry, &mut required_cuts, &mut closure)?;
        closure.include_retained_work(registered.block_id());
    }

    for entry in availability_queue.entries() {
        let descriptor = entry.descriptor();
        add_required_cut(
            &mut required_cuts,
            descriptor.anchor_height(),
            descriptor.work_ref(),
            None,
        )?;
        anchor_heights.insert(descriptor.anchor_height());
        closure.include_available_work(descriptor.block_id());
    }

    let settlement = SettlementStateRecord::from_bytes(metadata.settlement())?;
    let mut stake_states = Vec::new();
    let mut cuts_by_height = BTreeMap::new();
    for cut in continuation.certified_cuts().values() {
        let height = cut.candidate().commitment().height();
        if cuts_by_height.insert(height, cut).is_some() {
            return Err(BootstrapRecoveryError::CertifiedCutMismatch { height });
        }
    }
    for read in stake_read_states(rules, state, settlement, nodes)? {
        let height = read.height();
        let source_root = match read {
            StakeReadState::Source { state_root, .. } => Some(state_root),
            StakeReadState::ExitCheckpoint { .. } => None,
        };
        let candidate = continuation_cut_at(&cuts_by_height, height, source_root)?.candidate();
        add_required_cut(
            &mut required_cuts,
            height,
            candidate.id(),
            Some(candidate.state().root()),
        )?;
        stake_states.push((read, candidate.state()));
    }

    let mut anchor_daa_roots = BTreeSet::new();
    let mut anchor_states = Vec::new();
    let mut chain_states = BTreeMap::new();
    for (height, required) in &required_cuts {
        if *height == 0 {
            let head = genesis.finalized_head();
            if required.cut_id != head.cut_id()
                || required
                    .state_root
                    .is_some_and(|root| root != head.state_root())
            {
                return Err(BootstrapRecoveryError::CertifiedCutMismatch { height: *height });
            }
            continue;
        }

        let Some(record) = continuation.certified_cuts().get(&required.cut_id) else {
            return Err(BootstrapRecoveryError::CertifiedCutMissing { height: *height });
        };
        let candidate = record.candidate();
        if candidate.commitment().height() != *height
            || candidate.id() != required.cut_id
            || required
                .state_root
                .is_some_and(|root| candidate.state().root() != root)
        {
            return Err(BootstrapRecoveryError::CertifiedCutMismatch { height: *height });
        }
        closure.include_certified_cut(required.cut_id);
        if (lowest..state.height()).contains(height) {
            chain_states.insert(*height, candidate.state());
        }
        if anchor_heights.contains(height) {
            anchor_daa_roots.insert(candidate.state().daa_root());
            if candidate.state() != state {
                anchor_states.push(candidate.state());
            }
        }
    }

    let current_daa = DaaControllerStateRecord::from_bytes(metadata.daa())?;
    if current_daa.commitment() != state.daa_root() || current_daa.as_bytes() != metadata.daa() {
        return Err(BootstrapRecoveryError::AnchorDaaMismatch {
            height: state.height(),
        });
    }
    anchor_daa_roots.insert(state.daa_root());
    for root in anchor_daa_roots {
        let Some(record) = continuation.daa_states().get(&root) else {
            return Err(BootstrapRecoveryError::AnchorDaaMissing {
                height: state.height(),
            });
        };
        if record.commitment() != root {
            return Err(BootstrapRecoveryError::AnchorDaaMismatch {
                height: state.height(),
            });
        }
        closure.include_daa_state(root);
    }

    // Rebuild each anchor's outputs and keys down from the snapshot.
    let mut rebuild = AnchorStateRebuild::new(
        state.height(),
        AnchorChangeMap::roots(state),
        lowest,
        nodes,
        |height| {
            chain_states
                .get(&height)
                .copied()
                .map(AnchorChangeMap::roots)
        },
    );
    nodes.visit_anchor_changes(&mut |key, value| {
        rebuild.accept(AnchorChange::decode(key, value)?)
    })?;
    let rebuilt = rebuild.finish()?;
    tracing::info!(
        height = state.height(),
        lowest,
        heights = rebuilt.heights,
        changes = rebuilt.changes,
        nodes = rebuilt.nodes,
        "snapshot recovery rebuilt the anchor states"
    );
    let reader = ContinuationStateNodeReader::new(nodes, continuation.state_nodes());
    for anchor_state in anchor_states {
        validate_anchor_stake_nodes(anchor_state, &reader, state_node_limits)?;
    }
    for (read, stake_state) in stake_states {
        match read {
            StakeReadState::Source { height, .. } => {
                if read_stake_source(rules, stake_state, &reader)?
                    .iter()
                    .any(|root| !committees.contains(root))
                {
                    return Err(BootstrapRecoveryError::StakeSourceCommittee { height });
                }
            }
            StakeReadState::ExitCheckpoint { height, interval } => {
                let root = stake_state.settlement_root();
                let record = if root == state.settlement_root() {
                    settlement
                } else {
                    closure.include_settlement_state(root);
                    *continuation
                        .settlement_states()
                        .get(&root)
                        .ok_or(BootstrapRecoveryError::SettlementStateMissing { height })?
                };
                read_exit_checkpoint(rules, stake_state, record, &reader, interval)?;
            }
        }
    }
    for id in reader.used_continuation_nodes() {
        closure.include_state_node(id);
    }
    require_private_anchors(
        genesis,
        rules,
        manifest,
        metadata,
        continuation,
        &mut closure,
    )?;

    continuation.require_exact_closure(&closure)?;
    Ok(())
}

/// The cuts below the snapshot a later statement may anchor to, walked back from the snapshot's
/// own cut along their parent links, each with the values its compute root names. The links
/// authenticate them, so they carry no certificate of their own.
fn require_private_anchors(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    metadata: &ValidatedSnapshotMetadata,
    continuation: &BootstrapContinuationModel,
    closure: &mut BootstrapContinuationClosure,
) -> Result<(), BootstrapRecoveryError> {
    let head = metadata.state().height();
    let Some(floor) = tsp2_anchor_floor(rules, head) else {
        return Ok(());
    };
    // Genesis has no private state or certified candidate.
    // The required-cut check already verified its trusted descriptor.
    if head == 0 {
        return Ok(());
    }
    let Some(record) = continuation.certified_cuts().get(&manifest.anchor_cut_id()) else {
        return Err(BootstrapRecoveryError::CertifiedCutMissing { height: head });
    };
    let mut cut_id = record.candidate().commitment().previous_cut_id();
    for height in (floor.max(1)..head).rev() {
        let candidate = *continuation
            .private_anchors()
            .get(&cut_id)
            .filter(|candidate| candidate.commitment().height() == height)
            .ok_or(BootstrapRecoveryError::PrivateAnchorMissing { height })?;
        closure.include_private_anchor(cut_id);
        let head = FinalizedHead::from_candidate(candidate);
        Tsp2ChainState::read(head, candidate.state(), |root| {
            if let Some(value) = metadata.private_values().get(&root) {
                return Some(value.clone());
            }
            let value = continuation.private_values().get(&root)?.clone();
            closure.include_private_value(root);
            Some(value)
        })?;
        cut_id = candidate.commitment().previous_cut_id();
    }
    if floor <= 1 && cut_id != genesis.finalized_head().cut_id() {
        return Err(BootstrapRecoveryError::CertifiedCutMismatch { height: 0 });
    }
    Ok(())
}

/// The one continuation cut at `height`, holding `state_root` when one is named. A cut the
/// trusted state does not name by its ID is bound by its height and its certificate.
fn continuation_cut_at<'a>(
    cuts: &BTreeMap<u64, &'a ContinuationCut>,
    height: u64,
    state_root: Option<Hash384>,
) -> Result<&'a ContinuationCut, BootstrapRecoveryError> {
    let record = *cuts
        .get(&height)
        .ok_or(BootstrapRecoveryError::CertifiedCutMissing { height })?;
    if state_root.is_some_and(|root| record.candidate().state().root() != root) {
        return Err(BootstrapRecoveryError::CertifiedCutMismatch { height });
    }
    Ok(record)
}

pub(super) struct ContinuationStateNodeReader<'a, R> {
    pub(super) snapshot: &'a R,
    pub(super) continuation: &'a BTreeMap<Hash384, Vec<u8>>,
    pub(super) used_continuation: RefCell<BTreeSet<Hash384>>,
    pub(super) walked: RefCell<BTreeSet<Hash384>>,
}

impl<'a, R> ContinuationStateNodeReader<'a, R> {
    pub(super) fn new(snapshot: &'a R, continuation: &'a BTreeMap<Hash384, Vec<u8>>) -> Self {
        Self {
            snapshot,
            continuation,
            used_continuation: RefCell::new(BTreeSet::new()),
            walked: RefCell::new(BTreeSet::new()),
        }
    }

    fn used_continuation_nodes(&self) -> BTreeSet<Hash384> {
        self.used_continuation.borrow().clone()
    }

    fn fallback(&self, id: Hash384) -> Option<Vec<u8>> {
        let node = self.continuation.get(&id).cloned();
        if node.is_some() {
            self.used_continuation.borrow_mut().insert(id);
        }
        node
    }
}

impl<R: SnapshotStateNodeReader> AnchorClosureSource for ContinuationStateNodeReader<'_, R> {
    /// The snapshot's closure was checked whole before this runs, so a node of it stands for
    /// everything below it.
    fn closure_known(&self, id: Hash384) -> Result<bool, MapError> {
        if self.walked.borrow().contains(&id) {
            return Ok(true);
        }
        Ok(NodeReader::read_node(self.snapshot, id)?.is_some())
    }

    fn closure_walked(&self, id: Hash384) {
        self.walked.borrow_mut().insert(id);
    }
}

impl<R: SnapshotStateNodeReader> NodeReader for ContinuationStateNodeReader<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        match NodeReader::read_node(self.snapshot, id)? {
            Some(node) => Ok(Some(node)),
            None => Ok(self.fallback(id)),
        }
    }
}

impl<R: SnapshotStateNodeReader> OrderedIndexNodeReader for ContinuationStateNodeReader<'_, R> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        match OrderedIndexNodeReader::read_ordered_index_node(self.snapshot, id)? {
            Some(node) => Ok(Some(node)),
            None => Ok(self.fallback(id)),
        }
    }
}

/// The heights below a snapshot that a block registered after it may still anchor to. A node
/// that starts from the snapshot checks those anchors, so the continuation carries each of them.
pub(in crate::rocks) fn anchor_heights_below(
    rules: RuleSchedule,
    height: u64,
) -> std::ops::Range<u64> {
    let window = rules
        .at(height)
        .operating_work()
        .registration_window_heights();
    height.saturating_add(1).saturating_sub(window).max(1)..height
}

/// The lowest height the anchor changes of a snapshot at `height` lead down to: its oldest anchor,
/// but never the genesis state, which every store holds whole. Export and recovery both take it
/// from here.
pub(in crate::rocks) fn anchor_change_floor(
    rules: RuleSchedule,
    height: u64,
    queue_anchors: impl IntoIterator<Item = u64>,
) -> u64 {
    let window = anchor_heights_below(rules, height).start;
    queue_anchors
        .into_iter()
        .fold(window.min(height), u64::min)
        .max(1)
        .min(height)
}

/// Requires the cuts from just below the snapshot down to `lowest`: the anchor window and the
/// cuts the anchor changes lead down through. Each cut names the one before it, so they follow
/// from the snapshot's own cut and are bound to it like the cut itself.
fn add_anchor_chain(
    lowest: u64,
    height: u64,
    cut_id: Hash384,
    continuation: &BootstrapContinuationModel,
    required: &mut BTreeMap<u64, RequiredCut>,
) -> Result<(), BootstrapRecoveryError> {
    let mut above = cut_id;
    for below in (lowest..height).rev() {
        let record = continuation
            .certified_cuts()
            .get(&above)
            .ok_or(BootstrapRecoveryError::CertifiedCutMissing { height: below + 1 })?;
        above = record.candidate().commitment().previous_cut_id();
        add_required_cut(required, below, above, None)?;
    }
    Ok(())
}

fn add_required_cut(
    required: &mut BTreeMap<u64, RequiredCut>,
    height: u64,
    cut_id: Hash384,
    state_root: Option<Hash384>,
) -> Result<(), BootstrapRecoveryError> {
    match required.get_mut(&height) {
        Some(existing) if existing.cut_id != cut_id => {
            Err(BootstrapRecoveryError::FinalizedReferenceConflict { height })
        }
        Some(existing) => match (existing.state_root, state_root) {
            (Some(left), Some(right)) if left != right => {
                Err(BootstrapRecoveryError::FinalizedReferenceConflict { height })
            }
            (None, Some(root)) => {
                existing.state_root = Some(root);
                Ok(())
            }
            _ => Ok(()),
        },
        None => {
            required.insert(height, RequiredCut { cut_id, state_root });
            Ok(())
        }
    }
}

fn require_registration_record(
    continuation: &BootstrapContinuationModel,
    entry: QueueEntry,
    required_cuts: &mut BTreeMap<u64, RequiredCut>,
    closure: &mut BootstrapContinuationClosure,
) -> Result<(), BootstrapRecoveryError> {
    let block_id = entry.registered().block_id();
    let matching = continuation
        .registrations()
        .values()
        .filter(|record| {
            record.finalized_height() == entry.registration_height()
                && record.entries().contains(&entry)
        })
        .collect::<Vec<_>>();
    let [record] = matching.as_slice() else {
        return if matching.is_empty() {
            Err(BootstrapRecoveryError::LiveRegistrationMissing { block_id })
        } else {
            Err(BootstrapRecoveryError::LiveRegistrationAmbiguous { block_id })
        };
    };
    if record
        .entries()
        .iter()
        .filter(|candidate| **candidate == entry)
        .count()
        != 1
    {
        return Err(BootstrapRecoveryError::LiveRegistrationMismatch { block_id });
    }
    add_required_cut(
        required_cuts,
        record.finalized_height(),
        record.finalized_cut_id(),
        None,
    )?;
    closure.include_registration(record.finalized_cut_id());
    Ok(())
}

pub(in crate::rocks) fn snapshot_queues(
    payload: &ValidatedSnapshotPayload,
    rules: RuleSchedule,
) -> Result<(RegistrationQueue, AvailabilityQueue), BootstrapRecoveryError> {
    snapshot_queues_from_metadata(payload.metadata(), rules)
}

pub(super) fn snapshot_queues_from_metadata(
    metadata: &ValidatedSnapshotMetadata,
    rules: RuleSchedule,
) -> Result<(RegistrationQueue, AvailabilityQueue), BootstrapRecoveryError> {
    let state = metadata.state();
    snapshot_queues_from_parts(
        rules.at(state.height()),
        state.queue_root(),
        metadata.registration_queue(),
        state.availability_queue_root(),
        metadata.availability_queue(),
    )
}

pub(super) fn snapshot_queues_from_parts(
    profile: ConsensusProfile,
    registration_root: Hash384,
    registration_bytes: Option<&[u8]>,
    availability_root: Hash384,
    availability_bytes: Option<&[u8]>,
) -> Result<(RegistrationQueue, AvailabilityQueue), BootstrapRecoveryError> {
    let registration_queue = match registration_bytes {
        Some(bytes) => RegistrationQueue::load(bytes, profile.queue_limits(), registration_root)?,
        None => {
            let queue = RegistrationQueue::default();
            if queue.root() != registration_root {
                return Err(BootstrapRecoveryError::RegistrationQueueRoot);
            }
            queue
        }
    };
    let availability_queue = match availability_bytes {
        Some(bytes) => AvailabilityQueue::load(
            bytes,
            profile.availability_queue_limits(),
            availability_root,
        )?,
        None => {
            let queue = AvailabilityQueue::build(Vec::new(), profile.availability_queue_limits())?;
            if queue.root()? != availability_root {
                return Err(BootstrapRecoveryError::AvailabilityQueueRoot);
            }
            queue
        }
    };
    Ok((registration_queue, availability_queue))
}
