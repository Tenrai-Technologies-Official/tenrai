use super::*;

impl CapturedFrames {
    pub(super) fn accept_segment<S: SnapshotStateNodeSink>(
        &mut self,
        segment: &SnapshotSegment,
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
        sink: &mut S,
    ) -> Result<(), SnapshotPayloadSinkError<S::Error>> {
        let namespace = segment.namespace();
        if self
            .walking
            .as_ref()
            .is_some_and(|map| map.namespace != namespace)
        {
            self.finish_walk()?;
        }
        if namespace.carries_walked_nodes() {
            if self.walking.is_none() {
                self.begin_walk(namespace, rules, manifest, limits)?;
            }
            return visit_segment_frames(namespace, segment.bytes(), |_, key, value| {
                self.count_state_node(value, limits)?;
                self.walking
                    .as_mut()
                    .expect("the walk of this namespace runs")
                    .accept(key, value)?;
                sink.insert_walked_node(key, value)
                    .map_err(SnapshotPayloadSinkError::Insert)
            })
            .map_err(map_sink_visit_error);
        }
        if namespace == SnapshotNamespace::AnchorChanges {
            let height = manifest.state().height();
            return visit_segment_frames(namespace, segment.bytes(), |_, key, value| {
                let change =
                    AnchorChange::decode(key, value).map_err(SnapshotSemanticError::from)?;
                self.anchor_order
                    .get_or_insert_with(|| AnchorChangeOrder::new(height))
                    .accept(&change)
                    .map_err(SnapshotSemanticError::from)?;
                let index = self.anchor_changes;
                self.anchor_changes += 1;
                sink.insert_anchor_change(index, key, value)
                    .map_err(SnapshotPayloadSinkError::Insert)
            })
            .map_err(map_sink_visit_error);
        }
        if matches!(
            namespace,
            SnapshotNamespace::PrivateNoteLog | SnapshotNamespace::PrivateSpendLog
        ) {
            return self.accept_private_recovery(segment, manifest, sink);
        }
        if namespace == SnapshotNamespace::PrivateRecordLog {
            return visit_segment_frames(namespace, segment.bytes(), |_, key, value| {
                let index = self
                    .record_log
                    .accept(key, value)
                    .map_err(|_| SnapshotSemanticError::PrivateRecordLog)?;
                sink.insert_record_row(index, value)
                    .map_err(SnapshotPayloadSinkError::Insert)
            })
            .map_err(map_sink_visit_error);
        }
        visit_segment_frames(namespace, segment.bytes(), |kind, key, value| {
            match (namespace, kind) {
                (SnapshotNamespace::StateNodes, SnapshotFrameKind::StateNode) => {
                    self.accept_state_node(key, value, limits, sink)?;
                }
                (SnapshotNamespace::RegistrationQueue, SnapshotFrameKind::DirectValue) => {
                    set_once(&mut self.queue, value, namespace)?;
                }
                (SnapshotNamespace::AvailabilityQueue, SnapshotFrameKind::DirectValue) => {
                    set_once(&mut self.availability_queue, value, namespace)?;
                }
                (SnapshotNamespace::ProposerPriority, SnapshotFrameKind::DirectValue) => {
                    set_once(&mut self.proposer_priority, value, namespace)?;
                }
                (SnapshotNamespace::Settlement, SnapshotFrameKind::DirectValue) => {
                    set_once(&mut self.settlement, value, namespace)?;
                }
                (SnapshotNamespace::Emission, SnapshotFrameKind::EmissionRecord) => {
                    set_once(&mut self.emission, value, namespace)?;
                }
                (SnapshotNamespace::Daa, SnapshotFrameKind::DaaRecord) => {
                    set_once(&mut self.daa, value, namespace)?;
                }
                (SnapshotNamespace::EmissionAccounting, SnapshotFrameKind::DirectValue) => {
                    set_once(&mut self.emission_accounting, value, namespace)?;
                }
                (SnapshotNamespace::Compute, SnapshotFrameKind::DirectValue) => {
                    if self.private_values.len() == PRIVATE_VALUES
                        || self.private_values.insert(key, value.to_vec()).is_some()
                    {
                        return Err(SnapshotSemanticError::PrivateValues.into());
                    }
                }
                (SnapshotNamespace::EpochState, SnapshotFrameKind::CommitteeMembers) => {
                    let members = CommitteeMembers::decode(
                        value,
                        rules.widest_committee_limits().max_active_validators,
                    )
                    .map_err(SnapshotSemanticError::from)?;
                    if self
                        .committees
                        .insert(key, (members, value.to_vec()))
                        .is_some()
                    {
                        return Err(SnapshotSemanticError::CommitteeFrames.into());
                    }
                }
                _ => {}
            }
            Ok(())
        })
        .map_err(map_sink_visit_error)
    }

    /// Starts the walk of a map. The private maps follow the values of the compute root, whose
    /// namespace comes first.
    fn begin_walk(
        &mut self,
        namespace: SnapshotNamespace,
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
    ) -> Result<(), SnapshotSemanticError> {
        let state = manifest.state();
        let private = match namespace {
            SnapshotNamespace::PrivateNullifiers | SnapshotNamespace::PrivateRecipients => {
                validate_private_values(
                    rules.at(state.height()),
                    state.compute_root(),
                    &self.private_values,
                )?
            }
            _ => None,
        };
        let nodes = limits.max_map_nodes();
        self.walking = Some(WalkedMap {
            namespace,
            map: snapshot_walked_map(namespace, state, private.as_ref()),
            limits: WalkLimits::new(nodes, nodes),
            walk: None,
            leaves: 0,
        });
        Ok(())
    }

    fn finish_walk(&mut self) -> Result<(), SnapshotSemanticError> {
        if let Some(map) = self.walking.take() {
            let namespace = map.namespace;
            if namespace == SnapshotNamespace::PrivateNullifiers {
                self.private_nullifier_leaves = map.leaves;
            }
            map.finish()?;
            self.walked.insert(namespace);
        }
        Ok(())
    }

    pub(super) fn require_all_walked(&mut self) -> Result<(), SnapshotSemanticError> {
        self.finish_walk()?;
        for namespace in SnapshotNamespace::ALL {
            if namespace.carries_walked_nodes() && !self.walked.contains(&namespace) {
                return Err(SnapshotSemanticError::WalkedNodes { namespace });
            }
        }
        Ok(())
    }

    fn accept_state_node<S: SnapshotStateNodeSink>(
        &mut self,
        id: Hash384,
        bytes: &[u8],
        limits: SnapshotSemanticLimits,
        sink: &mut S,
    ) -> Result<(), SnapshotPayloadSinkError<S::Error>> {
        self.count_state_node(bytes, limits)?;
        sink.insert_state_node(id, bytes)
            .map_err(SnapshotPayloadSinkError::Insert)
    }

    fn count_state_node<E: StdError + 'static>(
        &mut self,
        bytes: &[u8],
        limits: SnapshotSemanticLimits,
    ) -> Result<(), SnapshotPayloadSinkError<E>> {
        if bytes.is_empty() || bytes.len() > crate::MAX_SNAPSHOT_FRAME_VALUE_BYTES {
            return Err(
                SnapshotSemanticError::StateNodes(SnapshotStateNodeError::NodeBytes).into(),
            );
        }
        if self.node_count == limits.state_nodes().max_nodes() {
            return Err(
                SnapshotSemanticError::StateNodes(SnapshotStateNodeError::NodeLimit).into(),
            );
        }
        let node_bytes = self.node_bytes.checked_add(bytes.len()).ok_or_else(|| {
            SnapshotPayloadSinkError::Semantic(SnapshotSemanticError::StateNodes(
                SnapshotStateNodeError::ByteOverflow,
            ))
        })?;
        if node_bytes > limits.state_nodes().max_total_bytes() {
            return Err(
                SnapshotSemanticError::StateNodes(SnapshotStateNodeError::ByteLimit).into(),
            );
        }
        self.node_count += 1;
        self.node_bytes = node_bytes;
        Ok(())
    }

    pub(super) fn validate<R: SnapshotStateNodeSink>(
        self,
        rules: RuleSchedule,
        manifest: &StateSnapshotManifest,
        limits: SnapshotSemanticLimits,
        source: &R,
    ) -> Result<ValidatedSnapshotMetadata, SnapshotSemanticError> {
        let state = manifest.state();
        let profile = rules.at(state.height());
        let private = validate_private_values(profile, state.compute_root(), &self.private_values)?;
        self.validate_private_recovery(manifest, private.as_ref(), source)?;
        // Publish the rows only after verifying the complete committed log.
        let whole_log = private.as_ref().map_or(
            self.record_log.state() == Tsp2RecordLogReplay::new().state(),
            |values| values.holds_record_log(&self.record_log),
        );
        if !whole_log {
            return Err(SnapshotSemanticError::PrivateRecordLog);
        }

        let map_limits = ValidationLimits {
            max_nodes: limits.max_map_nodes(),
        };
        let index_limits = OrderedIndexValidationLimits {
            max_nodes: limits.max_ordered_index_nodes(),
        };

        validate_queue(profile, state.queue_root(), self.queue.as_deref())?;
        validate_availability_queue(
            profile,
            state.availability_queue_root(),
            self.availability_queue.as_deref(),
        )?;
        validate_maps(state, source, map_limits)?;
        let committees = self
            .committees
            .iter()
            .map(|(root, (members, _))| (*root, members.clone()))
            .collect::<BTreeMap<_, _>>();
        let (committee, recorded) = validate_epoch_state(rules, state, source, &committees)?;
        validate_proposer_priority(
            state.proposer_priority_root(),
            self.proposer_priority.as_deref(),
            &committee,
        )?;
        validate_settlement(
            profile,
            state.settlement_root(),
            self.settlement.as_deref(),
            source,
            map_limits,
            index_limits,
        )?;

        let proposer_priority =
            self.proposer_priority
                .ok_or(SnapshotSemanticError::MissingValue {
                    namespace: SnapshotNamespace::ProposerPriority,
                })?;
        let settlement = self.settlement.ok_or(SnapshotSemanticError::MissingValue {
            namespace: SnapshotNamespace::Settlement,
        })?;
        let emission = self.emission.ok_or(SnapshotSemanticError::MissingValue {
            namespace: SnapshotNamespace::Emission,
        })?;
        let daa = self.daa.ok_or(SnapshotSemanticError::MissingValue {
            namespace: SnapshotNamespace::Daa,
        })?;
        let emission_accounting =
            self.emission_accounting
                .ok_or(SnapshotSemanticError::MissingValue {
                    namespace: SnapshotNamespace::EmissionAccounting,
                })?;
        let committee_members = self
            .committees
            .into_iter()
            .map(|(root, (_, bytes))| (root, bytes))
            .collect();
        Ok(ValidatedSnapshotMetadata {
            manifest_commitment: manifest.commitment(),
            state,
            active_committee: committee,
            committees: recorded,
            registration_queue: self.queue,
            availability_queue: self.availability_queue,
            proposer_priority,
            settlement,
            emission,
            daa,
            emission_accounting,
            committee_members,
            private_values: self.private_values,
        })
    }
}

pub(super) fn map_memory_sink_error(
    error: SnapshotPayloadSinkError<SnapshotStateNodeError>,
) -> SnapshotSemanticError {
    match error {
        SnapshotPayloadSinkError::Semantic(error) => error,
        SnapshotPayloadSinkError::Insert(error)
        | SnapshotPayloadSinkError::BeginClosure(error)
        | SnapshotPayloadSinkError::Closure(error) => error.into(),
    }
}

fn set_once(
    target: &mut Option<Vec<u8>>,
    value: &[u8],
    namespace: SnapshotNamespace,
) -> Result<(), SnapshotSemanticError> {
    if target.replace(value.to_vec()).is_some() {
        return Err(SnapshotSemanticError::DuplicateValue { namespace });
    }
    Ok(())
}

/// The private state the compute root commits, from exactly the values it names; none, and no
/// such value, where the rules of the height run no private transfers.
pub(super) fn validate_private_values(
    profile: ConsensusProfile,
    compute_root: Hash384,
    values: &BTreeMap<Hash384, Vec<u8>>,
) -> Result<Option<Tsp2CommittedValues>, SnapshotSemanticError> {
    let disabled = compute_root == disabled_compute_root();
    if profile.tsp2_parameters().private_profile().is_none() {
        return if disabled && values.is_empty() {
            Ok(None)
        } else {
            Err(SnapshotSemanticError::ComputeRoot)
        };
    }
    if disabled {
        return Err(SnapshotSemanticError::ComputeRoot);
    }
    let committed = Tsp2CommittedValues::read(compute_root, |root| values.get(&root).cloned())?;
    let named: BTreeSet<Hash384> = committed.values().iter().map(|(root, _)| *root).collect();
    if !named.iter().eq(values.keys()) {
        return Err(SnapshotSemanticError::PrivateValues);
    }
    Ok(Some(committed))
}

pub(super) fn validate_queue(
    profile: ConsensusProfile,
    root: Hash384,
    bytes: Option<&[u8]>,
) -> Result<(), SnapshotSemanticError> {
    match bytes {
        Some(bytes) => {
            RegistrationQueue::load(bytes, profile.queue_limits(), root)?;
        }
        None if root == RegistrationQueue::default().root() => {}
        None => {
            return Err(SnapshotSemanticError::MissingValue {
                namespace: SnapshotNamespace::RegistrationQueue,
            });
        }
    }
    Ok(())
}

fn validate_availability_queue(
    profile: ConsensusProfile,
    root: Hash384,
    bytes: Option<&[u8]>,
) -> Result<(), SnapshotSemanticError> {
    match bytes {
        Some(bytes) => {
            AvailabilityQueue::load(bytes, profile.availability_queue_limits(), root)?;
        }
        None if root == AvailabilityQueue::empty_root() => {}
        None => {
            return Err(SnapshotSemanticError::MissingValue {
                namespace: SnapshotNamespace::AvailabilityQueue,
            });
        }
    }
    Ok(())
}

fn validate_maps<R: SnapshotStateNodeReader>(
    state: crate::StateCommitment,
    source: &R,
    limits: ValidationLimits,
) -> Result<(), SnapshotSemanticError> {
    // The incoming nodes were already walked. The output root also commits their total.
    if UtxoMap::from_root(state.utxo().root()).commitment(source)? != state.utxo() {
        return Err(SnapshotSemanticError::UtxoCommitment);
    }
    AttendanceState::from_root(state.attendance_root()).load(source)?;
    PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?
    .validate_structure(source, source, source, limits)?;
    Ok(())
}

/// The active committee and every committee the epoch snapshots record.
fn validate_epoch_state<R: SnapshotStateNodeReader>(
    rules: RuleSchedule,
    state: crate::StateCommitment,
    source: &R,
    members: &BTreeMap<Hash384, CommitteeMembers>,
) -> Result<(crate::ActiveCommittee, Vec<crate::ActiveCommittee>), SnapshotSemanticError> {
    let epoch_state = EpochState::from_root(state.epoch_state_root());
    let snapshots = epoch_state.snapshots_for_finalized_height(rules, source, state.height())?;
    let expected: BTreeSet<_> = snapshots
        .iter()
        .map(|snapshot| snapshot.committee_members_root())
        .collect();
    if members.keys().copied().collect::<BTreeSet<_>>() != expected {
        return Err(SnapshotSemanticError::CommitteeFrames);
    }
    validate_retained_attendance_summaries(&snapshots, source, members)?;

    let active_epoch = rules
        .at(state.height())
        .epoch_rules()
        .epoch_at_finalized_height(state.height());
    let mut active = None;
    let mut recorded = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let committee_members = members
            .get(&snapshot.committee_members_root())
            .ok_or(SnapshotSemanticError::CommitteeFrames)?;
        let historical = PosState::from_roots(
            snapshot.validator_registry_root(),
            snapshot.stake_state_root(),
            state.pending_exit_root(),
        )?;
        let committee = snapshot.validate_membership_against_state(
            rules,
            &historical,
            source,
            source,
            source,
            committee_members,
        )?;
        if snapshot.covers(active_epoch) {
            active = Some(committee.clone());
        }
        recorded.push(committee);
    }
    Ok((
        active.ok_or(SnapshotSemanticError::ActiveCommittee)?,
        recorded,
    ))
}

pub(super) fn validate_retained_attendance_summaries<R: NodeReader>(
    snapshots: &[EpochSnapshot],
    source: &R,
    members: &BTreeMap<Hash384, CommitteeMembers>,
) -> Result<(), SnapshotSemanticError> {
    for snapshot in snapshots {
        let records = AttendanceState::from_root(snapshot.attendance_root()).load(source)?;
        if let Some(summary) = records.latest_closed_epoch()
            && let Some(historical) = snapshots
                .iter()
                .find(|candidate| candidate.covers(summary.epoch()))
        {
            let committee = members
                .get(&historical.committee_members_root())
                .ok_or(SnapshotSemanticError::CommitteeFrames)?;
            let member_ids = committee
                .as_slice()
                .iter()
                .map(|member| member.validator_id)
                .collect::<Vec<_>>();
            if !summary.matches_committee(
                summary.epoch(),
                historical.committee().validator_set_id(),
                historical.committee().members_root(),
                &member_ids,
            ) {
                return Err(SnapshotSemanticError::CommitteeFrames);
            }
        }

        if let Some(active) = records.active_window()
            && let Some(historical) = snapshots
                .iter()
                .find(|candidate| candidate.covers(active.epoch()))
        {
            let committee = members
                .get(&historical.committee_members_root())
                .ok_or(SnapshotSemanticError::CommitteeFrames)?;
            let member_count = u16::try_from(committee.len())
                .map_err(|_| SnapshotSemanticError::CommitteeFrames)?;
            if !active.matches_committee(
                active.epoch(),
                historical.committee().validator_set_id(),
                historical.committee().members_root(),
                member_count,
            ) {
                return Err(SnapshotSemanticError::CommitteeFrames);
            }
        }
    }
    Ok(())
}

fn validate_proposer_priority(
    root: Hash384,
    bytes: Option<&[u8]>,
    committee: &crate::ActiveCommittee,
) -> Result<(), SnapshotSemanticError> {
    let bytes = bytes.ok_or(SnapshotSemanticError::MissingValue {
        namespace: SnapshotNamespace::ProposerPriority,
    })?;
    ProposerPriorityState::from_bytes(bytes, committee)?.verify_root(root)?;
    Ok(())
}

fn validate_settlement<R: SnapshotStateNodeReader>(
    profile: ConsensusProfile,
    root: Hash384,
    bytes: Option<&[u8]>,
    source: &R,
    map_limits: ValidationLimits,
    index_limits: OrderedIndexValidationLimits,
) -> Result<(), SnapshotSemanticError> {
    let bytes = bytes.ok_or(SnapshotSemanticError::MissingValue {
        namespace: SnapshotNamespace::Settlement,
    })?;
    let settlement = SettlementState::from_record(
        SettlementLimits::from_profile(profile)?,
        SettlementStateRecord::from_bytes(bytes)?,
    )?;
    if settlement.root() != root {
        return Err(SnapshotSemanticError::SettlementCommitment);
    }
    settlement.validate_records(source, map_limits, index_limits)?;
    Ok(())
}

pub(super) fn map_sink_visit_error<E: StdError + 'static>(
    error: SnapshotFrameVisitError<SnapshotPayloadSinkError<E>>,
) -> SnapshotPayloadSinkError<E> {
    match error {
        SnapshotFrameVisitError::Frame(error) => SnapshotSemanticError::Frame(error).into(),
        SnapshotFrameVisitError::Visitor(error) => error,
    }
}
