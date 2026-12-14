use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

impl<'a> FinalizedStateView<'a> {
    pub(super) fn new(
        store: &'a TraiDagStore,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        resolved: ResolvedFinalizedState,
    ) -> Result<Self, FinalizedStateStoreError> {
        let view = Self {
            store,
            genesis,
            rules,
            resolved,
        };
        view.emission_record()?;
        view.emission_accounting_record()?;
        view.daa_record()?;
        view.registration_queue()?;
        view.availability_queue()?;
        view.settlement_record()?;
        view.proposer_priority_state()?;
        Ok(view)
    }

    pub const fn resolved(&self) -> ResolvedFinalizedState {
        self.resolved
    }

    pub const fn head(&self) -> FinalizedHead {
        self.resolved.head()
    }

    pub const fn state(&self) -> StateCommitment {
        self.resolved.state()
    }

    pub const fn rules(&self) -> RuleSchedule {
        self.rules
    }

    /// The rules this state was produced under.
    pub fn profile(&self) -> ConsensusProfile {
        self.rules.at(self.resolved.head().height())
    }

    /// The difficulty controller a direct successor of this state starts from: this state's own,
    /// or its successor segment when an upgrade activates with that cut.
    pub fn successor_daa(&self) -> Result<DaaControllerState, FinalizedAnchorStoreError> {
        Ok(entering_daa(self.rules, self.resolved, self.daa_record()?)?)
    }

    pub const fn locator(&self) -> FinalizedStateLocator {
        let head = self.head();
        FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root())
    }

    pub fn state_nodes(&self) -> StateNodeReader<'a> {
        StateNodeReader { store: self.store }
    }

    /// The TSP-2 state this finalized state commits, read from the values its cut wrote and
    /// checked against its state commitment; none while its compute root is the disabled one.
    pub fn tsp2_state(
        &self,
    ) -> Result<Option<tenrai_traidag::tsp2::chain::Tsp2ChainState>, FinalizedStateStoreError> {
        let state = self.state();
        if state.compute_root() == disabled_compute_root() {
            return Ok(None);
        }
        self.store.tsp2_chain_state(self.head(), state).map(Some)
    }

    /// The values this state's compute root names; none while it is the disabled one.
    pub fn tsp2_values(
        &self,
    ) -> Result<Option<tenrai_traidag::tsp2::chain::Tsp2CommittedValues>, FinalizedStateStoreError>
    {
        let root = self.state().compute_root();
        if root == disabled_compute_root() {
            return Ok(None);
        }
        self.store.tsp2_committed_values(root).map(Some)
    }

    /// Loads the emission state that is committed by this finalized state.
    pub fn emission_state(&self) -> Result<EmissionState, FinalizedStateStoreError> {
        self.emission_record()?
            .state(self.profile().emission())
            .map_err(FinalizedStateStoreError::from)
    }

    pub fn emission_record(&self) -> Result<EmissionStateRecord, FinalizedStateStoreError> {
        let state = self.state();
        let root = state.emission_root();
        let bytes = self
            .store
            .db
            .get_cf(&self.store.cf(schema::CF_EMISSION_STATE)?, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::EmissionStateMissing)?;
        let record = EmissionStateRecord::from_bytes(&bytes)?;
        if record.commitment() != root {
            return Err(FinalizedStateStoreError::EmissionStateRootMismatch);
        }
        record.require_height(state.height())?;
        record.state(self.profile().emission())?;
        Ok(record)
    }

    /// Loads the profile-bound emission accounting committed by this state.
    pub fn emission_accounting(&self) -> Result<EmissionAccounting, FinalizedStateStoreError> {
        Ok(self.load_emission_accounting()?.1)
    }

    /// Loads the canonical accounting record committed by this state.
    pub fn emission_accounting_record(
        &self,
    ) -> Result<EmissionAccountingRecord, FinalizedStateStoreError> {
        Ok(self.load_emission_accounting()?.0)
    }

    fn load_emission_accounting(
        &self,
    ) -> Result<(EmissionAccountingRecord, EmissionAccounting), FinalizedStateStoreError> {
        let state = self.state();
        let root = state.emission_accounting_root();
        let bytes = self
            .store
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::EmissionAccountingMissing)?;
        let record = EmissionAccountingRecord::from_bytes(&bytes)?;
        if record.commitment() != root {
            return Err(FinalizedStateStoreError::EmissionAccountingRootMismatch);
        }
        let accounting = record.accounting(self.profile().emission(), self.rules.chain_id())?;
        Ok((record, accounting))
    }

    pub fn daa_record(&self) -> Result<DaaControllerStateRecord, FinalizedStateStoreError> {
        self.store.load_daa_record(self.rules, self.state())
    }

    /// Loads the authenticated settlement roots and cursors for this finalized state.
    pub fn settlement_state(&self) -> Result<SettlementState, FinalizedStateStoreError> {
        let limits =
            SettlementLimits::from_profile(self.profile()).map_err(SettlementError::from)?;
        Ok(SettlementState::from_record(
            limits,
            self.settlement_record()?,
        )?)
    }

    /// So a reopened node resumes on the execution order it committed to.
    pub fn registration_queue(&self) -> Result<RegistrationQueue, FinalizedStateStoreError> {
        let root = self.state().queue_root();
        let empty = RegistrationQueue::default();
        if root == empty.root() {
            return Ok(empty);
        }
        let bytes = self
            .store
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::RegistrationQueueMissing)?;
        let limits = self.profile().queue_limits();
        if let Some(queue) = self.store.checked_queue(root, limits, &bytes) {
            return Ok(queue);
        }
        let queue = RegistrationQueue::from_bytes(&bytes, limits)?;
        if queue.root() != root {
            return Err(FinalizedStateStoreError::RegistrationQueueRootMismatch);
        }
        self.store.note_checked_queue(root, limits, bytes, &queue);
        Ok(queue)
    }

    /// Loads availability committed before a work block may be registered.
    pub fn availability_queue(&self) -> Result<AvailabilityQueue, FinalizedStateStoreError> {
        let root = self.state().availability_queue_root();
        if root == AvailabilityQueue::empty_root() {
            return Ok(AvailabilityQueue::default());
        }
        let bytes = self
            .store
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::AvailabilityQueueMissing)?;
        let queue =
            AvailabilityQueue::from_bytes(&bytes, self.profile().availability_queue_limits())?;
        if queue.root()? != root {
            return Err(FinalizedStateStoreError::AvailabilityQueueRootMismatch);
        }
        Ok(queue)
    }

    pub fn settlement_record(&self) -> Result<SettlementStateRecord, FinalizedStateStoreError> {
        let state = self.state();
        let root = state.settlement_root();
        let bytes = self
            .store
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::SettlementStateMissing)?;
        let record = SettlementStateRecord::from_bytes(&bytes)?;
        if record.commitment() != root {
            return Err(FinalizedStateStoreError::SettlementStateRootMismatch);
        }
        Ok(record)
    }

    pub fn epoch_snapshot(&self) -> Result<EpochSnapshot, FinalizedStateStoreError> {
        let epoch = self
            .profile()
            .epoch_rules()
            .epoch_at_finalized_height(self.state().height());
        self.epoch_snapshot_for(epoch)
    }

    /// Resolves one committee snapshot from this state's authenticated epoch map.
    pub fn epoch_snapshot_for(
        &self,
        epoch: u64,
    ) -> Result<EpochSnapshot, FinalizedStateStoreError> {
        let state = self.state();
        EpochState::from_root(state.epoch_state_root())
            .snapshot(self.rules, &self.state_nodes(), epoch)?
            .ok_or(FinalizedStateStoreError::EpochSnapshotMissing)
    }

    /// The snapshot that certifies a direct successor of this finalized state.
    pub fn successor_epoch_snapshot(&self) -> Result<EpochSnapshot, FinalizedStateStoreError> {
        let height = self
            .head()
            .height()
            .checked_add(1)
            .ok_or(FinalizedStateStoreError::SuccessorHeightOverflow)?;
        let epoch = self
            .rules
            .at(height)
            .epoch_rules()
            .epoch_at_finalized_height(height);
        self.epoch_snapshot_for(epoch)
    }

    pub fn committee_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<ActiveCommittee, FinalizedStateStoreError> {
        let snapshot = self.epoch_snapshot_for(epoch)?;
        let members =
            self.store
                .resolve_committee_members_read_only(self.genesis, self.rules, &snapshot)?;
        Ok(snapshot.resolve_committee(self.rules, &members)?)
    }

    pub fn active_committee(&self) -> Result<ActiveCommittee, FinalizedStateStoreError> {
        let epoch = self
            .profile()
            .epoch_rules()
            .epoch_at_finalized_height(self.state().height());
        self.committee_for_epoch(epoch)
    }

    /// The committee that signs a direct successor of this finalized state.
    pub fn successor_committee(&self) -> Result<ActiveCommittee, FinalizedStateStoreError> {
        let height = self
            .head()
            .height()
            .checked_add(1)
            .ok_or(FinalizedStateStoreError::SuccessorHeightOverflow)?;
        self.committee_for_epoch(
            self.rules
                .at(height)
                .epoch_rules()
                .epoch_at_finalized_height(height),
        )
    }

    /// Loads the proposer schedule bound to the active epoch snapshot.
    pub fn proposer_priority_state(
        &self,
    ) -> Result<ProposerPriorityState, FinalizedStateStoreError> {
        let state = self.state();
        let committee = self.active_committee()?;
        let root = state.proposer_priority_root();
        let bytes = self
            .store
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .ok_or(FinalizedStateStoreError::ProposerPriorityStateMissing)?;
        let priority = ProposerPriorityState::from_bytes(&bytes, &committee)?;
        if priority.root() != root {
            return Err(FinalizedStateStoreError::ProposerPriorityStateRootMismatch);
        }
        Ok(priority)
    }
}

impl<'a> FinalizedWorkStateView<'a> {
    pub const fn resolved(&self) -> ResolvedFinalizedState {
        self.resolved
    }

    pub const fn head(&self) -> FinalizedHead {
        self.resolved.head()
    }

    pub const fn state(&self) -> StateCommitment {
        self.resolved.state()
    }

    pub fn state_nodes(&self) -> StateNodeReader<'a> {
        StateNodeReader { store: self.store }
    }
}

impl<'a> FinalizedStakeStateView<'a> {
    pub const fn head(&self) -> FinalizedHead {
        self.view.head()
    }

    pub const fn state(&self) -> StateCommitment {
        self.view.state()
    }

    pub fn state_nodes(&self) -> StateNodeReader<'a> {
        self.view.state_nodes()
    }

    pub fn committee_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<ActiveCommittee, FinalizedStateStoreError> {
        self.view.committee_for_epoch(epoch)
    }

    pub fn settlement_record(&self) -> Result<SettlementStateRecord, FinalizedStateStoreError> {
        self.view.settlement_record()
    }

    pub fn settlement_state(&self) -> Result<SettlementState, FinalizedStateStoreError> {
        self.view.settlement_state()
    }
}

impl TraiDagStore {
    /// Reads content-addressed state nodes, which are the same whichever finalized state names them.
    pub fn state_nodes(&self) -> StateNodeReader<'_> {
        StateNodeReader { store: self }
    }
}

impl StateNodeReader<'_> {
    /// Reads one bounded content-addressed node for the validated state view.
    pub fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, FinalizedStateStoreError> {
        self.read_bounded_node(id)
    }

    fn read_bounded_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, FinalizedStateStoreError> {
        let asked = std::time::Instant::now();
        if let Some(cached) = self.store.nodes().get(id) {
            let copy = cached.as_ref().clone();
            tenrai_traidag::read_purpose::note_cached_time(asked.elapsed());
            return Ok(Some(copy));
        }
        let started = std::time::Instant::now();
        let node = self.store.get_value(CF_STATE_NODE, id.as_bytes())?;
        self.store.nodes().note_store_read(started.elapsed());
        self.cache_node(id, node)
    }

    fn cache_node(
        &self,
        id: Hash384,
        node: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, FinalizedStateStoreError> {
        if node
            .as_ref()
            .is_some_and(|bytes| bytes.is_empty() || bytes.len() > MAX_STATE_NODE_BYTES)
        {
            return Err(FinalizedStateStoreError::StateNodeBounds);
        }
        if let Some(bytes) = &node {
            tenrai_traidag::read_purpose::note_stored_node(
                tenrai_traidag::patricia::node_depth(bytes),
                self.store.nodes().seen_before(id),
            );
            self.store
                .nodes()
                .put(id, std::sync::Arc::new(bytes.clone()));
        }
        Ok(node)
    }

    fn read_bounded_nodes(
        &self,
        ids: &[Hash384],
    ) -> Result<Vec<Option<Vec<u8>>>, FinalizedStateStoreError> {
        if let [id] = ids {
            return Ok(vec![self.read_bounded_node(*id)?]);
        }
        let mut missed = Vec::new();
        let mut nodes: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                let asked = std::time::Instant::now();
                if let Some(bytes) = self.store.nodes().get(*id) {
                    let copy = bytes.as_ref().clone();
                    tenrai_traidag::read_purpose::note_cached_time(asked.elapsed());
                    Some(copy)
                } else {
                    missed.push((index, *id));
                    None
                }
            })
            .collect();
        if !missed.is_empty() {
            let keys = missed
                .iter()
                .map(|(_, id)| id.as_bytes().as_slice())
                .collect::<Vec<_>>();
            let started = std::time::Instant::now();
            let stored = self.store.get_values(CF_STATE_NODE, &keys)?;
            self.store
                .nodes()
                .note_store_reads(missed.len() as u64, started.elapsed());
            for ((index, id), bytes) in missed.into_iter().zip(stored) {
                nodes[index] = self.cache_node(id, bytes)?;
            }
        }
        Ok(nodes)
    }
}

impl NodeReader for StateNodeReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.read_bounded_node(id)
            .map_err(|error| MapError::Reader(error.to_string()))
    }

    fn read_nodes(&self, ids: &[Hash384]) -> Result<Vec<Option<Vec<u8>>>, MapError> {
        self.read_bounded_nodes(ids)
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

/// Reads for a walk of a whole state. Live execution keeps its caches: a walk would replace all
/// that is in them with nodes it reads once.
pub(in crate::rocks) struct StateNodeScanReader<'a> {
    pub(in crate::rocks) store: &'a TraiDagStore,
    /// Reads as the store stood when the view was taken; what it walks may be released meanwhile.
    pub(in crate::rocks) view: Option<&'a ReadView<'a>>,
    /// Takes the walks' rate and leaves cuts their turns, with a view or without one.
    pub(in crate::rocks) paced: bool,
    /// Ends this walk at its next read once set, while the store and its other walks go on.
    pub(in crate::rocks) stop: Option<&'a AtomicBool>,
}

impl StateNodeScanReader<'_> {
    /// The node stops, or this walk's own stop is set.
    pub(in crate::rocks) fn stopped(&self) -> bool {
        self.store.walks_stopped() || self.stop.is_some_and(|stop| stop.load(Ordering::Acquire))
    }

    fn read_bounded_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, FinalizedStateStoreError> {
        if self.stopped() {
            return Err(FinalizedStateStoreError::Stopping);
        }
        if let Some(cached) = self.store.nodes().get(id) {
            return Ok(Some(cached.as_ref().clone()));
        }
        let turn = self.paced.then(|| self.store.walk_turn());
        let node = self
            .store
            .get_value_uncached(CF_STATE_NODE, id.as_bytes(), self.view)?;
        drop(turn);
        if node
            .as_ref()
            .is_some_and(|bytes| bytes.is_empty() || bytes.len() > MAX_STATE_NODE_BYTES)
        {
            return Err(FinalizedStateStoreError::StateNodeBounds);
        }
        Ok(node)
    }
}

impl NodeReader for StateNodeScanReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.read_bounded_node(id)
            .map_err(|error| MapError::Reader(error.to_string()))
    }
}

impl OrderedIndexNodeReader for StateNodeScanReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.read_bounded_node(id)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

impl OrderedIndexNodeReader for StateNodeReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        self.read_bounded_node(id)
            .map_err(|error| OrderedIndexError::Reader(error.to_string()))
    }
}

#[cfg(test)]
#[path = "../tests/state/scan_reader.rs"]
mod tests;
