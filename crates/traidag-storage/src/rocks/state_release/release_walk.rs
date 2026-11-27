use super::*;

impl TraiDagStore {
    /// The state commitment of the head an install extends.
    pub(super) fn predecessor_state(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
    ) -> Result<StateCommitment, ReleaseWalkError> {
        let stored = self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_STATE)?,
                predecessor.cut_id().as_bytes(),
            )?
            .ok_or(ReleaseWalkError::PredecessorState)?;
        let before =
            StateCommitment::from_bytes(&stored).map_err(|_| ReleaseWalkError::PredecessorState)?;
        if before.height() != predecessor.height() || before.root() != predecessor.state_root() {
            return Err(ReleaseWalkError::PredecessorState);
        }
        Ok(before)
    }

    pub(super) fn released_by(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        after: &StateCommitment,
        written: &[StateWrite],
    ) -> Result<Vec<Hash384>, ReleaseWalkError> {
        let before = self.predecessor_state(predecessor)?;
        let reader = InstallNodeReader {
            stored: self.state_nodes(),
            written,
        };
        let budget = written
            .len()
            .saturating_mul(RELEASE_WALK_NODES_PER_WRITE)
            .saturating_add(RELEASE_WALK_SLACK);
        let mut released = Vec::new();
        for (config, before_root, after_root) in [
            (RELEASED_MAPS[0], before.utxo().root(), after.utxo().root()),
            (
                RELEASED_MAPS[1],
                before.block_status_root(),
                after.block_status_root(),
            ),
            (
                RELEASED_MAPS[2],
                before.key_registry_root(),
                after.key_registry_root(),
            ),
        ] {
            released.extend(released_nodes(
                config,
                &reader,
                before_root,
                after_root,
                budget,
            )?);
        }
        released.extend(self.released_private_nodes(
            predecessor.height(),
            &before,
            &reader,
            written,
            budget,
        )?);
        Ok(released)
    }

    /// Releases private-map nodes one cut later because their roots are
    /// stored in per-cut values. Preserves nodes written again by this install.
    fn released_private_nodes(
        &self,
        height: u64,
        after: &StateCommitment,
        reader: &InstallNodeReader<'_>,
        written: &[StateWrite],
        budget: usize,
    ) -> Result<Vec<Hash384>, ReleaseWalkError> {
        let Some(before) = height
            .checked_sub(1)
            .map(|height| self.cut_state_at(height))
            .transpose()?
            .flatten()
        else {
            return Ok(Vec::new());
        };
        let disabled = disabled_compute_root();
        if after.compute_root() == disabled
            || before.compute_root() == disabled
            || before.compute_root() == after.compute_root()
        {
            return Ok(Vec::new());
        }
        // A recovered store can release only private nodes retained since its snapshot.
        // Missing nodes in retained maps still fail the release.
        if self.below_the_recovered_snapshot(height - 1)? {
            return Ok(Vec::new());
        }
        // Keep nodes when an imported cut lacks the values needed for its release walk.
        let (Ok(before), Ok(after)) = (
            self.tsp2_committed_values(before.compute_root()),
            self.tsp2_committed_values(after.compute_root()),
        ) else {
            return Ok(Vec::new());
        };
        let rewritten: BTreeSet<Hash384> = written.iter().map(StateWrite::key).collect();
        let mut released = Vec::new();
        for ((config, before_root), (_, after_root)) in
            before.map_roots().into_iter().zip(after.map_roots())
        {
            released.extend(
                released_nodes(config, reader, before_root, after_root, budget)?
                    .into_iter()
                    .filter(|id| !rewritten.contains(id)),
            );
        }
        Ok(released)
    }

    /// Whether `height` lies below the snapshot this store started from.
    fn below_the_recovered_snapshot(&self, height: u64) -> Result<bool, ReleaseWalkError> {
        let Some(marker) = self
            .recovered_snapshot_marker()
            .map_err(|_| ReleaseWalkError::SnapshotMarker)?
        else {
            return Ok(false);
        };
        let snapshot = tenrai_traidag::FinalizedHead::decode_record(&marker.head_record())
            .map_err(|_| ReleaseWalkError::SnapshotMarker)?;
        Ok(height < snapshot.height())
    }

    /// The state commitment of the cut at `height`, if this store holds that cut.
    pub(super) fn cut_state_at(
        &self,
        height: u64,
    ) -> Result<Option<StateCommitment>, ReleaseWalkError> {
        let Some(cut_id) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes())?
        else {
            return Ok(None);
        };
        let Some(stored) = self.db.get_cf(&self.cf(schema::CF_CUT_STATE)?, &cut_id)? else {
            return Ok(None);
        };
        StateCommitment::from_bytes(&stored)
            .map(Some)
            .map_err(|_| ReleaseWalkError::PredecessorState)
    }

    /// The state at `height` from its cut, or from the row a snapshot brought.
    pub(super) fn private_state_commitment_at(
        &self,
        height: u64,
    ) -> Result<Option<StateCommitment>, ReleaseWalkError> {
        if let Some(state) = self.cut_state_at(height)? {
            return Ok(Some(state));
        }
        Ok(self
            .tsp2_anchor_row(height)
            .ok()
            .flatten()
            .map(|candidate| candidate.state()))
    }
}

#[derive(Debug, Error)]
pub(super) enum ReleaseWalkError {
    #[error("the predecessor's state commitment is missing or does not match its head")]
    PredecessorState,
    #[error("the state history lock was poisoned")]
    LockPoisoned,
    #[error("the marker of the snapshot this store started from is unreadable")]
    SnapshotMarker,
    #[error(transparent)]
    Map(#[from] MapError),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
}

/// The predecessor's nodes from the store, the new state's from the install that writes them.
pub(super) struct InstallNodeReader<'a> {
    pub(super) stored: StateNodeReader<'a>,
    pub(super) written: &'a [StateWrite],
}

impl NodeReader for InstallNodeReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if let Ok(index) = self.written.binary_search_by_key(&id, StateWrite::key) {
            return Ok(Some(self.written[index].value().to_vec()));
        }
        NodeReader::read_node(&self.stored, id)
    }
}
