use super::*;

impl TraiDagStore {
    /// Notes that the state at `height` holds a value, stored by its root.
    pub(in crate::rocks) fn stage_value_use(
        &self,
        batch: &mut WriteBatch,
        root: Hash384,
        height: u64,
    ) -> Result<(), StoreError> {
        if self
            .state_history
            .lock()
            .is_ok_and(|bounds| bounds.retires_cuts)
        {
            batch.put_cf(
                &self.cf(schema::CF_STATE_RELEASE)?,
                value_use_key(root),
                height.to_be_bytes(),
            );
        }
        Ok(())
    }

    /// Whether a record says this value was last written at or below `height`.
    pub(in crate::rocks) fn value_last_written_by(
        &self,
        root: Hash384,
        height: u64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_STATE_RELEASE)?, value_use_key(root))?
            .as_deref()
            .and_then(decode_height)
            .is_some_and(|written| written <= height))
    }

    pub(in crate::rocks) fn stage_value_use_retired(
        &self,
        batch: &mut WriteBatch,
        root: Hash384,
    ) -> Result<(), StoreError> {
        batch.delete_cf(&self.cf(schema::CF_STATE_RELEASE)?, value_use_key(root));
        Ok(())
    }

    /// The first height whose private values may still have to be retired.
    pub(in crate::rocks) fn private_value_cursor(&self) -> Result<u64, StoreError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_META)?, PRIVATE_VALUE_CURSOR_KEY)?
            .as_deref()
            .and_then(decode_height)
            .unwrap_or(0))
    }

    /// The private values `state` names that `next` does not. The note log and the registry
    /// only grow, so such a value never comes back; the private total can, and it stays. Values
    /// this store lacks name nothing to delete.
    fn values_left_behind(&self, state: StateCommitment, next: StateCommitment) -> Vec<Hash384> {
        if state.compute_root() == disabled_compute_root()
            || state.compute_root() == next.compute_root()
        {
            return Vec::new();
        }
        let (Ok(values), Ok(following)) = (
            self.tsp2_committed_values(state.compute_root()),
            self.tsp2_committed_values(next.compute_root()),
        ) else {
            return Vec::new();
        };
        let kept: BTreeSet<Hash384> = following
            .values()
            .into_iter()
            .map(|(root, _)| root)
            .collect();
        values
            .values()
            .into_iter()
            .map(|(root, _)| root)
            .filter(|root| !kept.contains(root) && *root != values.lane_root())
            .collect()
    }

    /// What leaves of the private values of cuts below both the state floor and the heights a
    /// statement may anchor to, and the rows a snapshot brought for such cuts.
    pub(super) fn retired_private_values(
        &self,
        floor: u64,
        head: u64,
    ) -> Result<PrivateRetirement, ReleaseWalkError> {
        let window = self
            .state_history
            .private_value_cuts()
            .map_err(|_| ReleaseWalkError::LockPoisoned)?;
        let limit = floor.min(head).saturating_sub(window);
        let start = match self
            .db
            .get_cf(&self.cf(schema::CF_META)?, PRIVATE_VALUE_CURSOR_KEY)?
        {
            Some(bytes) => decode_height(&bytes).ok_or(ReleaseWalkError::PredecessorState)?,
            None => 0,
        };
        let mut retirement = PrivateRetirement::default();
        let mut cursor = start;
        let heights = self.cf(schema::CF_CUT_HEIGHT)?;
        let from = start.to_be_bytes();
        let iterator = self
            .db
            .iterator_cf(&heights, IteratorMode::From(&from, Direction::Forward));
        for entry in iterator.take(MAX_PRIVATE_VALUE_CUTS_PER_INSTALL) {
            let (key, _) = entry?;
            let Some(height) = decode_height(&key).filter(|height| *height < limit) else {
                break;
            };
            cursor = height + 1;
            if let (Some(state), Some(next)) = (
                self.cut_state_at(height)?,
                self.private_state_commitment_at(cursor)?,
            ) {
                retirement
                    .values
                    .extend(self.values_left_behind(state, next));
            }
        }
        retirement.cursor = (cursor != start).then_some(cursor);

        let rows = self.cf(schema::CF_TSP2_HISTORY_META)?;
        let iterator = self
            .db
            .iterator_cf(&rows, IteratorMode::From(b"a", Direction::Forward));
        for entry in iterator.take(MAX_PRIVATE_VALUE_CUTS_PER_INSTALL) {
            let (key, value) = entry?;
            let Some(height) = tsp2_anchor_height(&key).filter(|height| *height < limit) else {
                break;
            };
            retirement.rows.push(height);
            let state = CutCandidate::from_bytes(&value).map(|candidate| candidate.state());
            if let (Some(state), Some(next)) =
                (state, self.private_state_commitment_at(height + 1)?)
            {
                retirement
                    .values
                    .extend(self.values_left_behind(state, next));
            }
        }
        Ok(retirement)
    }
}

pub(in crate::rocks) fn value_use_key(root: Hash384) -> [u8; NODE_KEY_BYTES] {
    node_key(VALUE_WRITTEN, root)
}
