use super::*;
use crate::rocks::reads::side_by_side;

impl TraiDagStore {
    /// Plans the release bookkeeping of an install on `predecessor`: what the new state drops,
    /// which earlier releases its writes take back and which old nodes may go now. Taking back is
    /// required; releasing and deleting are skipped with a warning when they fail. `prechecked`
    /// is what the new state drops as a check ahead of this install found it.
    pub(in crate::rocks) fn plan_state_release(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        after: &StateCommitment,
        written: &[StateWrite],
        prechecked: Option<PrecheckedState>,
    ) -> Result<StateReleasePlan, StoreError> {
        let started = std::time::Instant::now();
        let (prechecked, prechecked_changes) =
            prechecked.map_or((None, None), PrecheckedState::into_parts);
        let mut plan = StateReleasePlan {
            height: after.height(),
            taken_back: self.maybe_pending(written)?,
            ..StateReleasePlan::default()
        };
        let taken_back = started.elapsed();
        let reserved = self.reserve_state_floor(predecessor.height())?;
        let floor = reserved.map(|(floor, _)| floor);
        // Anchor-map changes and state release read the same pair of states.
        let (changes, released) = side_by_side(
            || match prechecked_changes {
                Some(changes) => Ok(changes),
                None => self.cut_anchor_changes(predecessor, after, written),
            },
            || {
                floor.map(|_| match prechecked {
                    Some(released) => Ok(released),
                    None => self
                        .released_by(predecessor, after, written)
                        .and_then(|released| self.without_genesis(released)),
                })
            },
        );
        match changes {
            Ok(changes) if predecessor.height() > 0 => {
                plan.anchor_changes =
                    Some(self.anchor_change_record(predecessor.height(), &changes)?);
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(
                height = after.height(),
                %error,
                "the anchor changes of this cut are not kept; a package below it cannot be written"
            ),
        }
        if let Some(kept_from) = floor.or_else(|| self.anchor_change_floor(predecessor.height())) {
            (plan.expired_changes, plan.change_cursor) = self.expired_anchor_changes(kept_from)?;
        }
        let (Some((floor, past_empty)), Some(released)) = (reserved, released) else {
            return Ok(plan);
        };
        match released {
            Ok(released) => plan.released = released,
            Err(error) => tracing::warn!(
                height = after.height(),
                %error,
                "the state nodes this cut replaces stay on disk"
            ),
        }
        if floor > self.stored_state_floor()? {
            plan.floor = Some(floor);
        }
        let released = started.elapsed();
        let stored_cursor = self.release_cursor()?;
        let cursor = stored_cursor.max(past_empty);
        // A job between installs expires old releases with this install's context (`deferred`);
        // a measurement may also stop expiry to see what it costs the cuts.
        let deferred = self.state_history.deferred.leaves_expiry(cursor, floor);
        let expiry = if deferred || measured_expiry_off() {
            Ok(Expiry {
                next: cursor,
                ..Expiry::default()
            })
        } else {
            let written = written.iter().map(StateWrite::key).collect::<Vec<_>>();
            self.expired_releases(
                cursor,
                floor,
                &written,
                &plan.released,
                MAX_EXPIRED_PER_INSTALL,
                Lookups::Install,
            )
        };
        match expiry {
            Ok(expiry) => {
                if expiry.held > 0 {
                    tracing::warn!(
                        height = after.height(),
                        kept = expiry.held,
                        "an old release names nodes the head still holds; they stay"
                    );
                }
                plan.expired = expiry.expired;
                plan.finished = expiry.finished;
                plan.forgotten = expiry.forgotten;
                plan.cursor = (expiry.next != stored_cursor).then_some(expiry.next);
            }
            Err(error) => tracing::warn!(
                height = after.height(),
                %error,
                "old state nodes stay on disk"
            ),
        }
        match self.retired_private_values(floor, after.height()) {
            Ok(retirement) => {
                plan.retired_values = retirement.values;
                plan.retired_rows = retirement.rows;
                plan.value_cursor = retirement.cursor;
            }
            Err(error) => tracing::warn!(
                height = after.height(),
                %error,
                "old private values stay on disk"
            ),
        }
        let next = plan.cursor.unwrap_or(cursor);
        tracing::debug!(
            height = after.height(),
            taken_back = taken_back.as_millis(),
            released = released.saturating_sub(taken_back).as_millis(),
            expired = started.elapsed().saturating_sub(released).as_millis(),
            written = written.len(),
            cursor = next,
            floor,
            due_heights = (floor + 1).saturating_sub(next),
            due_ids = self.due_release_ids(next, floor),
            deferred,
            "store planned the state releases of a cut"
        );
        Ok(plan)
    }

    /// Prepares the predecessor's node releases. The install repeats the walk
    /// if this precheck fails.
    pub(in crate::rocks) fn prechecked_release(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        after: &StateCommitment,
        written: &[StateWrite],
    ) -> Option<Vec<Hash384>> {
        self.released_by(predecessor, after, written)
            .and_then(|released| self.without_genesis(released))
            .ok()
    }

    /// Prepares the anchor-map changes. The install repeats the walk if needed.
    pub(in crate::rocks) fn prechecked_anchor_changes(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        after: &StateCommitment,
        written: &[StateWrite],
    ) -> Option<Vec<AnchorChange>> {
        self.cut_anchor_changes(predecessor, after, written).ok()
    }

    /// Stages a plan in the install batch, before the cut's own state nodes.
    pub(in crate::rocks) fn stage_state_release(
        &self,
        batch: &mut WriteBatch,
        plan: &StateReleasePlan,
    ) -> Result<(), StoreError> {
        let releases = self.cf(schema::CF_STATE_RELEASE)?;
        let meta = self.cf(schema::CF_META)?;
        self.stage_expiry(batch, &plan.expired, &plan.finished, &plan.forgotten)?;
        if !plan.taken_back.is_empty() {
            for id in &plan.taken_back {
                batch.put_cf(
                    &releases,
                    node_key(TAKEN_BACK, *id),
                    plan.height.to_be_bytes(),
                );
            }
            batch.put_cf(
                &releases,
                height_key(TAKEN_BACK_AT, plan.height),
                encode_ids(&plan.taken_back),
            );
        }
        if !plan.released.is_empty() {
            batch.put_cf(
                &releases,
                height_key(RELEASED, plan.height),
                encode_ids(&plan.released),
            );
        }
        if let Some(floor) = plan.floor {
            batch.put_cf(&meta, STATE_HISTORY_FLOOR_KEY, floor.to_be_bytes());
        }
        if let Some(cursor) = plan.cursor {
            batch.put_cf(&meta, STATE_RELEASE_CURSOR_KEY, cursor.to_be_bytes());
        }
        if let Some((key, record)) = &plan.anchor_changes {
            batch.put_cf(&releases, key, record);
        }
        for height in &plan.expired_changes {
            batch.delete_cf(&releases, height_key(ANCHOR_CHANGES, *height));
        }
        if let Some(cursor) = plan.change_cursor {
            batch.put_cf(&meta, ANCHOR_CHANGE_CURSOR_KEY, cursor.to_be_bytes());
        }
        let values = self.cf(schema::CF_STATE_VALUE)?;
        for root in &plan.retired_values {
            batch.delete_cf(&values, root.as_bytes());
            batch.delete_cf(&releases, value_use_key(*root));
        }
        let rows = self.cf(schema::CF_TSP2_HISTORY_META)?;
        for height in &plan.retired_rows {
            batch.delete_cf(&rows, tsp2_anchor_key(*height));
        }
        if let Some(cursor) = plan.value_cursor {
            batch.put_cf(&meta, PRIVATE_VALUE_CURSOR_KEY, cursor.to_be_bytes());
        }
        Ok(())
    }

    /// Keeps private values for `cuts` below the head instead of the anchor window, for a test
    /// that cannot wait for 1,800 cuts.
    #[cfg(any(test, feature = "test-support"))]
    pub fn keep_private_values_for_test(&self, cuts: u64) {
        if let Ok(mut bounds) = self.state_history.lock() {
            bounds.private_value_cuts = cuts;
        }
    }

    /// Raises the floor to what nothing below needs any more, before any node below it is
    /// deleted, so a pin taken meanwhile can never land on a state that is being thinned.
    /// Where releases wait above the cursor, it rises at most `FLOOR_STEP` heights an install.
    /// Returns the floor and the cursor past the empty heights, at most one past the floor.
    fn reserve_state_floor(
        &self,
        predecessor_height: u64,
    ) -> Result<Option<(u64, u64)>, StoreError> {
        if !self.state_history.keeps_recent() {
            return Ok(None);
        }
        let cursor = self.release_cursor_past_empty(self.release_cursor()?, predecessor_height)?;
        let Ok(mut bounds) = self.state_history.lock() else {
            return Ok(None);
        };
        let target = history_target(&bounds, predecessor_height);
        let step = bounds.floor.max(cursor.saturating_sub(1)) + FLOOR_STEP;
        bounds.floor = bounds.floor.max(target.min(step));
        let past_empty = cursor.min(bounds.floor.saturating_add(1));
        Ok(Some((bounds.floor, past_empty)))
    }

    fn without_genesis(
        &self,
        mut released: Vec<Hash384>,
    ) -> Result<Vec<Hash384>, ReleaseWalkError> {
        let bounds = self
            .state_history
            .lock()
            .map_err(|_| ReleaseWalkError::LockPoisoned)?;
        released.retain(|id| !bounds.genesis.contains(id));
        Ok(released)
    }

    pub(super) fn stored_state_floor(&self) -> Result<u64, StoreError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_META)?, STATE_HISTORY_FLOOR_KEY)?
            .map(|bytes| decode_height(&bytes).ok_or(StoreError::Corrupt))
            .transpose()?
            .unwrap_or(0))
    }

    pub(in crate::rocks) fn release_cursor(&self) -> Result<u64, StoreError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_META)?, STATE_RELEASE_CURSOR_KEY)?
            .map(|bytes| decode_height(&bytes).ok_or(StoreError::Corrupt))
            .transpose()?
            .unwrap_or(0))
    }

    /// `cursor` moved past heights that hold no release and no take-back record, at most to one
    /// past `last`. A store that began from a snapshot holds none below it, so its cursor starts
    /// there instead of counting every height from genesis as due. Only looked for once more
    /// heights are due than the job between installs keeps up with.
    fn release_cursor_past_empty(&self, cursor: u64, last: u64) -> Result<u64, StoreError> {
        let end = last.saturating_add(1);
        if end.saturating_sub(cursor) <= self.state_history.deferred.max_due() {
            return Ok(cursor);
        }
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let mut first = end;
        for kind in [RELEASED, TAKEN_BACK_AT] {
            let start = height_key(kind, cursor);
            let Some(entry) = self
                .db
                .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
                .next()
            else {
                continue;
            };
            let (key, _) = entry?;
            if key.first() == Some(&kind) {
                first = first.min(decode_height_key(&key).ok_or(StoreError::Corrupt)?);
            }
        }
        Ok(cursor.max(first))
    }

    /// The nodes an install writes that an unfinished release may name, so the install can take
    /// those releases back. The filter never misses one.
    fn maybe_pending(&self, written: &[StateWrite]) -> Result<Vec<Hash384>, StoreError> {
        let mut pending = self
            .state_history
            .pending
            .lock()
            .map_err(|_| StoreError::PendingReleases)?;
        if pending.is_none() {
            *pending = Some(self.stored_pending_releases()?);
        }
        let filter = pending.as_ref().ok_or(StoreError::PendingReleases)?;
        Ok(written
            .iter()
            .map(StateWrite::key)
            .filter(|id| filter.may_contain(id))
            .collect())
    }

    /// Every release from the cursor on, as the store holds them.
    fn stored_pending_releases(&self) -> Result<PendingReleases, StoreError> {
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let start = height_key(RELEASED, self.release_cursor()?);
        let mut pending = PendingReleases::default();
        for entry in self
            .db
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, value) = entry?;
            if key.first() != Some(&RELEASED) {
                break;
            }
            let height = decode_height_key(&key).ok_or(StoreError::Corrupt)?;
            pending.insert(height, &decode_ids(&value)?);
        }
        Ok(pending)
    }

    /// Keeps the filters in step with an install that has been written.
    pub(in crate::rocks) fn note_state_release(&self, plan: &StateReleasePlan) {
        self.note_take_backs(plan.height, &plan.taken_back, plan.cursor);
        let Ok(mut pending) = self.state_history.pending.lock() else {
            return;
        };
        // The next plan reads this release after the install commits it.
        let Some(filter) = pending.as_mut() else {
            return;
        };
        filter.insert(plan.height, &plan.released);
        if let Some(cursor) = plan.cursor {
            filter.forget_below(cursor);
        }
    }

    pub(in crate::rocks) fn remembered_named_heights(&self, head: u64) -> Option<NamedHeights> {
        let bounds = self.state_history.lock().ok()?;
        let (at, named) = bounds.named_heights.as_ref()?;
        (head.saturating_sub(*at) < NAMED_HEIGHT_CUTS).then(|| named.clone())
    }

    pub(in crate::rocks) fn remember_named_heights(&self, head: u64, named: NamedHeights) {
        if let Ok(mut bounds) = self.state_history.lock() {
            bounds.named_heights = Some((head, named));
        }
    }

    /// Goes through the releases from `cursor` up to `floor`, height by height: their nodes go
    /// unless a later state took them back, this install writes them again (`written`, its keys
    /// in order), or this install releases them once more. The take-backs recorded at a finished
    /// height are done with too.
    pub(super) fn expired_releases(
        &self,
        cursor: u64,
        floor: u64,
        written: &[Hash384],
        releasing: &[Hash384],
        most: usize,
        lookups: Lookups,
    ) -> Result<Expiry, StoreError> {
        let mut expiry = Expiry {
            next: cursor,
            ..Expiry::default()
        };
        let releasing = releasing.iter().copied().collect::<BTreeSet<_>>();
        let mut seen = 0_usize;
        let mut height = cursor;
        while height <= floor && (seen < most || expiry.finished.is_empty()) {
            let released = self.id_list(RELEASED, height)?;
            let taken = self.taken_back_heights_of_release(&released, lookups)?;
            for (id, taken) in released.iter().zip(taken) {
                if taken.is_some_and(|taken| taken > height) || written.binary_search(id).is_ok() {
                    continue;
                }
                // The predecessor still owns the nodes this cut releases.
                // Retain those nodes and replace their older release record.
                if releasing.contains(id) {
                    expiry.held += 1;
                    continue;
                }
                expiry.expired.push(*id);
            }
            let recorded = self.id_list(TAKEN_BACK_AT, height)?;
            let latest = self.taken_back_heights_on(&recorded, lookups)?;
            for (id, latest) in recorded.into_iter().zip(latest) {
                if latest == Some(height) {
                    expiry.forgotten.push(id);
                }
            }
            seen = seen.saturating_add(released.len());
            expiry.finished.push(height);
            height = height.saturating_add(1);
        }
        expiry.next = height;
        Ok(expiry)
    }

    pub(super) fn id_list(&self, kind: u8, height: u64) -> Result<Vec<Hash384>, StoreError> {
        match self.db.get_cf(
            &self.cf(schema::CF_STATE_RELEASE)?,
            height_key(kind, height),
        )? {
            Some(bytes) => decode_ids(&bytes),
            None => Ok(Vec::new()),
        }
    }
}

pub(super) fn height_key(kind: u8, height: u64) -> [u8; HEIGHT_KEY_BYTES] {
    let mut key = [0_u8; HEIGHT_KEY_BYTES];
    key[0] = kind;
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

pub(super) fn node_key(kind: u8, id: Hash384) -> [u8; NODE_KEY_BYTES] {
    let mut key = [0_u8; NODE_KEY_BYTES];
    key[0] = kind;
    key[1..].copy_from_slice(id.as_bytes());
    key
}

pub(super) fn decode_height_key(key: &[u8]) -> Option<u64> {
    if key.len() != HEIGHT_KEY_BYTES {
        return None;
    }
    decode_height(&key[1..])
}

pub(super) fn encode_ids(ids: &[Hash384]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ids.len() * ID_BYTES);
    for id in ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    bytes
}

pub(super) fn decode_ids(bytes: &[u8]) -> Result<Vec<Hash384>, StoreError> {
    let (ids, rest) = bytes.as_chunks::<ID_BYTES>();
    if !rest.is_empty() {
        return Err(StoreError::Corrupt);
    }
    Ok(ids.iter().map(|id| Hash384(*id)).collect())
}

pub(super) fn decode_height(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// Set for a measurement only: no release expires, so what deleting costs the cuts shows.
fn measured_expiry_off() -> bool {
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| crate::measurement("TENRAI_STATE_EXPIRY_OFF").is_some())
}

#[cfg(test)]
impl TraiDagStore {
    /// Drops the release cursor, as a store that began from a snapshot has none yet.
    pub(in crate::rocks) fn forget_release_cursor_for_test(&self) {
        let meta = self.cf(schema::CF_META).unwrap();
        self.db.delete_cf(&meta, STATE_RELEASE_CURSOR_KEY).unwrap();
    }
}
