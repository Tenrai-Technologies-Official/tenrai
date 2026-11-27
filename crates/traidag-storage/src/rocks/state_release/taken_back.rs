//! Which nodes of an expiring release a later state took back.

use super::*;
use crate::rocks::reads::{LOOKUP_THREADS, looked_up_in_parts};

impl TraiDagStore {
    /// The newest height at which each node was taken back, if it was, looked up in parts on
    /// several threads: a release at the output limit names over a hundred thousand nodes.
    pub(in crate::rocks) fn taken_back_heights(
        &self,
        ids: &[Hash384],
    ) -> Result<Vec<Option<u64>>, StoreError> {
        self.taken_back_heights_on(ids, Lookups::Install)
    }

    /// `taken_back_heights` for the nodes of an expiring release, looked up only where a record
    /// may still say more: the filter of take-back records names every node with a record from
    /// the release cursor on, and an older record never keeps a release at or above the cursor.
    /// Most released nodes were never taken back, so most lookups go.
    pub(super) fn taken_back_heights_of_release(
        &self,
        ids: &[Hash384],
        lookups: Lookups,
    ) -> Result<Vec<Option<u64>>, StoreError> {
        let candidates = {
            let mut taken = self
                .state_history
                .taken
                .lock()
                .map_err(|_| StoreError::PendingReleases)?;
            if taken.is_none() {
                *taken = Some(self.stored_take_backs()?);
            }
            let filter = taken.as_ref().ok_or(StoreError::PendingReleases)?;
            (0..ids.len())
                .filter(|index| filter.may_contain(&ids[*index]))
                .collect::<Vec<_>>()
        };
        let looked_up = candidates
            .iter()
            .map(|index| ids[*index])
            .collect::<Vec<_>>();
        let found = self.taken_back_heights_on(&looked_up, lookups)?;
        let mut heights = vec![None; ids.len()];
        for (index, height) in candidates.into_iter().zip(found) {
            heights[index] = height;
        }
        Ok(heights)
    }

    /// Every take-back list from the release cursor on, as the store holds them.
    fn stored_take_backs(&self) -> Result<PendingReleases, StoreError> {
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let start = height_key(TAKEN_BACK_AT, self.release_cursor()?);
        let mut taken = PendingReleases::default();
        for entry in self
            .db
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, value) = entry?;
            if key.first() != Some(&TAKEN_BACK_AT) {
                break;
            }
            let height = decode_height_key(&key).ok_or(StoreError::Corrupt)?;
            taken.insert(height, &decode_ids(&value)?);
        }
        Ok(taken)
    }

    /// Keeps the filter of take-back records in step with an install that has been written: its
    /// own take-backs at `height`, and a release cursor it moved.
    pub(super) fn note_take_backs(&self, height: u64, ids: &[Hash384], cursor: Option<u64>) {
        let Ok(mut taken) = self.state_history.taken.lock() else {
            return;
        };
        // The next expiry pass reads the take-back list after it commits.
        let Some(filter) = taken.as_mut() else {
            return;
        };
        filter.insert(height, ids);
        if let Some(cursor) = cursor {
            filter.forget_below(cursor);
        }
    }

    /// Drops what the filter of take-back records holds below the release cursor: the records
    /// of those heights are gone with them.
    pub(super) fn forget_take_backs_below(&self, cursor: u64) {
        if let Ok(mut taken) = self.state_history.taken.lock()
            && let Some(filter) = taken.as_mut()
        {
            filter.forget_below(cursor);
        }
    }

    /// `taken_back_heights` on the threads `lookups` names.
    pub(super) fn taken_back_heights_on(
        &self,
        ids: &[Hash384],
        lookups: Lookups,
    ) -> Result<Vec<Option<u64>>, StoreError> {
        match lookups {
            Lookups::Install => {
                looked_up_in_parts(ids, LOOKUP_THREADS, |part| self.looked_up_take_backs(part))
            }
            Lookups::Behind => looked_up_in_parts(ids, LOOKUP_THREADS_BEHIND, |part| {
                tenrai_platform::step_back_this_thread();
                self.looked_up_take_backs(part)
            }),
        }
    }

    /// The height and nodes of the next release to expire, for a measurement of its expiry.
    pub(in crate::rocks) fn next_release(&self) -> Result<Option<(u64, Vec<Hash384>)>, StoreError> {
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let start = height_key(RELEASED, self.release_cursor()?);
        let Some(entry) = self
            .db
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
            .next()
        else {
            return Ok(None);
        };
        let (key, value) = entry?;
        if key.first() != Some(&RELEASED) {
            return Ok(None);
        }
        let height = decode_height_key(&key).ok_or(StoreError::Corrupt)?;
        Ok(Some((height, decode_ids(&value)?)))
    }

    /// `taken_back_heights` in one batch of lookups on this thread.
    pub(in crate::rocks) fn looked_up_take_backs(
        &self,
        ids: &[Hash384],
    ) -> Result<Vec<Option<u64>>, StoreError> {
        let keys = ids
            .iter()
            .map(|id| node_key(TAKEN_BACK, *id))
            .collect::<Vec<_>>();
        let key_refs = keys.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
        self.get_values(schema::CF_STATE_RELEASE, &key_refs)?
            .into_iter()
            .map(|value| {
                value
                    .map(|bytes| decode_height(&bytes).ok_or(StoreError::Corrupt))
                    .transpose()
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "../tests/retention/taken_back.rs"]
mod tests;
