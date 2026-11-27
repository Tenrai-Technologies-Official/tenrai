use super::{ExpiredWork, VerifiedRawWork, WorkPool, WorkPoolError, expired_work};
use std::{cmp::Reverse, collections::BTreeSet};
use tenrai_primitives::Hash384;

impl WorkPool {
    /// Keeps every block a waiting availability proposal names and returns those not held yet.
    /// Missing ones are admitted even into a full pool, and no named block is pushed out to make
    /// room: two validators whose pools filled with different blocks could otherwise never vote
    /// on each other's proposals, or trade one named block for another forever.
    pub(crate) fn want(
        &mut self,
        height: u64,
        ids: impl IntoIterator<Item = Hash384>,
    ) -> Vec<Hash384> {
        self.wanted = ids
            .into_iter()
            .filter(|id| !self.is_rejected(height, *id))
            .take(self.limits.max_entries as usize)
            .collect();
        self.wanted
            .iter()
            .filter(|id| !self.admitted.contains_key(id))
            .copied()
            .collect()
    }

    /// Plans a live admission without changing held work or evicting other wanted blocks.
    pub(crate) fn plan_live_admission(
        &self,
        work: &VerifiedRawWork,
    ) -> Result<Vec<ExpiredWork>, WorkPoolError> {
        let batch = std::slice::from_ref(work);
        if !self.wanted.contains(&work.header.block_id()) {
            self.can_hold_verified_batch(batch)?;
            return Ok(Vec::new());
        }
        let evicted = self.room_for_cut(&[], batch, self.wanted.iter().copied())?;
        self.can_replace_verified_batch(evicted.iter().map(|work| work.block_id), batch)?;
        Ok(evicted)
    }

    /// The work that gives way so a certified cut's work fits: the newest first and wanted work
    /// last, never work a queue holds or the cut names. Every node installs the same cut, so a
    /// pool that local blocks filled must not stop one.
    pub(crate) fn room_for_cut(
        &self,
        released: &[Hash384],
        staged: &[VerifiedRawWork],
        named: impl IntoIterator<Item = Hash384>,
    ) -> Result<Vec<ExpiredWork>, WorkPoolError> {
        let (mut entries, mut bytes) = self.replaced_size(released.iter().copied(), staged)?;
        let fits = |entries: usize, bytes: u64| {
            entries <= self.limits.max_entries as usize && bytes <= self.limits.max_encoded_bytes
        };
        let mut gone = Vec::new();
        if fits(entries, bytes) {
            return Ok(gone);
        }
        let named = released
            .iter()
            .copied()
            .chain(staged.iter().map(|work| work.header.block_id()))
            .chain(named)
            .collect::<BTreeSet<_>>();
        let mut spare = self
            .admitted
            .iter()
            .filter(|(id, _)| {
                !self.available.contains(id) && !self.registered.contains(id) && !named.contains(id)
            })
            .collect::<Vec<_>>();
        spare.sort_by_key(|(id, work)| {
            (
                self.wanted.contains(id),
                Reverse((work.admitted_at_height, **id)),
            )
        });
        for (id, work) in spare {
            if fits(entries, bytes) {
                break;
            }
            entries = entries.saturating_sub(1);
            bytes = bytes.saturating_sub(work.verified.encoded_bytes());
            gone.push(expired_work(*id, &work.body));
        }
        Ok(gone)
    }

    /// Drops the work `room_for_cut` chose once the cut is stored.
    pub(crate) fn give_way(&mut self, gone: &[ExpiredWork]) {
        let ids = gone.iter().map(|work| work.block_id).collect::<Vec<_>>();
        self.discard_unregistered(&ids);
    }
}

#[cfg(test)]
#[path = "../tests/execution/work_pool_wanted.rs"]
mod tests;
