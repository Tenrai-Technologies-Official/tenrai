//! Streaming paths for a bounded set of local recipients, without retaining the global log.

use super::{
    LOG_LEVELS, TSP2_RECIPIENT_RECORD_LOG_DEPTH, Tsp2RecipientRecordLogError,
    Tsp2RecipientRecordLogLeaf, Tsp2RecipientRecordLogMembershipWitness,
    Tsp2RecipientRecordLogState, branch_hash, empty_subtree_hashes,
};
use crate::tsp2::Tsp2RecipientRecord;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, SpendLock};

pub(crate) const MAX_TSP2_RECORD_TARGETS: usize = 32;

#[derive(Clone)]
struct Tracked {
    index: u64,
    owner: SpendLock,
    record: Tsp2RecipientRecord,
    siblings: [Hash384; LOG_LEVELS],
}

pub(crate) struct Tsp2RecipientRecordTargets {
    state: Tsp2RecipientRecordLogState,
    selected: BTreeMap<SpendLock, Option<Tracked>>,
}

impl Tsp2RecipientRecordTargets {
    pub(crate) fn new(owners: &[SpendLock]) -> Result<Self, Tsp2RecipientRecordLogError> {
        if owners.is_empty() || owners.len() > MAX_TSP2_RECORD_TARGETS {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        let selected: BTreeMap<_, _> = owners.iter().copied().map(|owner| (owner, None)).collect();
        if selected.len() != owners.len() {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        Ok(Self {
            state: Tsp2RecipientRecordLogState::empty(),
            selected,
        })
    }

    pub(crate) fn state(&self) -> &Tsp2RecipientRecordLogState {
        &self.state
    }

    pub(crate) fn selected(&self, owner: SpendLock) -> bool {
        self.selected.contains_key(&owner)
    }

    pub(crate) fn supports(&self, owners: &[SpendLock]) -> bool {
        !owners.is_empty()
            && owners.len() <= MAX_TSP2_RECORD_TARGETS
            && owners.iter().copied().collect::<BTreeSet<_>>().len() == owners.len()
            && owners.iter().all(|owner| self.selected.contains_key(owner))
    }

    pub(crate) fn retain(&mut self, owners: &[SpendLock]) {
        let owners: BTreeSet<_> = owners.iter().copied().collect();
        self.selected.retain(|owner, _| owners.contains(owner));
    }

    pub(crate) fn append(
        &mut self,
        index: u64,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<(), Tsp2RecipientRecordLogError> {
        if u128::from(index) != self.state.next_record_index()
            || self.selected.get(&owner).is_some_and(Option::is_some)
        {
            return Err(Tsp2RecipientRecordLogError::InconsistentNode);
        }
        let leaf = Tsp2RecipientRecordLogLeaf::new(owner, record.clone())?;
        let frontier = *self.state.frontier();
        let empty = empty_subtree_hashes();
        let mut partial = [Hash384::ZERO; LOG_LEVELS];
        let mut current = leaf.hash(index);
        for level in 0..TSP2_RECIPIENT_RECORD_LOG_DEPTH {
            partial[usize::from(level)] = current;
            current = if (index >> level) & 1 == 1 {
                branch_hash(level + 1, frontier[usize::from(level)], current)
            } else {
                branch_hash(level + 1, current, empty[usize::from(level)])
            };
        }
        self.state.append_leaf(leaf)?;
        if self.state.tree_root() != current {
            return Err(Tsp2RecipientRecordLogError::InconsistentFrontier);
        }
        for tracked in self.selected.values_mut().flatten() {
            let level = 63 - (tracked.index ^ index).leading_zeros();
            tracked.siblings[level as usize] = partial[level as usize];
        }
        if let Some(slot) = self.selected.get_mut(&owner) {
            let siblings = std::array::from_fn(|level| {
                if (index >> level) & 1 == 1 {
                    frontier[level]
                } else {
                    empty[level]
                }
            });
            *slot = Some(Tracked {
                index,
                owner,
                record,
                siblings,
            });
        }
        Ok(())
    }

    pub(crate) fn witness(
        &self,
        owner: SpendLock,
    ) -> Result<Option<Tsp2RecipientRecordLogMembershipWitness>, Tsp2RecipientRecordLogError> {
        let selected = self
            .selected
            .get(&owner)
            .ok_or(Tsp2RecipientRecordLogError::InconsistentNode)?;
        Ok(selected.as_ref().map(|tracked| {
            Tsp2RecipientRecordLogMembershipWitness::from_parts(
                tracked.index,
                tracked.owner,
                tracked.record.clone(),
                tracked.siblings,
            )
        }))
    }
}

#[cfg(test)]
mod tests;
