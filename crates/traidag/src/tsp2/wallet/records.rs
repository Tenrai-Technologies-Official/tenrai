//! Certified bounded recipient selection. No owner or selected index is queried remotely.

use super::{Tsp2RecipientPath, Tsp2WalletAnchor, Tsp2WalletError};
use crate::tsp2::{
    Tsp2RecipientRecord,
    recipient_record_log::{
        MAX_TSP2_RECORD_TARGETS, Tsp2RecipientRecordLogState, Tsp2RecipientRecordTargets,
    },
};
use std::collections::BTreeSet;
use tenrai_primitives::SpendLock;

pub const TSP2_MAX_WALLET_RECORD_TARGETS: usize = MAX_TSP2_RECORD_TARGETS;

pub struct Tsp2WalletRecords {
    target: Tsp2RecipientRecordLogState,
    tracker: Tsp2RecipientRecordTargets,
}

impl Tsp2WalletRecords {
    pub fn new(anchor: &Tsp2WalletAnchor, owners: &[SpendLock]) -> Result<Self, Tsp2WalletError> {
        let owners = selected_owners(owners)?;
        Ok(Self {
            target: anchor.registry.record_log_state().clone(),
            tracker: Tsp2RecipientRecordTargets::new(&owners)
                .map_err(|_| Tsp2WalletError::RecipientPath)?,
        })
    }

    /// A previously read global suffix is reusable for retained targets; a new owner requires
    /// a public rescan from zero. The selected owner's index is never the remote cursor.
    pub fn retarget(
        &mut self,
        anchor: &Tsp2WalletAnchor,
        owners: &[SpendLock],
    ) -> Result<(), Tsp2WalletError> {
        let owners = selected_owners(owners)?;
        if self.tracker.supports(&owners)
            && self.tracker.state().next_record_index() <= anchor.record_count()
        {
            self.tracker.retain(&owners);
            self.target = anchor.registry.record_log_state().clone();
        } else {
            *self = Self::new(anchor, &owners)?;
        }
        Ok(())
    }

    pub fn next_index(&self) -> Option<u64> {
        let next = self.tracker.state().next_record_index();
        (next < self.target.next_record_index())
            .then(|| u64::try_from(next).ok())
            .flatten()
    }

    pub fn take(
        &mut self,
        index: u64,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<(), Tsp2WalletError> {
        if self.next_index() != Some(index) {
            return Err(Tsp2WalletError::RecipientPath);
        }
        self.tracker
            .append(index, owner, record)
            .map_err(|_| Tsp2WalletError::RecipientPath)
    }

    pub fn finish(&self, anchor: &Tsp2WalletAnchor) -> Result<(), Tsp2WalletError> {
        if &self.target != anchor.registry.record_log_state()
            || self.tracker.state() != &self.target
        {
            return Err(Tsp2WalletError::RecipientPath);
        }
        Ok(())
    }

    pub fn holds(
        &self,
        owner: SpendLock,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<bool, Tsp2WalletError> {
        Ok(self.path(owner, anchor)?.is_some())
    }

    pub fn path(
        &self,
        owner: SpendLock,
        anchor: &Tsp2WalletAnchor,
    ) -> Result<Option<Tsp2RecipientPath>, Tsp2WalletError> {
        self.finish(anchor)?;
        if !self.tracker.selected(owner) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let witness = self
            .tracker
            .witness(owner)
            .map_err(|_| Tsp2WalletError::RecipientPath)?;
        let Some(witness) = witness else {
            return Ok(None);
        };
        witness
            .verify_against_state(&self.target)
            .map_err(|_| Tsp2WalletError::RecipientPath)?;
        Ok(Some(Tsp2RecipientPath::new(
            witness.record_index(),
            witness.owner(),
            witness.record().clone(),
            *witness.siblings(),
        )))
    }
}

fn selected_owners(owners: &[SpendLock]) -> Result<Vec<SpendLock>, Tsp2WalletError> {
    if owners.is_empty() || owners.len() > TSP2_MAX_WALLET_RECORD_TARGETS {
        return Err(Tsp2WalletError::RecipientPath);
    }
    Ok(owners
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}
