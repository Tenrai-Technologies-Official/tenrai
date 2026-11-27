use super::*;

/// A statement past its last valid cut can never run. Taken into a pool it would travel to every
/// peer again after each cut, for no fee, so its proof is not even looked at.
pub(super) const fn require_valid_at(valid_until: u64, height: u64) -> Result<(), CutEngineError> {
    if valid_until < height {
        return Err(CutEngineError::PrivatePool(Tsp2PoolError::Expired));
    }
    Ok(())
}

pub(super) const fn statement_item(class: Tsp2StatementClass, digest: Hash384) -> Tsp2ItemId {
    Tsp2ItemId::Statement(Tsp2StatementId { class, digest })
}

pub(super) fn refused(error: impl ToString) -> CutEngineError {
    CutEngineError::PrivateStatement(error.to_string())
}

impl CutEngine {
    /// The private profile of the cut after `head` and its height, if its rules run private
    /// transfers.
    fn private_profile_after(
        &self,
        head: tenrai_traidag::FinalizedHead,
    ) -> Result<(Tsp2Profile, u64), CutEngineError> {
        let height = head
            .height()
            .checked_add(1)
            .ok_or(super::super::follow::FollowError::Height)?;
        let rules = self.chain().rules();
        let profile = rules
            .at(height)
            .tsp2_parameters()
            .private_profile()
            .ok_or(CutEngineError::PrivateInactive)?;
        if rules.id_at(height) != head.rules() {
            return Err(refused(
                "the next cut changes the rules and runs no private item",
            ));
        }
        Ok((profile, height))
    }

    /// The TSP-2 state of the finalized head; none before private transfers started.
    pub fn private_state(&self) -> Result<Option<Tsp2ChainState>, CutEngineError> {
        let chain = self.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())?;
        Ok(view.tsp2_state()?)
    }

    /// Admits an owner-authorized registration with atomic sponsor funding and explicit change.
    pub fn admit_private_registration(&self, bytes: &[u8]) -> Result<SpendLock, CutEngineError> {
        // Public caller compatibility; production ingress returns the full frame ID separately.
        let context = self.private_admission_context()?;
        let frame = Tsp2RegistrationFrame::from_canonical_bytes(
            bytes,
            context.payments.ledger().transaction_limits(),
        )
        .map_err(refused)?;
        let owner = frame.authorization().owner();
        let checked = context.verify(PrivateAdmissionClass::Registration, None, bytes)?;
        self.commit_private_admission(checked)?;
        Ok(owner)
    }

    /// Notes items a cut names that this node has not received yet.
    pub(crate) fn want_private_items(&self, items: &Tsp2CutItems, height: u64) {
        self.private.want(items, height);
    }

    /// Notes what `items` this node lacks for the cut at `height`, and whether it holds them all.
    pub(crate) fn holds_private_items(&self, items: &Tsp2CutItems, height: u64) -> bool {
        if items.is_empty() {
            return true;
        }
        match self.private.lock().named_items(items) {
            Ok(_) => true,
            Err(Tsp2PoolError::Missing(missing)) => {
                self.private.want(&missing, height);
                false
            }
            Err(_) => false,
        }
    }

    /// Returns relay inventory when the next cut enables private transfers.
    #[cfg(test)]
    pub(crate) fn private_relay_view(&self) -> Option<PrivateRelayView> {
        let head = self.chain().finalized_head().ok()?;
        let (_, next_height) = self.private_profile_after(head).ok()?;
        let inventory = self.private.lock().inventory();
        Some(self.private.relay_view(inventory, next_height))
    }

    /// What one relay turn finds.
    pub(crate) fn private_relay_turn(&self) -> PrivateRelayTurn {
        let head = match self.chain().try_finalized_head() {
            Ok(head) => head,
            Err(crate::chain::bootstrap::ChainStoreError::FinalizedState(
                tenrai_traidag_storage::FinalizedStateStoreError::Busy,
            )) => return PrivateRelayTurn::PoolBusy,
            Err(_) => return PrivateRelayTurn::Inactive,
        };
        let Ok((_, next_height)) = self.private_profile_after(head) else {
            return PrivateRelayTurn::Inactive;
        };
        let Some(pool) = self.private.try_lock() else {
            return PrivateRelayTurn::PoolBusy;
        };
        let inventory = pool.inventory();
        drop(pool);
        PrivateRelayTurn::View(self.private.relay_view(inventory, next_height))
    }

    /// The canonical bytes of one item, from the pool or from what a finalized cut ran.
    pub(crate) fn private_item(&self, id: Tsp2ItemId) -> Result<Option<Vec<u8>>, CutEngineError> {
        let pooled = {
            let pool = self.private.lock();
            match id {
                Tsp2ItemId::Statement(statement) => pool.statement_bytes(statement),
                Tsp2ItemId::Registration(id) => pool.registration_bytes(id),
            }
        };
        match pooled {
            Some(bytes) => Ok(Some(bytes)),
            None => Ok(self.chain().store().tsp2_item(id)?),
        }
    }

    /// Admits one item a peer sent as `id`. An item the next cut names takes the place of what
    /// conflicts with it in the pool. One a cut further ahead names leaves the pool alone, since
    /// the cuts before may still need what it conflicts with, and is early while this node's head
    /// cannot check it.
    pub(crate) fn admit_private_item(&self, id: Tsp2ItemId, bytes: &[u8]) -> PrivateItemAdmission {
        self.admit_private_item_separated(id, bytes)
    }

    /// Admits one private transfer artifact.
    pub fn admit_private_transfer(&self, bytes: &[u8]) -> Result<Hash384, CutEngineError> {
        match self.admit_private_direct(PrivateAdmissionClass::Transfer, None, bytes)? {
            Tsp2ItemId::Statement(statement) => Ok(statement.digest),
            Tsp2ItemId::Registration(_) => {
                unreachable!("a statement verifier returns its own class")
            }
        }
    }

    /// Admits one ENTER frame against the head's transparent outputs and key records.
    pub fn admit_private_enter(&self, bytes: &[u8]) -> Result<Hash384, CutEngineError> {
        match self.admit_private_direct(PrivateAdmissionClass::Enter, None, bytes)? {
            Tsp2ItemId::Statement(statement) => Ok(statement.digest),
            Tsp2ItemId::Registration(_) => {
                unreachable!("a statement verifier returns its own class")
            }
        }
    }

    /// Admits one EXIT frame against the head's nullifier set.
    pub fn admit_private_exit(&self, bytes: &[u8]) -> Result<Hash384, CutEngineError> {
        match self.admit_private_direct(PrivateAdmissionClass::Exit, None, bytes)? {
            Tsp2ItemId::Statement(statement) => Ok(statement.digest),
            Tsp2ItemId::Registration(_) => {
                unreachable!("a statement verifier returns its own class")
            }
        }
    }

    /// The statement `digest` names, of whichever class: as the finalized cut that ran it
    /// keeps it, or as the pool holds it.
    pub(crate) fn private_statement(
        &self,
        digest: Hash384,
    ) -> Result<Option<PrivateStatementRecord>, CutEngineError> {
        let chain = self.chain();
        for class in [
            Tsp2StatementClass::Transfer,
            Tsp2StatementClass::Enter,
            Tsp2StatementClass::Exit,
        ] {
            let id = Tsp2StatementId { class, digest };
            if let Some(height) = chain.store().tsp2_statement_height(id)? {
                let cut = chain
                    .store()
                    .finalized_locator_at(chain.genesis(), chain.rules(), height)?
                    .map(|locator| (height, locator.cut_id()));
                let bytes = chain.store().tsp2_item(Tsp2ItemId::Statement(id))?;
                return Ok(Some(PrivateStatementRecord { id, cut, bytes }));
            }
            if let Some(bytes) = self.private.lock().statement_bytes(id) {
                return Ok(Some(PrivateStatementRecord {
                    id,
                    cut: None,
                    bytes: Some(bytes),
                }));
            }
        }
        Ok(None)
    }

    /// The statements waiting in the private pool, by class and digest.
    pub(crate) fn private_waiting_statements(&self) -> Vec<Tsp2StatementId> {
        self.private
            .lock()
            .inventory()
            .into_iter()
            .filter_map(|id| match id {
                Tsp2ItemId::Statement(statement) => Some(statement),
                Tsp2ItemId::Registration(_) => None,
            })
            .collect()
    }

    /// How many of the last `cuts` finalized cuts ran under private rules, and the statements
    /// and registrations they ran.
    pub(crate) fn private_recent_items(
        &self,
        cuts: u64,
    ) -> Result<(u64, u64, u64), CutEngineError> {
        let chain = self.chain();
        let head = chain.finalized_head()?.height();
        let Some(from) = chain.rules().private_transfers_from() else {
            return Ok((0, 0, 0));
        };
        // Genesis rules can enable private transfers at height zero, but cut 1 is the first cut.
        let first = from.max(1).max(head.saturating_add(1).saturating_sub(cuts));
        let (mut statements, mut registrations) = (0, 0);
        for height in first..=head {
            let items = chain.store().tsp2_cut_items(height)?;
            statements += items.statements().len() as u64;
            registrations += items.registrations().len() as u64;
        }
        Ok((
            head.saturating_add(1).saturating_sub(first),
            statements,
            registrations,
        ))
    }

    /// The notes of the finalized note log from leaf `from` on, as wallets scan them. A node
    /// that started from a snapshot lacks those before it, a pruned node those below its floor,
    /// and each says so rather than ending the log there.
    pub fn private_notes_from(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2NoteRowRecord>, CutEngineError> {
        let notes = self.chain().store().tsp2_notes_from(from, limit)?;
        if notes.is_empty() {
            self.require_private_rows(from, Tsp2ChainState::note_count)?;
        }
        Ok(notes)
    }

    /// The recipient records of the finalized record log from `from` on.
    pub fn private_records_from(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2RecordRowRecord>, CutEngineError> {
        let records = self.chain().store().tsp2_records_from(from, limit)?;
        if records.is_empty() {
            self.require_private_rows(from, Tsp2ChainState::record_count)?;
        }
        Ok(records)
    }

    /// An empty page ends a log only where the log ends.
    fn require_private_rows(
        &self,
        from: u64,
        count: fn(&Tsp2ChainState) -> u128,
    ) -> Result<(), CutEngineError> {
        if self
            .private_state()?
            .is_some_and(|state| u128::from(from) < count(&state))
        {
            return Err(CutEngineError::PrivateHistoryUnavailable);
        }
        Ok(())
    }

    /// The nullifiers of the finalized cuts from `height` on, whole cuts only. A node that
    /// started from a snapshot holds those of the cuts after it, a pruned node those of the cuts
    /// above its floor.
    pub fn private_nullifiers_from(
        &self,
        height: u64,
        limit: usize,
    ) -> Result<Vec<Tsp2NullifierRow>, CutEngineError> {
        let chain = self.chain();
        if let (Some(snapshot), Some(from)) = (
            chain.recovery_snapshot_anchor(),
            chain.rules().private_transfers_from(),
        ) && height <= snapshot.height()
            && from <= snapshot.height()
            && chain.store().tsp2_rows_kept()?.first_spend_height != 0
        {
            return Err(CutEngineError::PrivateHistoryUnavailable);
        }
        if height < chain.store().tsp2_rows_kept()?.first_spend_height {
            return Err(CutEngineError::PrivateHistoryUnavailable);
        }
        Ok(chain.store().tsp2_nullifiers_from(height, limit)?)
    }

    /// How many statements and registrations the private pool holds.
    pub fn private_pool_counts(&self) -> (usize, usize, u64) {
        let pool = self.private.lock();
        (pool.len(), pool.registrations(), pool.bytes())
    }
}
