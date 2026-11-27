use super::*;

impl SettlementState {
    /// Inserts a status-validated payment claim into the canonical ready queue.
    pub fn enqueue_ready_payment<R: SettlementNodeReader>(
        &self,
        reader: &R,
        readiness_height: u64,
        block_id: Hash384,
    ) -> Result<SettlementUpdate, SettlementError> {
        if readiness_height == 0 || block_id == Hash384::ZERO {
            return Err(SettlementError::ReadyKey);
        }
        if self.record.ready_payment_count() >= self.limits.max_ready_queue_entries() {
            return Err(SettlementError::ReadyQueueLimit);
        }
        let key = ready_payment_key(readiness_height, block_id);
        if self.ready_queue.get(reader, &key)?.is_some() {
            return Err(SettlementError::ReadyQueueCount);
        }
        let ready_update = self.ready_queue.insert(reader, key.to_vec(), Vec::new())?;
        let ready_count = self
            .record
            .ready_payment_count()
            .checked_add(1)
            .ok_or(SettlementError::ReadyQueueLimit)?;
        let next = self.successor_record(
            self.anchors.root(),
            ready_update.root(),
            self.record.next_anchor_to_schedule(),
            self.record.next_anchor_to_close(),
            self.record.next_closed_bucket_index(),
            ready_count,
        )?;
        Ok(SettlementUpdate::new(
            self.record,
            next,
            None,
            None,
            Some(ready_update),
        ))
    }

    /// Removes due claims in `(readiness_height, block_id)` order.
    pub fn dequeue_ready_payments<R: SettlementNodeReader>(
        &self,
        reader: &R,
        finalized_height: u64,
    ) -> Result<ReadyPaymentBatch, SettlementError> {
        let page = self.ready_queue.prefix_page(
            reader,
            &[],
            self.limits.max_payouts_per_cut() as usize,
        )?;
        let mut payments = Vec::new();
        for entry in page.entries() {
            let payment = decode_ready_entry(entry.key(), entry.value())?;
            if payment.readiness_height() > finalized_height
                || payments.len() >= self.limits.max_payouts_per_cut() as usize
            {
                break;
            }
            payments.push(payment);
        }
        if payments.is_empty() {
            return Ok(ReadyPaymentBatch {
                update: None,
                payments,
            });
        }

        let mut overlay = self.ready_queue.overlay_with_limits(
            reader,
            OrderedIndexOverlayLimits {
                max_nodes: 8_192,
                max_operations: self.limits.max_payouts_per_cut() as usize,
            },
        )?;
        for payment in &payments {
            let removed = overlay.remove(&ready_payment_key(
                payment.readiness_height(),
                payment.block_id(),
            ))?;
            if removed.is_none() {
                return Err(SettlementError::ReadyQueueCount);
            }
        }
        let ready_update = overlay.finish()?;
        let removed_count = u32::try_from(payments.len()).expect("bounded payout count");
        let ready_count = self
            .record
            .ready_payment_count()
            .checked_sub(removed_count)
            .ok_or(SettlementError::ReadyQueueCount)?;
        let next = self.successor_record(
            self.anchors.root(),
            ready_update.root(),
            self.record.next_anchor_to_schedule(),
            self.record.next_anchor_to_close(),
            self.record.next_closed_bucket_index(),
            ready_count,
        )?;
        Ok(ReadyPaymentBatch {
            update: Some(SettlementUpdate::new(
                self.record,
                next,
                None,
                None,
                Some(ready_update),
            )),
            payments,
        })
    }

    /// Commits one validator's slash-forfeiture record and retirement key.
    pub fn record_slash_forfeiture<R: SettlementNodeReader>(
        &self,
        reader: &R,
        forfeiture: SlashForfeitureRecord,
    ) -> Result<SettlementUpdate, SettlementError> {
        forfeiture.validate()?;
        let validator_id = forfeiture.validator_id();
        if self.slash_forfeiture(reader, validator_id)?.is_some() {
            return Err(SettlementError::DuplicateSlashForfeiture);
        }
        if self.record.slash_forfeiture_count() >= self.limits.max_active_slash_forfeitures() {
            return Err(SettlementError::SlashForfeitureCapacity);
        }
        let expiry_key = slash_forfeiture_expiry_key(forfeiture.retire_height(), validator_id);
        if self
            .slash_forfeiture_expiry
            .get(reader, &expiry_key)?
            .is_some()
        {
            return Err(SettlementError::SlashForfeitureExpiry);
        }

        let map_update = self.slash_forfeitures.insert(
            reader,
            slash_forfeiture_key(validator_id),
            slash_forfeiture_map_value(forfeiture),
        )?;
        let expiry_update =
            self.slash_forfeiture_expiry
                .insert(reader, expiry_key.to_vec(), Vec::new())?;
        let count = self
            .record
            .slash_forfeiture_count()
            .checked_add(1)
            .ok_or(SettlementError::SlashForfeitureCountOverflow)?;
        let next =
            self.forfeiture_successor_record(map_update.root(), expiry_update.root(), count)?;
        Ok(SettlementUpdate::slash_forfeitures(
            self.record,
            next,
            map_update,
            expiry_update,
        ))
    }

    /// Removes due tombstones in `(retire_height, validator_id)` order.
    pub fn retire_due_slash_forfeitures<R: SettlementNodeReader>(
        &self,
        reader: &R,
        finalized_height: u64,
        max_entries: usize,
    ) -> Result<SlashForfeitureRetirement, SettlementError> {
        if max_entries == 0 || max_entries > MAX_SLASH_FORFEITURE_RETIREMENTS_PER_CUT {
            return Err(SettlementError::SlashForfeitureRetirementLimit);
        }
        let page = self
            .slash_forfeiture_expiry
            .page_from(reader, &[], max_entries)?;
        let mut records = Vec::new();
        for entry in page.entries() {
            let (retire_height, validator_id) =
                decode_slash_forfeiture_expiry(entry.key(), entry.value())?;
            if retire_height > finalized_height {
                break;
            }
            let record = self
                .slash_forfeiture(reader, validator_id)?
                .ok_or(SettlementError::SlashForfeitureExpiry)?;
            if record.retire_height() != retire_height {
                return Err(SettlementError::SlashForfeitureExpiry);
            }
            records.push(record);
        }
        if records.is_empty() {
            return Ok(SlashForfeitureRetirement {
                update: None,
                records,
            });
        }

        let mut map = self.slash_forfeitures.overlay_with_limits(
            reader,
            OverlayLimits {
                max_nodes: 8_192,
                max_changes: max_entries,
            },
        )?;
        let mut expiry = self.slash_forfeiture_expiry.overlay_with_limits(
            reader,
            OrderedIndexOverlayLimits {
                max_nodes: 8_192,
                max_operations: max_entries,
            },
        )?;
        for record in &records {
            let validator_id = record.validator_id();
            let removed = map
                .remove(slash_forfeiture_key(validator_id))?
                .ok_or(SettlementError::SlashForfeitureExpiry)?;
            if decode_slash_forfeiture(validator_id, &removed)? != *record {
                return Err(SettlementError::SlashForfeitureExpiry);
            }
            let expiry_key = slash_forfeiture_expiry_key(record.retire_height(), validator_id);
            let removed = expiry
                .remove(&expiry_key)?
                .ok_or(SettlementError::SlashForfeitureExpiry)?;
            if !removed.value().is_empty() {
                return Err(SettlementError::SlashForfeitureExpiry);
            }
        }
        let map_update = map.finish()?;
        let expiry_update = expiry.finish()?;
        let removed =
            u32::try_from(records.len()).expect("fixed slash-forfeiture retirement bound");
        let count = self
            .record
            .slash_forfeiture_count()
            .checked_sub(removed)
            .ok_or(SettlementError::SlashForfeitureCount)?;
        let next =
            self.forfeiture_successor_record(map_update.root(), expiry_update.root(), count)?;
        Ok(SlashForfeitureRetirement {
            update: Some(SettlementUpdate::slash_forfeitures(
                self.record,
                next,
                map_update,
                expiry_update,
            )),
            records,
        })
    }

    pub fn apply(&self, update: &SettlementUpdate) -> Result<Self, SettlementError> {
        if update.base_record() != self.record {
            return Err(SettlementError::StaleUpdate);
        }
        if update.slash_forfeiture_update().is_some()
            != update.slash_forfeiture_expiry_update().is_some()
        {
            return Err(SettlementError::SlashForfeitureUpdateBinding);
        }
        self.validate_slash_forfeiture_update(update)?;
        self.validate_paid_work_receipt_update(update)?;
        if let Some(member_update) = update.member_update() {
            self.validate_member_update(update, member_update)?;
        }
        let anchors = match update.anchor_update() {
            Some(anchor_update) => self.anchors.apply(anchor_update)?,
            None => self.anchors,
        };
        let ready_queue = match update.ready_update() {
            Some(ready_update) => self.ready_queue.apply(ready_update)?,
            None => self.ready_queue.clone(),
        };
        let stake_pools = match update.stake_pool_update() {
            Some(pool_update) => self.stake_pools.apply(pool_update)?,
            None => self.stake_pools,
        };
        let slash_forfeitures = match update.slash_forfeiture_update() {
            Some(forfeiture_update) => self.slash_forfeitures.apply(forfeiture_update)?,
            None => self.slash_forfeitures,
        };
        let slash_forfeiture_expiry = match update.slash_forfeiture_expiry_update() {
            Some(expiry_update) => self.slash_forfeiture_expiry.apply(expiry_update)?,
            None => self.slash_forfeiture_expiry.clone(),
        };
        if anchors.root() != update.record().anchor_map_root()
            || ready_queue.root() != update.record().ready_queue_root()
            || stake_pools.root() != update.record().stake_pool_map_root()
            || slash_forfeitures.root() != update.record().slash_forfeiture_map_root()
            || slash_forfeiture_expiry.root() != update.record().slash_forfeiture_expiry_root()
        {
            return Err(SettlementError::UpdateRoots);
        }
        Self::from_record(self.limits, update.record())
    }

    pub fn apply_to_memory_store(
        &self,
        store: &mut SettlementMemoryNodeStore,
        update: &SettlementUpdate,
    ) -> Result<Self, SettlementError> {
        let next = self.apply(update)?;
        store.apply(self, update)?;
        Ok(next)
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), SettlementError> {
        let anchors = sink.retain_state_map(&self.anchors)?;
        sink.retain_ordered_index(&self.ready_queue)?;
        sink.retain_state_map_nodes(&self.stake_pools)?;
        let forfeitures = sink.retain_state_map(&self.slash_forfeitures)?;
        sink.retain_ordered_index(&self.slash_forfeiture_expiry)?;

        for (key, value) in anchors {
            let record = decode_anchor_record_at_key(key, &value)?;
            let members = OrderedIndex::from_root(MEMBER_INDEX_CONFIG, record.member_root())?;
            sink.retain_ordered_index(&members)?;
        }
        for (key, value) in forfeitures {
            let record = decode_slash_forfeiture_at_key(key, &value)?;
            ValidatorPositionIndex::from_root(record.validator_id(), record.position_index_root())
                .collect_closure_nodes(sink)?;
        }
        Ok(())
    }

    pub(crate) fn anchors(&self) -> &StateMap {
        &self.anchors
    }

    pub(crate) fn ready_queue(&self) -> &OrderedIndex {
        &self.ready_queue
    }

    pub(crate) fn stake_pools(&self) -> &StateMap {
        &self.stake_pools
    }

    pub(crate) fn slash_forfeitures(&self) -> &StateMap {
        &self.slash_forfeitures
    }

    pub(crate) fn slash_forfeiture_expiry(&self) -> &OrderedIndex {
        &self.slash_forfeiture_expiry
    }

    /// The pool one accounting interval collects its stake income in.
    pub fn stake_pool<R: SettlementNodeReader>(
        &self,
        reader: &R,
        interval: u64,
    ) -> Result<Option<StakeAccountingPool>, SettlementError> {
        self.stake_pools
            .get(reader, stake_pool_map_key(interval))?
            .map(|value| decode_stake_pool_at_key(stake_pool_map_key(interval), &value))
            .transpose()
    }

    /// Credits stake income to its interval, opening the pool on first income.
    pub fn credit_stake_income<R: SettlementNodeReader>(
        &self,
        reader: &R,
        interval: u64,
        source_state_root: Hash384,
        source_height: u64,
        atoms: u128,
    ) -> Result<SettlementUpdate, SettlementError> {
        let existing = self.stake_pool(reader, interval)?;
        let opened = existing.is_none();
        let pool = match existing {
            Some(pool) => {
                if pool.source_state_root() != source_state_root
                    || pool.source_height() != source_height
                {
                    return Err(SettlementError::StakePoolSource);
                }
                pool
            }
            None => StakeAccountingPool::open(interval, source_state_root, source_height)?,
        };
        let credited_atoms = atoms
            .checked_add(self.record.stake_carry_atoms())
            .ok_or(SettlementError::StakeCarryOverflow)?;
        let pool_update = put_stake_pool(&self.stake_pools, reader, pool.credit(credited_atoms)?)?;
        let open_count = if opened {
            self.record
                .open_stake_pool_count()
                .checked_add(1)
                .ok_or(SettlementError::StakePoolLimit)?
        } else {
            self.record.open_stake_pool_count()
        };
        let next = self.stake_successor_record(
            pool_update.root(),
            self.record.next_interval_to_close(),
            open_count,
            0,
        )?;
        Ok(SettlementUpdate::stake_pools(
            self.record,
            next,
            pool_update,
        ))
    }

    /// Freezes the oldest open interval against the weight its snapshot held.
    pub fn close_accounting_pool<R: SettlementNodeReader>(
        &self,
        reader: &R,
        interval: u64,
        total_weight: u128,
        position_count: u32,
    ) -> Result<SettlementUpdate, SettlementError> {
        if interval != self.record.next_interval_to_close() {
            return Err(SettlementError::StakePoolCloseOrder);
        }
        let pool = self
            .stake_pool(reader, interval)?
            .ok_or(SettlementError::MissingStakePool)?;
        let frozen = pool.freeze(total_weight, position_count)?;
        let pool_update = put_stake_pool(&self.stake_pools, reader, frozen)?;
        let next_interval = interval
            .checked_add(1)
            .ok_or(SettlementError::StakePoolLimit)?;
        let next = self.stake_successor_record(
            pool_update.root(),
            next_interval,
            self.record.open_stake_pool_count(),
            self.record.stake_carry_atoms(),
        )?;
        Ok(SettlementUpdate::stake_pools(
            self.record,
            next,
            pool_update,
        ))
    }

    /// Records a payout step; the pool goes once every position is paid.
    pub fn advance_stake_pool<R: SettlementNodeReader>(
        &self,
        reader: &R,
        interval: u64,
        paid_atoms: u128,
        positions: u32,
        settled: bool,
    ) -> Result<SettlementUpdate, SettlementError> {
        let pool = self
            .stake_pool(reader, interval)?
            .ok_or(SettlementError::MissingStakePool)?;
        if pool.is_open() {
            return Err(SettlementError::StakePoolStillOpen);
        }
        let advanced = pool.advance(paid_atoms, positions)?;
        let key = stake_pool_map_key(interval);
        let (pool_update, open_count, stake_carry_atoms) = if settled {
            if !advanced.is_settled() {
                return Err(SettlementError::StakePoolNotSettled);
            }
            let stake_carry_atoms = self
                .record
                .stake_carry_atoms()
                .checked_add(advanced.outstanding_atoms())
                .ok_or(SettlementError::StakeCarryOverflow)?;
            (
                self.stake_pools.remove(reader, key)?,
                self.record
                    .open_stake_pool_count()
                    .checked_sub(1)
                    .ok_or(SettlementError::StakePoolLimit)?,
                stake_carry_atoms,
            )
        } else {
            if advanced.is_settled() {
                return Err(SettlementError::StakePoolNotSettled);
            }
            (
                put_stake_pool(&self.stake_pools, reader, advanced)?,
                self.record.open_stake_pool_count(),
                self.record.stake_carry_atoms(),
            )
        };
        let next = self.stake_successor_record(
            pool_update.root(),
            self.record.next_interval_to_close(),
            open_count,
            stake_carry_atoms,
        )?;
        Ok(SettlementUpdate::stake_pools(
            self.record,
            next,
            pool_update,
        ))
    }

    pub(super) fn successor_record(
        &self,
        anchor_map_root: Hash384,
        ready_queue_root: Hash384,
        next_anchor_to_schedule: u64,
        next_anchor_to_close: u64,
        next_closed_bucket_index: u32,
        ready_payment_count: u32,
    ) -> Result<SettlementStateRecord, SettlementError> {
        Ok(SettlementStateRecord::new(
            self.limits.id(),
            anchor_map_root,
            ready_queue_root,
            self.record.stake_pool_map_root(),
            self.record.slash_forfeiture_map_root(),
            self.record.slash_forfeiture_expiry_root(),
            next_anchor_to_schedule,
            next_anchor_to_close,
            self.record.next_interval_to_close(),
            next_closed_bucket_index,
            ready_payment_count,
            self.record.open_stake_pool_count(),
            self.record.slash_forfeiture_count(),
        )?
        .with_stake_carry_atoms(self.record.stake_carry_atoms())?
        .with_paid_work_receipts(
            self.record.paid_work_receipt_root(),
            self.record.paid_work_receipt_count(),
        )?)
    }

    /// The same successor with only the stake-pool side moved.
    fn stake_successor_record(
        &self,
        stake_pool_map_root: Hash384,
        next_interval_to_close: u64,
        open_stake_pool_count: u32,
        stake_carry_atoms: u128,
    ) -> Result<SettlementStateRecord, SettlementError> {
        Ok(SettlementStateRecord::new(
            self.limits.id(),
            self.anchors.root(),
            self.ready_queue.root(),
            stake_pool_map_root,
            self.record.slash_forfeiture_map_root(),
            self.record.slash_forfeiture_expiry_root(),
            self.record.next_anchor_to_schedule(),
            self.record.next_anchor_to_close(),
            next_interval_to_close,
            self.record.next_closed_bucket_index(),
            self.record.ready_payment_count(),
            open_stake_pool_count,
            self.record.slash_forfeiture_count(),
        )?
        .with_stake_carry_atoms(stake_carry_atoms)?
        .with_paid_work_receipts(
            self.record.paid_work_receipt_root(),
            self.record.paid_work_receipt_count(),
        )?)
    }

    fn forfeiture_successor_record(
        &self,
        slash_forfeiture_map_root: Hash384,
        slash_forfeiture_expiry_root: Hash384,
        slash_forfeiture_count: u32,
    ) -> Result<SettlementStateRecord, SettlementError> {
        Ok(SettlementStateRecord::new(
            self.limits.id(),
            self.anchors.root(),
            self.ready_queue.root(),
            self.record.stake_pool_map_root(),
            slash_forfeiture_map_root,
            slash_forfeiture_expiry_root,
            self.record.next_anchor_to_schedule(),
            self.record.next_anchor_to_close(),
            self.record.next_interval_to_close(),
            self.record.next_closed_bucket_index(),
            self.record.ready_payment_count(),
            self.record.open_stake_pool_count(),
            slash_forfeiture_count,
        )?
        .with_stake_carry_atoms(self.record.stake_carry_atoms())?
        .with_paid_work_receipts(
            self.record.paid_work_receipt_root(),
            self.record.paid_work_receipt_count(),
        )?)
    }

    fn validate_member_update(
        &self,
        update: &SettlementUpdate,
        member_update: &crate::ordered_index::OrderedIndexUpdate,
    ) -> Result<(), SettlementError> {
        if member_update.config_id() != OrderedIndex::new(MEMBER_INDEX_CONFIG)?.config_id() {
            return Err(SettlementError::MemberUpdateBinding);
        }
        let anchor_update = update
            .anchor_update()
            .ok_or(SettlementError::MemberUpdateBinding)?;
        let changes = anchor_update.delta().changes();
        if changes.len() != 1 {
            return Err(SettlementError::MemberUpdateBinding);
        }
        let change = &changes[0];
        let before = change
            .before()
            .ok_or(SettlementError::MemberUpdateBinding)
            .and_then(|value| decode_anchor_record_at_key(change.key(), value))?;
        let after = change
            .after()
            .ok_or(SettlementError::MemberUpdateBinding)
            .and_then(|value| decode_anchor_record_at_key(change.key(), value))?;
        if before.member_root() != member_update.base_root()
            || after.member_root() != member_update.root()
            || before.with_member(after.member_root(), after.member_count())? != after
        {
            return Err(SettlementError::MemberUpdateBinding);
        }
        Ok(())
    }

    fn validate_slash_forfeiture_update(
        &self,
        update: &SettlementUpdate,
    ) -> Result<(), SettlementError> {
        let Some(forfeiture_update) = update.slash_forfeiture_update() else {
            if update.record().slash_forfeiture_count() != self.record.slash_forfeiture_count() {
                return Err(SettlementError::SlashForfeitureUpdateBinding);
            }
            return Ok(());
        };

        let mut inserted = 0_u32;
        let mut removed = 0_u32;
        let changes = forfeiture_update.delta().changes();
        if changes.is_empty() {
            return Err(SettlementError::SlashForfeitureUpdateBinding);
        }
        for change in changes {
            match (change.before(), change.after()) {
                (None, Some(value)) => {
                    decode_slash_forfeiture_at_key(change.key(), value)?;
                    inserted = inserted
                        .checked_add(1)
                        .ok_or(SettlementError::SlashForfeitureCountOverflow)?;
                }
                (Some(value), None) => {
                    decode_slash_forfeiture_at_key(change.key(), value)?;
                    removed = removed
                        .checked_add(1)
                        .ok_or(SettlementError::SlashForfeitureCountOverflow)?;
                }
                _ => return Err(SettlementError::SlashForfeitureUpdateBinding),
            }
        }
        let expected = self
            .record
            .slash_forfeiture_count()
            .checked_add(inserted)
            .and_then(|count| count.checked_sub(removed))
            .ok_or(SettlementError::SlashForfeitureCount)?;
        if expected != update.record().slash_forfeiture_count()
            || expected > self.limits.max_active_slash_forfeitures()
        {
            return Err(SettlementError::SlashForfeitureUpdateBinding);
        }
        Ok(())
    }

    fn validate_paid_work_receipt_update(
        &self,
        update: &SettlementUpdate,
    ) -> Result<(), SettlementError> {
        let mut root = self.record.paid_work_receipt_root();
        let mut count = self.record.paid_work_receipt_count();
        match update.paid_work_receipt_ids() {
            None => {
                if update.record().paid_work_receipt_root() != root
                    || update.record().paid_work_receipt_count() != count
                {
                    return Err(SettlementError::ReceiptAccumulator);
                }
            }
            Some(receipts) => {
                if receipts.is_empty() {
                    return Err(SettlementError::EmptyReceiptBatch);
                }
                for receipt in receipts {
                    (root, count) = append_paid_work_receipt_id(root, count, *receipt)?;
                }
                if update.record().paid_work_receipt_root() != root
                    || update.record().paid_work_receipt_count() != count
                {
                    return Err(SettlementError::ReceiptAccumulator);
                }
            }
        }
        Ok(())
    }
}
