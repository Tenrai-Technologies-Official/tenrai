#[cfg(any(test, feature = "test-support"))]
use super::archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY;
use super::{
    StoreError, TraiDagStore,
    availability_history::AvailabilityHistoryRecord,
    schema::{self},
};
#[cfg(any(test, feature = "test-support"))]
use crate::MAX_CUT_AVAILABILITY_RECORD_IDS;
use crate::{
    AvailableWorkRecord, AvailableWorkRecordError, CutAvailabilityRecord,
    CutAvailabilityRecordError, CutAvailabilityRecordLimits, CutExecutionRecord,
    CutExecutionRecordError, CutRegistrationRecord, CutRegistrationRecordError,
    MAX_CUT_EXECUTION_WORK_IDS, MAX_CUT_REGISTRATION_ENTRIES, RETAINED_HEADER_BYTES,
    RawCertifiedCutRecord, RawCertifiedCutRecordError, RetainedWork, RetainedWorkError,
};
#[cfg(any(test, feature = "test-support"))]
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityQueue, AvailabilityReceipt, Certificate, CutCandidate, CutTransitionProof,
    FinalizedHead, FinalizedHeadRecordError, GenesisDescriptor, ParentPrecommitReceipt,
    RuleSchedule, StateCommitment, WorkBody, WorkHeader,
};
use thiserror::Error;

/// A finalized cut with the receipt that certified its admitted work.
#[derive(Clone, Debug)]
pub struct HistoricalCut {
    pub candidate: CutCandidate,
    pub certificate: Certificate,
    pub transition_proof: CutTransitionProof,
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub registrations: Vec<Hash384>,
    pub availability_receipt: AvailabilityReceipt,
    /// The private items the cut ran.
    pub private: tenrai_traidag::tsp2::cut_items::Tsp2CutItems,
}

impl HistoricalCut {
    /// Work admitted by this cut, in the receipt's canonical descriptor order.
    pub fn availability_ids(&self) -> impl ExactSizeIterator<Item = Hash384> + '_ {
        self.availability_receipt
            .outcome()
            .descriptors()
            .iter()
            .map(|descriptor| descriptor.block_id())
    }
}

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("no finalized cut is retained at this height")]
    HeightMissing,
    #[error("the retained cut does not match the height it is indexed under")]
    HeightMismatch,
    #[error("the cut availability record does not match the cut it is indexed under")]
    AvailabilityCutMismatch,
    #[error("availability history is incomplete for this cut")]
    AvailabilityHistoryIncomplete,
    #[error("the certified availability receipt does not match this finalized cut")]
    AvailabilityReceiptContextMismatch,
    #[error("the history lock is poisoned")]
    HistoryLockPoisoned,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    PrivateRows(#[from] super::Tsp2RowError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error(transparent)]
    Record(#[from] RawCertifiedCutRecordError),
    #[error(transparent)]
    Registration(#[from] CutRegistrationRecordError),
    #[error(transparent)]
    Execution(#[from] CutExecutionRecordError),
    #[error(transparent)]
    Work(#[from] RetainedWorkError),
    #[error(transparent)]
    AvailableWork(#[from] AvailableWorkRecordError),
    #[error("availability replay history record is invalid")]
    AvailabilityHistoryRecord,
    #[error(transparent)]
    Availability(#[from] CutAvailabilityRecordError),
    #[error(transparent)]
    HeadRecord(#[from] FinalizedHeadRecordError),
}

impl TraiDagStore {
    /// The lowest height this node can still serve in full.
    pub fn retained_horizon(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        head_height: u64,
    ) -> Result<u64, HistoryError> {
        let mut horizon = head_height.saturating_add(1);
        for height in (1..=head_height).rev() {
            if self
                .servable_historical_cut(genesis, rules, height)?
                .is_none()
            {
                break;
            }
            horizon = height;
        }
        Ok(horizon)
    }

    /// The identifier of the cut finalized at `height`, if it is still retained.
    pub fn cut_id_at_height(&self, height: u64) -> Result<Option<Hash384>, HistoryError> {
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes())?
        else {
            return Ok(None);
        };
        let bytes: [u8; 48] = raw
            .as_slice()
            .try_into()
            .map_err(|_| HistoryError::HeightMismatch)?;
        Ok(Some(Hash384(bytes)))
    }

    /// Reads a retained certified candidate without requiring replay history.
    pub fn historical_candidate_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<CutCandidate>, HistoryError> {
        Ok(self
            .historical_record_at(genesis, rules, height)?
            .map(|record| record.candidate()))
    }

    /// Reads one retained certified record without requiring replay history.
    pub fn raw_certified_cut_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<RawCertifiedCutRecord>, HistoryError> {
        self.historical_record_at(genesis, rules, height)
    }

    /// Needs only the certified cut, so it answers on a pruned node too.
    pub fn finalized_locator_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<crate::FinalizedStateLocator>, HistoryError> {
        let Some(candidate) = self.historical_candidate_at(genesis, rules, height)? else {
            return Ok(None);
        };
        Ok(Some(crate::FinalizedStateLocator::new(
            height,
            candidate.id(),
            candidate.state().root(),
        )))
    }

    /// Rebuilds one height's announcement, checked against the committed cut.
    pub fn historical_cut(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<HistoricalCut>, HistoryError> {
        let Some(record) = self.historical_record_at(genesis, rules, height)? else {
            return Ok(None);
        };
        let candidate = record.candidate();
        self.validate_historical_receipt_binding(
            genesis,
            candidate,
            record.availability_receipt(),
        )?;
        let commitment = candidate.commitment();

        // Missing after pruning means "cannot serve"; a wrong record still fails.
        let Some(raw) = self.db.get_cf(
            &self.cf(schema::CF_WORK_REGISTRATION)?,
            candidate.id().as_bytes(),
        )?
        else {
            return Ok(None);
        };
        let registration = CutRegistrationRecord::decode_for_finalized_cut(
            &raw,
            FinalizedHead::decode_record(&FinalizedHead::from_candidate(candidate).encode())?,
            commitment,
            rules
                .at(commitment.height())
                .admission()
                .registration_limits(),
            MAX_CUT_REGISTRATION_ENTRIES,
        )?;
        let registrations = registration.registrations();

        Ok(Some(HistoricalCut {
            candidate,
            certificate: record.certificate().clone(),
            transition_proof: record.transition_proof().clone(),
            parent_precommit_receipt: record.parent_precommit_receipt().clone(),
            registrations: registrations
                .into_iter()
                .map(|(block_id, _)| block_id)
                .collect(),
            availability_receipt: record.availability_receipt().clone(),
            private: self.tsp2_cut_items(height)?,
        }))
    }

    fn historical_record_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<RawCertifiedCutRecord>, HistoryError> {
        let Some(cut_id) = self.cut_id_at_height(height)? else {
            return Ok(None);
        };
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT)?, cut_id.as_bytes())?
        else {
            return Ok(None);
        };
        let record = RawCertifiedCutRecord::decode_with_limits(
            &raw,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(cut_id),
        )?;
        let candidate = record.candidate();
        let commitment = candidate.commitment();
        if commitment.height() != height
            || commitment.chain_id() != genesis.chain_id()
            || !rules.expects(height, commitment.rules())
        {
            return Err(HistoryError::HeightMismatch);
        }
        Ok(Some(record))
    }

    /// Committee indices that signed the certificate of the cut at `height`, ascending.
    pub fn certificate_signers_at(
        &self,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<Vec<u32>>, HistoryError> {
        let Some(cut_id) = self.cut_id_at_height(height)? else {
            return Ok(None);
        };
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT)?, cut_id.as_bytes())?
        else {
            return Ok(None);
        };
        let record = RawCertifiedCutRecord::decode_with_limits(
            &raw,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(cut_id),
        )?;
        if record.candidate().commitment().height() != height {
            return Err(HistoryError::HeightMismatch);
        }
        Ok(Some(
            record
                .certificate()
                .signatures()
                .iter()
                .map(|signature| signature.signer_index)
                .collect(),
        ))
    }

    /// Returns a cut only when this node can also serve all of its registered work.
    pub fn servable_historical_cut(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<HistoricalCut>, HistoryError> {
        let Some(cut) = self.historical_cut(genesis, rules, height)? else {
            return Ok(None);
        };
        for block_id in &cut.registrations {
            match self.retained_work(rules, *block_id) {
                Ok(Some(_)) => {}
                Ok(None) | Err(HistoryError::Work(_)) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        if !self.historical_availability_is_servable(
            genesis,
            rules,
            cut.candidate,
            &cut.availability_receipt,
            &cut.registrations,
        )? {
            return Ok(None);
        }
        for item in cut.private.ids() {
            if self.tsp2_item(item)?.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(cut))
    }

    /// The work the cut at `height` executed, in execution-set order.
    pub fn executed_work_at(&self, height: u64) -> Result<Option<Vec<Hash384>>, HistoryError> {
        let Some(cut_id) = self.cut_id_at_height(height)? else {
            return Ok(None);
        };
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_EXECUTION)?, cut_id.as_bytes())?
        else {
            return Ok(None);
        };
        let record = CutExecutionRecord::decode(&raw, MAX_CUT_EXECUTION_WORK_IDS)?;
        if record.finalized_height() != height || record.finalized_cut_id() != cut_id {
            return Err(HistoryError::HeightMismatch);
        }
        Ok(Some(record.work_ids().to_vec()))
    }

    /// The exact stored registration bytes, before any decoding.
    pub fn raw_registration_record(
        &self,
        cut_id: Hash384,
    ) -> Result<Option<Vec<u8>>, HistoryError> {
        Ok(self
            .db
            .get_cf(&self.cf(schema::CF_WORK_REGISTRATION)?, cut_id.as_bytes())?)
    }

    /// Raw work retained for an active certified availability entry.
    pub fn available_work_record(
        &self,
        rules: RuleSchedule,
        block_id: Hash384,
    ) -> Result<Option<AvailableWorkRecord>, HistoryError> {
        let Some(raw) = self.get_value(schema::CF_WORK_AVAILABILITY, block_id.as_bytes())? else {
            return Ok(None);
        };
        Ok(Some(AvailableWorkRecord::decode_for_block(
            block_id, &raw, rules,
        )?))
    }

    /// Raw availability work retained for replay after it leaves the active queue.
    pub fn historical_available_work(
        &self,
        rules: RuleSchedule,
        block_id: Hash384,
    ) -> Result<Option<(WorkHeader, WorkBody)>, HistoryError> {
        let Some(raw) =
            self.get_value(schema::CF_WORK_AVAILABILITY_HISTORY, block_id.as_bytes())?
        else {
            return Ok(None);
        };
        if AvailabilityHistoryRecord::is_retained_reference(&raw)
            .map_err(|_| HistoryError::AvailabilityHistoryRecord)?
        {
            return Ok(self
                .retained_work(rules, block_id)?
                .map(|(header, body, _)| (header, body)));
        }
        // An archive stores the block without a rule tag. Try each profile it could use.
        let record = rules
            .under_any(|era| AvailabilityHistoryRecord::decode_for_block(block_id, &raw, era))
            .map_err(|_| HistoryError::AvailabilityHistoryRecord)?;
        Ok(Some((record.header().clone(), record.body().clone())))
    }

    /// Checks that the receipt and every admitted work body remain available for replay.
    pub(crate) fn historical_availability_is_servable(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        candidate: CutCandidate,
        receipt: &AvailabilityReceipt,
        registrations: &[Hash384],
    ) -> Result<bool, HistoryError> {
        let predecessor = self.historical_availability_predecessor(genesis, rules, candidate)?;
        self.historical_availability_is_servable_after_state(
            genesis,
            rules,
            candidate,
            receipt,
            registrations,
            predecessor,
        )
    }

    /// Checks replay data when its predecessor state came from a verified snapshot.
    pub(crate) fn historical_availability_is_servable_after_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        candidate: CutCandidate,
        receipt: &AvailabilityReceipt,
        registrations: &[Hash384],
        predecessor: StateCommitment,
    ) -> Result<bool, HistoryError> {
        self.validate_historical_receipt_context_after(genesis, candidate, receipt, predecessor)?;
        let context = receipt.outcome().context();
        let admitted = canonical_work_ids(
            receipt
                .outcome()
                .descriptors()
                .iter()
                .map(|descriptor| descriptor.block_id()),
        )?;
        let registrations = canonical_work_ids(registrations.iter().copied())?;
        let post_root = candidate.state().availability_queue_root();
        let Some(record) = self.cut_availability_record(rules, candidate.id())? else {
            return Ok(admitted.is_empty()
                && registrations.is_empty()
                && context.predecessor_availability_queue_root()
                    == AvailabilityQueue::empty_root()
                && post_root == AvailabilityQueue::empty_root());
        };
        let commitment = candidate.commitment();
        if record.finalized_height() != commitment.height()
            || record.finalized_cut_id() != candidate.id()
            || record.candidate_id() != candidate.id()
            || record.previous_cut_id() != commitment.previous_cut_id()
            || record.registration_root() != commitment.registration_root()
            || record.predecessor_availability_queue_root()
                != context.predecessor_availability_queue_root()
            || record.post_availability_queue_root() != post_root
            || record.selected_block_ids() != registrations.as_slice()
            || record.admitted_block_ids() != admitted.as_slice()
        {
            return Err(HistoryError::AvailabilityCutMismatch);
        }
        for block_id in admitted {
            match self.historical_available_work(rules, block_id) {
                Ok(Some(_)) => {}
                Ok(None) | Err(HistoryError::AvailabilityHistoryRecord) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    fn historical_availability_predecessor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        candidate: CutCandidate,
    ) -> Result<StateCommitment, HistoryError> {
        let commitment = candidate.commitment();
        if commitment.height() == 1 {
            return Ok(self
                .finalized_state_at(
                    genesis,
                    rules,
                    crate::FinalizedStateLocator::new(
                        0,
                        genesis.finalized_head().cut_id(),
                        genesis.finalized_head().state_root(),
                    ),
                )
                .map_err(|_| HistoryError::HeightMissing)?
                .state());
        }
        let previous_height = commitment
            .height()
            .checked_sub(1)
            .ok_or(HistoryError::HeightMissing)?;
        let previous = self
            .historical_candidate_at(genesis, rules, previous_height)?
            .ok_or(HistoryError::HeightMissing)?;
        if previous.id() != commitment.previous_cut_id() {
            return Err(HistoryError::AvailabilityReceiptContextMismatch);
        }
        Ok(previous.state())
    }

    fn validate_historical_receipt_context_after(
        &self,
        genesis: GenesisDescriptor,
        candidate: CutCandidate,
        receipt: &AvailabilityReceipt,
        predecessor: StateCommitment,
    ) -> Result<(), HistoryError> {
        self.validate_historical_receipt_binding(genesis, candidate, receipt)?;
        let commitment = candidate.commitment();
        let context = receipt.outcome().context();
        if predecessor.height().checked_add(1) != Some(commitment.height())
            || context.predecessor_height() != predecessor.height()
            || context.predecessor_state_root() != predecessor.root()
            || context.predecessor_availability_queue_root()
                != predecessor.availability_queue_root()
        {
            return Err(HistoryError::AvailabilityReceiptContextMismatch);
        }
        Ok(())
    }

    fn validate_historical_receipt_binding(
        &self,
        genesis: GenesisDescriptor,
        candidate: CutCandidate,
        receipt: &AvailabilityReceipt,
    ) -> Result<(), HistoryError> {
        let commitment = candidate.commitment();
        let context = receipt.outcome().context();
        if context.chain_id() != genesis.chain_id()
            || context.protocol_version() != commitment.protocol_version()
            || context.params_hash() != commitment.params_hash()
            || context.validator_set_id() != commitment.validator_set_id()
            || context.target_height() != commitment.height()
            || context.predecessor_cut_id() != commitment.previous_cut_id()
        {
            return Err(HistoryError::AvailabilityReceiptContextMismatch);
        }
        Ok(())
    }

    /// Availability transition retained under its finalized cut identifier.
    pub fn cut_availability_record(
        &self,
        rules: RuleSchedule,
        cut_id: Hash384,
    ) -> Result<Option<CutAvailabilityRecord>, HistoryError> {
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_AVAILABILITY)?, cut_id.as_bytes())?
        else {
            return Ok(None);
        };
        let record = CutAvailabilityRecord::decode(
            &raw,
            CutAvailabilityRecordLimits::from_profile(rules.widest())?,
        )?;
        if record.finalized_cut_id() != cut_id {
            return Err(HistoryError::AvailabilityCutMismatch);
        }
        Ok(Some(record))
    }

    /// Availability transition retained for one finalized height.
    pub fn cut_availability_record_at(
        &self,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<CutAvailabilityRecord>, HistoryError> {
        let Some(cut_id) = self.cut_id_at_height(height)? else {
            return Ok(None);
        };
        let Some(record) = self.cut_availability_record(rules, cut_id)? else {
            return Ok(None);
        };
        if record.finalized_height() != height {
            return Err(HistoryError::HeightMismatch);
        }
        Ok(Some(record))
    }

    /// Drops one durable state value the way pruning would.
    #[cfg(any(test, feature = "test-support"))]
    pub fn forget_state_value(&self, root: Hash384) -> Result<bool, HistoryError> {
        let present = self
            .get_value(schema::CF_STATE_VALUE, root.as_bytes())?
            .is_some();
        let mut batch = WriteBatch::default();
        batch.delete_cf(&self.cf(schema::CF_STATE_VALUE)?, root.as_bytes());
        batch.delete_cf(
            &self.cf(schema::CF_META)?,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
        );
        self.write_sync(batch)?;
        Ok(present)
    }

    /// Replaces one durable state value, for tests that need a damaged store.
    #[cfg(any(test, feature = "test-support"))]
    pub fn overwrite_state_value(&self, root: Hash384, bytes: &[u8]) -> Result<(), HistoryError> {
        let mut batch = WriteBatch::default();
        self.put_value(&mut batch, schema::CF_STATE_VALUE, root.as_bytes(), bytes)?;
        batch.delete_cf(
            &self.cf(schema::CF_META)?,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
        );
        self.write_sync(batch)?;
        Ok(())
    }

    /// Drops one height's history the way pruning would, keeping the cut.
    #[cfg(any(test, feature = "test-support"))]
    pub fn forget_history_at(&self, height: u64) -> Result<bool, HistoryError> {
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| HistoryError::HistoryLockPoisoned)?;
        let Some(cut_id) = self.cut_id_at_height(height)? else {
            return Ok(false);
        };
        let availability = self.cut_availability_record_with_maximum_limits(cut_id)?;
        let mut batch = WriteBatch::default();
        if let Some(record) = availability {
            self.decrement_availability_history(&mut batch, &record)?;
            batch.delete_cf(&self.cf(schema::CF_CUT_AVAILABILITY)?, cut_id.as_bytes());
        }
        batch.delete_cf(&self.cf(schema::CF_WORK_REGISTRATION)?, cut_id.as_bytes());
        let items = self.cf(schema::CF_TSP2_ITEM)?;
        for id in self.tsp2_cut_items(height)?.ids() {
            batch.delete_cf(&items, id.encode());
        }
        batch.delete_cf(&self.cf(schema::CF_TSP2_CUT_ITEMS)?, height.to_be_bytes());
        batch.delete_cf(
            &self.cf(schema::CF_META)?,
            ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
        );
        self.write_sync(batch)?;
        Ok(true)
    }

    /// One retained work block, with its identity re-derived from the bytes.
    pub fn retained_work(
        &self,
        rules: RuleSchedule,
        block_id: Hash384,
    ) -> Result<Option<(WorkHeader, WorkBody, u64)>, HistoryError> {
        let Some(header) = self.work_value(schema::CF_WORK_HEADER, block_id)? else {
            return Ok(None);
        };
        // Pruning removes bodies but keeps headers, so a missing body means "cannot serve".
        let Some(body) = self.work_value(schema::CF_WORK_BODY, block_id)? else {
            return Ok(None);
        };
        Ok(Some(RetainedWork::decode(block_id, &header, &body, rules)?))
    }

    /// A value that fails its mask check is as damaged as one that does not decode.
    fn work_value(
        &self,
        column: &'static str,
        block_id: Hash384,
    ) -> Result<Option<Vec<u8>>, HistoryError> {
        match self.get_value(column, block_id.as_bytes()) {
            Err(StoreError::LocalMaskedValue) => Err(RetainedWorkError::Unreadable.into()),
            read => Ok(read?),
        }
    }

    /// The height a block was registered at; read from its header, which pruning keeps.
    pub fn work_registration_height(&self, block_id: Hash384) -> Result<Option<u64>, HistoryError> {
        let Some(header) = self.work_value(schema::CF_WORK_HEADER, block_id)? else {
            return Ok(None);
        };
        let height: [u8; 8] = header
            .get(..8)
            .filter(|_| header.len() == RETAINED_HEADER_BYTES)
            .and_then(|prefix| prefix.try_into().ok())
            .ok_or(RetainedWorkError::HeaderLength)?;
        Ok(Some(u64::from_be_bytes(height)))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn cut_availability_record_with_maximum_limits(
        &self,
        cut_id: Hash384,
    ) -> Result<Option<CutAvailabilityRecord>, HistoryError> {
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_AVAILABILITY)?, cut_id.as_bytes())?
        else {
            return Ok(None);
        };
        let limits = CutAvailabilityRecordLimits::new(
            MAX_CUT_AVAILABILITY_RECORD_IDS,
            MAX_CUT_AVAILABILITY_RECORD_IDS,
            MAX_CUT_AVAILABILITY_RECORD_IDS,
        )?;
        let record = CutAvailabilityRecord::decode(&raw, limits)?;
        if record.finalized_cut_id() != cut_id {
            return Err(HistoryError::AvailabilityCutMismatch);
        }
        Ok(Some(record))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn decrement_availability_history(
        &self,
        batch: &mut WriteBatch,
        record: &CutAvailabilityRecord,
    ) -> Result<(), HistoryError> {
        for block_id in record.admitted_block_ids() {
            let raw = self
                .get_value(schema::CF_WORK_AVAILABILITY_HISTORY, block_id.as_bytes())?
                .ok_or(HistoryError::AvailabilityHistoryIncomplete)?;
            match AvailabilityHistoryRecord::decrement_encoded(&raw)
                .map_err(|_| HistoryError::AvailabilityHistoryRecord)?
            {
                Some(updated) => self.put_value(
                    batch,
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    block_id.as_bytes(),
                    &updated,
                )?,
                None => batch.delete_cf(
                    &self.cf(schema::CF_WORK_AVAILABILITY_HISTORY)?,
                    block_id.as_bytes(),
                ),
            }
        }
        Ok(())
    }
}

fn canonical_work_ids(
    ids: impl IntoIterator<Item = Hash384>,
) -> Result<Vec<Hash384>, HistoryError> {
    let mut canonical = ids.into_iter().collect::<Vec<_>>();
    canonical.sort_unstable();
    if canonical.contains(&Hash384::ZERO) || canonical.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(HistoryError::AvailabilityCutMismatch);
    }
    Ok(canonical)
}
