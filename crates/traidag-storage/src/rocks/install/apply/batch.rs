use super::*;

impl TraiDagStore {
    pub(super) fn install_batch(
        &self,
        prepared: &PreparedInstall<'_>,
        archive_checkpoint: Option<ArchiveVerificationCheckpoint>,
        release: &StateReleasePlan,
        frames: Option<&[Vec<u8>]>,
        held: Option<&[bool]>,
    ) -> Result<(WriteBatch, crate::rocks::reads::HeldNodes), CertifiedCutInstallError> {
        let cut_id = prepared.cut_id();
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_CUT)?,
            cut_id.as_bytes(),
            &prepared.raw_record,
        );
        batch.put_cf(
            &self.cf(schema::CF_VERIFIED_FINALITY)?,
            cut_id.as_bytes(),
            prepared.head,
        );
        batch.put_cf(
            &self.cf(schema::CF_CUT_HEIGHT)?,
            prepared.height().to_be_bytes(),
            cut_id.as_bytes(),
        );
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            FINALIZED_HEAD_KEY,
            prepared.head,
        );
        match archive_checkpoint {
            Some(checkpoint) => batch.put_cf(
                &self.cf(schema::CF_META)?,
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
                checkpoint.encode(),
            ),
            None => batch.delete_cf(
                &self.cf(schema::CF_META)?,
                ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
            ),
        }
        batch.put_cf(
            &self.cf(schema::CF_CUT_STATE)?,
            cut_id.as_bytes(),
            prepared.request.state_commitment(),
        );
        batch.put_cf(
            &self.cf(schema::CF_CUT_EXECUTION)?,
            cut_id.as_bytes(),
            &prepared.execution_record,
        );
        self.stage_work_execution_index(
            &mut batch,
            prepared.height(),
            prepared.request.execution().work_ids(),
        )?;
        // Commit history with the head so it can be served after restart.
        if let Some(registration) = prepared.request.registration() {
            batch.put_cf(
                &self.cf(schema::CF_WORK_REGISTRATION)?,
                cut_id.as_bytes(),
                registration.encode(),
            );
        }
        let retained = prepared
            .request
            .retained_work()
            .iter()
            .map(|work| (work.block_id(), work))
            .collect::<BTreeMap<_, _>>();
        let mut staged_history = BTreeMap::new();
        if let Some(artifacts) = prepared.request.availability_artifacts() {
            let selected = artifacts.record().selected_block_ids();
            let work_ids = artifacts
                .work()
                .iter()
                .map(|work| work.block_id())
                .collect::<Vec<_>>();
            let keys = work_ids
                .iter()
                .map(|id| id.as_bytes().as_slice())
                .collect::<Vec<_>>();
            let history = self.get_values(schema::CF_WORK_AVAILABILITY_HISTORY, &keys)?;
            for ((work, key), existing) in artifacts.work().iter().zip(work_ids).zip(history) {
                if selected.binary_search(&key).is_err() {
                    self.put_value(
                        &mut batch,
                        schema::CF_WORK_AVAILABILITY,
                        key.as_bytes(),
                        &work.encode(),
                    )?;
                }
                let encoded = match existing {
                    Some(existing)
                        if AvailabilityHistoryRecord::is_retained_reference(&existing)
                            .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)? =>
                    {
                        if !self.retained_work_is(work)? {
                            return Err(CertifiedCutInstallError::AvailabilityHistoryRecord);
                        }
                        AvailabilityHistoryRecord::add_reference(&existing)
                            .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?
                    }
                    Some(existing) => AvailabilityHistoryRecord::increment_encoded(&existing, work)
                        .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?,
                    None => AvailabilityHistoryRecord::new(work).encode(),
                };
                let encoded = AvailabilityHistoryRecord::counted_if_retained(
                    encoded,
                    retained.get(&key).copied(),
                )
                .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?;
                self.put_value(
                    &mut batch,
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    key.as_bytes(),
                    &encoded,
                )?;
                staged_history.insert(key, encoded);
            }
            for block_id in artifacts
                .record()
                .selected_block_ids()
                .iter()
                .chain(artifacts.record().retired_block_ids())
            {
                batch.delete_cf(&self.cf(schema::CF_WORK_AVAILABILITY)?, block_id.as_bytes());
            }
            batch.put_cf(
                &self.cf(schema::CF_CUT_AVAILABILITY)?,
                cut_id.as_bytes(),
                artifacts.record().encode(),
            );
        }
        if let Some(members) = prepared.request.committee_members() {
            self.stage_committee_members(&mut batch, members)?;
        }
        for work in prepared.request.retained_work() {
            self.put_value(
                &mut batch,
                schema::CF_WORK_HEADER,
                work.block_id().as_bytes(),
                work.header(),
            )?;
            self.put_value(
                &mut batch,
                schema::CF_WORK_BODY,
                work.block_id().as_bytes(),
                work.body(),
            )?;
        }
        self.stage_retained_history(&mut batch, prepared.request.retained_work(), staged_history)?;
        if let Some(summary) = prepared.request.summary() {
            self.stage_cut_summary(&mut batch, prepared.height(), summary)?;
        }
        let daa_state = prepared.request.daa_state();
        batch.put_cf(
            &self.cf(schema::CF_DAA_STATE)?,
            daa_state.commitment().as_bytes(),
            daa_state.as_bytes(),
        );
        let emission_state = prepared.request.emission_state();
        batch.put_cf(
            &self.cf(schema::CF_EMISSION_STATE)?,
            emission_state.commitment().as_bytes(),
            emission_state.as_bytes(),
        );
        // Apply deletions first so new writes to the same keys survive.
        self.stage_state_release(&mut batch, release)?;
        let held = self.stage_state_nodes(&mut batch, prepared.state_nodes, frames, held)?;
        let height = prepared.height();
        for record in prepared.request.state_values() {
            self.put_value(
                &mut batch,
                schema::CF_STATE_VALUE,
                record.key().as_bytes(),
                record.value(),
            )?;
            self.stage_value_use(&mut batch, record.key(), height)?;
        }
        if let Some(record) = prepared.request.availability_queue() {
            self.put_value(
                &mut batch,
                schema::CF_STATE_VALUE,
                record.key().as_bytes(),
                record.value(),
            )?;
            self.stage_value_use(&mut batch, record.key(), height)?;
        }
        let emission_accounting = prepared.request.emission_accounting();
        self.put_value(
            &mut batch,
            schema::CF_STATE_VALUE,
            emission_accounting.commitment().as_bytes(),
            emission_accounting.as_bytes(),
        )?;
        self.stage_value_use(&mut batch, emission_accounting.commitment(), height)?;
        self.stage_value_use(
            &mut batch,
            prepared.request.daa_state().commitment(),
            height,
        )?;
        self.stage_value_use(
            &mut batch,
            prepared.request.emission_state().commitment(),
            height,
        )?;
        for record in prepared.request.application() {
            self.put_value(
                &mut batch,
                record.column().column_family(),
                record.key(),
                record.value(),
            )?;
        }
        self.stage_finalized_nullifier_keys(
            &mut batch,
            prepared.height(),
            prepared.request.application(),
        )?;
        append_install_records(self, &mut batch, &prepared.finalized_transactions)?;
        Ok((batch, held))
    }

    pub(super) fn persist_finality_conflict(
        &self,
        incoming: &RawCertifiedCutRecord,
        rules: tenrai_traidag::RuleSetId,
        current: DecodedFinalizedHeadRecord,
        availability_limits: tenrai_traidag::AvailabilityBatchLimits,
        limits: CommitBudgetLimits,
    ) -> Result<(), CertifiedCutInstallError> {
        self.assert_record_identity(incoming, rules)?;
        let height = incoming.candidate().commitment().height();
        if height == 0 {
            return Err(CertifiedCutInstallError::FinalityConflictGenesis);
        }
        if height > current.height() {
            return Err(CertifiedCutInstallError::FinalityConflictFuture {
                height,
                head_height: current.height(),
            });
        }

        let stored_id = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes())?
            .ok_or(CertifiedCutInstallError::FinalityConflictHeightMissing { height })?;
        let stored_id: [u8; 48] = stored_id
            .as_slice()
            .try_into()
            .map_err(|_| CertifiedCutInstallError::StoredCutRecordConflict)?;
        let stored_id = Hash384(stored_id);
        if stored_id == incoming.cut_id() {
            return Err(CertifiedCutInstallError::FinalityConflictSameCut);
        }
        let stored_raw = self
            .db
            .get_cf(&self.cf(schema::CF_CUT)?, stored_id.as_bytes())?
            .ok_or(CertifiedCutInstallError::StoredCutRecordConflict)?;
        let stored = RawCertifiedCutRecord::decode_with_limits(
            &stored_raw,
            MAX_VALIDATOR_RECORDS,
            availability_limits,
            Some(stored_id),
        )
        .map_err(|_| CertifiedCutInstallError::StoredCutRecordConflict)?;
        let stored_head = FinalizedHead::from_candidate(stored.candidate());
        if stored_head.height() != height
            || stored_head.chain_id() != self.identity.chain_id()
            || stored_head.rules() != rules
            || (height == current.height() && stored_head.encode() != current.encode())
        {
            return Err(CertifiedCutInstallError::StoredCutRecordConflict);
        }

        let marker = self
            .db
            .get_cf(
                &self.cf(schema::CF_VERIFIED_FINALITY)?,
                stored_id.as_bytes(),
            )?
            .ok_or(CertifiedCutInstallError::VerifiedFinalityMissing)?;
        let marker = FinalizedHead::decode_record(&marker)
            .map_err(|_| CertifiedCutInstallError::VerifiedFinalityMalformed)?;
        if marker.encode() != stored_head.encode() {
            return Err(CertifiedCutInstallError::VerifiedFinalityMismatch);
        }

        let incoming_raw = incoming.encode();
        let (first_id, first, second_id, second) = if stored_id < incoming.cut_id() {
            (
                stored_id,
                stored_raw.as_slice(),
                incoming.cut_id(),
                incoming_raw.as_slice(),
            )
        } else {
            (
                incoming.cut_id(),
                incoming_raw.as_slice(),
                stored_id,
                stored_raw.as_slice(),
            )
        };
        let key = safety_evidence_key(height, first_id, second_id);
        let value = encode_safety_evidence(first, second)?;
        let evidence_cf = self.cf(schema::CF_SAFETY_EVIDENCE)?;
        let evidence_exists = if let Some(existing) = self.db.get_cf(&evidence_cf, &key)? {
            if existing != value {
                return Err(CertifiedCutInstallError::SafetyEvidenceConflict);
            }
            true
        } else {
            false
        };

        let mut budget = CommitBudget::new(limits);
        if !evidence_exists {
            budget
                .reserve_record(CommitClass::CriticalFinality, key.len(), value.len())
                .map_err(CertifiedCutInstallError::SafetyEvidenceBudget)?;
        }
        budget
            .reserve_record(
                CommitClass::CriticalFinality,
                FINALITY_HALT_KEY.len(),
                FINALITY_HALT_VALUE.len(),
            )
            .map_err(CertifiedCutInstallError::SafetyEvidenceBudget)?;
        let mut batch = WriteBatch::default();
        if !evidence_exists {
            batch.put_cf(&evidence_cf, key, value);
        }
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            FINALITY_HALT_KEY,
            FINALITY_HALT_VALUE,
        );
        self.write_sync(batch)?;
        Ok(())
    }
}

impl ApplicationColumn {
    pub(super) fn column_family(self) -> &'static str {
        match self {
            Self::WorkFinality => schema::CF_WORK_FINALITY,
            Self::WorkAnchor => schema::CF_WORK_ANCHOR,
            Self::Queue => schema::CF_QUEUE,
            Self::UtxoByLock => schema::CF_UTXO_BY_LOCK,
            Self::TransactionLocation => schema::CF_TX_LOCATION,
            Self::WitnessLocation => schema::CF_WITNESS_LOCATION,
            Self::LockHistory => schema::CF_LOCK_HISTORY,
            Self::IndexMeta => schema::CF_INDEX_META,
            Self::Retention => schema::CF_RETENTION,
            Self::Tsp2NoteEntry => schema::CF_TSP2_NOTE_ENTRY,
            Self::Tsp2Capsule => schema::CF_TSP2_CAPSULE,
            Self::Tsp2Record => schema::CF_TSP2_HISTORY_META,
            Self::Tsp2Item => schema::CF_TSP2_ITEM,
            Self::Tsp2CutItems => schema::CF_TSP2_CUT_ITEMS,
            Self::Tsp2Nullifier => schema::CF_TSP2_NULLIFIER,
        }
    }

    fn commit_class(self) -> CommitClass {
        match self {
            Self::WorkFinality | Self::WorkAnchor | Self::Queue => CommitClass::CriticalFinality,
            Self::LockHistory | Self::Retention => CommitClass::Historical,
            Self::Tsp2NoteEntry
            | Self::Tsp2Capsule
            | Self::Tsp2Record
            | Self::Tsp2Item
            | Self::Tsp2CutItems
            | Self::Tsp2Nullifier => CommitClass::Historical,
            Self::UtxoByLock
            | Self::TransactionLocation
            | Self::WitnessLocation
            | Self::IndexMeta => CommitClass::Index,
        }
    }
}

pub(super) fn ordered_state_nodes(
    supplied: &[StateWrite],
) -> Result<&[StateWrite], CertifiedCutInstallError> {
    let mut previous = None;
    for record in supplied {
        if previous.is_some_and(|key| key >= record.key()) {
            return Err(CertifiedCutInstallError::StateNodeOrder);
        }
        previous = Some(record.key());
    }
    Ok(supplied)
}

pub(super) fn validate_records(
    request: &CertifiedCutInstall,
    state_nodes: &[StateWrite],
    limits: CertifiedCutRecordLimits,
) -> Result<(), CertifiedCutInstallError> {
    if state_nodes.len() > limits.maximum_state_nodes() {
        return Err(CertifiedCutInstallError::StateNodeLimit);
    }
    let state_value_count = request
        .state_values()
        .len()
        .checked_add(1)
        .and_then(|count| {
            count.checked_add(if request.availability_queue().is_some() {
                1
            } else {
                0
            })
        })
        .ok_or(CertifiedCutInstallError::StateValueLimit)?;
    if state_value_count > limits.maximum_state_values() {
        return Err(CertifiedCutInstallError::StateValueLimit);
    }
    if request.application().len() > limits.maximum_application_records() {
        return Err(CertifiedCutInstallError::ApplicationLimit);
    }
    validate_state_writes(
        state_nodes,
        limits.maximum_state_node_bytes(),
        CertifiedCutInstallError::StateNodeBytes,
        CertifiedCutInstallError::StateNodeOrder,
    )?;
    validate_state_writes(
        request.state_values(),
        limits.maximum_state_value_bytes(),
        CertifiedCutInstallError::StateValueBytes,
        CertifiedCutInstallError::StateValueOrder,
    )?;
    let emission_accounting = request.emission_accounting();
    if emission_accounting.as_bytes().len() > limits.maximum_state_value_bytes() {
        return Err(CertifiedCutInstallError::EmissionAccountingBytes);
    }
    if request
        .state_values()
        .iter()
        .any(|record| record.key() == emission_accounting.commitment())
    {
        return Err(CertifiedCutInstallError::EmissionAccountingStateValueCollision);
    }
    for pair in request.application().windows(2) {
        if application_order(&pair[0], &pair[1]) != Ordering::Less {
            return Err(CertifiedCutInstallError::ApplicationOrder);
        }
    }
    for record in request.application() {
        if (record.column() == ApplicationColumn::WitnessLocation
            && record
                .key()
                .starts_with(crate::rocks::tsp2_nullifier_keys::TSP2_NULLIFIER_KEYS_PREFIX))
            || (record.column() == ApplicationColumn::Retention
                && record.key().starts_with(
                    crate::rocks::tsp2_nullifier_keys::TSP2_NULLIFIER_KEYS_META_PREFIX,
                ))
        {
            return Err(CertifiedCutInstallError::Tsp2NullifierKeyApplicationReserved);
        }
        if record.column() == ApplicationColumn::Retention
            && record
                .key()
                .starts_with(crate::rocks::state_release::provider::PROVIDER_PREFIX)
        {
            return Err(CertifiedCutInstallError::RetentionProviderApplicationReserved);
        }
        if record.column() == ApplicationColumn::WorkFinality
            && crate::rocks::compact_history::work_execution_key_is_reserved(record.key())
        {
            return Err(CertifiedCutInstallError::WorkExecutionApplicationReserved);
        }
        if record.column() == ApplicationColumn::TransactionLocation {
            return Err(CertifiedCutInstallError::TransactionLocationApplicationReserved);
        }
        if record.key().is_empty() || record.key().len() > limits.maximum_application_key_bytes() {
            return Err(CertifiedCutInstallError::ApplicationKeyBytes);
        }
        let maximum_value_bytes = if record.column() == ApplicationColumn::Tsp2Item {
            super::super::types::MAX_TSP2_ITEM_BYTES
        } else {
            limits.maximum_application_value_bytes()
        };
        if record.value().is_empty() || record.value().len() > maximum_value_bytes {
            return Err(CertifiedCutInstallError::ApplicationValueBytes);
        }
    }
    Ok(())
}

fn validate_state_writes(
    records: &[StateWrite],
    maximum_bytes: usize,
    byte_error: CertifiedCutInstallError,
    order_error: CertifiedCutInstallError,
) -> Result<(), CertifiedCutInstallError> {
    if records
        .windows(2)
        .any(|pair| pair[0].key().as_bytes() >= pair[1].key().as_bytes())
    {
        return Err(order_error);
    }
    if records
        .iter()
        .any(|record| record.value().is_empty() || record.value().len() > maximum_bytes)
    {
        return Err(byte_error);
    }
    Ok(())
}

fn application_order(left: &ApplicationRecord, right: &ApplicationRecord) -> Ordering {
    left.column()
        .cmp(&right.column())
        .then_with(|| left.key().cmp(right.key()))
}

pub(super) fn preflight_budget(
    request: &CertifiedCutInstall,
    raw_record: &[u8],
    execution_record: &[u8],
    finalized_transactions: &PreparedTransactionLocationRecords,
    state_nodes: &[StateWrite],
    limits: CommitBudgetLimits,
) -> Result<CommitBudgetUsage, CertifiedCutInstallError> {
    let mut budget = CommitBudget::new(limits);
    let cut_id = request.cut_id();
    let height = request
        .record()
        .candidate()
        .commitment()
        .height()
        .to_be_bytes();
    budget.reserve_record(
        CommitClass::CriticalFinality,
        cut_id.as_bytes().len(),
        raw_record.len(),
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        cut_id.as_bytes().len(),
        FINALIZED_HEAD_RECORD_BYTES,
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        height.len(),
        cut_id.as_bytes().len(),
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        FINALIZED_HEAD_KEY.len(),
        FINALIZED_HEAD_RECORD_BYTES,
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        ARCHIVE_VERIFICATION_CHECKPOINT_KEY.len(),
        crate::ARCHIVE_VERIFICATION_CHECKPOINT_BYTES,
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        cut_id.as_bytes().len(),
        request.state_commitment().len(),
    )?;
    budget.reserve_record(
        CommitClass::CriticalFinality,
        cut_id.as_bytes().len(),
        execution_record.len(),
    )?;
    for _ in request.execution().work_ids() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            crate::rocks::compact_history::WORK_EXECUTION_INDEX_KEY_BYTES,
            crate::rocks::compact_history::WORK_EXECUTION_INDEX_VALUE_BYTES,
        )?;
    }
    budget.reserve_record(
        CommitClass::CriticalFinality,
        crate::rocks::compact_history::WORK_EXECUTION_CURSOR_KEY.len(),
        8,
    )?;
    for _ in request
        .application()
        .iter()
        .filter(|record| record.column() == ApplicationColumn::Tsp2Nullifier)
    {
        budget.reserve_record(
            CommitClass::Historical,
            crate::rocks::tsp2_nullifier_keys::TSP2_NULLIFIER_KEY_RECORD_BYTES - 8,
            8,
        )?;
    }
    let ready_key = crate::rocks::tsp2_nullifier_keys::TSP2_NULLIFIER_KEYS_READY_KEY;
    budget.reserve_record(
        CommitClass::Historical,
        ready_key.len(),
        crate::rocks::tsp2_nullifier_keys::TSP2_NULLIFIER_KEYS_READY_RECORD_BYTES - ready_key.len(),
    )?;
    if let Some(summary) = request.summary() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            height.len(),
            summary.encoded_len(),
        )?;
        for _ in summary.rewards() {
            budget.reserve_record(
                CommitClass::CriticalFinality,
                WORK_REWARD_INDEX_KEY_BYTES,
                WORK_REWARD_INDEX_VALUE_BYTES,
            )?;
        }
    }
    if let Some(registration) = request.registration() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            cut_id.as_bytes().len(),
            registration.encoded_len(),
        )?;
    }
    for work in request.retained_work() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            work.block_id().as_bytes().len(),
            work.header().len(),
        )?;
        budget.reserve_record(
            CommitClass::CriticalFinality,
            work.block_id().as_bytes().len(),
            work.body().len(),
        )?;
        budget.reserve_record(
            CommitClass::CriticalFinality,
            work.block_id().as_bytes().len(),
            AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES,
        )?;
    }
    let daa_state = request.daa_state();
    budget.reserve_record(
        CommitClass::CriticalFinality,
        daa_state.commitment().as_bytes().len(),
        daa_state.as_bytes().len(),
    )?;
    let emission_state = request.emission_state();
    budget.reserve_record(
        CommitClass::CriticalFinality,
        emission_state.commitment().as_bytes().len(),
        emission_state.as_bytes().len(),
    )?;
    let emission_accounting = request.emission_accounting();
    budget.reserve_record(
        CommitClass::CriticalFinality,
        emission_accounting.commitment().as_bytes().len(),
        emission_accounting.as_bytes().len(),
    )?;
    for record in state_nodes {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            record.key().as_bytes().len(),
            record.value().len(),
        )?;
    }
    for record in request.state_values() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            record.key().as_bytes().len(),
            record.value().len(),
        )?;
    }
    if let Some(record) = request.availability_queue() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            record.key().as_bytes().len(),
            record.value().len(),
        )?;
    }
    if let Some(artifacts) = request.availability_artifacts() {
        budget.reserve_record(
            CommitClass::CriticalFinality,
            cut_id.as_bytes().len(),
            artifacts.record().encoded_len(),
        )?;
        for work in artifacts.work() {
            budget.reserve_record(
                CommitClass::CriticalFinality,
                work.block_id().as_bytes().len(),
                work.encoded_len(),
            )?;
            budget.reserve_record(
                CommitClass::CriticalFinality,
                work.block_id().as_bytes().len(),
                work.encoded_len()
                    .saturating_add(AVAILABILITY_HISTORY_RECORD_PREFIX_BYTES),
            )?;
        }
    }
    if let Some(members) = request.committee_members() {
        let root = members
            .root()
            .map_err(crate::CommitteeMembersStoreError::from)?;
        budget.reserve_record(
            CommitClass::CriticalFinality,
            root.as_bytes().len(),
            members.encode().len(),
        )?;
    }
    for record in request.application() {
        budget.reserve_record(
            record.column().commit_class(),
            record.key().len(),
            record.value().len(),
        )?;
    }
    reserve_install_records(&mut budget, finalized_transactions)?;
    Ok(budget.usage())
}

pub(super) fn head_bytes(
    record: &RawCertifiedCutRecord,
) -> Result<[u8; FINALIZED_HEAD_RECORD_BYTES], CertifiedCutInstallError> {
    let candidate = record.candidate();
    let commitment = candidate.commitment();
    let head = ExpectedFinalizedHead::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.height(),
        commitment.pacing_slot(),
        candidate.id(),
        commitment.post_state_root(),
        commitment.validator_set_id(),
        commitment.params_hash(),
    )?;
    Ok(*head.as_bytes())
}

fn safety_evidence_key(height: u64, first: Hash384, second: Hash384) -> Vec<u8> {
    let mut key = Vec::with_capacity(SAFETY_EVIDENCE_PREFIX.len() + 8 + 48 + 48);
    key.extend_from_slice(SAFETY_EVIDENCE_PREFIX);
    key.extend_from_slice(&height.to_be_bytes());
    key.extend_from_slice(first.as_bytes());
    key.extend_from_slice(second.as_bytes());
    key
}

fn encode_safety_evidence(
    first: &[u8],
    second: &[u8],
) -> Result<Vec<u8>, CertifiedCutInstallError> {
    let first_len =
        u32::try_from(first.len()).map_err(|_| CertifiedCutInstallError::SafetyEvidenceTooLarge)?;
    let second_len = u32::try_from(second.len())
        .map_err(|_| CertifiedCutInstallError::SafetyEvidenceTooLarge)?;
    let capacity = 1_usize
        .checked_add(4)
        .and_then(|value| value.checked_add(first.len()))
        .and_then(|value| value.checked_add(4))
        .and_then(|value| value.checked_add(second.len()))
        .ok_or(CertifiedCutInstallError::SafetyEvidenceTooLarge)?;
    let mut value = Vec::with_capacity(capacity);
    value.push(1);
    value.extend_from_slice(&first_len.to_be_bytes());
    value.extend_from_slice(first);
    value.extend_from_slice(&second_len.to_be_bytes());
    value.extend_from_slice(second);
    Ok(value)
}
