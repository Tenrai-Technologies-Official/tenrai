use super::*;
use crate::rocks::reads::{LOOKUP_THREADS, Stored};
use crate::rocks::state_release::StoredNodes;

impl TraiDagStore {
    pub(super) fn assert_install_identity(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        self.assert_record_identity(prepared.request.record(), prepared.request.rules())
    }

    /// `rules` are those of the record's height.
    pub(super) fn assert_record_identity(
        &self,
        record: &RawCertifiedCutRecord,
        rules: tenrai_traidag::RuleSetId,
    ) -> Result<(), CertifiedCutInstallError> {
        let commitment = record.candidate().commitment();
        if commitment.chain_id() != self.identity.chain_id() {
            return Err(CertifiedCutInstallError::WrongChainId);
        }
        if commitment.rules() != rules {
            return Err(CertifiedCutInstallError::WrongParameters);
        }
        Ok(())
    }

    pub(super) fn assert_committee_members(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        let Some(members) = prepared.request.committee_members() else {
            return Ok(());
        };
        let root = members
            .root()
            .map_err(crate::CommitteeMembersStoreError::from)?;
        let encoded = members.encode();
        if let Some(existing) = self
            .db
            .get_cf(&self.cf(schema::CF_COMMITTEE_MEMBERS)?, root.as_bytes())?
            && existing.as_slice() != encoded.as_slice()
        {
            return Err(CertifiedCutInstallError::CommitteeMembersConflict);
        }
        Ok(())
    }

    pub(super) fn assert_not_halted(&self) -> Result<(), CertifiedCutInstallError> {
        let Some(marker) = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, FINALITY_HALT_KEY)?
        else {
            return Ok(());
        };
        if marker.as_slice() != FINALITY_HALT_VALUE {
            return Err(CertifiedCutInstallError::FinalityHaltMarkerMalformed);
        }
        Err(CertifiedCutInstallError::FinalityHalted)
    }

    pub(super) fn read_durable_head(
        &self,
    ) -> Result<Option<DecodedFinalizedHeadRecord>, CertifiedCutInstallError> {
        let Some(bytes) = self
            .db
            .get_cf(&self.cf(schema::CF_META)?, FINALIZED_HEAD_KEY)?
        else {
            return Ok(None);
        };
        let head = FinalizedHead::decode_record(&bytes)
            .map_err(|_| CertifiedCutInstallError::StoredHeadMalformed)?;
        if head.height() != 0 {
            self.require_verified_finality(head)?;
        }
        Ok(Some(head))
    }

    fn require_verified_finality(
        &self,
        head: DecodedFinalizedHeadRecord,
    ) -> Result<(), CertifiedCutInstallError> {
        let marker = self
            .db
            .get_cf(
                &self.cf(schema::CF_VERIFIED_FINALITY)?,
                head.cut_id().as_bytes(),
            )?
            .ok_or(CertifiedCutInstallError::VerifiedFinalityMissing)?;
        let marker = FinalizedHead::decode_record(&marker)
            .map_err(|_| CertifiedCutInstallError::VerifiedFinalityMalformed)?;
        if marker.encode() != head.encode() {
            return Err(CertifiedCutInstallError::VerifiedFinalityMismatch);
        }
        Ok(())
    }

    pub(super) fn assert_new_finality_records(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        let cut_id = prepared.cut_id();
        if self
            .db
            .get_cf(&self.cf(schema::CF_CUT)?, cut_id.as_bytes())?
            .is_some()
        {
            return Err(CertifiedCutInstallError::CutKeyConflict);
        }
        if self
            .db
            .get_cf(&self.cf(schema::CF_VERIFIED_FINALITY)?, cut_id.as_bytes())?
            .is_some()
        {
            return Err(CertifiedCutInstallError::VerifiedFinalityConflict);
        }
        if self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_HEIGHT)?,
                prepared.height().to_be_bytes(),
            )?
            .is_some()
        {
            return Err(CertifiedCutInstallError::HeightConflict);
        }
        if self
            .db
            .get_cf(&self.cf(schema::CF_CUT_STATE)?, cut_id.as_bytes())?
            .is_some()
        {
            return Err(CertifiedCutInstallError::StateCommitmentConflict);
        }
        if self
            .db
            .get_cf(&self.cf(schema::CF_CUT_EXECUTION)?, cut_id.as_bytes())?
            .is_some()
        {
            return Err(CertifiedCutInstallError::ExecutionRecordConflict);
        }
        Ok(())
    }

    /// Refuses a cut whose records would overwrite other immutable bytes. When the state nodes
    /// were not checked ahead, says which of them the store already holds byte for byte.
    pub(super) fn assert_immutable_state_records(
        &self,
        prepared: &PreparedInstall<'_>,
        state_nodes_checked: bool,
    ) -> Result<Option<StoredNodes>, CertifiedCutInstallError> {
        let stored = if state_nodes_checked {
            None
        } else {
            #[cfg(feature = "measurement")]
            crate::rocks::clash_probe::label(prepared.height(), "install");
            Some(self.stored_state_nodes(prepared.state_nodes)?)
        };
        #[cfg(feature = "measurement")]
        crate::rocks::clash_probe::label(prepared.height(), "install values");
        self.assert_state_records(
            schema::CF_STATE_VALUE,
            prepared.request.state_values(),
            CertifiedCutInstallError::StateValueConflict,
        )?;
        if let Some(record) = prepared.request.availability_queue() {
            self.assert_state_records(
                schema::CF_STATE_VALUE,
                std::slice::from_ref(record),
                CertifiedCutInstallError::AvailabilityQueueConflict,
            )?;
        }
        let emission_accounting = prepared.request.emission_accounting();
        if let Some(existing) = self.get_value(
            schema::CF_STATE_VALUE,
            emission_accounting.commitment().as_bytes(),
        )? && existing.as_slice() != emission_accounting.as_bytes()
        {
            return Err(CertifiedCutInstallError::EmissionAccountingConflict);
        }
        let daa_state = prepared.request.daa_state();
        if let Some(existing) = self.db.get_cf(
            &self.cf(schema::CF_DAA_STATE)?,
            daa_state.commitment().as_bytes(),
        )? && existing.as_slice() != daa_state.as_bytes()
        {
            return Err(CertifiedCutInstallError::DaaStateConflict);
        }
        let emission_state = prepared.request.emission_state();
        if let Some(existing) = self.db.get_cf(
            &self.cf(schema::CF_EMISSION_STATE)?,
            emission_state.commitment().as_bytes(),
        )? && existing.as_slice() != emission_state.as_bytes()
        {
            return Err(CertifiedCutInstallError::EmissionStateConflict);
        }
        Ok(stored)
    }

    /// Which state nodes the store holds byte for byte; a node stored with other bytes stops the
    /// cut. The count of committed node deletions is taken before the first read.
    pub(super) fn stored_state_nodes(
        &self,
        nodes: &[StateWrite],
    ) -> Result<StoredNodes, CertifiedCutInstallError> {
        let deletions = self.state_history.node_deletions();
        let stored = self.state_records_stored(schema::CF_STATE_NODE, nodes, LOOKUP_THREADS)?;
        if stored.contains(&Stored::Other) {
            return Err(CertifiedCutInstallError::StateNodeConflict);
        }
        Ok(StoredNodes::new(
            deletions,
            stored
                .iter()
                .map(|stored| *stored == Stored::Same)
                .collect(),
        ))
    }

    pub(super) fn assert_availability_artifact_records(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        let Some(artifacts) = prepared.request.availability_artifacts() else {
            return Ok(());
        };
        if self
            .db
            .get_cf(
                &self.cf(schema::CF_CUT_AVAILABILITY)?,
                prepared.cut_id().as_bytes(),
            )?
            .is_some()
        {
            return Err(CertifiedCutInstallError::AvailabilityRecordConflict);
        }

        let work = artifacts.work();
        let keys = work
            .iter()
            .map(|record| record.block_id().0)
            .collect::<Vec<_>>();
        let key_refs = keys.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
        let existing = self.get_values(schema::CF_WORK_AVAILABILITY, &key_refs)?;
        for (record, current) in work.iter().zip(existing) {
            if let Some(current) = current {
                let encoded = record.encode();
                if current.as_slice() != encoded.as_slice() {
                    return Err(CertifiedCutInstallError::AvailableWorkConflict);
                }
            }
        }
        // Work registered in the cut that admits it gets its record from this same install.
        let admitted = artifacts.record().admitted_block_ids();
        let terminal = artifacts
            .record()
            .selected_block_ids()
            .iter()
            .chain(artifacts.record().retired_block_ids())
            .filter(|block_id| admitted.binary_search(block_id).is_err())
            .map(|block_id| block_id.0)
            .collect::<Vec<_>>();
        if !terminal.is_empty() {
            let terminal_refs = terminal
                .iter()
                .map(|block_id| block_id.as_slice())
                .collect::<Vec<_>>();
            for record in self.get_values(schema::CF_WORK_AVAILABILITY, &terminal_refs)? {
                if record.is_none() {
                    return Err(CertifiedCutInstallError::TerminalAvailableWorkMissing);
                }
            }
        }
        Ok(())
    }

    pub(super) fn assert_state_records(
        &self,
        column: &'static str,
        records: &[StateWrite],
        conflict: CertifiedCutInstallError,
    ) -> Result<(), CertifiedCutInstallError> {
        if self.state_records_clash(column, records, LOOKUP_THREADS)? {
            return Err(conflict);
        }
        Ok(())
    }

    /// A new cut adds no application record that exists already; each column is read in one batch.
    pub(super) fn assert_new_application_records(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        let mut keys = BTreeMap::<&'static str, Vec<&[u8]>>::new();
        for record in prepared.request.application() {
            keys.entry(record.column().column_family())
                .or_default()
                .push(record.key());
        }
        for (column, keys) in keys {
            let column = self.cf(column)?;
            for existing in self.db.batched_multi_get_cf(&column, &keys, false) {
                if existing?.is_some() {
                    return Err(CertifiedCutInstallError::ApplicationRecordConflict);
                }
            }
        }
        Ok(())
    }

    /// A replay is complete only when its history is stored under the same identifiers.
    fn history_matches(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<bool, CertifiedCutInstallError> {
        if let Some(registration) = prepared.request.registration()
            && !self.record_matches(
                schema::CF_WORK_REGISTRATION,
                prepared.cut_id().as_bytes(),
                &registration.encode(),
            )?
        {
            return Ok(false);
        }
        for work in prepared.request.retained_work() {
            if !self.record_matches(
                schema::CF_WORK_HEADER,
                work.block_id().as_bytes(),
                work.header(),
            )? || !self.record_matches(
                schema::CF_WORK_BODY,
                work.block_id().as_bytes(),
                work.body(),
            )? {
                return Ok(false);
            }
        }
        if let Some(artifacts) = prepared.request.availability_artifacts() {
            if !self.record_matches(
                schema::CF_CUT_AVAILABILITY,
                prepared.cut_id().as_bytes(),
                &artifacts.record().encode(),
            )? {
                return Ok(false);
            }
            for work in artifacts.work() {
                if !self.record_matches(
                    schema::CF_WORK_AVAILABILITY,
                    work.block_id().as_bytes(),
                    &work.encode(),
                )? {
                    return Ok(false);
                }
                let Some(history) = self.get_value(
                    schema::CF_WORK_AVAILABILITY_HISTORY,
                    work.block_id().as_bytes(),
                )?
                else {
                    return Ok(false);
                };
                let matches = if AvailabilityHistoryRecord::is_retained_reference(&history)
                    .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?
                {
                    self.retained_work_is(work)?
                } else {
                    AvailabilityHistoryRecord::matches_encoded(&history, work)
                        .map_err(|_| CertifiedCutInstallError::AvailabilityHistoryRecord)?
                };
                if !matches {
                    return Ok(false);
                }
            }
        }
        if let Some(members) = prepared.request.committee_members() {
            let root = members
                .root()
                .map_err(crate::CommitteeMembersStoreError::from)?;
            if !self.record_matches(
                schema::CF_COMMITTEE_MEMBERS,
                root.as_bytes(),
                &members.encode(),
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn assert_complete_replay(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<(), CertifiedCutInstallError> {
        let cut_id = prepared.cut_id();
        if !self.stored_cut_matches_request(prepared)?
            || !self.record_matches(
                schema::CF_VERIFIED_FINALITY,
                cut_id.as_bytes(),
                &prepared.head,
            )?
            || !self.record_matches(
                schema::CF_CUT_HEIGHT,
                &prepared.height().to_be_bytes(),
                cut_id.as_bytes(),
            )?
            || !self.record_matches(
                schema::CF_CUT_STATE,
                cut_id.as_bytes(),
                prepared.request.state_commitment(),
            )?
            || !self.record_matches(
                schema::CF_CUT_EXECUTION,
                cut_id.as_bytes(),
                &prepared.execution_record,
            )?
            || !self.history_matches(prepared)?
            || !replay_records_match(self, prepared.request.finalized_transactions())?
            || !self.record_matches(
                schema::CF_DAA_STATE,
                prepared.request.daa_state().commitment().as_bytes(),
                prepared.request.daa_state().as_bytes(),
            )?
            || !self.record_matches(
                schema::CF_EMISSION_STATE,
                prepared.request.emission_state().commitment().as_bytes(),
                prepared.request.emission_state().as_bytes(),
            )?
            || !self.record_matches(
                schema::CF_STATE_VALUE,
                prepared
                    .request
                    .emission_accounting()
                    .commitment()
                    .as_bytes(),
                prepared.request.emission_accounting().as_bytes(),
            )?
        {
            return Err(CertifiedCutInstallError::ReplayConflict);
        }
        if let Some(record) = prepared.request.availability_queue()
            && !self.record_matches(
                schema::CF_STATE_VALUE,
                record.key().as_bytes(),
                record.value(),
            )?
        {
            return Err(CertifiedCutInstallError::ReplayConflict);
        }
        for record in prepared.state_nodes {
            if !self.record_matches(
                schema::CF_STATE_NODE,
                record.key().as_bytes(),
                record.value(),
            )? {
                return Err(CertifiedCutInstallError::ReplayConflict);
            }
        }
        for record in prepared.request.state_values() {
            if !self.record_matches(
                schema::CF_STATE_VALUE,
                record.key().as_bytes(),
                record.value(),
            )? {
                return Err(CertifiedCutInstallError::ReplayConflict);
            }
        }
        for record in prepared.request.application() {
            if !self.record_matches(
                record.column().column_family(),
                record.key(),
                record.value(),
            )? {
                return Err(CertifiedCutInstallError::ReplayConflict);
            }
        }
        self.verify_replayed_archive_checkpoint(FinalizedHead::decode_record(&prepared.head)?)?;
        // After replay matches the durable consensus records, rebuild a missing index.
        // Treat a conflicting index entry as corruption.
        let mut batch = WriteBatch::default();
        let repaired = self.stage_work_execution_index(
            &mut batch,
            prepared.height(),
            prepared.request.execution().work_ids(),
        )?;
        let repaired = repaired
            + self.stage_finalized_nullifier_keys(
                &mut batch,
                prepared.height(),
                prepared.request.application(),
            )?;
        if repaired > 0 {
            self.write_sync(batch)?;
        }
        Ok(())
    }

    fn stored_cut_matches_request(
        &self,
        prepared: &PreparedInstall<'_>,
    ) -> Result<bool, CertifiedCutInstallError> {
        let cut_id = prepared.cut_id();
        let Some(raw) = self
            .db
            .get_cf(&self.cf(schema::CF_CUT)?, cut_id.as_bytes())?
        else {
            return Ok(false);
        };
        let stored = RawCertifiedCutRecord::decode_with_limits(
            &raw,
            MAX_VALIDATOR_RECORDS,
            prepared.request.availability_limits(),
            Some(cut_id),
        )
        .map_err(|_| CertifiedCutInstallError::ReplayConflict)?;
        Ok(stored.candidate() == prepared.request.record().candidate()
            && stored.availability_receipt().certificate_id()
                == prepared
                    .request
                    .record()
                    .availability_receipt()
                    .certificate_id()
            && stored.parent_precommit_receipt()
                == prepared.request.record().parent_precommit_receipt())
    }

    fn record_matches(
        &self,
        column: &'static str,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, CertifiedCutInstallError> {
        Ok(self.get_value(column, key)?.as_deref() == Some(value))
    }
}
