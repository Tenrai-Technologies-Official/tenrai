//! Retained local funding receipts. Their lifetime follows compact queries, not proof frames.

use super::{ApplicationColumn, ApplicationRecord, StoreError, TraiDagStore, schema};
use crate::{
    CompactWorkError, CutExecutionRecord, MAX_CUT_EXECUTION_WORK_IDS, PrivateFundingFacts,
    PrivateFundingSource, RawCertifiedCutRecord,
};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    DecodedFinalizedHeadRecord, FinalizedHead, RuleSchedule,
    tsp2::{
        chain::Tsp2CutOutcome,
        class_frame::Tsp2EnterFrame,
        cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
    },
};
use thiserror::Error;

const PRIMARY_PREFIX: &[u8] = b"funding/v1/tx/";
const HEIGHT_PREFIX: &[u8] = b"funding/v1/height/";
const INTEGRITY_DOMAIN: &[u8] = b"TRAI_PRIVATE_FUNDING_LOCAL_RECEIPT_V1";

#[cfg(test)]
mod tests;

#[derive(Debug, Error)]
pub enum PrivateFundingHistoryError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Facts(#[from] CompactWorkError),
    #[error("the retained private funding receipt is inconsistent")]
    Inconsistent,
}

fn primary_key(transaction: Hash384) -> Vec<u8> {
    [PRIMARY_PREFIX, transaction.as_bytes()].concat()
}
fn height_key(height: u64, transaction: Hash384) -> Vec<u8> {
    [HEIGHT_PREFIX, &height.to_be_bytes(), transaction.as_bytes()].concat()
}
fn integrity(bytes: &[u8]) -> Hash384 {
    sha384_domain_hash(INTEGRITY_DOMAIN, &[bytes])
}

/// Receipts are derived only from an already verified transition and join its atomic install.
pub fn private_funding_application_records(
    outcome: &Tsp2CutOutcome,
    height: u64,
    items: &[(Tsp2ItemId, Vec<u8>)],
    rules: RuleSchedule,
) -> Result<Vec<ApplicationRecord>, PrivateFundingHistoryError> {
    let mut records = Vec::new();
    let limits = rules
        .at(height)
        .execution_rules()
        .ledger()
        .transaction_limits();
    for funding in outcome.registration_funding() {
        let total = funding
            .anchor_inputs()
            .iter()
            .try_fold(0u128, |sum, input| sum.checked_add(input.amount))
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let facts = PrivateFundingFacts::from_validated(
            height,
            PrivateFundingSource::Registration {
                frame_id: funding.registration_id(),
                authorization_id: funding.authorization_id(),
                owner: funding.owner(),
            },
            funding.transaction(),
            total,
            funding.fee_atoms(),
            rules,
        )?;
        append_records(&mut records, facts);
    }
    for enter in outcome.enters() {
        let item = Tsp2ItemId::Statement(Tsp2StatementId {
            class: Tsp2StatementClass::Enter,
            digest: enter.statement_digest,
        });
        let bytes = items
            .iter()
            .find(|(key, _)| *key == item)
            .map(|(_, bytes)| bytes)
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let profile = rules
            .at(height)
            .tsp2_parameters()
            .private_profile()
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let frame = Tsp2EnterFrame::from_canonical_bytes(bytes, profile.max_proof_bytes(), limits)
            .map_err(|_| PrivateFundingHistoryError::Inconsistent)?;
        if frame.statement().digest() != enter.statement_digest
            || frame.inputs().body().inputs() != enter.inputs
        {
            return Err(PrivateFundingHistoryError::Inconsistent);
        }
        let facts = PrivateFundingFacts::from_validated(
            height,
            PrivateFundingSource::Enter {
                statement_digest: enter.statement_digest,
            },
            frame.inputs(),
            enter.entered_atoms,
            frame.statement().prefix().fee_atoms,
            rules,
        )?;
        append_records(&mut records, facts);
    }
    records.sort_by(|a, b| (a.column(), a.key()).cmp(&(b.column(), b.key())));
    if records
        .windows(2)
        .any(|pair| pair[0].column() == pair[1].column() && pair[0].key() == pair[1].key())
    {
        return Err(PrivateFundingHistoryError::Inconsistent);
    }
    Ok(records)
}

fn append_records(records: &mut Vec<ApplicationRecord>, facts: PrivateFundingFacts) {
    let transaction = facts.transaction().body().transaction_id();
    let bytes = facts.encode();
    records.push(ApplicationRecord::new(
        ApplicationColumn::Tsp2Record,
        height_key(facts.height(), transaction),
        integrity(&bytes).as_bytes().to_vec(),
    ));
    records.push(ApplicationRecord::new(
        ApplicationColumn::Tsp2Record,
        primary_key(transaction),
        bytes,
    ));
}

impl TraiDagStore {
    /// At most one cut's bounded ENTER/Register set, including after proof-frame retirement.
    pub fn private_funding_at_height(
        &self,
        height: u64,
        rules: RuleSchedule,
    ) -> Result<Vec<PrivateFundingFacts>, PrivateFundingHistoryError> {
        let prefix = [HEIGHT_PREFIX, &height.to_be_bytes()].concat();
        let column = self.cf(schema::CF_TSP2_HISTORY_META)?;
        let maximum = (tenrai_traidag::tsp2::profile::TSP2_MAX_REGISTRATIONS_PER_CUT
            + tenrai_traidag::tsp2::profile::TSP2_MAX_TRANSFERS_PER_CUT)
            as usize;
        let mut facts = Vec::new();
        for row in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, _) = row.map_err(StoreError::from)?;
            if !key.starts_with(&prefix) {
                break;
            }
            let suffix = &key[prefix.len()..];
            if facts.len() == maximum || suffix.len() != 48 {
                return Err(PrivateFundingHistoryError::Inconsistent);
            }
            let transaction = Hash384(
                suffix
                    .try_into()
                    .map_err(|_| PrivateFundingHistoryError::Inconsistent)?,
            );
            let (_, row) = self
                .private_funding_facts(transaction, rules)?
                .ok_or(PrivateFundingHistoryError::Inconsistent)?;
            if row.height() != height {
                return Err(PrivateFundingHistoryError::Inconsistent);
            }
            facts.push(row);
        }
        Ok(facts)
    }

    /// Checks the local forward/reverse binding and the retained certified execution context.
    pub fn private_funding_facts(
        &self,
        transaction: Hash384,
        rules: RuleSchedule,
    ) -> Result<Option<(DecodedFinalizedHeadRecord, PrivateFundingFacts)>, PrivateFundingHistoryError>
    {
        let view = self.read_view();
        let read = |column, key: &[u8]| self.get_value_uncached(column, key, Some(&view));
        let Some(bytes) = read(schema::CF_TSP2_HISTORY_META, &primary_key(transaction))? else {
            return Ok(None);
        };
        let facts = PrivateFundingFacts::decode(&bytes, rules)?;
        if facts.transaction().body().transaction_id() != transaction
            || read(
                schema::CF_TSP2_HISTORY_META,
                &height_key(facts.height(), transaction),
            )?
            .as_deref()
                != Some(integrity(&bytes).as_bytes().as_slice())
        {
            return Err(PrivateFundingHistoryError::Inconsistent);
        }
        let cut = read(schema::CF_CUT_HEIGHT, &facts.height().to_be_bytes())?
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let record = read(schema::CF_VERIFIED_FINALITY, &cut)?
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let head = FinalizedHead::decode_record(&record)
            .map_err(|_| PrivateFundingHistoryError::Inconsistent)?;
        let execution = read(schema::CF_CUT_EXECUTION, &cut)?
            .ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let certified =
            read(schema::CF_CUT, &cut)?.ok_or(PrivateFundingHistoryError::Inconsistent)?;
        let certified = RawCertifiedCutRecord::decode_with_limits(
            &certified,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(head.cut_id()),
        )
        .map_err(|_| PrivateFundingHistoryError::Inconsistent)?;
        let commitment = certified.candidate().commitment();
        let execution = CutExecutionRecord::decode_for_finalized_cut(
            &execution,
            head,
            commitment,
            MAX_CUT_EXECUTION_WORK_IDS,
        )
        .map_err(|_| PrivateFundingHistoryError::Inconsistent)?;
        if head.height() != facts.height()
            || cut.as_slice() != head.cut_id().as_bytes()
            || head.chain_id() != facts.transaction().body().chain_id()
            || head.chain_id() != self.identity.chain_id()
            || execution.finalized_height() != head.height()
            || execution.finalized_cut_id() != head.cut_id()
            || !execution
                .private_batch()
                .contains(&facts.source().execution_id())
        {
            return Err(PrivateFundingHistoryError::Inconsistent);
        }
        Ok(Some((head, facts)))
    }

    pub(crate) fn retire_private_funding_before(
        &self,
        rules: RuleSchedule,
        below: u64,
        maximum: usize,
    ) -> Result<usize, PrivateFundingHistoryError> {
        if maximum == 0 || maximum > 4096 {
            return Err(PrivateFundingHistoryError::Inconsistent);
        }
        let _guard = self
            .install_lock
            .lock()
            .map_err(|_| StoreError::DurabilityLockPoisoned)?;
        let mut batch = WriteBatch::default();
        let mut removed = 0;
        let column = self.cf(schema::CF_TSP2_HISTORY_META)?;
        for entry in self.db.iterator_cf(
            &column,
            IteratorMode::From(HEIGHT_PREFIX, Direction::Forward),
        ) {
            let (key, expected) = entry.map_err(StoreError::from)?;
            if !key.starts_with(HEIGHT_PREFIX) {
                break;
            }
            let suffix = &key[HEIGHT_PREFIX.len()..];
            if suffix.len() != 8 + 48 {
                return Err(PrivateFundingHistoryError::Inconsistent);
            }
            let height = u64::from_be_bytes(
                suffix[..8]
                    .try_into()
                    .map_err(|_| PrivateFundingHistoryError::Inconsistent)?,
            );
            if height >= below || removed == maximum {
                break;
            }
            let transaction = Hash384(
                suffix[8..]
                    .try_into()
                    .map_err(|_| PrivateFundingHistoryError::Inconsistent)?,
            );
            let primary = primary_key(transaction);
            let bytes = self
                .get_value(schema::CF_TSP2_HISTORY_META, &primary)?
                .ok_or(PrivateFundingHistoryError::Inconsistent)?;
            if expected.as_ref() != integrity(&bytes).as_bytes() {
                return Err(PrivateFundingHistoryError::Inconsistent);
            }
            let facts = PrivateFundingFacts::decode(&bytes, rules)?;
            if facts.height() != height
                || facts.transaction().body().transaction_id() != transaction
            {
                return Err(PrivateFundingHistoryError::Inconsistent);
            }
            batch.delete_cf(&column, key);
            batch.delete_cf(&column, primary);
            removed += 1;
        }
        if removed > 0 {
            self.stage_compact_history_floor(&mut batch, below)
                .map_err(|_| PrivateFundingHistoryError::Inconsistent)?;
            self.write_sync(batch)?;
        }
        Ok(removed)
    }
}
