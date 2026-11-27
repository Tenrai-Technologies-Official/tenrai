//! Local location values; public full records and their digest stay unchanged.

use super::{CertifiedCutInstallError, FinalizedTransactionLocationStoreError as Error};
use crate::rocks::{ReadView, StoreError, TraiDagStore, schema};
use crate::{
    CutExecutionRecord, FinalizedTransactionLocation, FinalizedTransactionOutcome,
    FinalizedTransactionRecord, FinalizedTransactionRecordError, MAX_CUT_EXECUTION_WORK_IDS,
};
use rocksdb::ReadOptions;
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;
use tenrai_traidag::{DecodedFinalizedHeadRecord, FinalizedHead};

const VERSION: u16 = 2;
pub(super) const COMPACT_BYTES: usize = 29;
pub(super) const MAX_CACHED_CUTS: usize = 8;

pub(super) fn encode(
    record: FinalizedTransactionRecord,
    work_ids: &[Hash384],
) -> Result<[u8; COMPACT_BYTES], CertifiedCutInstallError> {
    let ordinal = work_ids
        .binary_search(&record.location().work_id())
        .ok()
        .and_then(|index| u16::try_from(index).ok())
        .ok_or(CertifiedCutInstallError::TransactionLocationWork)?;
    let mut bytes = [0; COMPACT_BYTES];
    bytes[..2].copy_from_slice(&VERSION.to_be_bytes());
    bytes[2] = record.outcome() as u8;
    bytes[3..11].copy_from_slice(&record.location().finalized_height().to_be_bytes());
    bytes[11..13].copy_from_slice(&ordinal.to_be_bytes());
    bytes[13..].copy_from_slice(&record.fee_atoms().to_be_bytes());
    Ok(bytes)
}

struct Compact {
    height: u64,
    ordinal: u16,
    outcome: FinalizedTransactionOutcome,
    fee: u128,
}

fn compact(bytes: &[u8]) -> Result<Compact, FinalizedTransactionRecordError> {
    if bytes.len() != COMPACT_BYTES {
        return Err(FinalizedTransactionRecordError::WrongLength);
    }
    let version = u16::from_be_bytes(bytes[..2].try_into().expect("checked length"));
    if version != VERSION {
        return Err(FinalizedTransactionRecordError::UnsupportedVersion(version));
    }
    let outcome = match bytes[2] {
        0 => FinalizedTransactionOutcome::Applied,
        1 => FinalizedTransactionOutcome::Conflict,
        2 => FinalizedTransactionOutcome::Expired,
        3 => FinalizedTransactionOutcome::NoEffect,
        other => return Err(FinalizedTransactionRecordError::Outcome(other)),
    };
    Ok(Compact {
        height: u64::from_be_bytes(bytes[3..11].try_into().expect("checked length")),
        ordinal: u16::from_be_bytes(bytes[11..13].try_into().expect("checked length")),
        outcome,
        fee: u128::from_be_bytes(bytes[13..].try_into().expect("checked length")),
    })
}

struct Cut {
    head: DecodedFinalizedHeadRecord,
    execution: Option<CutExecutionRecord>,
}

/// One call owns its snapshot and metadata cache; no history accumulates globally.
pub(super) struct Reader<'store> {
    store: &'store TraiDagStore,
    view: ReadView<'store>,
    cuts: BTreeMap<u64, Cut>,
}

impl<'store> Reader<'store> {
    pub(super) fn new(store: &'store TraiDagStore) -> Self {
        Self {
            store,
            view: store.read_view(),
            cuts: BTreeMap::new(),
        }
    }

    pub(super) fn options(&self) -> ReadOptions {
        let mut reads = ReadOptions::default();
        self.view.apply(&mut reads);
        reads
    }

    #[cfg(test)]
    pub(super) fn cached_cuts(&self) -> usize {
        self.cuts.len()
    }

    pub(super) fn value(
        &self,
        column: &'static str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .store
            .db
            .get_cf_opt(&self.store.cf(column)?, key, &self.options())?)
    }

    pub(super) fn read(
        &mut self,
        transaction_id: Hash384,
    ) -> Result<Option<FinalizedTransactionRecord>, Error> {
        let Some(bytes) = self.value(schema::CF_TX_LOCATION, transaction_id.as_bytes())? else {
            return Ok(None);
        };
        self.decode(transaction_id, &bytes).map(Some)
    }

    pub(super) fn decode(
        &mut self,
        transaction_id: Hash384,
        bytes: &[u8],
    ) -> Result<FinalizedTransactionRecord, Error> {
        let compact = compact(bytes)?;
        let cut = self.cut(compact.height, true)?;
        let work_id = cut
            .execution
            .as_ref()
            .and_then(|execution| execution.work_ids().get(usize::from(compact.ordinal)))
            .copied()
            .ok_or(Error::WorkOrdinal)?;
        let head = cut.head;
        Ok(FinalizedTransactionRecord::new(
            transaction_id,
            FinalizedTransactionLocation::new(
                head.height(),
                head.cut_id(),
                head.state_root(),
                head.validator_set_id(),
                work_id,
            ),
            compact.outcome,
        )
        .with_fee(compact.fee))
    }

    pub(super) fn require_finality(
        &mut self,
        record: FinalizedTransactionRecord,
    ) -> Result<(), Error> {
        let location = record.location();
        let cut = self.cut(location.finalized_height(), false)?;
        if !location.matches_head(cut.head) {
            return Err(Error::FinalityMarkerMismatch);
        }
        Ok(())
    }

    fn cut(&mut self, height: u64, execution: bool) -> Result<&Cut, Error> {
        if !self.cuts.contains_key(&height) {
            if self.cuts.len() == MAX_CACHED_CUTS {
                let _ = self.cuts.pop_first();
            }
            let cut_id = self
                .value(schema::CF_CUT_HEIGHT, &height.to_be_bytes())?
                .ok_or(Error::FinalityHeightMissing)?;
            let marker = self
                .value(schema::CF_VERIFIED_FINALITY, &cut_id)?
                .ok_or(Error::FinalityMarkerMissing)?;
            let head = FinalizedHead::decode_record(&marker)
                .map_err(|_| Error::FinalityMarkerMalformed)?;
            if head.height() != height || cut_id.as_slice() != head.cut_id().as_bytes() {
                return Err(Error::FinalityHeightMismatch);
            }
            if head.chain_id() != self.store.identity.chain_id() {
                return Err(Error::FinalityMarkerMismatch);
            }
            self.cuts.insert(
                height,
                Cut {
                    head,
                    execution: None,
                },
            );
        }
        if execution
            && self
                .cuts
                .get(&height)
                .is_some_and(|cut| cut.execution.is_none())
        {
            let cut_id = self
                .cuts
                .get(&height)
                .expect("inserted above")
                .head
                .cut_id();
            let raw = self
                .value(schema::CF_CUT_EXECUTION, cut_id.as_bytes())?
                .ok_or(Error::ExecutionMissing)?;
            let record = CutExecutionRecord::decode(&raw, MAX_CUT_EXECUTION_WORK_IDS)
                .map_err(|_| Error::ExecutionMalformed)?;
            if record.finalized_height() != height || record.finalized_cut_id() != cut_id {
                return Err(Error::ExecutionMismatch);
            }
            // The reverse digest binds the recovered work ID, fee and outcome.
            // Installation already verified the record against the certified cut.
            self.cuts
                .get_mut(&height)
                .expect("inserted above")
                .execution = Some(record);
        }
        Ok(self.cuts.get(&height).expect("inserted above"))
    }
}

pub(super) fn install_error(error: Error) -> CertifiedCutInstallError {
    match error {
        Error::Storage(error) => CertifiedCutInstallError::Storage(error),
        Error::Rocks(error) => CertifiedCutInstallError::Rocks(error),
        Error::Record(error) => CertifiedCutInstallError::TransactionLocationRecord(error),
        Error::PrimaryKeyMismatch => CertifiedCutInstallError::TransactionLocationPrimaryKey,
        Error::FinalityHeightMissing | Error::FinalityMarkerMissing | Error::ExecutionMissing => {
            CertifiedCutInstallError::TransactionLocationFinalityMissing
        }
        _ => CertifiedCutInstallError::TransactionLocationFinality,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FINALIZED_TRANSACTION_LOCATION_BYTES;

    fn record(outcome: FinalizedTransactionOutcome, fee: u128) -> FinalizedTransactionRecord {
        FinalizedTransactionRecord::new(
            Hash384([1; 48]),
            FinalizedTransactionLocation::new(
                u64::MAX,
                Hash384([2; 48]),
                Hash384([3; 48]),
                Hash384([4; 48]),
                Hash384([6; 48]),
            ),
            outcome,
        )
        .with_fee(fee)
    }

    #[test]
    fn compact_fields_preserve_outcomes_and_integer_boundaries() {
        let ids = [Hash384([5; 48]), Hash384([6; 48])];
        for outcome in [
            FinalizedTransactionOutcome::Applied,
            FinalizedTransactionOutcome::Conflict,
            FinalizedTransactionOutcome::Expired,
            FinalizedTransactionOutcome::NoEffect,
        ] {
            for fee in [0, 1, u128::MAX] {
                let original = record(outcome, fee);
                let encoded = encode(original, &ids).unwrap();
                assert_eq!(encoded.len(), COMPACT_BYTES);
                let decoded = compact(&encoded).unwrap();
                assert_eq!(decoded.height, u64::MAX);
                assert_eq!(decoded.ordinal, 1);
                assert_eq!(decoded.outcome, outcome);
                assert_eq!(decoded.fee, fee);
                assert_eq!(
                    original.encode().len(),
                    FINALIZED_TRANSACTION_LOCATION_BYTES
                );
            }
        }
    }

    #[test]
    fn absent_work_is_rejected_before_writing_an_ordinal() {
        assert!(matches!(
            encode(record(FinalizedTransactionOutcome::Applied, 1), &[]),
            Err(CertifiedCutInstallError::TransactionLocationWork)
        ));
    }

    #[test]
    fn unknown_versions_outcomes_and_trailing_bytes_are_rejected() {
        let original = record(FinalizedTransactionOutcome::Applied, 1);
        let mut bytes = encode(original, &[original.location().work_id()]).unwrap();
        bytes[1] = 3;
        assert!(matches!(
            compact(&bytes),
            Err(FinalizedTransactionRecordError::UnsupportedVersion(3))
        ));
        bytes[1] = 2;
        bytes[2] = 4;
        assert!(matches!(
            compact(&bytes),
            Err(FinalizedTransactionRecordError::Outcome(4))
        ));
        assert!(matches!(
            compact(&bytes[..28]),
            Err(FinalizedTransactionRecordError::WrongLength)
        ));
        assert!(matches!(
            compact(&[0; 30]),
            Err(FinalizedTransactionRecordError::WrongLength)
        ));
    }
}
