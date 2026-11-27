use crate::patricia::{BatchMark, MapError};
use crate::{
    OutPoint, TxOutput, UtxoBatch, UtxoMap, UtxoMapError, UtxoNodeReader, UtxoRecord, UtxoSource,
    UtxoUpdate,
};
use tenrai_primitives::{Hash384, SpendLock};
use thiserror::Error;

/// The UTXO map of one cut. Its spends are applied in order, each seeing the ones before it,
/// and the changed paths are hashed once at the end.
pub(crate) struct UtxoStage<'a, R: UtxoNodeReader> {
    base: UtxoMap,
    batch: UtxoBatch<'a, R>,
}

impl<R: UtxoNodeReader> Clone for UtxoStage<'_, R> {
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            batch: self.batch.clone(),
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum UtxoStageError {
    #[error("a staged UTXO node conflicts with an existing node ID")]
    NodeConflict,
    #[error("a staged input disappeared before it was consumed")]
    InputUnavailable,
    #[error("transaction output index is outside the canonical range")]
    OutputIndexOverflow,
    #[error(transparent)]
    Utxo(#[from] UtxoMapError),
}

/// Outputs to the burn lock get no record; `burned_output_atoms` counts them instead.
pub(crate) fn regular_output_records(
    transaction_id: Hash384,
    outputs: &[TxOutput],
    finalized_height: u64,
) -> Result<Vec<UtxoRecord>, UtxoStageError> {
    outputs
        .iter()
        .enumerate()
        .filter(|(_, output)| output.lock != SpendLock::BURN)
        .map(|(index, output)| {
            let output_index =
                u32::try_from(index).map_err(|_| UtxoStageError::OutputIndexOverflow)?;
            Ok(UtxoRecord::new(
                OutPoint {
                    transaction_id,
                    output_index,
                },
                output.amount,
                output.lock,
                finalized_height,
                UtxoSource::Regular,
            )
            .map_err(UtxoMapError::from)?)
        })
        .collect()
}

pub(crate) fn burned_output_atoms(outputs: &[TxOutput]) -> Option<u128> {
    outputs
        .iter()
        .filter(|output| output.lock == SpendLock::BURN)
        .try_fold(0_u128, |total, output| total.checked_add(output.amount))
}

impl<'a, R: UtxoNodeReader> UtxoStage<'a, R> {
    pub(crate) fn new(base: UtxoMap, reader: &'a R) -> Self {
        Self {
            batch: base.batch(reader),
            base,
        }
    }

    pub(crate) fn current_root(&self) -> Hash384 {
        self.batch.root()
    }

    pub(crate) const fn base_root(&self) -> Hash384 {
        self.base.root()
    }

    pub(crate) fn current_inputs(
        &self,
        inputs: &[OutPoint],
    ) -> Result<Option<Vec<UtxoRecord>>, UtxoStageError> {
        let mut records = Vec::with_capacity(inputs.len());
        for outpoint in inputs {
            let Some(record) = self.batch.get(*outpoint)? else {
                return Ok(None);
            };
            records.push(record);
        }
        Ok(Some(records))
    }

    /// Spends the inputs and creates the outputs, or changes nothing. The mark it returns
    /// undoes the spend when a later part of the same operation fails.
    pub(crate) fn spend(
        &mut self,
        inputs: &[OutPoint],
        outputs: &[UtxoRecord],
    ) -> Result<BatchMark, UtxoStageError> {
        let before = self.batch.begin();
        match self.apply(inputs, outputs) {
            Ok(()) => Ok(before),
            Err(error) => {
                self.batch.rollback(before);
                Err(error)
            }
        }
    }

    pub(crate) fn undo(&mut self, before: BatchMark) {
        self.batch.rollback(before);
    }

    pub(crate) fn into_updates(
        self,
    ) -> Result<(Hash384, Hash384, Vec<UtxoUpdate>), UtxoStageError> {
        let base = self.base.root();
        if !self.batch.changed() {
            return Ok((base, base, Vec::new()));
        }
        let update = self.batch.finish().map_err(|error| match error {
            UtxoMapError::StateMap(MapError::NodeConflict) => UtxoStageError::NodeConflict,
            other => UtxoStageError::Utxo(other),
        })?;
        Ok((base, update.root(), vec![update]))
    }

    fn apply(&mut self, inputs: &[OutPoint], outputs: &[UtxoRecord]) -> Result<(), UtxoStageError> {
        for output in outputs {
            if self.batch.get(output.outpoint())?.is_some() {
                return Err(UtxoMapError::DuplicateOutpoint.into());
            }
        }
        for outpoint in inputs {
            if self.batch.remove(*outpoint)?.is_none() {
                return Err(UtxoStageError::InputUnavailable);
            }
        }
        for output in outputs {
            self.batch.insert(*output)?;
        }
        Ok(())
    }
}
