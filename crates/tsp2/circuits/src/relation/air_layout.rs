//! Fixed active-row layout of the direct SHA-512 AIR, so that no builder can reorder, drop or
//! relabel a round.

use crate::{
    hash::sha384_batch::{SHA512_ROUNDS, Sha384BatchError, Sha384BatchPlan},
    hash::sha512_air::Sha512AirWitnessError,
    relation::full::{
        FullRelationDirectAirInput, FullRelationDirectAirInputError,
        full_relation_sha384_batch_plan,
    },
};

/// Immutable metadata attached to one active SHA-512 round of the fixed full-relation batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectAirLayoutRow {
    row: usize,
    call_ordinal: u16,
    compression_block: u16,
    round: u8,
    call_selector: u16,
    compression_start: u8,
    compression_end: u8,
    call_start: u8,
    call_end: u8,
}

impl FullRelationDirectAirLayoutRow {
    pub(crate) const fn row(&self) -> usize {
        self.row
    }

    pub(crate) const fn call_ordinal(&self) -> u16 {
        self.call_ordinal
    }

    pub(crate) const fn compression_block(&self) -> u16 {
        self.compression_block
    }

    pub(crate) const fn round(&self) -> u8 {
        self.round
    }

    pub(crate) const fn call_selector(&self) -> u16 {
        self.call_selector
    }

    pub(crate) const fn compression_start(&self) -> u8 {
        self.compression_start
    }

    pub(crate) const fn compression_end(&self) -> u8 {
        self.compression_end
    }

    pub(crate) const fn call_start(&self) -> u8 {
        self.call_start
    }

    pub(crate) const fn call_end(&self) -> u8 {
        self.call_end
    }
}

/// Deterministic active rows for the complete fixed SHA-384 batch behind one
/// TSP-2 transfer.  The retained plan makes this layout self-validating without
/// accepting a caller-selected list of hash calls.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectAirLayout {
    plan: Sha384BatchPlan,
    rows: Vec<FullRelationDirectAirLayoutRow>,
}

/// Fail-closed errors while forming or checking the direct full-relation row layout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FullRelationDirectAirLayoutError {
    Input(FullRelationDirectAirInputError),
    Plan(Sha384BatchError),
    Trace(Sha512AirWitnessError),
    TraceRowCount { expected: usize, found: usize },
    FixedPlanMismatch,
    LayoutRowCount { expected: usize, found: usize },
    TraceMetadataMismatch { row: usize },
    LayoutMetadataMismatch { row: usize },
    SelectorMismatch { row: usize },
    BoundaryFlagMismatch { row: usize },
}

impl From<FullRelationDirectAirInputError> for FullRelationDirectAirLayoutError {
    fn from(error: FullRelationDirectAirInputError) -> Self {
        Self::Input(error)
    }
}

impl From<Sha384BatchError> for FullRelationDirectAirLayoutError {
    fn from(error: Sha384BatchError) -> Self {
        Self::Plan(error)
    }
}

impl From<Sha512AirWitnessError> for FullRelationDirectAirLayoutError {
    fn from(error: Sha512AirWitnessError) -> Self {
        Self::Trace(error)
    }
}

impl FullRelationDirectAirLayout {
    /// Reconstructs the one fixed TSP-2 layout directly from its fixed call plan. This is the
    /// verifier-side boundary-metadata source for the direct full-relation the path: it accepts
    /// neither an input layout nor prover-provided call flags.
    pub(crate) fn fixed() -> Result<Self, FullRelationDirectAirLayoutError> {
        Self::from_plan(full_relation_sha384_batch_plan()?)
    }

    /// Builds the one allowed row layout from a fully revalidated complete
    /// relation input.  No caller can construct this layout from a detached
    /// SHA-512 trace or from an alternate call schedule.
    pub(crate) fn from_input(
        input: &FullRelationDirectAirInput,
    ) -> Result<Self, FullRelationDirectAirLayoutError> {
        let (batch, trace) = input.checked_hash_witnesses()?;
        let layout = Self::fixed()?;
        if batch.plan() != layout.plan() {
            return Err(FullRelationDirectAirLayoutError::FixedPlanMismatch);
        }
        trace.validate()?;

        let expected_count = layout.plan.round_count();
        if trace.rows().len() != expected_count {
            return Err(FullRelationDirectAirLayoutError::TraceRowCount {
                expected: expected_count,
                found: trace.rows().len(),
            });
        }

        for (expected, actual) in layout.plan.round_rows().iter().zip(trace.rows()) {
            if actual.row() != expected.row
                || actual.call_ordinal() != expected.call_ordinal
                || actual.compression_block() != expected.compression_block
                || actual.round() != expected.round
            {
                return Err(FullRelationDirectAirLayoutError::TraceMetadataMismatch {
                    row: expected.row,
                });
            }
        }
        layout.validate()?;
        Ok(layout)
    }

    fn from_plan(plan: Sha384BatchPlan) -> Result<Self, FullRelationDirectAirLayoutError> {
        plan.validate()?;
        let expected_count = plan.round_count();
        let mut rows = Vec::with_capacity(expected_count);
        for expected in plan.round_rows() {
            let call = plan
                .calls()
                .get(usize::from(expected.call_ordinal))
                .expect("a validated round row resolves its fixed call ordinal");
            rows.push(FullRelationDirectAirLayoutRow {
                row: expected.row,
                call_ordinal: expected.call_ordinal,
                compression_block: expected.compression_block,
                round: expected.round,
                call_selector: call.kind.selector(),
                compression_start: u8::from(expected.round == 0),
                compression_end: u8::from(usize::from(expected.round) + 1 == SHA512_ROUNDS),
                call_start: u8::from(expected.compression_block == 0 && expected.round == 0),
                call_end: u8::from(
                    expected.compression_block + 1 == call.compression_blocks
                        && usize::from(expected.round) + 1 == SHA512_ROUNDS,
                ),
            });
        }

        let layout = Self { plan, rows };
        layout.validate()?;
        Ok(layout)
    }

    /// Returns the checked active layout rows in canonical batch order.
    pub(crate) fn rows(&self) -> &[FullRelationDirectAirLayoutRow] {
        &self.rows
    }

    /// Returns the retained canonical plan so the next test-only trace-column boundary can prove
    /// that it is using the same plan as its validated input.
    pub(crate) fn plan(&self) -> &Sha384BatchPlan {
        &self.plan
    }

    /// Returns the number of active SHA-512 rows required by this Transfer-2x2 plan. A later AIR
    /// may pad this only with a separately specified canonical tail; it must not remove or reorder
    /// these rows.
    pub(crate) fn active_row_count(&self) -> usize {
        self.rows.len()
    }

    /// Rechecks every row against the retained canonical plan.
    pub(crate) fn validate(&self) -> Result<(), FullRelationDirectAirLayoutError> {
        self.plan.validate()?;
        if self.rows.len() != self.plan.round_count() {
            return Err(FullRelationDirectAirLayoutError::LayoutRowCount {
                expected: self.plan.round_count(),
                found: self.rows.len(),
            });
        }
        for (expected, actual) in self.plan.round_rows().iter().zip(&self.rows) {
            if actual.row != expected.row
                || actual.call_ordinal != expected.call_ordinal
                || actual.compression_block != expected.compression_block
                || actual.round != expected.round
            {
                return Err(FullRelationDirectAirLayoutError::LayoutMetadataMismatch {
                    row: expected.row,
                });
            }
            let call = self
                .plan
                .calls()
                .get(usize::from(expected.call_ordinal))
                .expect("a validated round row resolves its fixed call ordinal");
            if actual.call_selector != call.kind.selector() {
                return Err(FullRelationDirectAirLayoutError::SelectorMismatch {
                    row: expected.row,
                });
            }
            let expected_flags = (
                u8::from(expected.round == 0),
                u8::from(usize::from(expected.round) + 1 == SHA512_ROUNDS),
                u8::from(expected.compression_block == 0 && expected.round == 0),
                u8::from(
                    expected.compression_block + 1 == call.compression_blocks
                        && usize::from(expected.round) + 1 == SHA512_ROUNDS,
                ),
            );
            if (
                actual.compression_start,
                actual.compression_end,
                actual.call_start,
                actual.call_end,
            ) != expected_flags
            {
                return Err(FullRelationDirectAirLayoutError::BoundaryFlagMismatch {
                    row: expected.row,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
