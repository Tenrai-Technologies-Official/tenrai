use std::ops::Mul;

use num_traits::Zero;
use stwo::core::Fraction;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::TreeVec;
use stwo::core::utils::offset_bit_reversed_circle_domain_index;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::VeryPackedBaseColumn;
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo::prover::backend::simd::very_packed_m31::{
    LOG_N_VERY_PACKED_ELEMS, VeryPackedBaseField, VeryPackedSecureField,
};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use super::trace_page::TraceMaskPage;
use crate::logup::LogupAtRow;
use crate::{EvalAtRow, INTERACTION_TRACE_IDX, MAX_N_INTERACTIONS};

/// One bounded physical page of selected preprocessed LDE columns.
///
/// Values use the same bit-reversed order as the committed evaluation
/// columns.  The page is supplied only for components whose selected static
/// columns all come from the authenticated persistent source.
pub struct PreprocessedPage<'a> {
    pub row_start: usize,
    pub columns: &'a [Vec<BaseField>],
}

impl PreprocessedPage<'_> {
    fn packed_at(&self, column: usize, row_start: usize) -> VeryPackedBaseField {
        let page_start = row_start
            .checked_sub(self.row_start)
            .expect("preprocessed composition row precedes its page");
        let values = self
            .columns
            .get(column)
            .expect("preprocessed composition column is missing from its page");
        VeryPackedBaseField::from_array(std::array::from_fn(|lane| {
            *values
                .get(page_start + lane)
                .expect("preprocessed composition page is shorter than one packed row")
        }))
    }
}

/// Evaluates constraints at an evaluation domain points.
pub struct SimdDomainEvaluator<'a> {
    pub trace_eval:
        &'a TreeVec<Vec<&'a CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>>,
    pub column_index_per_interaction: [usize; MAX_N_INTERACTIONS],
    /// The row index of the simd-vector row to evaluate the constraints at.
    pub vec_row: usize,
    pub random_coeff_powers: &'a [SecureField],
    pub row_res: VeryPackedSecureField,
    pub constraint_index: usize,
    pub domain_log_size: u32,
    pub eval_domain_log_size: u32,
    pub preprocessed_page: Option<PreprocessedPage<'a>>,
    pub(super) trace_page: Option<&'a TraceMaskPage>,
    pub logup: LogupAtRow<Self>,
}
impl<'a> SimdDomainEvaluator<'a> {
    pub fn new(
        trace_eval: &'a TreeVec<Vec<&CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>>,
        vec_row: usize,
        random_coeff_powers: &'a [SecureField],
        domain_log_size: u32,
        eval_log_size: u32,
        log_size: u32,
        claimed_sum: SecureField,
    ) -> Self {
        Self::new_with_preprocessed_page(
            trace_eval,
            vec_row,
            random_coeff_powers,
            domain_log_size,
            eval_log_size,
            log_size,
            claimed_sum,
            None,
        )
    }

    pub fn new_with_preprocessed_page(
        trace_eval: &'a TreeVec<Vec<&CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>>,
        vec_row: usize,
        random_coeff_powers: &'a [SecureField],
        domain_log_size: u32,
        eval_log_size: u32,
        log_size: u32,
        claimed_sum: SecureField,
        preprocessed_page: Option<PreprocessedPage<'a>>,
    ) -> Self {
        Self {
            trace_eval,
            column_index_per_interaction: {
                debug_assert!(trace_eval.len() <= MAX_N_INTERACTIONS);
                [0; MAX_N_INTERACTIONS]
            },
            vec_row,
            random_coeff_powers,
            row_res: VeryPackedSecureField::zero(),
            constraint_index: 0,
            domain_log_size,
            eval_domain_log_size: eval_log_size,
            preprocessed_page,
            trace_page: None,
            logup: LogupAtRow::new(INTERACTION_TRACE_IDX, claimed_sum, log_size),
        }
    }

    pub(super) fn with_trace_page(mut self, page: &'a TraceMaskPage) -> Self {
        self.trace_page = Some(page);
        self
    }
}
impl EvalAtRow for SimdDomainEvaluator<'_> {
    type F = VeryPackedBaseField;
    type EF = VeryPackedSecureField;

    // TODO(Ohad): Add debug boundary checks.
    fn next_interaction_mask<const N: usize>(
        &mut self,
        interaction: usize,
        offsets: [isize; N],
    ) -> [Self::F; N] {
        let col_index = self.column_index_per_interaction[interaction];
        self.column_index_per_interaction[interaction] += 1;
        offsets.map(|off| {
            let row_start = self.vec_row << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS);
            if let Some(page) = self.trace_page {
                if let Some(first) = page.at(interaction, col_index, off, row_start) {
                    return VeryPackedBaseField::from_array(std::array::from_fn(|lane| {
                        if lane == 0 {
                            first
                        } else {
                            page.at(interaction, col_index, off, row_start + lane)
                                .expect("composition packed mask is missing from its page")
                        }
                    }));
                }
            }
            if interaction == crate::PREPROCESSED_TRACE_IDX && off == 0 {
                if let Some(page) = &self.preprocessed_page {
                    let row_start = self.vec_row << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS);
                    return page.packed_at(col_index, row_start);
                }
            }
            // If the offset is 0, we can just return the value directly from this row.
            if off == 0 {
                unsafe {
                    let col =
                        &self.trace_eval.get_unchecked(interaction).get_unchecked(col_index).values;
                    let very_packed_col = VeryPackedBaseColumn::transform_under_ref(col);
                    return *very_packed_col.data.get_unchecked(self.vec_row);
                };
            }
            // Otherwise, we need to look up the value at the offset.
            // Since the domain is bit-reversed circle domain ordered, we need to look up the value
            // at the bit-reversed natural order index at an offset.
            VeryPackedBaseField::from_array(std::array::from_fn(|i| {
                let row_index = offset_bit_reversed_circle_domain_index(
                    (self.vec_row << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS)) + i,
                    self.domain_log_size,
                    self.eval_domain_log_size,
                    off,
                );
                self.trace_eval[interaction][col_index].at(row_index)
            }))
        })
    }
    fn add_constraint<G>(&mut self, constraint: G)
    where
        Self::EF: Mul<G, Output = Self::EF> + From<G>,
    {
        self.row_res +=
            VeryPackedSecureField::broadcast(self.random_coeff_powers[self.constraint_index])
                * constraint;
        self.constraint_index += 1;
    }

    fn combine_ef(values: [Self::F; SECURE_EXTENSION_DEGREE]) -> Self::EF {
        VeryPackedSecureField::from_very_packed_m31s(values)
    }

    crate::logup_proxy!();

    fn begin_logup(&mut self, claimed_sum: SecureField) {
        self.logup.begin(claimed_sum);
    }
}
