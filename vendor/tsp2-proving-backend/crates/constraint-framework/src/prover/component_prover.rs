use std::borrow::Cow;

use itertools::Itertools;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use stwo::core::air::Component;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::TreeVec;
use stwo::core::poly::circle::{CanonicCoset, CircleDomain};
use stwo::core::utils::bit_reverse;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::VeryPackedSecureColumnByCoords;
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo::prover::backend::simd::very_packed_m31::{LOG_N_VERY_PACKED_ELEMS, VeryPackedBaseField};
use stwo::prover::backend::{Backend, CpuBackend};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo::prover::secure_column::SecureColumnByCoords;
use stwo::prover::{
    ComponentProver, DomainEvaluationAccumulator, EvaluationMode, PagedDomainEvaluationAccumulator,
    Poly, PreprocessedColumnPageError, PreprocessedColumnPageProvider, Trace,
};
use tracing::{Level, span};

use super::trace_page::TracePagePlan;
use super::{CpuDomainEvaluator, SimdDomainEvaluator};
use crate::{FrameworkComponent, FrameworkEval, PREPROCESSED_TRACE_IDX};

const CHUNK_SIZE: usize = 1;

/// Common inputs for constraint quotient evaluation, shared between the SIMD and CPU backends.
struct ConstraintQuotientInputs<'a, B: Backend> {
    eval_domain: CircleDomain,
    trace_domain: CanonicCoset,
    trace: TreeVec<Vec<Cow<'a, CircleEvaluation<B, BaseField, BitReversedOrder>>>>,
    denom_inv: Vec<BaseField>,
}

/// Prepares trace evaluations: borrows directly (subdomain) or extends to eval domain.
fn get_trace_columns<'a, B: Backend>(
    component_polys: TreeVec<Vec<&'a &Poly<B>>>,
    eval_domain: CircleDomain,
    mode: EvaluationMode,
) -> TreeVec<Vec<Cow<'a, CircleEvaluation<B, BaseField, BitReversedOrder>>>> {
    match mode {
        EvaluationMode::SubDomain { .. } => {
            // Borrow committed evaluations directly. Only the first
            // 2^max_constraint_log_degree_bound indices are going to be used for the
            // constraint quotient evaluation (in bit-reversed order these form the
            // subdomain coset).
            //
            // Ideally we'd slice to just those indices, but the type system requires
            // borrowing the entire evaluation.
            component_polys.map_cols(|c| Cow::Borrowed(&c.evals))
        }
        EvaluationMode::ExtendToEvalDomain => {
            let _span = span!(Level::INFO, "Constraint Extension").entered();
            let twiddles = B::precompute_twiddles(eval_domain.half_coset);
            #[cfg(not(feature = "parallel"))]
            {
                component_polys.as_cols_ref().map_cols(|col| {
                    Cow::Owned(col.get_evaluation_on_domain(eval_domain, &twiddles))
                })
            }
            #[cfg(feature = "parallel")]
            {
                component_polys.as_cols_ref().par_map_cols(|col| {
                    Cow::Owned(col.get_evaluation_on_domain(eval_domain, &twiddles))
                })
            }
        }
    }
}

/// Constructs the inputs needed for constraint quotient evaluation from a component and trace.
/// Computes the eval/trace domains, prepares trace columns (borrowing or extending as needed),
/// and precomputes denominator inverses.
fn get_constraint_quotient_inputs<'a, E: FrameworkEval, B: Backend>(
    component: &FrameworkComponent<E>,
    trace: &'a Trace<'a, B>,
    mode: EvaluationMode,
    omitted_trees: &[bool],
) -> ConstraintQuotientInputs<'a, B> {
    let max_constraint_log_degree_bound = component.max_constraint_log_degree_bound();
    let trace_domain = CanonicCoset::new(component.eval.log_size());

    let mut component_polys = if !omitted_trees.is_empty() {
        let max_tree_index = component
            .trace_locations
            .iter()
            .map(|location| location.tree_index)
            .max()
            .unwrap_or(PREPROCESSED_TRACE_IDX);
        let mut component_polys = TreeVec::new(vec![Vec::new(); max_tree_index + 1]);
        for &location in component.trace_locations.iter() {
            if location.tree_index == PREPROCESSED_TRACE_IDX
                || omitted_trees.get(location.tree_index) == Some(&true)
            {
                continue;
            }
            if location.col_start == location.col_end {
                continue;
            }
            let columns = trace.polys[location.tree_index]
                .get(location.col_start..location.col_end)
                .expect("component trace location is outside the committed trace");
            component_polys[location.tree_index] = columns.iter().collect();
        }
        component_polys
    } else {
        trace.polys.sub_tree(&component.trace_locations)
    };
    if component_polys.len() <= PREPROCESSED_TRACE_IDX {
        component_polys.resize(PREPROCESSED_TRACE_IDX + 1, Vec::new());
    }
    if omitted_trees.get(PREPROCESSED_TRACE_IDX) != Some(&true) {
        component_polys[PREPROCESSED_TRACE_IDX] = component
            .preprocessed_column_indices
            .iter()
            .map(|idx| &trace.polys[PREPROCESSED_TRACE_IDX][*idx])
            .collect();
    }

    let eval_domain = match mode {
        EvaluationMode::SubDomain { log_expansion } => {
            subdomain_eval_domain(max_constraint_log_degree_bound, log_expansion)
        }
        EvaluationMode::ExtendToEvalDomain => {
            CanonicCoset::new(max_constraint_log_degree_bound).circle_domain()
        }
    };
    let trace = get_trace_columns(component_polys, eval_domain, mode);

    // Denom inverses.
    let log_expand = eval_domain.log_size() - trace_domain.log_size();
    let mut denom_inv = (0..1 << log_expand)
        .map(|i| coset_vanishing(trace_domain.coset(), eval_domain.at(i)).inverse())
        .collect_vec();
    bit_reverse(&mut denom_inv);

    ConstraintQuotientInputs { eval_domain, trace_domain, trace, denom_inv }
}

impl<E: FrameworkEval + Sync> ComponentProver<SimdBackend> for FrameworkComponent<E> {
    fn supports_paged_composition_output(&self) -> bool {
        true
    }

    fn minimum_paged_composition_rows(&self) -> usize {
        if self.eval.log_size() < LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS {
            1
        } else {
            1usize << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS)
        }
    }

    fn evaluate_constraint_quotients_to_pages(
        &self,
        trace: &Trace<'_, SimdBackend>,
        accumulator: &mut PagedDomainEvaluationAccumulator<'_>,
        pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        if self.n_constraints() == 0 {
            return Ok(());
        }
        let mode = accumulator.evaluation_mode();
        self.validate_trace_page_domains(trace, pages, mode)?;
        let EvaluationMode::SubDomain { .. } = mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        let plan = TracePagePlan::new(self, trace, pages)?;
        let ConstraintQuotientInputs {
            eval_domain,
            trace_domain,
            trace: trace_evaluations,
            denom_inv,
        } = get_constraint_quotient_inputs(self, trace, mode, &plan.omitted_trees());
        let packed_rows = 1usize << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS);
        let scalar = trace_domain.log_size() < LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS;
        let page_rows = plan
            .page_rows(pages, if scalar { 1 } else { packed_rows })?
            .min(accumulator.max_page_rows())
            .min(1usize << eval_domain.log_size());
        if !scalar && page_rows < packed_rows {
            return Err(PreprocessedColumnPageError::Layout(
                "composition output page cannot hold a packed row",
            ));
        }
        if scalar {
            // The scalar fallback is only selected for traces smaller than one SIMD packet.
            let trace_cols = trace_evaluations.as_cols_ref().map_cols(|column| column.to_cpu());
            let trace_cols = trace_cols.as_cols_ref();
            return accumulator.accumulate_component(
                eval_domain.log_size(),
                self.n_constraints(),
                page_rows,
                &mut |powers, start, output| {
                    evaluate_cpu_output_page(
                        self,
                        &trace_cols,
                        eval_domain.log_size(),
                        trace_domain.log_size(),
                        &denom_inv,
                        powers,
                        start,
                        output,
                        &plan,
                        pages,
                        page_rows,
                    )
                },
            );
        }
        let trace_cols = trace_evaluations.as_cols_ref().map_cols(|column| column.as_ref());
        accumulator.accumulate_component(
            eval_domain.log_size(),
            self.n_constraints(),
            page_rows,
            &mut |powers, start, output| {
                let page = plan.read(
                    pages,
                    start..start + output.len(),
                    page_rows,
                    trace_domain.log_size(),
                    eval_domain.log_size(),
                )?;
                let mut values = SecureColumnByCoords::<SimdBackend>::zeros(output.len());
                {
                    let col =
                        unsafe { VeryPackedSecureColumnByCoords::transform_under_mut(&mut values) };
                    for local_row in 0..output.len() / packed_rows {
                        let vec_row = start / packed_rows + local_row;
                        let eval = SimdDomainEvaluator::new(
                            &trace_cols,
                            vec_row,
                            powers,
                            trace_domain.log_size(),
                            eval_domain.log_size(),
                            self.eval.log_size(),
                            self.claimed_sum,
                        )
                        .with_trace_page(&page);
                        let row_res = self.eval.evaluate(eval).row_res;
                        let denominator_index = vec_row
                            >> (trace_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS);
                        unsafe {
                            col.set_packed(
                                local_row,
                                row_res
                                    * VeryPackedBaseField::broadcast(denom_inv[denominator_index]),
                            );
                        }
                    }
                }
                for (row, value) in output.iter_mut().enumerate() {
                    *value = values.at(row);
                }
                Ok(())
            },
        )
    }

    fn evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, SimdBackend>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<SimdBackend>,
    ) {
        if self.n_constraints() == 0 {
            return;
        }

        let ConstraintQuotientInputs { eval_domain, trace_domain, trace, denom_inv } =
            get_constraint_quotient_inputs(
                self,
                trace,
                evaluation_accumulator.evaluation_mode(),
                &[],
            );

        let [mut accum] =
            evaluation_accumulator.columns([(eval_domain.log_size(), self.n_constraints())]);
        accum.random_coeff_powers.reverse();

        let _span =
            span!(Level::INFO, "Constraint point-wise eval", class = "ConstraintEval").entered();

        // Fall back to CPU if the trace is too small.
        if trace_domain.log_size() < LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS {
            let trace_cols = trace.as_cols_ref().map_cols(|c| c.to_cpu());
            let trace_cols = trace_cols.as_cols_ref();
            *accum.col = SecureColumnByCoords::from_cpu(accumulate_pointwise_cpu(
                self,
                trace_cols,
                eval_domain.log_size(),
                trace_domain.log_size(),
                denom_inv,
                &accum.random_coeff_powers,
                &accum.col.to_cpu(),
            ));
            return;
        }

        let col = unsafe { VeryPackedSecureColumnByCoords::transform_under_mut(accum.col) };

        let range = 0..(1 << (eval_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS));

        #[cfg(not(feature = "parallel"))]
        let iter = range.step_by(CHUNK_SIZE).zip(col.chunks_mut(CHUNK_SIZE));

        #[cfg(feature = "parallel")]
        let iter = range.into_par_iter().step_by(CHUNK_SIZE).zip(col.par_chunks_mut(CHUNK_SIZE));

        // Define any `self` values outside the loop to prevent the compiler thinking there is a
        // `Sync` requirement on `Self`.
        let self_eval = &self.eval;
        let self_claimed_sum = self.claimed_sum;

        iter.for_each(|(chunk_idx, mut chunk)| {
            let trace_cols = trace.as_cols_ref().map_cols(|c| c.as_ref());

            for idx_in_chunk in 0..CHUNK_SIZE {
                let vec_row = chunk_idx * CHUNK_SIZE + idx_in_chunk;
                // Evaluate constrains at row.
                let eval = SimdDomainEvaluator::new(
                    &trace_cols,
                    vec_row,
                    &accum.random_coeff_powers,
                    trace_domain.log_size(),
                    eval_domain.log_size(),
                    self_eval.log_size(),
                    self_claimed_sum,
                );
                let row_res = self_eval.evaluate(eval).row_res;

                // Finalize row.
                unsafe {
                    let row_denom_inv = VeryPackedBaseField::broadcast(
                        denom_inv[vec_row
                            >> (trace_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS)],
                    );
                    chunk.set_packed(
                        idx_in_chunk,
                        chunk.packed_at(idx_in_chunk) + row_res * row_denom_inv,
                    )
                }
            }
        });
    }

    fn try_evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, SimdBackend>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<SimdBackend>,
        pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        let plan = TracePagePlan::new(self, trace, pages)?;
        if self.n_constraints() == 0 || plan.is_empty() {
            self.evaluate_constraint_quotients_on_domain(trace, evaluation_accumulator);
            return Ok(());
        }
        let mode = evaluation_accumulator.evaluation_mode();
        let EvaluationMode::SubDomain { log_expansion } = mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        let committed_log = self
            .max_constraint_log_degree_bound()
            .checked_add(log_expansion)
            .ok_or(PreprocessedColumnPageError::Layout("composition domain overflow"))?;
        plan.validate_domains(pages, committed_log)?;
        let omitted_trees = plan.omitted_trees();
        let ConstraintQuotientInputs {
            eval_domain,
            trace_domain,
            trace: trace_evaluations,
            denom_inv,
        } = get_constraint_quotient_inputs(self, trace, mode, &omitted_trees);
        let packed_rows = 1usize << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS);
        let scalar = trace_domain.log_size() < LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS;
        let page_rows = plan.page_rows(pages, if scalar { 1 } else { packed_rows })?;
        let eval_rows = 1usize
            .checked_shl(eval_domain.log_size())
            .ok_or(PreprocessedColumnPageError::Layout("composition domain does not fit usize"))?;
        let page_rows = page_rows.min(eval_rows);
        let [mut accum] =
            evaluation_accumulator.columns([(eval_domain.log_size(), self.n_constraints())]);
        accum.random_coeff_powers.reverse();

        if scalar {
            let trace_cols = trace_evaluations.as_cols_ref().map_cols(|column| column.to_cpu());
            let trace_cols = trace_cols.as_cols_ref();
            let mut result = accum.col.to_cpu();
            accumulate_pointwise_paged_cpu(
                self,
                trace_cols,
                eval_domain.log_size(),
                trace_domain.log_size(),
                &denom_inv,
                &accum.random_coeff_powers,
                &mut result,
                &plan,
                pages,
                page_rows,
            )?;
            *accum.col = SecureColumnByCoords::from_cpu(result);
            return Ok(());
        }
        let _span =
            span!(Level::INFO, "Constraint point-wise eval", class = "ConstraintEvalPagedTrace")
                .entered();
        let col = unsafe { VeryPackedSecureColumnByCoords::transform_under_mut(accum.col) };
        let trace_cols = trace_evaluations.as_cols_ref().map_cols(|column| column.as_ref());
        for page_start in (0..eval_rows).step_by(page_rows) {
            let page_end = (page_start + page_rows).min(eval_rows);
            let page = plan.read(
                pages,
                page_start..page_end,
                page_rows,
                trace_domain.log_size(),
                eval_domain.log_size(),
            )?;
            for vec_row in page_start / packed_rows..page_end / packed_rows {
                let eval = SimdDomainEvaluator::new(
                    &trace_cols,
                    vec_row,
                    &accum.random_coeff_powers,
                    trace_domain.log_size(),
                    eval_domain.log_size(),
                    self.eval.log_size(),
                    self.claimed_sum,
                )
                .with_trace_page(&page);
                let row_res = self.eval.evaluate(eval).row_res;
                let denominator_index =
                    vec_row >> (trace_domain.log_size() - LOG_N_LANES - LOG_N_VERY_PACKED_ELEMS);
                unsafe {
                    let row_denom_inv =
                        VeryPackedBaseField::broadcast(denom_inv[denominator_index]);
                    col.set_packed(vec_row, col.packed_at(vec_row) + row_res * row_denom_inv);
                }
            }
        }
        Ok(())
    }

    fn supports_external_preprocessed_pages(
        &self,
        pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        self.preprocessed_column_indices.is_empty()
            || pages
                .supports_tree_columns(PREPROCESSED_TRACE_IDX, &self.preprocessed_column_indices)
    }

    fn supports_external_trace_pages(
        &self,
        trace: &Trace<'_, SimdBackend>,
        pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        TracePagePlan::new(self, trace, pages).is_ok()
    }

    fn validate_trace_page_domains(
        &self,
        trace: &Trace<'_, SimdBackend>,
        pages: &dyn PreprocessedColumnPageProvider,
        mode: EvaluationMode,
    ) -> Result<(), PreprocessedColumnPageError> {
        let minimum_rows = if self.eval.log_size() < LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS {
            1
        } else {
            1usize << (LOG_N_LANES + LOG_N_VERY_PACKED_ELEMS)
        };
        validate_paged_domains(self, trace, pages, mode, minimum_rows)
    }
}

impl<E: FrameworkEval + Sync> ComponentProver<CpuBackend> for FrameworkComponent<E> {
    fn supports_paged_composition_output(&self) -> bool {
        true
    }

    fn evaluate_constraint_quotients_to_pages(
        &self,
        trace: &Trace<'_, CpuBackend>,
        accumulator: &mut PagedDomainEvaluationAccumulator<'_>,
        pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        if self.n_constraints() == 0 {
            return Ok(());
        }
        let mode = accumulator.evaluation_mode();
        self.validate_trace_page_domains(trace, pages, mode)?;
        let EvaluationMode::SubDomain { .. } = mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        let plan = TracePagePlan::new(self, trace, pages)?;
        let ConstraintQuotientInputs { eval_domain, trace_domain, trace, denom_inv } =
            get_constraint_quotient_inputs(self, trace, mode, &plan.omitted_trees());
        let page_rows = plan
            .page_rows(pages, 1)?
            .min(accumulator.max_page_rows())
            .min(1usize << eval_domain.log_size());
        let trace_cols = trace.as_cols_ref().map_cols(|column| column.as_ref());
        accumulator.accumulate_component(
            eval_domain.log_size(),
            self.n_constraints(),
            page_rows,
            &mut |powers, start, output| {
                evaluate_cpu_output_page(
                    self,
                    &trace_cols,
                    eval_domain.log_size(),
                    trace_domain.log_size(),
                    &denom_inv,
                    powers,
                    start,
                    output,
                    &plan,
                    pages,
                    page_rows,
                )
            },
        )
    }

    fn evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, CpuBackend>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<CpuBackend>,
    ) {
        if self.n_constraints() == 0 {
            return;
        }

        let ConstraintQuotientInputs { eval_domain, trace_domain, trace, denom_inv } =
            get_constraint_quotient_inputs(
                self,
                trace,
                evaluation_accumulator.evaluation_mode(),
                &[],
            );

        let [mut accum] =
            evaluation_accumulator.columns([(eval_domain.log_size(), self.n_constraints())]);
        accum.random_coeff_powers.reverse();

        let _span =
            span!(Level::INFO, "Constraint point-wise eval", class = "ConstraintEval").entered();
        let trace_cols = trace.as_cols_ref().map_cols(|c| c.as_ref());

        *accum.col = accumulate_pointwise_cpu(
            self,
            trace_cols,
            eval_domain.log_size(),
            trace_domain.log_size(),
            denom_inv,
            &accum.random_coeff_powers,
            accum.col,
        );
    }

    fn supports_external_preprocessed_pages(
        &self,
        pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        self.preprocessed_column_indices.is_empty()
            || pages
                .supports_tree_columns(PREPROCESSED_TRACE_IDX, &self.preprocessed_column_indices)
    }

    fn supports_external_trace_pages(
        &self,
        trace: &Trace<'_, CpuBackend>,
        pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        TracePagePlan::new(self, trace, pages).is_ok()
    }

    fn validate_trace_page_domains(
        &self,
        trace: &Trace<'_, CpuBackend>,
        pages: &dyn PreprocessedColumnPageProvider,
        mode: EvaluationMode,
    ) -> Result<(), PreprocessedColumnPageError> {
        validate_paged_domains(self, trace, pages, mode, 1)
    }

    fn try_evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, CpuBackend>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<CpuBackend>,
        pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        let plan = TracePagePlan::new(self, trace, pages)?;
        if self.n_constraints() == 0 || plan.is_empty() {
            self.evaluate_constraint_quotients_on_domain(trace, evaluation_accumulator);
            return Ok(());
        }
        let mode = evaluation_accumulator.evaluation_mode();
        let EvaluationMode::SubDomain { log_expansion } = mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        let committed_log = self
            .max_constraint_log_degree_bound()
            .checked_add(log_expansion)
            .ok_or(PreprocessedColumnPageError::Layout("composition domain overflow"))?;
        plan.validate_domains(pages, committed_log)?;
        let omitted_trees = plan.omitted_trees();
        let ConstraintQuotientInputs { eval_domain, trace_domain, trace, denom_inv } =
            get_constraint_quotient_inputs(self, trace, mode, &omitted_trees);
        let page_rows = plan.page_rows(pages, 1)?;
        let [mut accum] =
            evaluation_accumulator.columns([(eval_domain.log_size(), self.n_constraints())]);
        accum.random_coeff_powers.reverse();
        let trace_cols = trace.as_cols_ref().map_cols(|column| column.as_ref());
        accumulate_pointwise_paged_cpu(
            self,
            trace_cols,
            eval_domain.log_size(),
            trace_domain.log_size(),
            &denom_inv,
            &accum.random_coeff_powers,
            accum.col,
            &plan,
            pages,
            page_rows.min(1usize << eval_domain.log_size()),
        )
    }
}

fn validate_paged_domains<E: FrameworkEval, B: Backend>(
    component: &FrameworkComponent<E>,
    trace: &Trace<'_, B>,
    pages: &dyn PreprocessedColumnPageProvider,
    mode: EvaluationMode,
    minimum_rows: usize,
) -> Result<(), PreprocessedColumnPageError> {
    let plan = TracePagePlan::new(component, trace, pages)?;
    if plan.is_empty() {
        return Ok(());
    }
    let EvaluationMode::SubDomain { log_expansion } = mode else {
        return Err(PreprocessedColumnPageError::ExtensionRequired);
    };
    let committed_log = component
        .max_constraint_log_degree_bound()
        .checked_add(log_expansion)
        .ok_or(PreprocessedColumnPageError::Layout("composition domain overflow"))?;
    plan.validate_domains(pages, committed_log)?;
    plan.page_rows(pages, minimum_rows)?;
    Ok(())
}

/// Computes the evaluation subdomain for a component given its constraint degree bound
/// and the log_expansion from `EvaluationMode::SubDomain`.
///
/// When `log_expansion == 0`, returns the canonical domain.
/// When `log_expansion > 0`, returns the first subdomain obtained by splitting the
/// committed domain `log_expansion` times.
fn subdomain_eval_domain(max_constraint_log_degree_bound: u32, log_expansion: u32) -> CircleDomain {
    let committed_domain =
        CanonicCoset::new(max_constraint_log_degree_bound + log_expansion).circle_domain();
    committed_domain.split(log_expansion).0
}

fn accumulate_pointwise_cpu<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace_cols: TreeVec<Vec<&CircleEvaluation<CpuBackend, BaseField, BitReversedOrder>>>,
    eval_log_size: u32,
    trace_log_size: u32,
    denom_inv: Vec<BaseField>,
    random_coeff_powers: &[SecureField],
    accum: &SecureColumnByCoords<CpuBackend>,
) -> SecureColumnByCoords<CpuBackend> {
    let mut res = SecureColumnByCoords::zeros(1 << eval_log_size);
    for row in 0..(1 << eval_log_size) {
        // Evaluate constrains at row.
        let eval = CpuDomainEvaluator::new(
            &trace_cols,
            row,
            random_coeff_powers,
            trace_log_size,
            eval_log_size,
            component.eval.log_size(),
            component.claimed_sum,
        );
        let row_res = component.eval.evaluate(eval).row_res;

        // Finalize row.
        let row_denom_inv = denom_inv[row >> trace_log_size];
        res.set(row, accum.at(row) + row_res * row_denom_inv)
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn evaluate_cpu_output_page<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace_cols: &TreeVec<Vec<&CircleEvaluation<CpuBackend, BaseField, BitReversedOrder>>>,
    eval_log_size: u32,
    trace_log_size: u32,
    denom_inv: &[BaseField],
    random_coeff_powers: &[SecureField],
    start: usize,
    output: &mut [SecureField],
    plan: &TracePagePlan,
    pages: &mut dyn PreprocessedColumnPageProvider,
    page_rows: usize,
) -> Result<(), PreprocessedColumnPageError> {
    let page =
        plan.read(pages, start..start + output.len(), page_rows, trace_log_size, eval_log_size)?;
    for (offset, value) in output.iter_mut().enumerate() {
        let row = start + offset;
        let eval = CpuDomainEvaluator::new(
            trace_cols,
            row,
            random_coeff_powers,
            trace_log_size,
            eval_log_size,
            component.eval.log_size(),
            component.claimed_sum,
        )
        .with_trace_page(&page);
        *value = component.eval.evaluate(eval).row_res * denom_inv[row >> trace_log_size];
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn accumulate_pointwise_paged_cpu<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace_cols: TreeVec<Vec<&CircleEvaluation<CpuBackend, BaseField, BitReversedOrder>>>,
    eval_log_size: u32,
    trace_log_size: u32,
    denom_inv: &[BaseField],
    random_coeff_powers: &[SecureField],
    accum: &mut SecureColumnByCoords<CpuBackend>,
    plan: &TracePagePlan,
    pages: &mut dyn PreprocessedColumnPageProvider,
    page_rows: usize,
) -> Result<(), PreprocessedColumnPageError> {
    let rows = 1usize
        .checked_shl(eval_log_size)
        .ok_or(PreprocessedColumnPageError::Layout("composition domain does not fit usize"))?;
    for start in (0..rows).step_by(page_rows) {
        let end = (start + page_rows).min(rows);
        let page = plan.read(pages, start..end, page_rows, trace_log_size, eval_log_size)?;
        for row in start..end {
            let eval = CpuDomainEvaluator::new(
                &trace_cols,
                row,
                random_coeff_powers,
                trace_log_size,
                eval_log_size,
                component.eval.log_size(),
                component.claimed_sum,
            )
            .with_trace_page(&page);
            let row_res = component.eval.evaluate(eval).row_res;
            let row_denom_inv = denom_inv[row >> trace_log_size];
            accum.set(row, accum.at(row) + row_res * row_denom_inv);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use num_traits::{One, Zero};
    use stwo::core::air::Component;
    use stwo::core::fields::m31::BaseField;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::pcs::TreeVec;
    use stwo::core::poly::circle::CanonicCoset;
    use stwo::prover::backend::Column;
    use stwo::prover::backend::simd::column::BaseColumn;
    use stwo::prover::poly::BitReversedOrder;
    use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
    use stwo::prover::poly::twiddles::TwiddleTree;
    use stwo::prover::{
        ComponentProvers, DomainEvaluationAccumulator, EvaluationMode, Poly,
        PreprocessedColumnPageError, PreprocessedColumnPageProvider, Trace,
    };

    use super::*;
    use crate::preprocessed_columns::PreProcessedColumnId;
    use crate::{EvalAtRow, PREPROCESSED_TRACE_IDX, TraceLocationAllocator};

    const LOG_SIZE: u32 = 10;
    const LDE_LOG_SIZE: u32 = LOG_SIZE + 1;

    struct StaticEqualsTrace;

    impl FrameworkEval for StaticEqualsTrace {
        fn log_size(&self) -> u32 {
            LOG_SIZE
        }

        fn max_constraint_log_degree_bound(&self) -> u32 {
            LDE_LOG_SIZE
        }

        fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
            let static_value =
                eval.get_preprocessed_column(PreProcessedColumnId { id: "selected".to_owned() });
            let trace_value = eval.next_trace_mask();
            eval.add_constraint(static_value - trace_value);
            eval
        }
    }

    struct TestPages {
        values: Vec<BaseField>,
        fail: bool,
        calls: usize,
    }

    impl PreprocessedColumnPageProvider for TestPages {
        fn supports_columns(&self, columns: &[usize]) -> bool {
            columns == [0]
        }

        fn max_page_rows(&self) -> usize {
            64
        }

        fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError> {
            (column == 0)
                .then_some(LDE_LOG_SIZE)
                .ok_or(PreprocessedColumnPageError::Layout("unexpected test static column"))
        }

        fn read_page(
            &mut self,
            columns: &[usize],
            rows: Range<usize>,
        ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
            self.calls += 1;
            if self.fail {
                return Err(PreprocessedColumnPageError::Source(
                    "injected page failure".to_owned(),
                ));
            }
            if !self.supports_columns(columns)
                || rows.start > rows.end
                || rows.end > self.values.len()
            {
                return Err(PreprocessedColumnPageError::Layout("invalid test page request"));
            }
            Ok(vec![self.values[rows].to_vec()])
        }
    }

    fn poly(values: &[BaseField]) -> Poly<SimdBackend> {
        Poly::new(
            None,
            CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                CanonicCoset::new(LDE_LOG_SIZE).circle_domain(),
                BaseColumn::from_cpu(values),
            ),
        )
    }

    fn finalize(
        component: &FrameworkComponent<StaticEqualsTrace>,
        trace: &Trace<'_, SimdBackend>,
        pages: Option<&mut dyn PreprocessedColumnPageProvider>,
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<
        stwo::prover::poly::circle::SecureCirclePoly<SimdBackend>,
        PreprocessedColumnPageError,
    > {
        let mut accumulator = DomainEvaluationAccumulator::<SimdBackend>::new(
            SecureField::one(),
            component.max_constraint_log_degree_bound(),
            component.n_constraints(),
            EvaluationMode::SubDomain { log_expansion: 0 },
        );
        match pages {
            Some(pages) => component.try_evaluate_constraint_quotients_on_domain(
                trace,
                &mut accumulator,
                pages,
            )?,
            None => component.evaluate_constraint_quotients_on_domain(trace, &mut accumulator),
        }
        Ok(accumulator.finalize(twiddles))
    }

    #[test]
    fn paged_static_composition_matches_the_committed_column_and_fails_closed() {
        let selected = (0..(1 << LDE_LOG_SIZE))
            .map(|row| BaseField::from_u32_unchecked(row as u32 + 1))
            .collect::<Vec<_>>();
        let resident_selected = poly(&selected);
        let dynamic = poly(&selected);
        let reference_trace = Trace {
            polys: TreeVec::new(vec![vec![&resident_selected], vec![&dynamic]]),
            externally_backed_preprocessed: false,
        };
        let paged_trace = Trace {
            polys: TreeVec::new(vec![vec![], vec![&dynamic]]),
            externally_backed_preprocessed: true,
        };
        let mut allocator =
            TraceLocationAllocator::new_with_preprocessed_columns(&[PreProcessedColumnId {
                id: "selected".to_owned(),
            }]);
        let component =
            FrameworkComponent::new(&mut allocator, StaticEqualsTrace, SecureField::zero());
        assert_eq!(component.preprocessed_column_indices(), &[0]);
        assert_eq!(component.trace_locations()[PREPROCESSED_TRACE_IDX].col_end, 0);
        let component_provers =
            ComponentProvers { components: vec![&component], n_preprocessed_columns: 1 };
        let missing_provider =
            component_provers.validate_external_preprocessed_trace(&paged_trace, None).unwrap_err();
        assert!(missing_provider.to_string().contains("requires a bounded page provider"));
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(LDE_LOG_SIZE).circle_domain().half_coset,
        );

        let reference = finalize(&component, &reference_trace, None, &twiddles).unwrap();
        let mut pages = TestPages { values: selected.clone(), fail: false, calls: 0 };
        let paged = finalize(&component, &paged_trace, Some(&mut pages), &twiddles).unwrap();
        assert!(pages.calls > 0);
        for (expected, actual) in reference.iter().zip(paged.iter()) {
            assert_eq!(expected.coeffs.to_cpu(), actual.coeffs.to_cpu());
        }

        let mut failing_pages = TestPages { values: selected, fail: true, calls: 0 };
        assert!(finalize(&component, &paged_trace, Some(&mut failing_pages), &twiddles).is_err());
        assert_eq!(failing_pages.calls, 1);
    }

    struct DynamicMasks {
        log_size: u32,
    }

    impl FrameworkEval for DynamicMasks {
        fn log_size(&self) -> u32 {
            self.log_size
        }
        fn max_constraint_log_degree_bound(&self) -> u32 {
            self.log_size + 1
        }
        fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
            let selected =
                eval.get_preprocessed_column(PreProcessedColumnId { id: "selected".to_owned() });
            let [current, previous, next, distant] = eval.next_interaction_mask(1, [0, -1, 1, 17]);
            let [other, other_previous] = eval.next_interaction_mask(1, [0, -3]);
            let [interaction, previous_interaction] = eval.next_interaction_mask(2, [0, -1]);
            eval.add_constraint(current * previous + next - distant + selected);
            eval.add_constraint(other * other_previous - interaction + previous_interaction);
            eval
        }
    }

    struct DynamicPages {
        values: TreeVec<Vec<Vec<BaseField>>>,
        attached: [bool; 3],
        page_rows: usize,
        reads: usize,
        fail_after: Option<usize>,
        malformed: bool,
    }

    impl PreprocessedColumnPageProvider for DynamicPages {
        fn supports_columns(&self, columns: &[usize]) -> bool {
            self.supports_tree_columns(0, columns)
        }
        fn max_page_rows(&self) -> usize {
            self.page_rows
        }
        fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError> {
            self.tree_column_log_size(0, column)
        }
        fn read_page(
            &mut self,
            columns: &[usize],
            rows: Range<usize>,
        ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
            self.read_tree_page(0, columns, rows)
        }
        fn requires_tree(&self, tree: usize) -> bool {
            self.attached.get(tree).copied().unwrap_or(false)
        }
        fn supports_tree_columns(&self, tree: usize, columns: &[usize]) -> bool {
            self.requires_tree(tree)
                && !columns.is_empty()
                && columns.iter().all(|&column| {
                    self.values.get(tree).and_then(|columns| columns.get(column)).is_some()
                })
        }
        fn tree_column_log_size(
            &self,
            tree: usize,
            column: usize,
        ) -> Result<u32, PreprocessedColumnPageError> {
            self.values
                .get(tree)
                .and_then(|columns| columns.get(column))
                .map(|values| values.len().ilog2())
                .ok_or(PreprocessedColumnPageError::Layout("missing test tree column"))
        }
        fn read_tree_page(
            &mut self,
            tree: usize,
            columns: &[usize],
            rows: Range<usize>,
        ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
            if self.fail_after.is_some_and(|after| self.reads >= after) {
                return Err(PreprocessedColumnPageError::Source(
                    "injected dynamic reader failure".to_owned(),
                ));
            }
            assert!(rows.len() <= self.page_rows);
            self.reads += 1;
            if !self.supports_tree_columns(tree, columns) {
                return Err(PreprocessedColumnPageError::Layout("unbound test tree"));
            }
            if self.malformed {
                return Ok(vec![]);
            }
            columns
                .iter()
                .map(|&column| {
                    self.values[tree][column]
                        .get(rows.clone())
                        .map(|values| values.to_vec())
                        .ok_or(PreprocessedColumnPageError::Layout("test page exceeds domain"))
                })
                .collect()
        }
    }

    fn dynamic_component(log_size: u32) -> FrameworkComponent<DynamicMasks> {
        let mut allocator = TraceLocationAllocator::new_with_preprocessed_columns(&[
            PreProcessedColumnId { id: "unused".to_owned() },
            PreProcessedColumnId { id: "selected".to_owned() },
        ]);
        // Nonzero global locations catch accidental component-local addressing.
        allocator.next_for_structure(&TreeVec::new(vec![vec![], vec![()], vec![(), ()]]));
        FrameworkComponent::new(&mut allocator, DynamicMasks { log_size }, SecureField::zero())
    }

    fn dynamic_values(log_size: u32) -> TreeVec<Vec<Vec<BaseField>>> {
        TreeVec::new(
            [2usize, 3, 3]
                .into_iter()
                .enumerate()
                .map(|(tree, columns)| {
                    (0..columns)
                        .map(|column| {
                            (0..1usize << log_size)
                                .map(|row| {
                                    BaseField::from(
                                        (row * row + 17 * row + 31 * tree + 73 * column + 1) as u32,
                                    )
                                })
                                .collect()
                        })
                        .collect()
                })
                .collect(),
        )
    }

    fn dynamic_polys(
        values: &TreeVec<Vec<Vec<BaseField>>>,
        log_size: u32,
    ) -> TreeVec<Vec<Poly<SimdBackend>>> {
        values.as_cols_ref().map_cols(|values| {
            Poly::new(
                None,
                CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                    CanonicCoset::new(log_size).circle_domain(),
                    BaseColumn::from_cpu(values),
                ),
            )
        })
    }

    #[test]
    fn paged_dynamic_composition_matches_resident_masks_for_mixed_trees_and_subdomains() {
        for log_size in [3, 7] {
            for blowup in [1, 2] {
                let committed_log = log_size + blowup;
                let values = dynamic_values(committed_log);
                let polys = dynamic_polys(&values, committed_log);
                let component = dynamic_component(log_size);
                let components =
                    ComponentProvers { components: vec![&component], n_preprocessed_columns: 2 };
                let twiddles = SimdBackend::precompute_twiddles(
                    CanonicCoset::new(committed_log).circle_domain().half_coset,
                );
                let reference_trace =
                    Trace { polys: polys.as_cols_ref(), externally_backed_preprocessed: false };
                let reference = components
                    .try_compute_composition_polynomial(
                        SecureField::from(7),
                        &reference_trace,
                        &twiddles,
                        blowup,
                        None,
                    )
                    .unwrap();
                for attached in [
                    [true, true, true],
                    [false, true, false],
                    [false, false, true],
                    [true, false, true],
                ] {
                    let trace =
                        Trace {
                            polys: TreeVec::new(
                                polys
                                    .iter()
                                    .enumerate()
                                    .map(|(tree, columns)| {
                                        if attached[tree] {
                                            vec![]
                                        } else {
                                            columns.iter().collect()
                                        }
                                    })
                                    .collect(),
                            ),
                            externally_backed_preprocessed: attached[0],
                        };
                    let mut pages = DynamicPages {
                        values: values.clone(),
                        attached,
                        page_rows: 64,
                        reads: 0,
                        fail_after: None,
                        malformed: false,
                    };
                    components.validate_trace_pages(&trace, Some(&pages), blowup).unwrap();
                    let actual = components
                        .try_compute_composition_polynomial(
                            SecureField::from(7),
                            &trace,
                            &twiddles,
                            blowup,
                            Some(&mut pages),
                        )
                        .unwrap();
                    for (expected, actual) in reference.iter().zip(actual.iter()) {
                        assert_eq!(
                            expected.coeffs.to_cpu(),
                            actual.coeffs.to_cpu(),
                            "log={log_size}, blowup={blowup}, attached={attached:?}"
                        );
                    }
                    assert!(pages.reads > 0);
                    let eval_rows = 1usize << (log_size + 1);
                    let page_count = eval_rows.div_ceil(64);
                    assert!(pages.reads <= 16 * page_count);
                }
            }
        }
    }

    #[test]
    fn paged_dynamic_composition_rejects_bad_layout_and_reader_errors_without_fallback() {
        let component = dynamic_component(7);
        let components =
            ComponentProvers { components: vec![&component], n_preprocessed_columns: 2 };
        let values = dynamic_values(8);
        let polys = dynamic_polys(&values, 8);
        // Even present resident columns must not conceal an attached reader failure.
        let resident_trace =
            Trace { polys: polys.as_cols_ref(), externally_backed_preprocessed: false };
        let twiddles =
            SimdBackend::precompute_twiddles(CanonicCoset::new(8).circle_domain().half_coset);
        let pages = || DynamicPages {
            values: values.clone(),
            attached: [true; 3],
            page_rows: 64,
            reads: 0,
            fail_after: None,
            malformed: false,
        };
        let mut wrong_domain = pages();
        wrong_domain.values[1][1].truncate(1 << 7);
        assert!(components.validate_trace_pages(&resident_trace, Some(&wrong_domain), 1).is_err());
        assert_eq!(wrong_domain.reads, 0);
        let mut unsupported = pages();
        unsupported.values[2].clear();
        assert!(components.validate_trace_pages(&resident_trace, Some(&unsupported), 1).is_err());
        assert_eq!(unsupported.reads, 0);
        let mut too_small = pages();
        too_small.page_rows = 1;
        assert!(components.validate_trace_pages(&resident_trace, Some(&too_small), 1).is_err());
        for malformed in [false, true] {
            let mut failing = pages();
            failing.fail_after = if malformed { None } else { Some(3) };
            failing.malformed = malformed;
            let error = components
                .try_compute_composition_polynomial(
                    SecureField::from(7),
                    &resident_trace,
                    &twiddles,
                    1,
                    Some(&mut failing),
                )
                .err()
                .expect("reader failure must abort composition");
            assert!(matches!(
                error,
                PreprocessedColumnPageError::Source(_) | PreprocessedColumnPageError::Layout(_)
            ));
            assert_eq!(failing.reads, if malformed { 1 } else { 3 });
        }
        let missing = Trace {
            polys: TreeVec::new(vec![vec![], vec![], vec![]]),
            externally_backed_preprocessed: true,
        };
        assert!(components.validate_trace_pages(&missing, None, 1).is_err());
    }

    struct CompositionValues(Vec<SecureField>);

    impl stwo::prover::fri::paged::PagedSecureSource for CompositionValues {
        fn log_size(&self) -> u32 {
            self.0.len().ilog2()
        }
        fn read_qm31_page(
            &mut self,
            start: usize,
            output: &mut [SecureField],
        ) -> Result<(), stwo::prover::CommitmentTreeStorageError> {
            output.copy_from_slice(&self.0[start..start + output.len()]);
            Ok(())
        }
    }

    #[derive(Default)]
    struct CompositionStorage {
        published: usize,
    }

    impl stwo::prover::CompositionPageStorage for CompositionStorage {
        fn max_page_rows(&self) -> usize {
            64
        }
        fn layer_storage_bound(
            &self,
            log: u32,
        ) -> Result<u64, stwo::prover::CommitmentTreeStorageError> {
            Ok((1u64 << log) * 16)
        }
        fn write_layer(
            &mut self,
            log: u32,
            page_rows: usize,
            fill: &mut dyn FnMut(
                usize,
                &mut [SecureField],
            )
                -> Result<(), stwo::prover::CommitmentTreeStorageError>,
        ) -> Result<
            Box<dyn stwo::prover::fri::paged::PagedSecureSource>,
            stwo::prover::CommitmentTreeStorageError,
        > {
            let mut values = vec![SecureField::zero(); 1usize << log];
            for (page, values) in values.chunks_mut(page_rows).enumerate() {
                fill(page * page_rows, values)?;
            }
            self.published += 1;
            Ok(Box::new(CompositionValues(values)))
        }
    }

    fn output_limits() -> stwo::prover::CompositionPageLimits {
        stwo::prover::CompositionPageLimits {
            max_page_rows: 64,
            max_working_bytes: 1 << 20,
            max_storage_bytes: 1 << 20,
        }
    }

    #[test]
    fn bounded_composition_output_matches_resident_for_cpu_simd_and_subdomains() {
        use stwo::prover::fri::paged::PagedSecureSource;
        for log in [3, 7] {
            for blowup in [1, 2] {
                let values = dynamic_values(log + blowup);
                let polys = dynamic_polys(&values, log + blowup);
                let component = dynamic_component(log);
                let components =
                    ComponentProvers { components: vec![&component], n_preprocessed_columns: 2 };
                let resident_trace =
                    Trace { polys: polys.as_cols_ref(), externally_backed_preprocessed: false };
                let twiddles = SimdBackend::precompute_twiddles(
                    CanonicCoset::new(log + blowup).circle_domain().half_coset,
                );
                let expected = components.compute_composition_polynomial(
                    SecureField::from(7),
                    &resident_trace,
                    &twiddles,
                    blowup,
                );
                for attached in [[true, true, true], [true, false, true], [false, true, false]] {
                    let trace =
                        Trace {
                            polys: TreeVec::new(
                                polys
                                    .iter()
                                    .enumerate()
                                    .map(|(tree, columns)| {
                                        if attached[tree] {
                                            vec![]
                                        } else {
                                            columns.iter().collect()
                                        }
                                    })
                                    .collect(),
                            ),
                            externally_backed_preprocessed: attached[0],
                        };
                    let mut pages = DynamicPages {
                        values: values.clone(),
                        attached,
                        page_rows: 64,
                        reads: 0,
                        fail_after: None,
                        malformed: false,
                    };
                    let mut storage = CompositionStorage::default();
                    components
                        .validate_paged_composition_output(
                            &trace,
                            &pages,
                            blowup,
                            &storage,
                            output_limits(),
                        )
                        .unwrap();
                    assert_eq!(pages.reads, 0);
                    let mut actual = components
                        .compute_paged_composition_evaluation(
                            SecureField::from(7),
                            &trace,
                            blowup,
                            &mut pages,
                            &mut storage,
                            output_limits(),
                        )
                        .unwrap();
                    let domain = actual.domain();
                    let expected_coordinates: Vec<_> =
                        expected.iter().map(|poly| poly.evaluate(domain).values.to_cpu()).collect();
                    let mut all = vec![SecureField::zero(); 1usize << actual.log_size()];
                    for (page, values) in all.chunks_mut(64).enumerate() {
                        actual.read_qm31_page(page * 64, values).unwrap();
                    }
                    for (row, value) in all.into_iter().enumerate() {
                        assert_eq!(
                            value,
                            SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                                expected_coordinates[coordinate][row]
                            })),
                            "trace_log={log}, blowup={blowup}, attached={attached:?}, row={row}"
                        );
                    }
                    assert_eq!(storage.published, 1);
                }
            }
        }
    }

    #[test]
    fn bounded_output_never_publishes_after_late_trace_failure() {
        let values = dynamic_values(8);
        let polys = dynamic_polys(&values, 8);
        let trace = Trace { polys: polys.as_cols_ref(), externally_backed_preprocessed: false };
        let component = dynamic_component(7);
        let components =
            ComponentProvers { components: vec![&component], n_preprocessed_columns: 2 };
        let mut pages = DynamicPages {
            values,
            attached: [true; 3],
            page_rows: 64,
            reads: 0,
            fail_after: Some(3),
            malformed: false,
        };
        let mut storage = CompositionStorage::default();
        assert!(
            components
                .compute_paged_composition_evaluation(
                    SecureField::from(7),
                    &trace,
                    1,
                    &mut pages,
                    &mut storage,
                    output_limits(),
                )
                .is_err()
        );
        assert_eq!(storage.published, 0);
        assert_eq!(pages.reads, 3);
    }

    #[test]
    fn cpu_bounded_composition_output_matches_resident_subdomain() {
        use stwo::prover::fri::paged::PagedSecureSource;
        let log = 7;
        let blowup = 2;
        let values = dynamic_values(log + blowup);
        let polys = values.as_cols_ref().map_cols(|values| {
            Poly::<CpuBackend>::new(
                None,
                CircleEvaluation::new(
                    CanonicCoset::new(log + blowup).circle_domain(),
                    values.clone(),
                ),
            )
        });
        let component = dynamic_component(log);
        let components = ComponentProvers::<CpuBackend> {
            components: vec![&component],
            n_preprocessed_columns: 2,
        };
        let resident_trace =
            Trace { polys: polys.as_cols_ref(), externally_backed_preprocessed: false };
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(log + blowup).circle_domain().half_coset,
        );
        let expected = components.compute_composition_polynomial(
            SecureField::from(11),
            &resident_trace,
            &twiddles,
            blowup,
        );
        let external = Trace {
            polys: TreeVec::new(vec![vec![], vec![], vec![]]),
            externally_backed_preprocessed: true,
        };
        let mut pages = DynamicPages {
            values,
            attached: [true; 3],
            page_rows: 64,
            reads: 0,
            fail_after: None,
            malformed: false,
        };
        let mut storage = CompositionStorage::default();
        let mut actual = components
            .compute_paged_composition_evaluation(
                SecureField::from(11),
                &external,
                blowup,
                &mut pages,
                &mut storage,
                output_limits(),
            )
            .unwrap();
        let expected_coordinates: Vec<_> =
            expected.iter().map(|poly| poly.evaluate(actual.domain()).values).collect();
        for start in (0..1usize << actual.log_size()).step_by(64) {
            let mut page = vec![SecureField::zero(); 64];
            actual.read_qm31_page(start, &mut page).unwrap();
            for (offset, value) in page.into_iter().enumerate() {
                assert_eq!(
                    value,
                    SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                        expected_coordinates[coordinate][start + offset]
                    }))
                );
            }
        }
    }
}
