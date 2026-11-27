use std::ops::Range;

use dashmap::DashMap;
use itertools::Itertools;
use thiserror::Error;

use crate::core::ColumnVec;
use crate::core::air::{Component, Components};
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SecureField;
use crate::core::pcs::TreeVec;
use crate::core::poly::circle::CircleDomain;
use crate::prover::CirclePoint;
use crate::prover::air::accumulation::{DomainEvaluationAccumulator, EvaluationMode};
use crate::prover::air::composition_pages::{
    CompositionPageLimits, CompositionPageStorage, PagedCompositionEvaluation,
    PagedDomainEvaluationAccumulator,
};
use crate::prover::backend::Backend;
use crate::prover::poly::BitReversedOrder;
use crate::prover::poly::circle::{CircleCoefficients, CircleEvaluation, SecureCirclePoly};
use crate::prover::poly::twiddles::TwiddleTree;
use crate::prover::secure_column::SecureColumnByCoords;

/// Type alias for the weights hash map used in barycentric eval_at_point.
pub type WeightsHashMap<B> = DashMap<(u32, CirclePoint<SecureField>), SecureColumnByCoords<B>>;

/// Failure while obtaining authenticated committed trace values for composition.
///
/// The normal in-memory composition path cannot produce this error.  A paged
/// source is intentionally fallible so a missing or corrupted page aborts the
/// proof rather than causing a caller to fall back to unrelated data.
#[derive(Debug, Error)]
pub enum PreprocessedColumnPageError {
    #[error("composition page layout is invalid: {0}")]
    Layout(&'static str),
    #[error("composition page source failed: {0}")]
    Source(String),
    #[error("paged composition is unavailable when the trace must be extended")]
    ExtensionRequired,
}

/// Supplies bounded, authenticated pages for selected globally indexed
/// committed columns during composition.
///
/// The PCS commitment and transcript remain outside this interface.  Callers
/// must admit a provider only after binding each source to its committed tree.
/// A provider may serve only a subset of columns; components outside that
/// subset retain the ordinary in-memory route.
pub trait PreprocessedColumnPageProvider: Send {
    /// Whether this provider can serve every requested global static-column
    /// index as one coherent page.
    fn supports_columns(&self, columns: &[usize]) -> bool;

    /// Largest contiguous page accepted by [`Self::read_page`].
    fn max_page_rows(&self) -> usize;

    /// The committed LDE domain size for a global static-column index.
    fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError>;

    /// Reads every requested global static column over the same half-open row
    /// range in the committed bit-reversed LDE order.  Returned columns must
    /// remain in `columns` order and have exactly `rows.len()` values.
    fn read_page(
        &mut self,
        columns: &[usize],
        rows: Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError>;

    /// Whether all selected columns of this committed tree are available.
    /// Tree zero retains the original static-column interface.
    fn supports_tree_columns(&self, tree: usize, columns: &[usize]) -> bool {
        tree == 0 && self.supports_columns(columns)
    }

    /// An attached PCS source can forbid resident fallback for its tree.
    fn requires_tree(&self, _tree: usize) -> bool {
        false
    }

    fn tree_column_log_size(
        &self,
        tree: usize,
        column: usize,
    ) -> Result<u32, PreprocessedColumnPageError> {
        if tree != 0 {
            return Err(PreprocessedColumnPageError::Layout("unsupported composition tree"));
        }
        self.column_log_size(column)
    }

    /// Reads the actual committed bit-reversed LDE values. The caller binds
    /// each supported tree to its PCS identity before admitting this provider.
    fn read_tree_page(
        &mut self,
        tree: usize,
        columns: &[usize],
        rows: Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
        if tree != 0 {
            return Err(PreprocessedColumnPageError::Layout("unsupported composition tree"));
        }
        self.read_page(columns, rows)
    }
}

pub trait ComponentProver<B: Backend>: Component {
    /// Explicit opt-in: an unsupported component must be rejected before drawing challenges.
    fn supports_paged_composition_output(&self) -> bool {
        false
    }

    fn minimum_paged_composition_rows(&self) -> usize {
        1
    }

    fn evaluate_constraint_quotients_to_pages(
        &self,
        _trace: &Trace<'_, B>,
        _accumulator: &mut PagedDomainEvaluationAccumulator<'_>,
        _pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        Err(PreprocessedColumnPageError::Layout(
            "component does not support bounded composition output",
        ))
    }

    /// Evaluates the constraint quotients of the component on the evaluation domain.
    /// Accumulates quotients in `evaluation_accumulator`.
    fn evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, B>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<B>,
    );

    /// Fallible composition entry point for an optional bounded static-column
    /// source.  Existing components deliberately retain their exact legacy
    /// behavior; framework components override this only when every static
    /// input they use is supplied by the provider.
    fn try_evaluate_constraint_quotients_on_domain(
        &self,
        trace: &Trace<'_, B>,
        evaluation_accumulator: &mut DomainEvaluationAccumulator<B>,
        preprocessed_pages: &mut dyn PreprocessedColumnPageProvider,
    ) -> Result<(), PreprocessedColumnPageError> {
        self.validate_trace_page_domains(
            trace,
            preprocessed_pages,
            evaluation_accumulator.evaluation_mode(),
        )?;
        if trace.externally_backed_preprocessed && !self.preprocessed_column_indices().is_empty() {
            return Err(PreprocessedColumnPageError::Layout(
                "a legacy component cannot evaluate an external preprocessed trace",
            ));
        }
        if self
            .trace_log_degree_bounds()
            .iter()
            .enumerate()
            .skip(1)
            .any(|(tree, columns)| trace.polys.get(tree).map_or(0, Vec::len) < columns.len())
        {
            return Err(PreprocessedColumnPageError::Layout(
                "a legacy component cannot evaluate an external dynamic trace",
            ));
        }
        self.evaluate_constraint_quotients_on_domain(trace, evaluation_accumulator);
        Ok(())
    }

    /// Whether this component can evaluate all of its static inputs from the
    /// supplied page provider when the preprocessed PCS tree has no resident
    /// polynomials. Components opt in explicitly; the default rejects the
    /// external-only route rather than reading a missing static trace.
    fn supports_external_preprocessed_pages(
        &self,
        _preprocessed_pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        false
    }

    /// Dynamic paging is an explicit capability, independent of static paging.
    fn supports_external_trace_pages(
        &self,
        _trace: &Trace<'_, B>,
        _pages: &dyn PreprocessedColumnPageProvider,
    ) -> bool {
        false
    }

    fn validate_trace_page_domains(
        &self,
        _trace: &Trace<'_, B>,
        pages: &dyn PreprocessedColumnPageProvider,
        _evaluation_mode: EvaluationMode,
    ) -> Result<(), PreprocessedColumnPageError> {
        if self
            .trace_log_degree_bounds()
            .iter()
            .enumerate()
            .any(|(tree, columns)| !columns.is_empty() && pages.requires_tree(tree))
        {
            return Err(PreprocessedColumnPageError::Layout(
                "a legacy component cannot consume a required paged tree",
            ));
        }
        Ok(())
    }
}

/// The set of polynomials that make up the trace.
pub struct Trace<'a, B: Backend> {
    /// Polynomials for each column.
    pub polys: TreeVec<ColumnVec<&'a Poly<B>>>,
    /// True only when tree zero is represented by an authenticated external
    /// source and intentionally has no resident static polynomials.
    pub externally_backed_preprocessed: bool,
}

/// A struct for representing a polynomial corresponding to a trace column.
/// A polynomial is defined by it's evaluations on a circle domain of size at least it's degree,
/// and optionally its coefficients in the FFT basis.
pub struct Poly<B: Backend> {
    pub coeffs: Option<CircleCoefficients<B>>,
    pub evals: CircleEvaluation<B, BaseField, BitReversedOrder>,
}

impl<B: Backend> Poly<B> {
    pub const fn new(
        coeffs: Option<CircleCoefficients<B>>,
        evals: CircleEvaluation<B, BaseField, BitReversedOrder>,
    ) -> Self {
        Self { coeffs, evals }
    }

    pub fn eval_at_point(
        &self,
        point: CirclePoint<SecureField>,
        weights_hash_map: Option<&WeightsHashMap<B>>,
    ) -> SecureField {
        if let Some(coeffs) = &self.coeffs {
            coeffs.eval_at_point(point)
        } else {
            self.evals.barycentric_eval_at_point(
                &weights_hash_map
                    .unwrap()
                    .get(&(self.evals.domain.log_size(), point))
                    .expect("weights should exist for all sampled points"),
            )
        }
    }

    pub fn get_evaluation_on_domain(
        &self,
        domain: CircleDomain,
        twiddles: &TwiddleTree<B>,
    ) -> CircleEvaluation<B, BaseField, BitReversedOrder> {
        if let Some(coeffs) = &self.coeffs {
            coeffs.evaluate_with_twiddles(domain, twiddles)
        } else {
            panic!("The polynomial's coefficients are not stored");
        }
    }
}

pub struct ComponentProvers<'a, B: Backend> {
    pub components: Vec<&'a dyn ComponentProver<B>>,
    pub n_preprocessed_columns: usize,
}

impl<B: Backend> ComponentProvers<'_, B> {
    /// Preflight for bounded composition. Call before drawing the composition challenge.
    pub fn validate_paged_composition_output(
        &self,
        trace: &Trace<'_, B>,
        pages: &dyn PreprocessedColumnPageProvider,
        log_blowup_factor: u32,
        storage: &dyn CompositionPageStorage,
        limits: CompositionPageLimits,
    ) -> Result<(), PreprocessedColumnPageError> {
        self.validate_trace_pages(trace, Some(pages), log_blowup_factor)?;
        if self.components.iter().any(|component| !component.supports_paged_composition_output()) {
            return Err(PreprocessedColumnPageError::Layout(
                "a component does not support bounded composition output",
            ));
        }
        if self
            .components
            .iter()
            .any(|component| component.minimum_paged_composition_rows() > limits.max_page_rows)
        {
            return Err(PreprocessedColumnPageError::Layout(
                "composition output page is smaller than the component's packed row",
            ));
        }
        let total_constraints = self.components.iter().try_fold(0usize, |count, component| {
            count
                .checked_add(component.n_constraints())
                .ok_or(PreprocessedColumnPageError::Layout("composition constraint count overflow"))
        })?;
        PagedDomainEvaluationAccumulator::validate(
            self.components().composition_log_degree_bound(),
            total_constraints,
            self.evaluation_mode(log_blowup_factor),
            storage,
            limits,
        )?;
        // A replacement is published while its previous same-domain source is still live.
        // Check the peak in component order, including that overlap, before transcript use.
        let max_log = self.components().composition_log_degree_bound();
        let mut retained_by_log = vec![0u64; max_log as usize + 1];
        let mut retained = 0u64;
        for component in &self.components {
            if component.n_constraints() == 0 {
                continue;
            }
            let log = component.max_constraint_log_degree_bound();
            let bound = storage
                .layer_storage_bound(log)
                .map_err(|error| PreprocessedColumnPageError::Source(error.to_string()))?;
            let peak = retained.checked_add(bound).ok_or(PreprocessedColumnPageError::Layout(
                "composition storage budget overflow",
            ))?;
            if peak > limits.max_storage_bytes {
                return Err(PreprocessedColumnPageError::Layout(
                    "composition replacements exceed their private storage budget",
                ));
            }
            retained = peak - retained_by_log[log as usize];
            retained_by_log[log as usize] = bound;
        }
        Ok(())
    }

    /// Returns bounded, authenticated evaluations; interpolation is deliberately separate.
    pub fn compute_paged_composition_evaluation(
        &self,
        random_coeff: SecureField,
        trace: &Trace<'_, B>,
        log_blowup_factor: u32,
        pages: &mut dyn PreprocessedColumnPageProvider,
        storage: &mut dyn CompositionPageStorage,
        limits: CompositionPageLimits,
    ) -> Result<PagedCompositionEvaluation, PreprocessedColumnPageError> {
        self.validate_paged_composition_output(trace, pages, log_blowup_factor, storage, limits)?;
        let total_constraints =
            self.components.iter().map(|component| component.n_constraints()).sum();
        let mut accumulator = PagedDomainEvaluationAccumulator::new::<B>(
            random_coeff,
            self.components().composition_log_degree_bound(),
            total_constraints,
            self.evaluation_mode(log_blowup_factor),
            storage,
            limits,
        )?;
        for component in &self.components {
            component.evaluate_constraint_quotients_to_pages(trace, &mut accumulator, pages)?;
        }
        accumulator.finalize()
    }

    pub fn components(&self) -> Components<'_> {
        Components {
            components: self.components.iter().map(|c| *c as &dyn Component).collect_vec(),
            n_preprocessed_columns: self.n_preprocessed_columns,
        }
    }

    /// Returns the evaluation mode selected from the committed component
    /// topology and PCS blowup. This lets callers reject a coefficient-free
    /// preprocessed tree before an extension would be required.
    pub fn evaluation_mode(&self, log_blowup_factor: u32) -> EvaluationMode {
        let components: Vec<&dyn Component> =
            self.components.iter().map(|c| *c as &dyn Component).collect();
        EvaluationMode::infer(&components, log_blowup_factor)
    }

    /// Rejects an external-only static tree before any transcript challenge or
    /// component evaluation. Every component must explicitly opt in to the
    /// exact page provider that will supply its static inputs.
    pub fn validate_external_preprocessed_trace(
        &self,
        trace: &Trace<'_, B>,
        preprocessed_pages: Option<&dyn PreprocessedColumnPageProvider>,
    ) -> Result<(), PreprocessedColumnPageError> {
        let expected = TreeVec::concat_cols(
            self.components.iter().map(|component| component.trace_log_degree_bounds()),
        );
        let external_dynamic = expected
            .iter()
            .enumerate()
            .skip(1)
            .any(|(tree, columns)| trace.polys.get(tree).map_or(0, Vec::len) < columns.len());
        if !trace.externally_backed_preprocessed && !external_dynamic {
            return Ok(());
        }
        let pages = preprocessed_pages.ok_or(PreprocessedColumnPageError::Layout(
            "external trace requires a bounded page provider",
        ))?;
        for component in &self.components {
            if external_dynamic && !component.supports_external_trace_pages(trace, pages) {
                return Err(PreprocessedColumnPageError::Layout(
                    "a component cannot evaluate the external dynamic trace",
                ));
            }
            if trace.externally_backed_preprocessed
                && !component.preprocessed_column_indices().is_empty()
                && !component.supports_external_preprocessed_pages(pages)
            {
                return Err(PreprocessedColumnPageError::Layout(
                    "a component cannot evaluate the external preprocessed trace",
                ));
            }
        }
        Ok(())
    }

    pub fn compute_composition_polynomial(
        &self,
        random_coeff: SecureField,
        trace: &Trace<'_, B>,
        twiddles: &TwiddleTree<B>,
        log_blowup_factor: u32,
    ) -> SecureCirclePoly<B> {
        let total_constraints: usize = self.components.iter().map(|c| c.n_constraints()).sum();
        let evaluation_mode = self.evaluation_mode(log_blowup_factor);
        let mut accumulator = DomainEvaluationAccumulator::new(
            random_coeff,
            self.components().composition_log_degree_bound(),
            total_constraints,
            evaluation_mode,
        );
        for component in &self.components {
            component.evaluate_constraint_quotients_on_domain(trace, &mut accumulator)
        }
        accumulator.finalize(twiddles)
    }

    /// Validates external layouts and domains before drawing a proof challenge.
    pub fn validate_trace_pages(
        &self,
        trace: &Trace<'_, B>,
        pages: Option<&dyn PreprocessedColumnPageProvider>,
        log_blowup_factor: u32,
    ) -> Result<(), PreprocessedColumnPageError> {
        self.validate_external_preprocessed_trace(trace, pages)?;
        if let Some(pages) = pages {
            let mode = self.evaluation_mode(log_blowup_factor);
            for component in &self.components {
                component.validate_trace_page_domains(trace, pages, mode)?;
            }
        }
        Ok(())
    }

    /// Computes the composition polynomial while allowing selected committed
    /// columns to be replayed from a bounded, authenticated source.
    ///
    /// This is intentionally separate from the legacy method so existing
    /// callers retain byte-for-byte behavior.  A page-source failure is
    /// propagated to the prover before a proof can be returned.
    pub fn try_compute_composition_polynomial(
        &self,
        random_coeff: SecureField,
        trace: &Trace<'_, B>,
        twiddles: &TwiddleTree<B>,
        log_blowup_factor: u32,
        mut preprocessed_pages: Option<&mut dyn PreprocessedColumnPageProvider>,
    ) -> Result<SecureCirclePoly<B>, PreprocessedColumnPageError> {
        self.validate_trace_pages(trace, preprocessed_pages.as_deref(), log_blowup_factor)?;
        let total_constraints: usize = self.components.iter().map(|c| c.n_constraints()).sum();
        let evaluation_mode = self.evaluation_mode(log_blowup_factor);
        let mut accumulator = DomainEvaluationAccumulator::new(
            random_coeff,
            self.components().composition_log_degree_bound(),
            total_constraints,
            evaluation_mode,
        );
        if let Some(pages) = preprocessed_pages.as_deref_mut() {
            for component in &self.components {
                component.try_evaluate_constraint_quotients_on_domain(
                    trace,
                    &mut accumulator,
                    &mut *pages,
                )?;
            }
        } else {
            for component in &self.components {
                component.evaluate_constraint_quotients_on_domain(trace, &mut accumulator);
            }
        }
        Ok(accumulator.finalize(twiddles))
    }
}
