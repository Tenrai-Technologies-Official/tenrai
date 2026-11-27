use circuit_verifier::circuit_claim::{
    CircuitInteractionClaim, CircuitInteractionElements, ClaimedSum,
};
use circuit_verifier::circuit_components::PerComponent;
use itertools::izip;
use stwo::core::air::Component;
use stwo::prover::ComponentProver;
use stwo::prover::backend::simd::SimdBackend;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator,
};

use crate::circuit_air::components::{
    blake_g_gate, eq, m_31_to_u_32, qm_31_ops, range_check_16, triple_xor, verify_bitwise_xor_4,
    verify_bitwise_xor_7, verify_bitwise_xor_8, verify_bitwise_xor_9, verify_bitwise_xor_12,
};

/// Declares a component with a given constraint log degree. A proof shares one degree across
/// all components, so a smaller true degree is declared up when native components need more.
pub struct DeclaredLogDegree<E> {
    pub eval: E,
    pub log_degree: u32,
}

impl<E: FrameworkEval> FrameworkEval for DeclaredLogDegree<E> {
    fn log_size(&self) -> u32 {
        self.eval.log_size()
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.eval.log_size() + self.log_degree
    }

    fn evaluate<A: EvalAtRow>(&self, eval: A) -> A {
        self.eval.evaluate(eval)
    }
}

fn declared<E: FrameworkEval + Sync + 'static>(
    allocator: &mut TraceLocationAllocator,
    eval: E,
    log_degree: u32,
    claimed_sum: ClaimedSum,
) -> Box<dyn ComponentProver<SimdBackend>> {
    Box::new(FrameworkComponent::new(
        allocator,
        DeclaredLogDegree { eval, log_degree },
        claimed_sum,
    ))
}

pub struct CircuitComponents {
    /// The component provers, in `ComponentList` order.
    components: Vec<Box<dyn ComponentProver<SimdBackend>>>,
}
impl CircuitComponents {
    pub fn new(
        interaction_elements: &CircuitInteractionElements,
        interaction_claim: &CircuitInteractionClaim,
        component_log_sizes: &PerComponent<u32>,
        // Describes the structure of the preprocessed trace. Sensitive to order.
        preprocessed_column_ids: &[PreProcessedColumnId],
    ) -> Self {
        let tree_span_provider =
            &mut TraceLocationAllocator::new_with_preprocessed_columns(preprocessed_column_ids);
        Self::with_allocator(
            tree_span_provider,
            1,
            interaction_elements,
            interaction_claim,
            component_log_sizes,
        )
    }

    /// Allocates the circuit components in a shared allocator, so further components can follow
    /// them in the same commitment trees, and declares them with `log_degree`.
    pub fn with_allocator(
        tree_span_provider: &mut TraceLocationAllocator,
        log_degree: u32,
        interaction_elements: &CircuitInteractionElements,
        interaction_claim: &CircuitInteractionClaim,
        component_log_sizes: &PerComponent<u32>,
    ) -> Self {
        let lookup_elements = &interaction_elements.common_lookup_elements;
        let claimed_sums = &interaction_claim.claimed_sums;

        // Each component's constructor, keyed by component, so that the order in which the
        // components are constructed is decided below rather than by the order of these fields.
        let constructors = PerComponent::<
            Box<
                dyn FnMut(
                    &mut TraceLocationAllocator,
                    u32,
                    ClaimedSum,
                ) -> Box<dyn ComponentProver<SimdBackend>>,
            >,
        > {
            eq: Box::new(|tsp, log_size, claimed_sum| {
                declared(
                    tsp,
                    eq::Eval { log_size, common_lookup_elements: lookup_elements.clone() },
                    log_degree,
                    claimed_sum,
                )
            }),
            qm31_ops: Box::new(|tsp, log_size, claimed_sum| {
                declared(
                    tsp,
                    qm_31_ops::Eval {
                        claim: qm_31_ops::Claim { log_size },
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            triple_xor: Box::new(|tsp, log_size, claimed_sum| {
                declared(
                    tsp,
                    triple_xor::Eval {
                        claim: triple_xor::Claim { log_size },
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            m_31_to_u_32: Box::new(|tsp, log_size, claimed_sum| {
                declared(
                    tsp,
                    m_31_to_u_32::Eval {
                        claim: m_31_to_u_32::Claim { log_size },
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            blake_g_gate: Box::new(|tsp, log_size, claimed_sum| {
                declared(
                    tsp,
                    blake_g_gate::Eval {
                        claim: blake_g_gate::Claim { log_size },
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            verify_bitwise_xor_8: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    verify_bitwise_xor_8::Eval {
                        claim: verify_bitwise_xor_8::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            verify_bitwise_xor_12: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    verify_bitwise_xor_12::Eval {
                        claim: verify_bitwise_xor_12::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            verify_bitwise_xor_4: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    verify_bitwise_xor_4::Eval {
                        claim: verify_bitwise_xor_4::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            verify_bitwise_xor_7: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    verify_bitwise_xor_7::Eval {
                        claim: verify_bitwise_xor_7::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            verify_bitwise_xor_9: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    verify_bitwise_xor_9::Eval {
                        claim: verify_bitwise_xor_9::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
            range_check_16: Box::new(|tsp, _log_size, claimed_sum| {
                declared(
                    tsp,
                    range_check_16::Eval {
                        claim: range_check_16::Claim {},
                        common_lookup_elements: lookup_elements.clone(),
                    },
                    log_degree,
                    claimed_sum,
                )
            }),
        };

        // The `TraceLocationAllocator` assigns each component its committed columns in
        // construction order, so the constructors are invoked in `ComponentList` order.
        let components: Vec<Box<dyn ComponentProver<SimdBackend>>> = izip!(
            constructors.into_array(),
            component_log_sizes.into_array(),
            claimed_sums.into_array()
        )
        .map(|(mut constructor, log_size, claimed_sum)| {
            constructor(tree_span_provider, log_size, claimed_sum)
        })
        .collect();

        Self { components }
    }

    pub fn component_provers(&self) -> Vec<&dyn ComponentProver<SimdBackend>> {
        self.components.iter().map(|c| c.as_ref()).collect()
    }

    pub fn components(&self) -> Vec<&dyn Component> {
        self.components.iter().map(|c| c.as_ref() as &dyn Component).collect()
    }
}
