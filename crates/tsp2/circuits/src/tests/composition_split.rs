use stwo::{
    core::{
        air::Component,
        fields::{
            m31::{BaseField, M31},
            qm31::SecureField,
        },
        fri::FriConfig,
        pcs::{CommitmentSchemeVerifier, PcsConfig},
        poly::circle::CanonicCoset,
        proof::StarkProof,
        verifier::verify,
    },
    prover::{
        CommitmentSchemeProver, ComponentProver,
        backend::simd::{SimdBackend, column::BaseColumn},
        poly::{
            BitReversedOrder,
            circle::{CircleEvaluation, PolyOps},
        },
        prove,
    },
};
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator,
    preprocessed_columns::PreProcessedColumnId,
};

use crate::{
    hash::shake256::{Shake256384Channel, Shake256384MerkleChannel, Shake256384MerkleHasher},
    native::sha512::trace_storage_index,
};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

/// `y = x^3 * x[-1] + k`: degree four, so its composition needs a second split.
struct CubeEval {
    log_size: u32,
}

/// `v = u^2 + k`: degree two, optionally declared with the degree-four bound.
struct SquareEval {
    log_size: u32,
    log_degree: u32,
}

fn cube_id() -> PreProcessedColumnId {
    PreProcessedColumnId {
        id: "split_test_cube_k".into(),
    }
}

fn square_id() -> PreProcessedColumnId {
    PreProcessedColumnId {
        id: "split_test_square_k".into(),
    }
}

impl FrameworkEval for CubeEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let k = eval.get_preprocessed_column(cube_id());
        let [x, x_prev] = eval.next_interaction_mask(1, [0, -1]);
        let y = eval.next_trace_mask();
        eval.add_constraint(y - x.clone() * x.clone() * x * x_prev - k);
        eval
    }
}

impl FrameworkEval for SquareEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + self.log_degree
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let k = eval.get_preprocessed_column(square_id());
        let u = eval.next_trace_mask();
        let v = eval.next_trace_mask();
        eval.add_constraint(v - u.clone() * u - k);
        eval
    }
}

fn column(log_size: u32, value: impl Fn(usize) -> u32) -> Evaluation {
    let mut values = vec![M31::from(0_u32); 1 << log_size];
    for row in 0..1 << log_size {
        values[trace_storage_index(row, log_size)] = M31::from(value(row));
    }
    CircleEvaluation::new(
        CanonicCoset::new(log_size).circle_domain(),
        BaseColumn::from_iter(values),
    )
}

struct Layout {
    cube: Option<u32>,
    square: Option<u32>,
    square_log_degree: u32,
}

impl Layout {
    fn preprocessed(&self) -> Vec<(PreProcessedColumnId, Evaluation)> {
        let mut columns = Vec::new();
        if let Some(log) = self.cube {
            columns.push((cube_id(), column(log, |row| (row * 7 + 3) as u32)));
        }
        if let Some(log) = self.square {
            columns.push((square_id(), column(log, |row| (row * 11 + 5) as u32)));
        }
        columns
    }

    fn base(&self) -> Vec<Evaluation> {
        let mut columns = Vec::new();
        if let Some(log) = self.cube {
            let rows = 1_usize << log;
            let x = |row: usize| (row as u64 * 2_654_435_761 % 2_147_483_647) as u32;
            columns.push(column(log, x));
            columns.push(column(log, |row| {
                let p = 2_147_483_647_u64;
                let xv = x(row) as u64;
                let prev = x((row + rows - 1) % rows) as u64;
                let value = xv * xv % p * xv % p * prev % p + (row * 7 + 3) as u64;
                (value % p) as u32
            }));
        }
        if let Some(log) = self.square {
            let u = |row: usize| (row as u64 * 40_503 + 17) as u32;
            columns.push(column(log, u));
            columns.push(column(log, |row| {
                let p = 2_147_483_647_u64;
                let value = (u(row) as u64 * u(row) as u64 + (row * 11 + 5) as u64) % p;
                value as u32
            }));
        }
        columns
    }

    fn max_log(&self) -> u32 {
        self.cube.unwrap_or(0).max(self.square.unwrap_or(0))
    }

    fn config(&self) -> PcsConfig {
        PcsConfig::from_fri_and_trace_size(FriConfig::new(0, 0, 2, 3, 1), self.max_log())
    }

    fn components(&self) -> Vec<Box<dyn ComponentProverAndComponent>> {
        let ids: Vec<PreProcessedColumnId> =
            self.preprocessed().into_iter().map(|(id, _)| id).collect();
        let allocator = &mut TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let zero = SecureField::from(M31::from(0_u32));
        let mut components: Vec<Box<dyn ComponentProverAndComponent>> = Vec::new();
        if let Some(log_size) = self.cube {
            components.push(Box::new(FrameworkComponent::new(
                allocator,
                CubeEval { log_size },
                zero,
            )));
        }
        if let Some(log_size) = self.square {
            let log_degree = self.square_log_degree;
            components.push(Box::new(FrameworkComponent::new(
                allocator,
                SquareEval {
                    log_size,
                    log_degree,
                },
                zero,
            )));
        }
        components
    }
}

trait ComponentProverAndComponent: ComponentProver<SimdBackend> {
    fn as_component(&self) -> &dyn Component;
    fn as_prover(&self) -> &dyn ComponentProver<SimdBackend>;
}

impl<T: ComponentProver<SimdBackend> + Component> ComponentProverAndComponent for T {
    fn as_component(&self) -> &dyn Component {
        self
    }
    fn as_prover(&self) -> &dyn ComponentProver<SimdBackend> {
        self
    }
}

fn prove_layout(layout: &Layout) -> StarkProof<Shake256384MerkleHasher> {
    try_prove_layout(layout).expect("proof")
}

fn try_prove_layout(layout: &Layout) -> Result<StarkProof<Shake256384MerkleHasher>, String> {
    let config = layout.config();
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size)
            .circle_domain()
            .half_coset,
    );
    let channel = &mut Shake256384Channel::default();
    let mut scheme =
        CommitmentSchemeProver::<SimdBackend, Shake256384MerkleChannel>::new(config, &twiddles);
    scheme.set_store_polynomials_coefficients();
    let mut tree = scheme.tree_builder();
    tree.extend_evals(
        layout
            .preprocessed()
            .into_iter()
            .map(|(_, column)| column)
            .collect(),
    );
    tree.commit(channel);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(layout.base());
    tree.commit(channel);
    let components = layout.components();
    let provers: Vec<&dyn ComponentProver<SimdBackend>> = components
        .iter()
        .map(|component| component.as_prover())
        .collect();
    prove::<SimdBackend, Shake256384MerkleChannel>(&provers, channel, scheme)
        .map_err(|error| error.to_string())
}

fn verify_layout(
    layout: &Layout,
    proof: StarkProof<Shake256384MerkleHasher>,
) -> Result<(), String> {
    let config = layout.config();
    let channel = &mut Shake256384Channel::default();
    let scheme = &mut CommitmentSchemeVerifier::<Shake256384MerkleChannel>::new(config);
    let components = layout.components();
    let verifiers: Vec<&dyn Component> = components
        .iter()
        .map(|component| component.as_component())
        .collect();
    let mut preprocessed_sizes = Vec::new();
    let mut base_sizes = Vec::new();
    for component in &verifiers {
        let sizes = component.trace_log_degree_bounds();
        preprocessed_sizes.extend(sizes[0].iter().copied());
        base_sizes.extend(sizes[1].iter().copied());
    }
    scheme.commit(proof.commitments[0], &preprocessed_sizes, channel);
    scheme.commit(proof.commitments[1], &base_sizes, channel);
    verify(&verifiers, channel, scheme, proof).map_err(|error| error.to_string())
}

fn composition_columns(proof: &StarkProof<Shake256384MerkleHasher>) -> usize {
    proof
        .sampled_values
        .last()
        .map_or(0, |columns| columns.len())
}

#[test]
fn degree_four_compositions_prove_and_verify() {
    for (cube, square, square_log_degree, expected_columns) in [
        (Some(8), None, 1, 16),
        (None, Some(8), 1, 8),
        (None, Some(8), 2, 16),
        (Some(8), Some(6), 2, 16),
        (Some(6), Some(8), 2, 16),
        (Some(7), Some(7), 2, 16),
    ] {
        let layout = Layout {
            cube,
            square,
            square_log_degree,
        };
        let case = format!("{cube:?} {square:?} {square_log_degree}");
        let proof = prove_layout(&layout);
        assert_eq!(composition_columns(&proof), expected_columns, "{case}");
        verify_layout(&layout, proof).unwrap_or_else(|error| panic!("{case}: {error}"));
    }
}

#[test]
fn mixed_constraint_degrees_fail_closed() {
    for (cube, square) in [(8, 6), (6, 8), (7, 7)] {
        let layout = Layout {
            cube: Some(cube),
            square: Some(square),
            square_log_degree: 1,
        };
        let error = try_prove_layout(&layout).expect_err("mixed degrees must not prove");
        assert!(error.contains("one constraint degree"), "{error}");
        let uniform = Layout {
            cube: Some(cube),
            square: Some(square),
            square_log_degree: 2,
        };
        let proof = prove_layout(&uniform);
        assert!(
            verify_layout(&layout, proof).is_err(),
            "verifier accepted mixed degrees"
        );
    }
}

#[test]
fn composition_part_count_is_fixed_by_the_verifier() {
    let degree_four = Layout {
        cube: Some(8),
        square: None,
        square_log_degree: 1,
    };
    let mut proof = prove_layout(&degree_four);
    let last = proof.0.sampled_values.len() - 1;
    proof.0.sampled_values[last].truncate(8);
    assert!(
        verify_layout(&degree_four, proof).is_err(),
        "half of a four-way split"
    );

    let degree_two = Layout {
        cube: None,
        square: Some(8),
        square_log_degree: 1,
    };
    let mut proof = prove_layout(&degree_two);
    let last = proof.0.sampled_values.len() - 1;
    let extra = proof.0.sampled_values[last].clone();
    proof.0.sampled_values[last].extend(extra);
    assert!(
        verify_layout(&degree_two, proof).is_err(),
        "extra parts on a two-way split"
    );

    let proof = prove_layout(&degree_four);
    let lower_degree_view = Layout {
        cube: None,
        square: Some(8),
        square_log_degree: 1,
    };
    assert!(
        verify_layout(&lower_degree_view, proof).is_err(),
        "other component set"
    );

    let mut proof = prove_layout(&degree_four);
    let last = proof.0.sampled_values.len() - 1;
    proof.0.sampled_values[last].swap(0, 4);
    assert!(
        verify_layout(&degree_four, proof).is_err(),
        "reordered parts"
    );
}

#[cfg(test)]
#[path = "composition_hiding.rs"]
mod hiding;
