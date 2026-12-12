//! The simulator of the zero-knowledge argument (docs/tsp2/zk-protocol-spec.md), at the level of the
//! interactive protocol: the challenges are fixed in advance, as a simulator fixes them by
//! programming the random oracle. It knows the public statement and nothing else.

use std::sync::Arc;

use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::{
        air::{Component, Components},
        channel::{Channel, MerkleChannel},
        circle::CirclePoint,
        fields::{
            FieldExpOps,
            m31::{BaseField, M31, P},
            qm31::{QM31, SECURE_EXTENSION_DEGREE, SecureField},
        },
        pcs::{PcsHardening, utils::TreeVec},
        poly::circle::CanonicCoset,
        proof::{StarkProof, combine_composition_parts},
        proof_of_work::GrindOps,
        verifier::{HIDING_MASK_COLUMNS, HardeningNonces, sample_points_at, sampled_values_at},
    },
    prover::{
        CommitmentSchemeProver,
        backend::{
            BackendForChannel, Column,
            simd::{SimdBackend, column::BaseColumn},
        },
        poly::circle::{CircleCoefficients, PolyOps},
    },
};

use super::{
    GateProfile, GateProof, GateProverInputs,
    proving::{prove_gates_on, verify_gates, verify_gates_on},
    statement::{Evaluation, GateStatement, MERKLE_OMITTED_LEVELS, N_COMPONENTS},
    tests_proof::{fixture, quick_fri, quick_hardened},
};
use crate::{
    hash::shake_leaf_salt::ShakeTreeSalts,
    hash::shake256::{Shake256384Channel, Shake256384MerkleHasher},
    native::sha512::{blinding_values, to_evaluations},
};

const N_PARTS: usize = 8;

fn zero() -> SecureField {
    SecureField::from(M31::from(0_u32))
}

fn one() -> SecureField {
    SecureField::from(M31::from(1_u32))
}

/// Challenges from a seed alone: every proof of work passes and nothing mixed changes a draw.
#[derive(Clone, Debug, Default)]
pub(super) struct ProgrammedChannel {
    stream: Shake256384Channel,
    batch: usize,
    zero_last_on: Option<usize>,
    scalar: usize,
    zero_scalar: Option<usize>,
}

impl ProgrammedChannel {
    pub(super) fn with_seed(seed: u64) -> Self {
        let mut challenges = Shake256384Channel::default();
        challenges.mix_u64(seed);
        Self {
            stream: challenges,
            ..Self::default()
        }
    }
}

impl Channel for ProgrammedChannel {
    const BYTES_PER_HASH: usize = Shake256384Channel::BYTES_PER_HASH;

    fn verify_pow_nonce(&self, _n_bits: u32, _nonce: u64) -> bool {
        true
    }

    fn mix_u32s(&mut self, _data: &[u32]) {}

    fn mix_felts(&mut self, _felts: &[SecureField]) {}

    fn mix_u64(&mut self, _value: u64) {}

    fn draw_secure_felt(&mut self) -> SecureField {
        self.scalar += 1;
        let value = self.stream.draw_secure_felt();
        if self.zero_scalar == Some(self.scalar) {
            zero()
        } else {
            value
        }
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        self.batch += 1;
        let mut values = self.stream.draw_secure_felts(n_felts);
        if self.zero_last_on == Some(self.batch) {
            *values.last_mut().unwrap() = zero();
        }
        values
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        self.stream.draw_u32s()
    }
}

impl GrindOps<ProgrammedChannel> for SimdBackend {
    fn grind(_channel: &ProgrammedChannel, _pow_bits: u32) -> u64 {
        0
    }
}

#[derive(Default)]
pub(super) struct ProgrammedMerkleChannel;

impl MerkleChannel for ProgrammedMerkleChannel {
    type C = ProgrammedChannel;
    type H = Shake256384MerkleHasher;

    fn mix_hash(
        _channel: &mut Self::C,
        _hash: <Self::H as stwo::core::vcs_lifted::hasher::Hasher>::Hash,
    ) {
    }
}

impl BackendForChannel<ProgrammedMerkleChannel> for SimdBackend {}

fn seed_bytes(seed: u64, purpose: u8) -> [u8; 32] {
    let mut bytes = [purpose; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes
}

fn uniform_field(label: &[u8], seed: &[u8; 32]) -> SecureField {
    let words = blinding_values(label, seed, 4);
    SecureField::from_m31_array(std::array::from_fn(|i| M31::from_u32_unchecked(words[i])))
}

/// Uniform columns of the given sizes, in place of any trace.
fn uniform_columns(label: &[u8], log_sizes: &[u32], seed: &[u8; 32]) -> Vec<Evaluation> {
    log_sizes
        .iter()
        .enumerate()
        .flat_map(|(index, &log_size)| {
            let mut column_label = label.to_vec();
            column_label.extend_from_slice(&(index as u32).to_le_bytes());
            to_evaluations(
                log_size,
                &[blinding_values(&column_label, seed, 1 << log_size)],
            )
        })
        .collect()
}

pub(super) fn uniform_poly(
    label: &[u8],
    log_size: u32,
    seed: &[u8; 32],
) -> CircleCoefficients<SimdBackend> {
    let values = blinding_values(label, seed, 1 << log_size);
    CircleCoefficients::new(
        values
            .into_iter()
            .map(M31::from_u32_unchecked)
            .collect::<BaseColumn>(),
    )
}

/// `x -> x^p`, the generator of the automorphisms of QM31 over M31.
fn frobenius(mut value: SecureField, times: usize) -> SecureField {
    for _ in 0..times % SECURE_EXTENSION_DEGREE {
        value = value.pow(u128::from(P));
    }
    value
}

fn frobenius_point(point: CirclePoint<SecureField>, times: usize) -> CirclePoint<SecureField> {
    CirclePoint {
        x: frobenius(point.x, times),
        y: frobenius(point.y, times),
    }
}

fn basis(coordinate: usize) -> SecureField {
    let mut units = [zero(); SECURE_EXTENSION_DEGREE];
    units[coordinate] = one();
    SecureField::from_partial_evals(units)
}

/// Gaussian elimination in QM31 for a square, regular system.
fn solve(mut matrix: Vec<Vec<SecureField>>, mut right: Vec<SecureField>) -> Vec<SecureField> {
    let size = matrix.len();
    for column in 0..size {
        let pivot = (column..size)
            .find(|&row| matrix[row][column] != zero())
            .expect("a regular system");
        matrix.swap(column, pivot);
        right.swap(column, pivot);
        let scale = matrix[column][column].inverse();
        for entry in &mut matrix[column] {
            *entry *= scale;
        }
        right[column] *= scale;
        for row in 0..size {
            if row != column {
                let factor = matrix[row][column];
                let pivot_row = matrix[column].clone();
                for (entry, pivot_entry) in matrix[row].iter_mut().zip(pivot_row) {
                    *entry -= factor * pivot_entry;
                }
                let pivot_right = right[column];
                right[row] -= factor * pivot_right;
            }
        }
    }
    right
}

/// The value at `point` of each of the four coordinate polynomials of the composition polynomial.
/// It follows from the opened trace values: `Q` at a Frobenius conjugate of `point` is the same
/// formula at the conjugates of the opened values, because every column has M31 coefficients,
/// while the challenges stay as they are.
fn composition_coordinates(
    air: &Components<'_>,
    point: CirclePoint<SecureField>,
    values: &TreeVec<Vec<Vec<SecureField>>>,
    batching: SecureField,
    log_degree_bound: u32,
) -> [SecureField; SECURE_EXTENSION_DEGREE] {
    let mut matrix = Vec::new();
    let mut right = Vec::new();
    for conjugate in 0..SECURE_EXTENSION_DEGREE {
        let conjugated_values = values.as_cols_ref().map_cols(|column| {
            column
                .iter()
                .map(|value| frobenius(*value, conjugate))
                .collect::<Vec<_>>()
        });
        let at_conjugate = air.eval_composition_polynomial_at_point(
            frobenius_point(point, conjugate),
            &conjugated_values,
            batching,
            log_degree_bound,
        );
        let back = SECURE_EXTENSION_DEGREE - conjugate;
        right.push(frobenius(at_conjugate, back));
        matrix.push(
            (0..SECURE_EXTENSION_DEGREE)
                .map(|coordinate| frobenius(basis(coordinate), back))
                .collect(),
        );
    }
    solve(matrix, right).try_into().expect("four coordinates")
}

/// Solves `sum c_j D_j(z) = target` in M31 for the eight unknowns of two QM31 equations.
fn solve_base(
    polys: &[CircleCoefficients<SimdBackend>],
    points: &[CirclePoint<SecureField>],
    targets: &[SecureField],
) -> Vec<BaseField> {
    let entries: Vec<Vec<[M31; 4]>> = points
        .iter()
        .map(|point| {
            polys
                .iter()
                .map(|poly| poly.eval_at_point(*point).to_m31_array())
                .collect()
        })
        .collect();
    let mut rows: Vec<Vec<M31>> = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let right = target.to_m31_array();
        for part in 0..4 {
            let mut row: Vec<M31> = entries[index].iter().map(|entry| entry[part]).collect();
            row.push(right[part]);
            rows.push(row);
        }
    }
    let size = rows.len();
    for column in 0..size {
        let pivot = (column..size)
            .find(|&row| rows[row][column].0 != 0)
            .expect("a regular system");
        rows.swap(column, pivot);
        let scale = rows[column][column].inverse();
        for entry in &mut rows[column] {
            *entry *= scale;
        }
        for row in 0..size {
            if row != column {
                let factor = rows[row][column];
                let pivot_row = rows[column].clone();
                for (entry, pivot_entry) in rows[row].iter_mut().zip(pivot_row) {
                    *entry -= factor * pivot_entry;
                }
            }
        }
    }
    rows.into_iter().map(|row| row[size]).collect()
}

fn add_scaled(
    poly: &mut CircleCoefficients<SimdBackend>,
    other: &CircleCoefficients<SimdBackend>,
    scale: BaseField,
) {
    for index in 0..poly.coeffs.len() {
        let value = poly.coeffs.at(index) + other.coeffs.at(index) * scale;
        poly.coeffs.set(index, value);
    }
}

/// Uniform claimed sums that add up to minus the public sum, as Z3 makes them in a real proof.
fn uniform_claimed_sums(
    statement: &GateStatement<'_>,
    public: &[QM31],
    lookup: &CommonLookupElements,
    label: &[u8],
    seed: &[u8; 32],
) -> [SecureField; N_COMPONENTS] {
    let mut sums: [SecureField; N_COMPONENTS] = std::array::from_fn(|index| {
        let mut sum_label = label.to_vec();
        sum_label.push(index as u8);
        uniform_field(&sum_label, seed)
    });
    let public_sum = statement
        .public_sum(public, lookup)
        .expect("the public outputs fit the statement");
    let others: SecureField = sums[..N_COMPONENTS - 1].iter().copied().sum();
    sums[N_COMPONENTS - 1] = zero() - others - public_sum;
    sums
}

/// A proof from the public statement and the challenges alone: uniform columns, uniform claimed
/// sums, and composition parts that are uniform except for what the opened trace values fix.
fn simulate(
    statement: &GateStatement<'_>,
    public: &[QM31],
    profile: GateProfile,
    challenges: u64,
    seed: &[u8; 32],
) -> GateProof {
    simulate_with_mask(
        statement,
        public,
        profile,
        challenges,
        seed,
        b"SIMULATED/MASK/",
    )
}

/// [`simulate`] with the coordinates of the masking polynomial drawn under `mask_label` and their
/// index: two labels give two proofs that differ in the mask alone.
pub(super) fn simulate_with_mask(
    statement: &GateStatement<'_>,
    public: &[QM31],
    profile: GateProfile,
    challenges: u64,
    seed: &[u8; 32],
    mask_label: &[u8],
) -> GateProof {
    let config = statement.pcs_config(profile.fri);
    let sizes = statement.tree_sizes(profile.second_lookup);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size)
            .circle_domain()
            .half_coset,
    );
    let channel = &mut ProgrammedChannel::with_seed(challenges);
    let mut scheme =
        CommitmentSchemeProver::<SimdBackend, ProgrammedMerkleChannel>::new(config, &twiddles);
    scheme.merkle_omitted_levels = MERKLE_OMITTED_LEVELS;
    scheme.tree_salts = Some(Arc::new(ShakeTreeSalts::new(seed)));
    let mut tree = scheme.tree_builder();
    tree.extend_evals(statement.preprocessed().all());
    tree.commit(channel);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(uniform_columns(b"SIMULATED/BASE", &sizes.base, seed));
    tree.commit(channel);

    let lookup = CommonLookupElements::draw(channel);
    let second = CommonLookupElements::draw(channel);
    let claimed = uniform_claimed_sums(statement, public, &lookup, b"SIMULATED/SUM/MAIN", seed);
    let second_claimed =
        uniform_claimed_sums(statement, public, &second, b"SIMULATED/SUM/SECOND", seed);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(uniform_columns(
        b"SIMULATED/INTERACTION",
        &sizes.interaction,
        seed,
    ));
    tree.commit(channel);

    let components = statement.components_with(&lookup, claimed, Some((&second, second_claimed)));
    let verifiers = components.verifiers();
    let air = Components {
        components: verifiers
            .iter()
            .map(|component| *component as &dyn Component)
            .collect(),
        n_preprocessed_columns: sizes.preprocessed.len(),
    };
    let batching = channel.draw_secure_felt();
    let mut ahead = channel.clone();
    let points: Vec<CirclePoint<SecureField>> = (0..profile.hardening.oods_points)
        .map(|_| CirclePoint::get_random_point(&mut ahead))
        .collect();
    let log_degree_bound = config.trace_lifting_log_size - profile.fri.log_blowup_factor;
    let sample_points = sample_points_at(
        &air,
        &points,
        log_degree_bound,
        false,
        N_PARTS * SECURE_EXTENSION_DEGREE,
        HIDING_MASK_COLUMNS,
    );
    let trace_points = TreeVec::new(sample_points.0[..3].to_vec());
    let samples = scheme.compute_samples_pairwise(&trace_points, config.trace_lifting_log_size);
    let trace_values = samples
        .as_cols_ref()
        .map_cols(|column| column.iter().map(|sample| sample.value).collect::<Vec<_>>());

    let targets: Vec<[SecureField; SECURE_EXTENSION_DEGREE]> = points
        .iter()
        .enumerate()
        .map(|(index, point)| {
            let values = sampled_values_at(&trace_values, index, points.len())
                .expect("the samples have their shape");
            composition_coordinates(&air, *point, &values, batching, log_degree_bound)
        })
        .collect();
    let mut parts: Vec<Vec<CircleCoefficients<SimdBackend>>> = (0..N_PARTS)
        .map(|part| {
            (0..SECURE_EXTENSION_DEGREE)
                .map(|coordinate| {
                    let label = [
                        b"SIMULATED/PART/".as_slice(),
                        &[part as u8, coordinate as u8],
                    ]
                    .concat();
                    uniform_poly(&label, log_degree_bound, seed)
                })
                .collect()
        })
        .collect();
    for coordinate in 0..SECURE_EXTENSION_DEGREE {
        let corrections: Vec<CircleCoefficients<SimdBackend>> = (0..8_u8)
            .map(|index| {
                let label = [
                    b"SIMULATED/CORRECTION/".as_slice(),
                    &[coordinate as u8, index],
                ]
                .concat();
                uniform_poly(&label, log_degree_bound, seed)
            })
            .collect();
        let missing: Vec<SecureField> = points
            .iter()
            .enumerate()
            .map(|(index, point)| {
                let opened: Vec<SecureField> = parts
                    .iter()
                    .map(|part| part[coordinate].eval_at_point(*point))
                    .collect();
                let reconstructed =
                    combine_composition_parts(&opened, *point, log_degree_bound - 1)
                        .expect("eight parts");
                targets[index][coordinate] - reconstructed
            })
            .collect();
        let scales = solve_base(&corrections, &points, &missing);
        for (correction, scale) in corrections.iter().zip(scales) {
            add_scaled(&mut parts[0][coordinate], correction, scale);
        }
    }
    let mut tree = scheme.tree_builder();
    tree.extend_polys(parts.into_iter().flatten());
    tree.extend_polys(
        (0..HIDING_MASK_COLUMNS as u8)
            .map(|index| uniform_poly(&[mask_label, &[index]].concat(), log_degree_bound, seed)),
    );
    tree.commit(channel);

    for _ in 0..points.len() {
        let _ = CirclePoint::<SecureField>::get_random_point(channel);
    }
    scheme.hardening = PcsHardening {
        mask_columns: HIDING_MASK_COLUMNS,
        periodicity_points: profile.hardening.oods_points,
        ..profile.hardening.pcs
    };
    let proof = scheme
        .prove_values(sample_points, channel, 0)
        .expect("the columns are low degree");
    GateProof {
        stark_proof: StarkProof(proof.proof),
        interaction_pow_nonce: 0,
        claimed_sums: claimed,
        second_claimed_sums: Some(second_claimed),
        hardening_nonces: HardeningNonces {
            composition: 0,
            pcs: proof.hardening_nonces,
        },
    }
}

/// Everything the verifier checks passes for a transcript that used no witness, under the same
/// challenges. That a real proof has the same distribution is the theorem of docs/tsp2/zk-protocol-spec.md;
/// this test checks that the simulator of that theorem produces what the verifier accepts.
#[test]
fn a_simulated_proof_without_a_witness_passes_every_check() {
    let fixture = fixture(21);
    let profile = quick_hardened();
    let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
    let seed = [0x51; 32];
    let proof = simulate(&statement, &fixture.public, profile, 77, &seed);
    let channel = &mut ProgrammedChannel::with_seed(77);
    let accepted = verify_gates_on::<ProgrammedMerkleChannel>(
        &statement,
        proof.clone(),
        &fixture.public,
        profile,
        root,
        channel,
    );
    assert_eq!(accepted, Ok(()), "the verifier refused the simulated proof");
    // Other challenges, and the real transcript with its proofs of work, refuse it.
    let channel = &mut ProgrammedChannel::with_seed(78);
    assert!(
        verify_gates_on::<ProgrammedMerkleChannel>(
            &statement,
            proof.clone(),
            &fixture.public,
            profile,
            root,
            channel
        )
        .is_err()
    );
    assert!(verify_gates(&statement, proof, &fixture.public, profile, root).is_err());
}

/// The relation the simulator relies on for the composition parts, checked on a real proof.
#[test]
fn the_composition_coordinates_of_a_real_proof_follow_from_its_trace_values() {
    let fixture = fixture(21);
    let profile = quick_hardened();
    let statement = GateStatement::with_blinding(&fixture.witnessed, profile.blinding)
        .expect("the program lays out");
    let channel = &mut ProgrammedChannel::with_seed(91);
    let inputs = GateProverInputs {
        wires: &fixture.wires,
        public: &fixture.public,
        blinding_seed: seed_bytes(5, 1),
        tamper: None,
        unchecked: false,
    };
    let proof = prove_gates_on::<ProgrammedMerkleChannel>(&statement, inputs, profile, channel)
        .expect("the proof is produced");

    let replay = &mut ProgrammedChannel::with_seed(91);
    let lookup = CommonLookupElements::draw(replay);
    let second = CommonLookupElements::draw(replay);
    let batching = replay.draw_secure_felt();
    let points: Vec<CirclePoint<SecureField>> = (0..2)
        .map(|_| CirclePoint::get_random_point(replay))
        .collect();
    let components = statement.components_with(
        &lookup,
        proof.claimed_sums,
        Some((&second, proof.second_claimed_sums.expect("hardened"))),
    );
    let verifiers = components.verifiers();
    let air = Components {
        components: verifiers
            .iter()
            .map(|component| *component as &dyn Component)
            .collect(),
        n_preprocessed_columns: statement.tree_sizes(true).preprocessed.len(),
    };
    let config = statement.pcs_config(profile.fri);
    let log_degree_bound = config.trace_lifting_log_size - profile.fri.log_blowup_factor;
    for (index, point) in points.iter().enumerate() {
        let values = sampled_values_at(&proof.stark_proof.sampled_values, index, 2)
            .expect("the samples have their shape");
        let coordinates =
            composition_coordinates(&air, *point, &values, batching, log_degree_bound);
        for (coordinate, expected) in coordinates.into_iter().enumerate() {
            let opened: Vec<SecureField> = (0..N_PARTS)
                .map(|part| values[3][part * SECURE_EXTENSION_DEGREE + coordinate][0])
                .collect();
            let reconstructed = combine_composition_parts(&opened, *point, log_degree_bound - 1)
                .expect("eight parts");
            assert_eq!(
                reconstructed, expected,
                "coordinate {coordinate} at point {index}"
            );
        }
    }
}

fn xor_residual(
    proof: &GateProof,
    statement: &GateStatement<'_>,
    first_column: usize,
    claimed: SecureField,
) -> SecureField {
    let columns = &proof.stark_proof.sampled_values[2];
    let qm31 = |first: usize, sample: usize| -> SecureField {
        SecureField::from_partial_evals(std::array::from_fn(|coordinate| {
            columns[first + coordinate][sample]
        }))
    };
    let batch = qm31(first_column, 0);
    let previous = qm31(first_column + SECURE_EXTENSION_DEGREE, 0);
    let current = qm31(first_column + SECURE_EXTENSION_DEGREE, 1);
    let rows = SecureField::from(BaseField::from(1_u32 << statement.layout.xor_log()));
    current - previous - batch + claimed * rows.inverse()
}

/// In the hardened profile it changes.
#[test]
fn only_the_hardened_profile_hides_the_second_batch_of_the_xor_lookups() {
    let fixture = fixture(21);
    let residuals =
        |profile: GateProfile, instances: usize, gate_range_columns: usize| -> Vec<SecureField> {
            let statement = GateStatement::with_blinding(&fixture.witnessed, profile.blinding)
                .expect("the program lays out");
            assert!(
                !statement.layout.xors.is_empty(),
                "the fixture has xor rows"
            );
            (1..=2_u64)
                .flat_map(|seed| {
                    let channel = &mut ProgrammedChannel::with_seed(13);
                    let inputs = GateProverInputs {
                        wires: &fixture.wires,
                        public: &fixture.public,
                        blinding_seed: seed_bytes(seed, 2),
                        tamper: None,
                        unchecked: false,
                    };
                    let proof = prove_gates_on::<ProgrammedMerkleChannel>(
                        &statement, inputs, profile, channel,
                    )
                    .expect("the proof is produced");
                    let mut values = vec![xor_residual(
                        &proof,
                        &statement,
                        gate_range_columns,
                        proof.claimed_sums[2],
                    )];
                    if instances == 2 {
                        let second = proof.second_claimed_sums.expect("hardened")[2];
                        values.push(xor_residual(
                            &proof,
                            &statement,
                            gate_range_columns + 8,
                            second,
                        ));
                    }
                    values
                })
                .collect()
        };
    let production = residuals(quick_fri().into(), 1, 8);
    assert_ne!(production[0], zero(), "the residual carries the witness");
    assert_eq!(
        production[0], production[1],
        "the production residual changed with the blinding"
    );
    let hardened = residuals(quick_hardened(), 2, 16);
    assert_ne!(
        hardened[0], hardened[2],
        "the residual of the first instance kept its value"
    );
    assert_ne!(
        hardened[1], hardened[3],
        "the residual of the second instance kept its value"
    );
}

#[test]
fn degenerate_challenges_stop_before_proof_release() {
    use super::proving::AttemptError;
    let fixture = fixture(21);
    let profile = quick_hardened();
    let statement = GateStatement::with_blinding(&fixture.witnessed, profile.blinding).unwrap();
    let attempt = |channel: &mut ProgrammedChannel| {
        let inputs = GateProverInputs {
            wires: &fixture.wires,
            public: &fixture.public,
            blinding_seed: seed_bytes(5, 1),
            tamper: None,
            unchecked: false,
        };
        prove_gates_on::<ProgrammedMerkleChannel>(&statement, inputs, profile, channel)
    };
    // Two lookup slopes, then the common mask coefficient.
    for index in 1..=3 {
        let mut channel = ProgrammedChannel::with_seed(91);
        channel.zero_last_on = Some(index);
        assert!(matches!(
            attempt(&mut channel),
            Err(AttemptError::Degenerate)
        ));
        assert_eq!(channel.batch, index.max(2));
    }
    for index in [2, 3] {
        let mut channel = ProgrammedChannel::with_seed(91);
        channel.zero_scalar = Some(index);
        assert!(matches!(
            attempt(&mut channel),
            Err(AttemptError::Degenerate)
        ));
        assert_eq!(channel.scalar, index);
    }
    let proof = attempt(&mut ProgrammedChannel::with_seed(91)).unwrap();
    let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
    verify_gates_on::<ProgrammedMerkleChannel>(
        statement.shape(),
        proof,
        &fixture.public,
        profile,
        root,
        &mut ProgrammedChannel::with_seed(91),
    )
    .unwrap();
}
