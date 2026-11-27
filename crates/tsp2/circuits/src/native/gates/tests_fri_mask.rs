//! Check the FRI mask rank condition from `docs/tsp2/zk-protocol-spec.md`.
//! Sample the image of the mask and of the masked input under one set of
//! challenges. The latter may add only one dimension per queried point.

mod samples;
mod transcripts;

use std::time::Instant;

use circuit_common::N_RESERVED;
use circuit_verifier::relations::CommonLookupElements;
use circuits::context::{Context, U_VAR_IDX};
use rayon::prelude::*;
use stwo::{
    core::{
        channel::Channel,
        circle::CirclePoint,
        fields::{
            FieldExpOps,
            m31::{BaseField, M31, P},
            qm31::{QM31, SECURE_EXTENSION_DEGREE, SecureField},
        },
        fri::FriConfig,
        pcs::{
            TreeVec,
            quotients::{BatchingCoefficients, PointSample, draw_independent_coefficients},
        },
        poly::circle::CanonicCoset,
        verifier::HIDING_MASK_COLUMNS,
    },
    prover::{
        backend::{
            Column,
            simd::{SimdBackend, column::BaseColumn},
        },
        fri::FriProver,
        pcs::quotient_ops::compute_fri_quotients,
        poly::{
            BitReversedOrder,
            circle::{CircleCoefficients, CircleEvaluation, PolyOps, SecureEvaluation},
            twiddles::TwiddleTree,
        },
        secure_column::SecureColumnByCoords,
    },
};

use self::{
    samples::{Echelon, Uniform},
    transcripts::{FriOnly, Recording, RecordingMerkleChannel, Replay},
};
use super::{
    GateProfile, GateProof, GateProverInputs, GateStatement, lay_out_with, lower,
    proving::prove_gates_on,
    q1_profile,
    tests_proof::{fixture, quick_hardened},
    tests_simulator::{ProgrammedChannel, simulate_with_mask, uniform_poly},
    verify_gates,
};
use crate::{
    native::sha512::blinding_values,
    relation::{
        merkle_limbs::{MerkleGadget, with_merkle_gadget},
        segmented::{
            build_segmented_full_relation_assignment_without_blinding_in_context,
            witness_from_input,
        },
    },
};

/// The composition tree, whose last four columns are the coordinates of the mask.
const COMPOSITION_TREE: usize = 3;

fn zero() -> SecureField {
    SecureField::from(M31::from(0_u32))
}

fn unit(coordinate: usize) -> SecureField {
    let mut units = [M31::from(0_u32); SECURE_EXTENSION_DEGREE];
    units[coordinate] = M31::from(1_u32);
    SecureField::from_m31_array(units)
}

/// `x -> x^p`, `times` times.
fn frobenius(mut value: SecureField, times: usize) -> SecureField {
    for _ in 0..times {
        value = value.pow(u128::from(P));
    }
    value
}

/// Linear observations from one proof sample.
struct Revealed {
    positions: Vec<usize>,
    /// The four coordinates of a mask at `z_1`, as the proof samples them; empty for an input.
    at_z1: Vec<SecureField>,
    /// A mask at the four conjugates of `z_1`; empty for an input.
    conjugates: Vec<SecureField>,
    /// The sample at the query positions.
    opened: Vec<SecureField>,
    fri: Vec<SecureField>,
}

impl Revealed {
    /// A mask's row over all functionals; the entries of the input at the queries stay zero.
    fn mask_row(self) -> Vec<SecureField> {
        let queries = self.opened.len();
        let mut row = self.conjugates;
        row.extend(self.opened);
        row.extend(std::iter::repeat_n(zero(), queries));
        row.extend(self.fri);
        row
    }

    /// An input's row over all functionals; the entries of the mask stay zero.
    fn input_row(self) -> Vec<SecureField> {
        let mut row = vec![zero(); SECURE_EXTENSION_DEGREE + self.opened.len()];
        row.extend(self.opened);
        row.extend(self.fri);
        row
    }
}

/// The challenges of one proof that what it reveals of the FRI input depends on, and its sizes.
struct Setup<C> {
    z1: CirclePoint<SecureField>,
    /// The batching coefficients of the four mask coordinates, `gamma` times the QM31 basis.
    mask_coefficients: Vec<SecureField>,
    /// The transcript just before the first folding challenge.
    folding: C,
    fri: FriConfig,
    lifting_log_size: u32,
    points: usize,
    twiddles: TwiddleTree<SimdBackend>,
}

impl<C: Channel> Setup<C> {
    /// Draws what `prove_gates_on` draws before the first folding challenge, in its order: two
    /// LogUp instances, the composition coefficient, the out-of-domain points, then one batching
    /// coefficient per batched sample of `proof`, the mask's four last.
    fn new(mut channel: C, proof: &GateProof, points: usize) -> Self {
        let _ = CommonLookupElements::draw(&mut channel);
        let _ = CommonLookupElements::draw(&mut channel);
        let _ = channel.draw_secure_felt();
        let oods: Vec<CirclePoint<SecureField>> = (0..points)
            .map(|_| {
                CirclePoint::try_get_random_point(&mut channel).expect("the draw maps to a point")
            })
            .collect();
        let terms: Vec<usize> = proof
            .stark_proof
            .sampled_values
            .iter()
            .flatten()
            .map(Vec::len)
            .collect();
        let BatchingCoefficients::Independent(coefficients) =
            draw_independent_coefficients(&mut channel, &terms, HIDING_MASK_COLUMNS, points)
        else {
            unreachable!("a hiding proof batches with independent coefficients")
        };
        let config = proof.stark_proof.config;
        let lifting_log_size = config.trace_lifting_log_size;
        Self {
            z1: oods[0],
            mask_coefficients: coefficients[coefficients.len() - HIDING_MASK_COLUMNS..].to_vec(),
            folding: channel,
            fri: config.fri_config,
            lifting_log_size,
            points,
            twiddles: SimdBackend::precompute_twiddles(
                CanonicCoset::new(lifting_log_size)
                    .circle_domain()
                    .half_coset,
            ),
        }
    }

    /// The coefficients of a mask or an input: the FRI degree bound.
    fn log_size(&self) -> u32 {
        self.lifting_log_size - self.fri.log_blowup_factor
    }

    fn evaluate(
        &self,
        polys: &[CircleCoefficients<SimdBackend>; 4],
    ) -> Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
        let domain = CanonicCoset::new(self.lifting_log_size).circle_domain();
        polys
            .iter()
            .map(|poly| poly.evaluate_with_twiddles(domain, &self.twiddles))
            .collect()
    }

    /// `gamma Q(R)`, the share of the mask in the FRI input, by the prover's quotient code.
    fn mask_input(
        &self,
        columns: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
        at_z1: &[SecureField],
    ) -> SecureEvaluation<SimdBackend, BitReversedOrder> {
        let samples = TreeVec::new(vec![
            at_z1
                .iter()
                .map(|&value| {
                    vec![PointSample {
                        point: self.z1,
                        value,
                    }]
                })
                .collect(),
        ]);
        compute_fri_quotients(
            &TreeVec::new(vec![columns.iter().collect()]),
            &samples,
            BatchingCoefficients::Independent(self.mask_coefficients.clone()),
            self.lifting_log_size,
            self.points,
            &self.twiddles,
            self.fri.log_blowup_factor,
        )
    }

    /// The query positions, the FRI witnesses of every layer and the last-layer coefficients of
    /// `input`, and the transcript after the queries. FRI refuses an input above its degree bound,
    /// so a wrong sample of the mask stops here.
    fn fri_values(
        &self,
        input: &SecureEvaluation<SimdBackend, BitReversedOrder>,
    ) -> (Vec<usize>, Vec<SecureField>, C) {
        let mut channel = self.folding.clone();
        let mut no_grinding = |_: &mut C, _: u32| -> u64 { unreachable!("no fold grinds here") };
        let prover = FriProver::<SimdBackend, FriOnly<C>>::commit_with_fold_pow(
            &mut channel,
            self.fri,
            input,
            &self.twiddles,
            &[],
            &mut no_grinding,
        );
        let decommitted = prover.decommit(&mut channel);
        let proof = decommitted.fri_proof.proof;
        let mut values = proof.first_layer.fri_witness;
        for layer in proof.inner_layers {
            values.extend(layer.fri_witness);
        }
        values.extend(proof.last_layer_poly.iter().copied());
        (decommitted.query_positions, values, channel)
    }

    fn mask_values(&self, mask: &[CircleCoefficients<SimdBackend>; 4]) -> Revealed {
        let columns = self.evaluate(mask);
        let at_z1: Vec<SecureField> = mask
            .iter()
            .map(|poly| poly.eval_at_point(self.z1))
            .collect();
        let conjugates = (0..SECURE_EXTENSION_DEGREE)
            .map(|times| {
                at_z1
                    .iter()
                    .enumerate()
                    .map(|(coordinate, value)| unit(coordinate) * frobenius(*value, times))
                    .sum::<SecureField>()
            })
            .collect();
        let (positions, fri, _) = self.fri_values(&self.mask_input(&columns, &at_z1));
        let opened = positions
            .iter()
            .map(|&position| {
                SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    columns[coordinate].values.at(position)
                }))
            })
            .collect();
        Revealed {
            positions,
            at_z1,
            conjugates,
            opened,
            fri,
        }
    }

    fn input_values(&self, input: &[CircleCoefficients<SimdBackend>; 4]) -> Revealed {
        let columns = self.evaluate(input);
        let domain = columns[0].domain;
        let evaluation = SecureEvaluation::<SimdBackend, BitReversedOrder>::new(
            domain,
            SecureColumnByCoords {
                columns: std::array::from_fn(|coordinate| columns[coordinate].values.clone()),
            },
        );
        let (positions, fri, _) = self.fri_values(&evaluation);
        let opened = positions
            .iter()
            .map(|&position| {
                SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    columns[coordinate].values.at(position)
                }))
            })
            .collect();
        Revealed {
            positions,
            at_z1: Vec::new(),
            conjugates: Vec::new(),
            opened,
            fri,
        }
    }
}

/// The ranks the criterion compares.
#[derive(Debug)]
struct Ranks {
    queries: usize,
    fri_values: usize,
    /// Four conjugates, the query positions for the mask and for the input, the FRI values.
    functionals: usize,
    mask: usize,
    joint: usize,
    masks_sampled: usize,
    inputs_sampled: usize,
}

impl Ranks {
    /// Linear relations among what a proof reveals of the mask: the checks of the FRI code.
    fn mask_relations(&self) -> usize {
        SECURE_EXTENSION_DEGREE + self.queries + self.fri_values - self.mask
    }

    /// Checks that input dependence is confined to the queried values.
    fn input_hidden(&self) -> bool {
        self.joint == self.mask + self.queries
    }
}

fn threads() -> usize {
    std::env::var("TSP2_Z4_THREADS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8)
}

/// Spans the image of the mask's functionals with uniform masks until a whole batch adds nothing,
/// then adds as many uniform inputs as there are query positions, and eight more.
fn ranks<C: Channel + Send + Sync>(setup: &Setup<C>, stream: u64, label: &str) -> Ranks {
    let threads = threads();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("a thread pool");
    let started = Instant::now();
    let log_size = setup.log_size();
    let reference = setup.mask_values(&Uniform::new(stream, 0).polynomials(log_size));
    let positions = reference.positions.clone();
    let (queries, fri_values) = (positions.len(), reference.fri.len());
    let mut basis = Echelon::default();
    basis.extend(vec![reference.mask_row()], &pool);
    let batch = 4 * threads;
    let mut masks_sampled = 1;
    loop {
        let rows: Vec<Vec<SecureField>> = pool.install(|| {
            (masks_sampled..masks_sampled + batch)
                .into_par_iter()
                .map(|index| {
                    let revealed =
                        setup.mask_values(&Uniform::new(stream, index).polynomials(log_size));
                    assert_eq!(revealed.positions, positions, "the queries moved");
                    revealed.mask_row()
                })
                .collect()
        });
        masks_sampled += batch;
        let added = basis.extend(rows, &pool);
        eprintln!(
            "TSP2_Z4 {label}: {masks_sampled} masks, rank {} of {} ({} s)",
            basis.rank(),
            SECURE_EXTENSION_DEGREE + queries + fri_values,
            started.elapsed().as_secs()
        );
        if added == 0 {
            break;
        }
    }
    let mask = basis.rank();
    let inputs_sampled = queries + 8;
    let rows: Vec<Vec<SecureField>> = pool.install(|| {
        (0..inputs_sampled)
            .into_par_iter()
            .map(|index| {
                let revealed =
                    setup.input_values(&Uniform::new(!stream, index).polynomials(log_size));
                assert_eq!(revealed.positions, positions, "the queries moved");
                revealed.input_row()
            })
            .collect()
    });
    basis.extend(rows, &pool);
    Ranks {
        queries,
        fri_values,
        functionals: SECURE_EXTENSION_DEGREE + 2 * queries + fri_values,
        mask,
        joint: basis.rank(),
        masks_sampled,
        inputs_sampled,
    }
}

fn report(label: &str, ranks: &Ranks, started: Instant) {
    eprintln!(
        "TSP2_Z4 {label}: functionals={} queries={} fri_values={} mask_rank={} mask_relations={} \
         joint_rank={} masks={} inputs={} input_hidden={} elapsed_s={}",
        ranks.functionals,
        ranks.queries,
        ranks.fri_values,
        ranks.mask,
        ranks.mask_relations(),
        ranks.joint,
        ranks.masks_sampled,
        ranks.inputs_sampled,
        ranks.input_hidden(),
        started.elapsed().as_secs()
    );
}

/// The FRI witnesses of every layer and the last-layer coefficients of a proof.
fn fri_values_of(proof: &GateProof) -> Vec<SecureField> {
    let fri = &proof.stark_proof.fri_proof;
    let mut values = fri.first_layer.fri_witness.clone();
    for layer in &fri.inner_layers {
        values.extend(&layer.fri_witness);
    }
    values.extend(fri.last_layer_poly.iter());
    values
}

/// The proof samples the mask's coordinates once each at `z_1` and opens them at the query
/// positions as `revealed` has them.
fn check_mask_openings(proof: &GateProof, revealed: &Revealed) {
    let sampled = &proof.stark_proof.sampled_values[COMPOSITION_TREE];
    let queried = &proof.stark_proof.queried_values[COMPOSITION_TREE];
    let first = sampled.len() - HIDING_MASK_COLUMNS;
    for coordinate in 0..HIDING_MASK_COLUMNS {
        assert_eq!(
            sampled[first + coordinate],
            vec![revealed.at_z1[coordinate]],
            "the sample of mask coordinate {coordinate}"
        );
        let opened: Vec<BaseField> = revealed
            .opened
            .iter()
            .map(|value| value.to_m31_array()[coordinate])
            .collect();
        assert_eq!(
            queried[first + coordinate],
            opened,
            "the opened rows of mask coordinate {coordinate}"
        );
    }
}

/// Two simulated proofs that differ in the mask alone: each samples and opens its mask as the rank
/// test computes it, and their FRI values differ by the difference of the masks' FRI values.
fn check_simulated_masks(statement: &GateStatement<'_>, public: &[QM31], profile: GateProfile) {
    let challenges = 77;
    let seed = [0x52; 32];
    let labels = [b"Z4/MASK/A/".as_slice(), b"Z4/MASK/B/".as_slice()];
    let proofs = labels
        .map(|label| simulate_with_mask(statement, public, profile, challenges, &seed, label));
    let setup = Setup::new(
        ProgrammedChannel::with_seed(challenges),
        &proofs[0],
        profile.hardening.oods_points,
    );
    let revealed = labels.map(|label| {
        let mask = std::array::from_fn(|index| {
            uniform_poly(&[label, &[index as u8]].concat(), setup.log_size(), &seed)
        });
        setup.mask_values(&mask)
    });
    for (proof, revealed) in proofs.iter().zip(&revealed) {
        check_mask_openings(proof, revealed);
    }
    let in_proofs: Vec<SecureField> = fri_values_of(&proofs[0])
        .into_iter()
        .zip(fri_values_of(&proofs[1]))
        .map(|(first, second)| first - second)
        .collect();
    let in_samples: Vec<SecureField> = revealed[0]
        .fri
        .iter()
        .zip(&revealed[1].fri)
        .map(|(first, second)| *first - *second)
        .collect();
    assert_eq!(
        in_proofs, in_samples,
        "the FRI values moved otherwise than the masks'"
    );
    assert!(
        in_proofs.iter().any(|value| *value != zero()),
        "the mask did not move the FRI values"
    );
}

/// The mask `prove_gates_on` draws from `seed`: its four coordinates come right after the
/// randomizers of the composition parts, `parts/2 + parts/4 + [parts = 8]` draws a coordinate.
fn prover_mask(
    seed: &[u8; 32],
    parts: usize,
    log_size: u32,
) -> [CircleCoefficients<SimdBackend>; 4] {
    let first = SECURE_EXTENSION_DEGREE * (parts / 2 + parts / 4 + usize::from(parts == 8));
    std::array::from_fn(|coordinate| {
        let mut label = b"TSP2/NATIVE-GATE/MASK/".to_vec();
        label.extend_from_slice(&((first + coordinate) as u64).to_le_bytes());
        CircleCoefficients::new(
            blinding_values(&label, seed, 1 << log_size)
                .into_iter()
                .map(BaseField::from_u32_unchecked)
                .collect::<BaseColumn>(),
        )
    })
}

/// The statement, wires and public outputs of the transfer the node built
/// (`protocol/test-vectors/tsp2-node-transfer.json`), laid out as `prove_transfer` lays it out.
fn with_node_transfer(job: impl FnOnce(&GateStatement<'_>, &[M31], &[QM31])) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../protocol/test-vectors/tsp2-node-transfer.json");
    let input: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("the node's prover input"))
            .expect("the prover input is JSON");
    let mut state = 0x7a34_u64;
    let mut random = |bytes: &mut [u8]| {
        for byte in bytes {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = (state >> 56) as u8;
        }
    };
    let (witness, boundary) =
        witness_from_input(&input, &mut random).expect("the node's transfer opens");
    let assignment = with_merkle_gadget(MerkleGadget::Limbs, || {
        build_segmented_full_relation_assignment_without_blinding_in_context(
            Context::<QM31>::new(N_RESERVED),
            witness,
            boundary,
        )
    });
    let values = assignment.values();
    let values: Vec<QM31> = (0..values.len()).map(|index| values[index]).collect();
    let public: Vec<QM31> = assignment
        .circuit()
        .output
        .iter()
        .filter(|gate| gate.in0 != U_VAR_IDX)
        .map(|gate| values[gate.in0])
        .collect();
    let program = lower(&assignment).expect("the transfer lowers");
    drop(assignment);
    let wires = program.wire_values(&values);
    assert_eq!(
        program.first_violation(&wires),
        None,
        "the transfer violates its relation"
    );
    let layout = lay_out_with(&program, q1_profile().blinding).expect("the transfer lays out");
    let statement = GateStatement::with_layout(&program, layout);
    job(&statement, &wires, &public);
}

fn worker(job: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name("tsp2-z4".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(job)
        .expect("start the worker")
        .join()
        .expect("the worker panicked");
}

#[test]
fn two_simulated_proofs_that_differ_in_the_mask_differ_by_what_the_samples_compute() {
    let fixture = fixture(21);
    let profile = quick_hardened();
    let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out");
    check_simulated_masks(&statement, &fixture.public, profile);
}

#[test]
fn the_fri_values_of_a_small_proof_depend_on_its_input_only_at_the_queries() {
    let started = Instant::now();
    let fixture = fixture(21);
    let profile = quick_hardened();
    let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out");
    let proof = simulate_with_mask(
        &statement,
        &fixture.public,
        profile,
        77,
        &[0x52; 32],
        b"Z4/",
    );
    let setup = Setup::new(
        ProgrammedChannel::with_seed(77),
        &proof,
        profile.hardening.oods_points,
    );
    let ranks = ranks(&setup, 0x77, "small");
    report("small", &ranks, started);
    assert!(
        ranks.input_hidden(),
        "the FRI values reveal more of the input: {ranks:?}"
    );
}

#[test]
#[ignore = "qualification-only: two simulated proofs at the size of a transfer"]
fn two_simulated_transfer_proofs_that_differ_in_the_mask_differ_by_what_the_samples_compute() {
    worker(|| {
        with_node_transfer(|statement, _, public| {
            check_simulated_masks(statement, public, q1_profile());
        });
    });
}

/// Z4 on the challenges of a real transfer proof, recorded from its SHAKE256 transcript; the
/// proof verifies, and the mask its prover drew is sampled and opened as the test computes it.
#[test]
#[ignore = "qualification-only: a transfer proof and about 7,500 FRI runs of its size"]
fn the_fri_values_of_a_transfer_proof_depend_on_its_input_only_at_the_queries() {
    worker(|| {
        let started = Instant::now();
        with_node_transfer(|statement, wires, public| {
            let profile = q1_profile();
            let seed = [0x5a; 32];
            let inputs = GateProverInputs {
                wires,
                public,
                blinding_seed: seed,
                tamper: None,
                unchecked: false,
            };
            let mut recording = Recording::default();
            let proof = prove_gates_on::<RecordingMerkleChannel>(
                statement,
                inputs,
                profile,
                &mut recording,
            )
            .expect("the transfer is proved");
            let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
            verify_gates(statement, proof.clone(), public, profile, root)
                .expect("the proof verifies");
            eprintln!(
                "TSP2_Z4 transfer: proved and verified, {} draws ({} s)",
                recording.draws.len(),
                started.elapsed().as_secs()
            );

            let setup = Setup::new(
                Replay::new(recording.draws),
                &proof,
                profile.hardening.oods_points,
            );
            let parts = (proof.stark_proof.sampled_values[COMPOSITION_TREE].len()
                - HIDING_MASK_COLUMNS)
                / SECURE_EXTENSION_DEGREE;
            let mask = prover_mask(&seed, parts, setup.log_size());
            let revealed = setup.mask_values(&mask);
            check_mask_openings(&proof, &revealed);
            let columns = setup.evaluate(&mask);
            let (_, _, rest) = setup.fri_values(&setup.mask_input(&columns, &revealed.at_z1));
            assert_eq!(
                rest.remaining(),
                0,
                "the proof drew challenges after its queries"
            );
            drop(proof);

            let ranks = ranks(&setup, 0x5a5a, "transfer");
            report("transfer", &ranks, started);
            assert!(
                ranks.input_hidden(),
                "the FRI values reveal more of the input: {ranks:?}"
            );
        });
    });
}
