use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::{
        fields::{
            m31::{BaseField, M31},
            qm31::{QM31, SecureField},
        },
        fri::FriConfig,
    },
    tracing::SpanAccumulator,
};
use tracing_subscriber::layer::SubscriberExt;

use super::*;
use crate::{
    capsule::witness::TSP2_CAPSULE_NONCE_OFFSET,
    hash::shake256::Shake256384Hash,
    native::blinding::{Blinding, ComponentBlinding},
    native::gates::encoding::{VerifierKey, decode_proof, encode_proof},
    native::gates::release::verify_private_transfer,
    native::gates::{
        GateProfile, GateProgram, GateProof, GateProverInputs, GateStatement, audit,
        component_violations, fresh_blinding_seed, lay_out_with, lookup_violations, lower,
        production_fri_config, prove_gates, q1_profile, row_shapes, verify_gates, wide_shapes,
        wire_occurrences,
    },
    relation::merkle_limbs::{MerkleGadget, with_merkle_gadget},
};

fn worker(name: &str, job: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(64 * 1024 * 1024)
        .spawn(job)
        .expect("start the worker")
        .join()
        .expect("the worker panicked");
}

fn scalar_assignment(
    witness: SegmentedFullRelationWitness,
    boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<QM31> {
    with_merkle_gadget(MerkleGadget::Limbs, || {
        build_segmented_full_relation_assignment_without_blinding_in_context(
            Context::<QM31>::new(N_RESERVED),
            witness,
            boundary,
        )
    })
}

/// The circuit shape from the public statement alone: no witness value enters.
fn verifier_topology() -> GateProgram {
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim = with_merkle_gadget(MerkleGadget::Limbs, || {
        constrain_segmented_full_relation(&mut context, witness, &boundary)
    });
    let public_output = [NoValue; N_RESERVED].guess(&mut context);
    for (derived, expected) in claim.into_iter().zip(public_output.iter().copied()) {
        eq(&mut context, derived, expected);
    }
    context.set_outputs(&public_output);
    lower(&context.finalize(false)).expect("the topology lowers")
}

/// Derives expected public outputs from the authenticated statement.
fn expected_public(boundary: &FullRelationDirectPublicBoundary) -> Vec<QM31> {
    Tsp2StatementDigestBinding::from_sha384_digest(*boundary.statement_digest())
        .words()
        .to_vec()
}

fn values_of(context: &FinalizedContext<QM31>) -> Vec<QM31> {
    let values = context.values();
    (0..values.len()).map(|index| values[index]).collect()
}

struct Witnessed {
    program: GateProgram,
    wires: Vec<M31>,
    public: Vec<QM31>,
    row_violation: Option<usize>,
    component_violations: Vec<String>,
}

fn witnessed(
    witness: SegmentedFullRelationWitness,
    boundary: FullRelationDirectPublicBoundary,
) -> Witnessed {
    witnessed_from(scalar_assignment(witness, boundary))
}

/// The lowered program of any relation's assignment, its wires and the outputs the prover claims.
fn witnessed_from(assignment: FinalizedContext<QM31>) -> Witnessed {
    let values = values_of(&assignment);
    let public = assignment
        .circuit()
        .output
        .iter()
        .filter(|gate| gate.in0 != circuits::context::U_VAR_IDX)
        .map(|gate| values[gate.in0])
        .collect();
    let program = lower(&assignment).expect("the circuit lowers");
    drop(assignment);
    let wires = program.wire_values(&values);
    let row_violation = program.first_violation(&wires);
    let component_violations = component_violations(&program, &wires);
    Witnessed {
        program,
        wires,
        public,
        row_violation,
        component_violations,
    }
}

/// The verifier's statement and root; the prover gets its own copy of the layout.
struct Verifier {
    program: GateProgram,
    root: Shake256384Hash,
    profile: GateProfile,
}

impl Verifier {
    fn new(profile: GateProfile) -> Self {
        Self::with_program(verifier_topology(), profile)
    }

    /// The verifier of any circuit, from its topology.
    fn with_program(program: GateProgram, profile: GateProfile) -> Self {
        let statement =
            GateStatement::with_blinding(&program, profile.blinding).expect("the program lays out");
        let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
        Self {
            program,
            root,
            profile,
        }
    }

    fn key(&self) -> VerifierKey {
        let statement = GateStatement::with_blinding(&self.program, self.profile.blinding)
            .expect("the program lays out");
        VerifierKey {
            shape: statement.shape().clone(),
            preprocessed_root: self.root,
        }
    }

    fn verify(&self, proof: GateProof, public: &[QM31]) -> Result<(), String> {
        let statement = GateStatement::with_blinding(&self.program, self.profile.blinding)
            .expect("the program lays out");
        verify_gates(&statement, proof, public, self.profile, self.root)
    }
}

fn prove(
    mut witnessed: Witnessed,
    seed: [u8; 32],
    unchecked: bool,
    profile: GateProfile,
) -> GateProof {
    let layout = lay_out_with(&witnessed.program, profile.blinding).expect("the program lays out");
    witnessed.program.rows = Vec::new();
    witnessed.program.forms = Vec::new();
    witnessed.program.origins = Vec::new();
    witnessed.program.definitions = Vec::new();
    witnessed.program.wide = Default::default();
    witnessed.program.digits = Default::default();
    witnessed.program.composites = Vec::new();
    let statement = GateStatement::with_layout(&witnessed.program, layout);
    let inputs = GateProverInputs {
        wires: &witnessed.wires,
        public: &witnessed.public,
        blinding_seed: seed,
        tamper: None,
        unchecked,
    };
    prove_gates(&statement, inputs, profile).expect("the proof object is produced")
}

/// Exports the exact unchecked wire proof for a separate stable pinned-verifier replay.
fn export_unchecked_case(
    class: &str,
    ordinal: usize,
    case_name: &str,
    digest: &[u8; 48],
    proof: &GateProof,
    profile: GateProfile,
) {
    use std::io::Write;

    let Some(directory) = std::env::var_os("TSP2_SCALAR_ARTIFACTS") else {
        return;
    };
    if profile != q1_profile() {
        return;
    }
    assert!(matches!(
        class,
        "transfer" | "enter-1" | "enter-2" | "exit-1" | "exit-2"
    ));
    assert!(!case_name.contains('\t') && !case_name.contains('\n') && !case_name.contains('\r'));
    let directory = std::path::Path::new(&directory);
    let proof_name = format!("unchecked-{class}-{ordinal:04}-proof.bin");
    let bytes = encode_proof(proof, &profile).expect("the unchecked Q1 proof encodes");
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(&proof_name))
        .expect("create a new unchecked proof artifact");
    output.write_all(&bytes).expect("write the unchecked proof");
    output.sync_all().expect("persist the unchecked proof");
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if ordinal == 0 {
        options.create_new(true);
    } else {
        options.append(true);
    }
    let mut manifest = options
        .open(directory.join(format!("unchecked-{class}.tsv")))
        .expect("open the owned unchecked proof manifest");
    if ordinal == 0 {
        writeln!(
            manifest,
            "class\tordinal\tcase\tstatement_digest\tproof_file\texpected"
        )
        .expect("write the unchecked manifest header");
    }
    let digest_hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    writeln!(
        manifest,
        "{class}\t{ordinal}\t{case_name}\t{digest_hex}\t{proof_name}\treject"
    )
    .expect("write the unchecked manifest row");
    manifest.sync_all().expect("persist the unchecked manifest");
}

/// Functional runs may lower every proof of work to one bit, measurements may override the query
/// count.
fn fri_profile() -> GateProfile {
    fri_profile_with(&profile_name())
}

fn profile_name() -> String {
    std::env::var("TSP2_SCALAR_PROFILE").unwrap_or_else(|_| "q1".to_owned())
}

/// Blinding for `queries` queries at two out-of-domain points: the counts of docs/tsp2/zk-protocol-spec.md with
/// `F = 8 + queries`, in the address groups of Q1.
fn blinding_for(queries: usize) -> Blinding {
    let f = 8 + queries;
    let (running, difference) = (2 * f + 1, 2 * f + 3);
    let sizes = |base_rows, pairs, claims, address_groups| ComponentBlinding {
        base_rows,
        pairs,
        claims,
        address_groups,
    };
    Blinding {
        gate: sizes(f + 1, 4 * running + 4, 4, 4),
        range: sizes(f + 1, 8 * running + 8, 8, 8),
        xor: sizes(f + 1, 2 * running + 2 * difference + 2, 2, 2),
        xor_running_pairs: 2 * running,
        table: sizes(0, 9 * difference + 8, 8, 9),
        sha: sizes(6 * f + 1, 2 * difference + 1, 1, 2),
        keccak: sizes(11 * f + 1, 2 * difference + 1, 1, 2),
        sink: sizes(f + 1, 2 * running, 0, 2),
    }
}

/// Only `q1` is a protocol; the others are measured, never accepted by `release`.
fn study_profile(name: &str) -> Option<GateProfile> {
    let q1 = q1_profile();
    let with =
        |log_blowup: u32, queries: usize, composition: u32, batching: u32, folds: [u32; 5]| {
            let mut profile = q1;
            profile.fri = FriConfig::new(q1.fri.pow_bits, 0, log_blowup, queries, q1.fri.fold_step);
            profile.hardening.composition_pow_bits = composition;
            profile.hardening.pcs.batching_pow_bits = batching;
            let mut fold_bits = [0; 8];
            fold_bits[..5].copy_from_slice(&folds);
            profile.hardening.pcs.fold_pow_bits = fold_bits;
            profile.blinding = if queries == q1.fri.n_queries {
                q1.blinding
            } else {
                blinding_for(queries)
            };
            profile
        };
    match name {
        // At least 130 bits in every round: two more bits of work, three more queries.
        "q1-reserve" => Some(with(2, 154, 15, 27, [27, 23, 19, 15, 11])),
        // At least 128.09 bits in every round with a larger blowup and fewer queries.
        "q1-blowup8" => Some(with(3, 123, 13, 27, [26, 22, 18, 14, 10])),
        "q1-blowup16" => Some(with(4, 112, 13, 28, [27, 23, 19, 15, 11])),
        _ => None,
    }
}

fn fri_profile_with(name: &str) -> GateProfile {
    let mut profile = match name {
        "q1" => q1_profile(),
        other => study_profile(other).unwrap_or_else(|| GateProfile::from(production_fri_config())),
    };
    let low_pow = std::env::var_os("TSP2_SCALAR_LOW_POW").is_some();
    if low_pow {
        let hardening = &mut profile.hardening;
        hardening.composition_pow_bits = hardening.composition_pow_bits.min(1);
        hardening.pcs.batching_pow_bits = hardening.pcs.batching_pow_bits.min(1);
        for bits in &mut hardening.pcs.fold_pow_bits {
            *bits = (*bits).min(1);
        }
    }
    let config = profile.fri;
    let pow_bits = if low_pow { 1 } else { config.pow_bits };
    let n_queries = std::env::var("TSP2_SCALAR_QUERIES").map_or(config.n_queries, |value| {
        value.parse().expect("TSP2_SCALAR_QUERIES is a number")
    });
    profile.fri = FriConfig::new(
        pow_bits,
        config.log_last_layer_degree_bound,
        config.log_blowup_factor,
        n_queries,
        config.fold_step,
    );
    profile
}

#[test]
#[ignore = "qualification-only: lowers and audits the complete circuit"]
fn complete_relation_lowers_to_audited_scalar_rows() {
    worker("tsp2-lowering", || {
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let assignment = scalar_assignment(witness, boundary);
        assignment.circuit().check_yields();
        assert!(assignment.is_circuit_valid());
        let started = std::time::Instant::now();
        let program = lower(&assignment).expect("the complete circuit lowers");
        println!(
            "lowered in {:?}: {} rows, {} ranges, {} xors, {} SHA-512, {} Keccak, {} live wires, {} wide variables",
            started.elapsed(),
            program.rows.len(),
            program.ranges.len(),
            program.xors.len(),
            program.sha.len(),
            program.keccak.len(),
            program.n_live,
            program.wide.len(),
        );
        let started = std::time::Instant::now();
        let report = audit(&assignment, &program).expect("every gate follows from the program");
        println!("audited in {:?}: {report:?}", started.elapsed());
        let values = values_of(&assignment);
        let wires = program.wire_values(&values);
        assert_eq!(program.first_violation(&wires), None);
        assert_eq!(program.first_mismatch(&wires, &values), None);
        assert!(component_violations(&program, &wires).is_empty());
        for (shape, (variables, non_scalar)) in wide_shapes(&program, &values) {
            println!("shape {shape}: {variables} variables, {non_scalar} with non-scalar values");
        }
        for (count, shape) in row_shapes(&program).into_iter().take(12) {
            println!("rows {count}: {shape}");
        }
        println!("wire occurrences in rows {:?}", wire_occurrences(&program));
        let topology = verifier_topology();
        assert_eq!(
            topology.rows, program.rows,
            "the topology alone decides the rows"
        );
        assert_eq!(topology.ranges, program.ranges);
        assert_eq!(topology.xors, program.xors);
        assert_eq!(topology.multisets, program.multisets);
        assert_eq!(topology.public, program.public);
    });
}

#[test]
#[ignore = "qualification-only: builds and checks the complete circuit twice"]
fn the_scalar_and_the_reference_relation_agree() {
    worker("tsp2-relation-comparison", || {
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let reference = build_segmented_full_relation_assignment_without_blinding_in_context(
            Context::<QM31>::new(N_RESERVED),
            witness,
            boundary,
        );
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let scalar = scalar_assignment(witness, boundary);
        reference.circuit().check_yields();
        scalar.circuit().check_yields();
        assert!(reference.is_circuit_valid());
        assert!(scalar.is_circuit_valid());
        let outputs = |context: &FinalizedContext<QM31>| -> Vec<QM31> {
            context
                .circuit()
                .output
                .iter()
                .map(|gate| context.values()[gate.in0])
                .collect()
        };
        assert_eq!(outputs(&reference), outputs(&scalar));
        let rows = |context: &FinalizedContext<QM31>| {
            context.circuit().n_qm31_ops_rows() + context.circuit().eq.len()
        };
        println!(
            "reference {} gate rows, {} variables; limb gadget {} gate rows, {} variables",
            rows(&reference),
            reference.circuit().n_vars,
            rows(&scalar),
            scalar.circuit().n_vars,
        );
    });
}

#[test]
#[ignore = "qualification-only: proves the complete transfer with the scalar relation"]
fn complete_relation_scalar_proof_measurement() {
    worker("tsp2-scalar-proof", || {
        let fri = fri_profile();
        let started = std::time::Instant::now();
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let public = expected_public(&boundary);
        let statement_bytes = *boundary.bytes();
        let capsules: Vec<u8> = witness
            .relation
            .outputs
            .iter()
            .flat_map(|output| output.capsule_bytes)
            .collect();
        let witnessed = witnessed(witness, boundary);
        assert_eq!(
            witnessed.public, public,
            "the prover's outputs are the statement's"
        );
        assert_eq!(witnessed.row_violation, None);
        eprintln!(
            "TSP2_SCALAR_SETUP elapsed_ms={}",
            started.elapsed().as_millis()
        );
        let started = std::time::Instant::now();
        let accumulator = SpanAccumulator::default();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::Registry::default().with(accumulator.clone()),
        );
        let proof =
            tracing::dispatcher::with_default(&dispatch, || prove(witnessed, [7; 32], false, fri));
        let prove_ms = started.elapsed().as_millis();
        eprintln!("TSP2_SCALAR_PHASES\n{}", accumulator.export_csv());
        let size = proof.stark_proof.size_breakdown_estimate();
        let encoded = bincode::serialized_size(&proof.stark_proof).expect("the proof encodes");
        let extra = proof.extra_bytes();
        eprintln!(
            "TSP2_SCALAR_PROOF prove_ms={prove_ms} bincode_bytes={encoded} extra_bytes={extra} {size:?}"
        );
        let samples = &proof.stark_proof.sampled_values;
        let columns: Vec<usize> = samples.iter().map(|tree| tree.len()).collect();
        let samples: Vec<usize> = samples
            .iter()
            .map(|tree| tree.iter().map(Vec::len).sum())
            .collect();
        let started = std::time::Instant::now();
        let verifier = Verifier::new(fri);
        eprintln!(
            "TSP2_SCALAR_ROOT elapsed_ms={}",
            started.elapsed().as_millis()
        );
        let statement = GateStatement::with_blinding(&verifier.program, fri.blinding)
            .expect("the program lays out");
        let zero = SecureField::from(M31::from(0_u32));
        let dummy = CommonLookupElements::dummy();
        let second = fri.second_lookup.then_some((&dummy, [zero; 7]));
        let components = statement.components_with(&dummy, [zero; 7], second);
        let constraints: Vec<usize> = components
            .verifiers()
            .iter()
            .map(|c| c.n_constraints())
            .collect();
        let logs = statement.logs();
        eprintln!(
            "TSP2_SCALAR_SHAPE logs={logs:?} columns={columns:?} samples={samples:?} constraints={constraints:?}"
        );
        if let Some(directory) = std::env::var_os("TSP2_SCALAR_ARTIFACTS") {
            let directory = std::path::Path::new(&directory);
            let key = VerifierKey {
                shape: statement.shape().clone(),
                preprocessed_root: verifier.root,
            };
            let digest: String = key
                .digest()
                .expect("the key encodes")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            eprintln!("TSP2_SCALAR_KEY digest={digest}");
            std::fs::write(
                directory.join("verifier-key.bin"),
                key.to_bytes().expect("the key encodes"),
            )
            .expect("write the key");
            std::fs::write(
                directory.join("proof.bin"),
                encode_proof(&proof, &fri).expect("the proof encodes"),
            )
            .expect("write the proof");
            std::fs::write(directory.join("profile.txt"), profile_name())
                .expect("write the profile name");
            std::fs::write(
                directory.join("public.bin"),
                bincode::serialize(&public).expect("the outputs encode"),
            )
            .expect("write the outputs");
            // The canonical statement and the two capsules: with the proof, the node's artifact frame.
            std::fs::write(directory.join("statement.bin"), statement_bytes)
                .expect("write the statement");
            std::fs::write(directory.join("capsules.bin"), &capsules).expect("write the capsules");
        }
        let started = std::time::Instant::now();
        verifier.verify(proof, &public).expect("the proof verifies");
        eprintln!(
            "TSP2_SCALAR_VERIFY elapsed_ms={}",
            started.elapsed().as_millis()
        );
    });
}

/// The key's preprocessed columns keep every free choice of a prover apart from the constrained
/// tuples (`native_gates::lookup_audit`), on the transfer circuit itself.
#[test]
#[ignore = "qualification-only: audits the lookup relations of the transfer circuit"]
fn the_transfer_circuit_keeps_free_choices_apart() {
    worker("tsp2-lookup-audit", || {
        let program = verifier_topology();
        let statement = GateStatement::with_blinding(&program, q1_profile().blinding)
            .expect("the program lays out");
        assert_eq!(lookup_violations(&statement), Vec::<String>::new());
        eprintln!(
            "TSP2_LOOKUP_AUDIT wires={} multisets={} logs={:?}",
            program.n_live,
            program.multisets.len(),
            statement.logs()
        );
    });
}

/// Measure pinned-key verification in a separate process to isolate its memory use.
#[test]
#[ignore = "qualification-only: verifies the measurement's proof with the verifier key alone"]
fn verification_alone_measurement() {
    worker("tsp2-verification", || {
        let directory =
            std::env::var_os("TSP2_SCALAR_ARTIFACTS").expect("the measurement wrote its artifacts");
        let directory = std::path::Path::new(&directory);
        let fri = fri_profile();
        let key = VerifierKey::from_bytes(
            &std::fs::read(directory.join("verifier-key.bin")).expect("read the key"),
        )
        .expect("the key decodes");
        let bytes = std::fs::read(directory.join("proof.bin")).expect("read the proof");
        let public: Vec<QM31> = bincode::deserialize(
            &std::fs::read(directory.join("public.bin")).expect("read the outputs"),
        )
        .expect("the outputs decode");
        let release = fri == q1_profile();
        let verify_once = || {
            if release {
                verify_private_transfer(&key, &bytes, &public).expect("the proof verifies");
            } else {
                let proof = decode_proof(&bytes, &fri).expect("the proof decodes");
                verify_gates(&key.shape, proof, &public, fri, key.preprocessed_root)
                    .expect("the proof verifies");
                assert!(
                    verify_private_transfer(&key, &bytes, &public).is_err(),
                    "a study profile passed"
                );
            }
        };
        eprintln!("TSP2_SCALAR_ENTRY release={release}");
        let run = |label: &str| {
            let mut times: Vec<f64> = (0..25)
                .map(|_| {
                    let started = std::time::Instant::now();
                    verify_once();
                    started.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            times.sort_by(f64::total_cmp);
            eprintln!(
                "TSP2_SCALAR_VERIFY_ALONE {label} proof_bytes={} key_bytes={} min_ms={:.2} median_ms={:.2} max_ms={:.2}",
                bytes.len(),
                key.to_bytes().expect("the key encodes").len(),
                times[0],
                times[times.len() / 2],
                times[times.len() - 1],
            );
        };
        run("all threads");
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("a thread pool")
            .install(|| run("one thread"));

        let started = std::time::Instant::now();
        let proof = decode_proof(&bytes, &fri).expect("the proof decodes");
        eprintln!(
            "TSP2_SCALAR_DECODE_MS {:.2}",
            started.elapsed().as_secs_f64() * 1e3
        );
        let mut junk = proof.clone();
        junk.interaction_pow_nonce ^= 1 << 40;
        let started = std::time::Instant::now();
        let result = verify_gates(&key.shape, junk, &public, fri, key.preprocessed_root);
        eprintln!(
            "TSP2_SCALAR_REJECT first_nonce_ms={:.3} {result:?}",
            started.elapsed().as_secs_f64() * 1e3
        );
        assert!(result.is_err());
        let mut junk = proof;
        junk.stark_proof.0.fri_proof.first_layer.fri_witness[0] +=
            SecureField::from(M31::from(1_u32));
        let started = std::time::Instant::now();
        let result = verify_gates(&key.shape, junk, &public, fri, key.preprocessed_root);
        eprintln!(
            "TSP2_SCALAR_REJECT last_stage_ms={:.3} {result:?}",
            started.elapsed().as_secs_f64() * 1e3
        );
        assert!(result.is_err());
    });
}

/// The production prover on the transfer the node built (`tsp2-node-transfer.json`, a
/// `tenrai-tsp2-prover-input-1` record): its proof verifies under the release entry point. With
/// `TSP2_SCALAR_ARTIFACTS` set it writes the statement, the capsules and the proof there.
#[test]
#[ignore = "qualification-only: proves the transfer the node built"]
fn node_transfer_proof() {
    worker("tsp2-node-transfer", || {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../protocol/test-vectors/tsp2-node-transfer.json");
        let input = std::fs::read(path).expect("the node's prover input");
        let started = std::time::Instant::now();
        let bytes = crate::prover::prove_transfer(&input)
            .expect("the production prover proves the node's transfer");
        let prove_ms = started.elapsed().as_millis();
        let record: serde_json::Value = serde_json::from_slice(&input).expect("JSON");
        let transfer = &record["transfer"];
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len() / 2)
                .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex"))
                .collect()
        };
        let statement_bytes = hex(transfer["statement"].as_str().expect("statement"));
        let digest: [u8; SHA384_DIGEST_BYTES] =
            hex(transfer["statement_digest"].as_str().expect("digest"))
                .try_into()
                .expect("48 bytes");
        let capsules: Vec<u8> = (0..2)
            .flat_map(|index| {
                hex(transfer["outputs"][index]["capsule"]
                    .as_str()
                    .expect("capsule"))
            })
            .collect();
        let public = Tsp2StatementDigestBinding::from_sha384_digest(digest)
            .words()
            .to_vec();
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let statement = GateStatement::with_blinding(&verifier.program, fri.blinding)
            .expect("the program lays out");
        let key = VerifierKey {
            shape: statement.shape().clone(),
            preprocessed_root: verifier.root,
        };
        let started = std::time::Instant::now();
        verify_private_transfer(&key, &bytes, &public)
            .expect("the proof of the node's statement verifies");
        eprintln!(
            "TSP2_NODE_TRANSFER prove_ms={prove_ms} verify_ms={} proof_bytes={}",
            started.elapsed().as_millis(),
            bytes.len()
        );
        if let Some(directory) = std::env::var_os("TSP2_SCALAR_ARTIFACTS") {
            let directory = std::path::Path::new(&directory);
            std::fs::write(
                directory.join("node-transfer-statement.bin"),
                &statement_bytes,
            )
            .expect("write the statement");
            std::fs::write(directory.join("node-transfer-capsules.bin"), &capsules)
                .expect("write the capsules");
            std::fs::write(directory.join("node-transfer-proof.bin"), &bytes)
                .expect("write the proof");
        }
    });
}

mod cases;

mod classes;
