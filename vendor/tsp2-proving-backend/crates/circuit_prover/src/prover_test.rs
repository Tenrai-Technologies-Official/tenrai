use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use circuit_common::N_RESERVED;
use circuit_common::finalize::pad_context;
use circuit_common::preprocessed::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCircuit, PreprocessedCircuit,
};
use circuit_verifier::circuit_claim::{
    CircuitInteractionElements, column_log_sizes_per_tree, lookup_sum,
};
use circuit_verifier::statement::{
    INTERACTION_POW_BITS, all_circuit_components, circuit_component_log_sizes,
};
use circuit_verifier::verify::{CircuitConfig, verify_circuit};
use circuits::blake::{blake_g_gate, blake2s_m31, m31_to_u32, triple_xor};
use circuits::context::{Context, VALUES_PER_CHUNK, Var};
use circuits::eval;
use circuits::ivalue::{IValue, NoValue, qm31_from_u32s};
use circuits::ops::{Guess, guess, permute};
use circuits::utils::le_u32s_from_bytes;
use circuits::wrappers::{M31Wrapper, U32Wrapper};
use expect_test::expect;
use num_traits::{One, Zero};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{QM31, SecureField};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sM31MerkleChannel, Blake2sMerkleHasher};
use stwo::core::vcs_lifted::poseidon252_merkle::Poseidon252MerkleChannel;
use stwo::prover::backend::Column;
use stwo::prover::pcs::quotient_ops::{PagedLdeColumns, PagedLdeColumnsError};
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::vcs_lifted::persistent::{
    Blake2sPersistentMerkleCodec, PersistentM31ValueReader,
};
use stwo::prover::{
    CommitmentTreeProver, PreprocessedColumnPageError, PreprocessedColumnPageProvider,
};

use crate::circuit_air::circuit_components::CircuitComponents;
use crate::circuit_hash::compute_circuit_hash;
use crate::persistent_preprocessed_tree::{
    PersistentPreprocessedCompositionPages, PersistentPreprocessedPcsTree,
};
use crate::prover::{
    BaseColumnPool, CircuitProof, PersistentPreprocessedTraceSource, SimdBackend,
    prepare_circuit_proof_for_circuit_verifier, prove_circuit_assignment,
    prove_circuit_assignment_with_channel, prove_circuit_with_persistent_preprocessed_sources,
    prove_circuit_with_precompute_and_paged_preprocessed_lde,
    prove_circuit_with_verified_persistent_preprocessed_sources,
};
use crate::test_utils::default_circuit_pcs_config;
// Not a power of 2 so that we can test component padding.
const N: usize = 1030;

/// Copies `words` into the context's [`N_RESERVED`] reserved output wires, cycling through them to
/// fill the digest width. A circuit verified by the circuit verifier outputs a Blake2s digest;
/// these test circuits have no digest of their own, so any `u32`-encoded wires will do.
fn set_digest_outputs(context: &mut Context<QM31>, words: &[U32Wrapper<Var>]) {
    let outputs: Vec<Var> = words.iter().cycle().take(N_RESERVED).map(|w| *w.raw()).collect();
    context.set_outputs(&outputs);
}

pub fn build_fibonacci_context() -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);

    let (mut a, mut b) = (guess(&mut context, QM31::zero()), guess(&mut context, QM31::one()));
    for _ in 2..N {
        (a, b) = (b, eval!(&mut context, (a) + (b)));
    }

    expect![["
        (809871181 + 0i) + (0 + 0i)u
    "]]
    .assert_debug_eq(&context.get(b));
    let out = m31_to_u32(&mut context, M31Wrapper::new_unsafe(b));
    set_digest_outputs(&mut context, &[out]);

    context
}

pub fn build_permutation_context() -> Context<QM31> {
    let mut context = Context::<QM31>::default();

    let a = guess(&mut context, qm31_from_u32s(0, 2, 0, 2));
    let b = guess(&mut context, qm31_from_u32s(1, 1, 1, 1));

    let outputs = permute(&mut context, &[a, b], IValue::sort_by_u_coordinate);
    let _outputs = permute(&mut context, &outputs, IValue::sort_by_u_coordinate);

    context
}

/// A fixed two-input topology with caller-selected witness values.  It is
/// deliberately small so the persistent-cache warm path can be tested without
/// treating this regression as a TSP-2 proof benchmark.
fn build_two_input_sum_context(left_value: u32, right_value: u32) -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    constrain_two_input_sum(&mut context, left_value, right_value);
    context
}

fn constrain_two_input_sum(context: &mut Context<QM31>, left_value: u32, right_value: u32) {
    let left = guess(context, QM31::from(left_value));
    let right = guess(context, QM31::from(right_value));
    let sum = eval!(context, (left) + (right));
    let output = m31_to_u32(context, M31Wrapper::new_unsafe(sum));
    set_digest_outputs(context, &[output]);
}

#[test]
fn page_backed_prover_matches_reference_and_reuses_static_cache() {
    // A checks proof-byte parity. B creates no retained topology or reference proof.
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .with_timer(tracing_subscriber::fmt::time::Uptime::default())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    use std::time::Instant;

    use circuit_common::Qm31OpsTraceGenerator;
    use circuit_common::finalize::{
        add_zk_blinding, add_zk_blinding_values_only, pad_values_only_context,
    };
    use circuits::context::ValuesOnlyContext;
    use stwo_constraint_framework::TransactionPrivateLogupStoreBudget;

    use crate::prover::{
        PageBackedProverBudget, PagedOutputStorageBudget,
        prove_circuit_with_prepared_paged_output_with_channel,
    };
    use crate::witness::trace::{
        PagedTracePreparationBudget, TraceGenerator, prepare_paged_base_trace,
    };

    let parent =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("paged-proof-tests");
    std::fs::create_dir_all(&parent).unwrap();
    let directory = tempfile::Builder::new().prefix("case-").tempdir_in(parent).unwrap();
    let binding = b"paged-proof-reference-parity/v1";
    let preparation_started = Instant::now();
    let mut topology = build_two_input_sum_context(5, 8).finalize(false);
    add_zk_blinding(&mut topology, [11; 32], 64);
    let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
        topology,
        directory.path().join("static"),
        binding,
    )
    .unwrap();
    let cache_prepare_ms = preparation_started.elapsed().as_millis();
    let cache_digest = cache.metadata().content_digest;
    let reopen_started = Instant::now();
    let cache = PersistentPreprocessedCircuit::open_verified(
        directory.path().join("static"),
        binding,
        &cache_digest,
    )
    .unwrap();
    let cache_reopen_ms = reopen_started.elapsed().as_millis();
    let loaded = cache.load_in_memory().unwrap();
    let source = PersistentPreprocessedTraceSource::from_verified_cache(&cache).unwrap();
    let config = default_circuit_pcs_config(loaded.trace_log_size());
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size).circle_domain().half_coset,
    );
    let static_pcs_started = Instant::now();
    let static_tree = PersistentPreprocessedPcsTree::persist_from_preprocessing_cache(
        directory.path().join("static-pcs"),
        &cache,
        config,
        &twiddles,
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
    )
    .unwrap();
    eprintln!(
        "paged-backend-reference-only: cache_prepare_ms={cache_prepare_ms} \
         cache_reopen_ms={cache_reopen_ms} static_pcs_ms={}",
        static_pcs_started.elapsed().as_millis()
    );
    let generator = TraceGenerator {
        qm31_ops_trace_generator: Qm31OpsTraceGenerator {
            first_permutation_row: cache.metadata().first_permutation_row,
        },
    };
    let pool = BaseColumnPool::<SimdBackend>::new();
    let mut base_roots = Vec::new();
    for (ordinal, (left, right, blinding)) in
        [(5, 8, [11; 32]), (13, 21, [19; 32])].into_iter().enumerate()
    {
        let values_started = Instant::now();
        let mut warm_assignment = ValuesOnlyContext::new(N_RESERVED);
        warm_assignment.build(|context| constrain_two_input_sum(context, left, right));
        let mut warm_assignment = warm_assignment.finalize_for_cached_topology();
        add_zk_blinding_values_only(&mut warm_assignment, blinding, 64);
        pad_values_only_context(&mut warm_assignment);
        let warm_assignment = warm_assignment.finish();
        let warm_values_ms = values_started.elapsed().as_millis();
        assert_eq!(warm_assignment.layout().n_vars, cache.metadata().n_vars);
        let reference_started = Instant::now();
        let reference = if ordinal == 0 {
            let mut assignment = build_two_input_sum_context(left, right).finalize(false);
            add_zk_blinding(&mut assignment, blinding, 64);
            pad_context(&mut assignment);
            assignment.validate_circuit();
            assert_eq!(*warm_assignment.layout(), assignment.circuit().layout());
            assert!(warm_assignment.values().iter().eq(assignment.values().iter()));
            Some(prove_circuit_assignment(assignment.values(), &loaded, &pool, config).unwrap())
        } else {
            None
        };
        let reference_ms = reference_started.elapsed().as_millis();
        let paged_started = Instant::now();
        let prepared = prepare_paged_base_trace(
            warm_assignment.values().into(),
            &cache,
            &generator,
            &twiddles,
            directory.path().join(format!("prepared-{ordinal}")),
            [ordinal as u8 + 1; 32],
            PagedTracePreparationBudget {
                maximum_base_store_bytes: 16 * 1024 * 1024,
                maximum_retained_preprocessed_bytes: 128 * 1024 * 1024,
                maximum_native_polynomial_bytes: 256 * 1024 * 1024,
            },
        )
        .unwrap();
        let paged_prepare_ms = paged_started.elapsed().as_millis();
        drop(warm_assignment);
        let proof_started = Instant::now();
        let paged = prove_circuit_with_prepared_paged_output_with_channel::<
            Blake2sM31MerkleChannel,
            Blake2sPersistentMerkleCodec,
        >(
            &pool,
            &twiddles,
            &source,
            &static_tree,
            prepared,
            directory.path().join(format!("private-pcs-{ordinal}")),
            config,
            PageBackedProverBudget {
                maximum_working_bytes: 512 * 1024 * 1024,
                maximum_private_pcs_bytes: 2 * 1024 * 1024 * 1024,
                maximum_native_polynomial_bytes: 256 * 1024 * 1024,
                interaction: TransactionPrivateLogupStoreBudget {
                    maximum_scratch_bytes: 16 * 1024 * 1024,
                    maximum_final_bytes: 16 * 1024 * 1024,
                },
                maximum_oods_weight_cache_bytes: 64 * 1024 * 1024 + 64 * 1024,
            },
            PagedOutputStorageBudget {
                maximum_composition_bytes: 1024 * 1024 * 1024,
                maximum_fri_bytes: 1024 * 1024 * 1024,
                merkle_cap_log_size: 12,
            },
        )
        .unwrap();
        let paged_proof_ms = proof_started.elapsed().as_millis();
        assert!(!directory.path().join(format!("prepared-{ordinal}")).exists());
        assert!(!directory.path().join(format!("private-pcs-{ordinal}")).exists());
        if let Some(reference) = &reference {
            assert_eq!(paged.claim.output_values, reference.claim.output_values);
            assert_eq!(paged.interaction_pow_nonce, reference.interaction_pow_nonce);
            assert_eq!(paged.circuit_hash, reference.circuit_hash);
            assert_eq!(
                bincode::serialize(&paged.stark_proof.proof).unwrap(),
                bincode::serialize(&reference.stark_proof.proof).unwrap()
            );
        }
        let proof_bytes = bincode::serialize(&paged.stark_proof.proof).unwrap().len();
        assert_eq!(paged.stark_proof.proof.commitments[0], static_tree.root());
        base_roots.push(paged.stark_proof.proof.commitments[1]);
        let mut altered = paged.stark_proof.clone();
        altered.proof.0.queried_values[1][0][0] += BaseField::from(1);
        let invalid = CircuitProof {
            pcs_config: paged.pcs_config,
            claim: circuit_verifier::circuit_claim::CircuitClaim {
                output_values: paged.claim.output_values.clone(),
            },
            interaction_pow_nonce: paged.interaction_pow_nonce,
            interaction_claim: circuit_verifier::circuit_claim::CircuitInteractionClaim {
                claimed_sums: paged.interaction_claim.claimed_sums,
            },
            stark_proof: altered,
            channel_salt: paged.channel_salt,
            circuit_hash: paged.circuit_hash,
        };
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stwo_verify::<
                Blake2sM31MerkleChannel,
            >(
                invalid, &loaded
            )))
            .is_err()
        );
        let verification_started = Instant::now();
        stwo_verify::<Blake2sM31MerkleChannel>(paged, &loaded);
        let verification_ms = verification_started.elapsed().as_millis();
        if let Some(reference) = reference {
            stwo_verify::<Blake2sM31MerkleChannel>(reference, &loaded);
        }
        assert_eq!(cache.metadata().content_digest, cache_digest);
        eprintln!(
            "paged-backend-reference-only: transaction={ordinal} \
             reference_proof_ms={reference_ms} warm_values_ms={warm_values_ms} \
             paged_prepare_ms={paged_prepare_ms} paged_proof_ms={paged_proof_ms} \
             proof_bytes={proof_bytes} verification_ms={verification_ms} \
             reference_byte_comparison={} reused_cache=true",
            ordinal == 0
        );
    }
    assert_ne!(base_roots[0], base_roots[1]);
}

#[test]
#[cfg(target_pointer_width = "64")]
fn page_backed_working_admission_rejects_full_fri_output_under_eight_gib() {
    use crate::prover::validate_page_backed_working_budget;
    let config = stwo::core::pcs::PcsConfig::from_fri_and_trace_size(
        stwo::core::fri::FriConfig::new(26, 0, 2, 51, 1),
        28,
    );
    let error =
        validate_page_backed_working_budget(config, 8usize * 1024 * 1024 * 1024).unwrap_err();
    assert!(error.to_string().contains("17179869184"));
}

struct TrackingPagedLdeSource {
    reader: PersistentM31ValueReader,
    oods_calls: Arc<AtomicUsize>,
    page_calls: Arc<AtomicUsize>,
    fail_oods: bool,
}

struct TrackingCompositionPages {
    inner: PersistentPreprocessedCompositionPages,
    page_calls: Arc<AtomicUsize>,
    fail: bool,
}

impl PreprocessedColumnPageProvider for TrackingCompositionPages {
    fn supports_columns(&self, columns: &[usize]) -> bool {
        self.inner.supports_columns(columns)
    }

    fn max_page_rows(&self) -> usize {
        self.inner.max_page_rows()
    }

    fn column_log_size(&self, column: usize) -> Result<u32, PreprocessedColumnPageError> {
        self.inner.column_log_size(column)
    }

    fn read_page(
        &mut self,
        columns: &[usize],
        rows: Range<usize>,
    ) -> Result<Vec<Vec<BaseField>>, PreprocessedColumnPageError> {
        self.page_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail {
            return Err(PreprocessedColumnPageError::Source(
                "injected persistent composition page failure".to_owned(),
            ));
        }
        self.inner.read_page(columns, rows)
    }
}

impl PagedLdeColumns for TrackingPagedLdeSource {
    fn column_log_sizes(&self) -> &[u32] {
        PagedLdeColumns::column_log_sizes(&self.reader)
    }

    fn read_page(
        &mut self,
        tree_index: usize,
        column_index: usize,
        rows: Range<usize>,
    ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
        self.page_calls.fetch_add(1, Ordering::Relaxed);
        PagedLdeColumns::read_page(&mut self.reader, tree_index, column_index, rows)
    }

    fn evaluate_oods_point(
        &mut self,
        tree_index: usize,
        column_index: usize,
        point: CirclePoint<SecureField>,
    ) -> Result<SecureField, PagedLdeColumnsError> {
        self.oods_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_oods {
            return Err(PagedLdeColumnsError::source("injected OODS source failure"));
        }
        PagedLdeColumns::evaluate_oods_point(&mut self.reader, tree_index, column_index, point)
    }
}

pub fn build_blake_context() -> Context<QM31> {
    let mut context = Context::<QM31>::default();
    context.enable_assert_eq_on_eval();

    let mut inputs: Vec<Var> = vec![];
    let n_inputs = 9;
    let n_bytes = n_inputs * 16;
    let n_blakes = 15;
    for i in 0..n_inputs {
        inputs.push(guess(
            &mut context,
            qm31_from_u32s(4 * i + 82, 4 * i + 83, 4 * i + 84, 4 * i + 85),
        ));
    }
    for _ in 0..n_blakes {
        let output = blake2s_m31(&mut context, &inputs, n_bytes as usize);
        eval!(&mut context, (output.0) + (output.1));
    }

    context
}

pub fn build_triple_xor_context() -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);

    // Inputs are u32 values packed as (low_16, high_16, 0, 0).
    // 42 ^ 17 ^ 55 = 12
    let a = U32Wrapper::from(42).guess(&mut context);
    let b = U32Wrapper::from(17).guess(&mut context);
    let c = U32Wrapper::from(55).guess(&mut context);
    let out = triple_xor(&mut context, a, b, c);
    expect![["
        U32((12 + 0i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out.get_value(&context));

    // 0x10000 ^ 0x20000 ^ 0x30001 = 1
    let a = U32Wrapper::from(0x10000).guess(&mut context);
    let b = U32Wrapper::from(0x20000).guess(&mut context);
    let c = U32Wrapper::from(0x30001).guess(&mut context);
    let out = triple_xor(&mut context, a, b, c);
    expect![["
        U32((1 + 0i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out.get_value(&context));

    // 0x30005 ^ 0x10007 ^ 0x4000b = 0x60009
    let a = U32Wrapper::from(0x30005).guess(&mut context);
    let b = U32Wrapper::from(0x10007).guess(&mut context);
    let c = U32Wrapper::from(0x4000b).guess(&mut context);
    let out = triple_xor(&mut context, a, b, c);
    expect![["
        U32((9 + 6i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out.get_value(&context));
    set_digest_outputs(&mut context, &[out]);

    context
}

pub fn build_m31_to_u32_context() -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);

    let a = M31Wrapper::from_m31(42.into()).guess(&mut context);
    let out_a = m31_to_u32(&mut context, a);
    expect![["
        U32((42 + 0i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_a.get_value(&context));

    let b = M31Wrapper::from_m31(100_000.into()).guess(&mut context);
    let out_b = m31_to_u32(&mut context, b);
    expect![["
        U32((34464 + 1i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_b.get_value(&context));

    let c = M31Wrapper::from_m31(2_000_042.into()).guess(&mut context);
    let out_c = m31_to_u32(&mut context, c);
    expect![["
        U32((33962 + 30i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_c.get_value(&context));
    set_digest_outputs(&mut context, &[out_a, out_b, out_c]);

    context
}

pub fn build_blake_g_gate_context() -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);

    // Inputs are u32 values packed as (low_16, high_16, 0, 0).
    // G(305419896, 4294967295, 2147483647, 123456789, 987654321, 468798)
    //   => (2827666065, 4146123195, 3407348176, 3638212488)
    let a = U32Wrapper::from(305419896).guess(&mut context);
    let b = U32Wrapper::from(4294967295).guess(&mut context);
    let c = U32Wrapper::from(2147483647).guess(&mut context);
    let d = U32Wrapper::from(123456789).guess(&mut context);
    let f0 = U32Wrapper::from(987654321).guess(&mut context);
    let f1 = U32Wrapper::from(468798).guess(&mut context);

    let [out_a, out_b, out_c, out_d] = blake_g_gate(&mut context, a, b, c, d, f0, f1);
    expect![["
        U32((49809 + 43146i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_a.get_value(&context));
    expect![["
        U32((53691 + 63264i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_b.get_value(&context));
    expect![["
        U32((464 + 51992i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_c.get_value(&context));
    expect![["
        U32((46984 + 55514i) + (0 + 0i)u)
    "]]
    .assert_debug_eq(&out_d.get_value(&context));
    set_digest_outputs(&mut context, &[out_a, out_b, out_c, out_d]);

    context
}

/// Verifies a [`CircuitProof`] using the stwo verifier. Asserts that the proof is valid
/// and that the logup sum is zero.
fn stwo_verify<MC: MerkleChannel>(
    circuit_proof: CircuitProof<MC::H>,
    preprocessed_circuit: &PreprocessedCircuit,
) {
    let CircuitProof {
        claim,
        interaction_claim,
        pcs_config,
        stark_proof: proof,
        interaction_pow_nonce,
        channel_salt,
        circuit_hash: _,
    } = circuit_proof;

    let preprocessed_column_log_sizes = preprocessed_circuit.preprocessed_trace.log_sizes();
    let log_sizes = circuit_component_log_sizes(
        &all_circuit_components::<NoValue>(),
        &preprocessed_column_log_sizes,
    );

    let log_blowup_factor = pcs_config.fri_config.log_blowup_factor;
    let verifier_channel = &mut MC::C::default();
    verifier_channel.mix_felts(&[channel_salt.into()]);
    pcs_config.fri_config.mix_into(verifier_channel);
    let commitment_scheme = &mut CommitmentSchemeVerifier::<MC>::new(pcs_config);

    let [trace_log_sizes, interaction_log_sizes] = column_log_sizes_per_tree(&log_sizes);

    commitment_scheme.commit(
        proof.proof.commitments[0],
        &preprocessed_circuit.preprocessed_trace.log_sizes().values().copied().collect::<Vec<_>>(),
        verifier_channel,
    );
    let preprocessed_root = proof.proof.commitments[0];
    let circuit_hash =
        compute_circuit_hash::<MC::H>(&log_sizes, log_blowup_factor, preprocessed_root);
    MC::mix_hash(verifier_channel, circuit_hash);
    claim.mix_into(verifier_channel);
    commitment_scheme.commit(proof.proof.commitments[1], &trace_log_sizes, verifier_channel);

    verifier_channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow_nonce);

    verifier_channel.mix_u64(interaction_pow_nonce);
    let interaction_elements = CircuitInteractionElements::draw(verifier_channel);

    interaction_claim.mix_into(verifier_channel);

    commitment_scheme.commit(proof.proof.commitments[2], &interaction_log_sizes, verifier_channel);

    // Build components for constraint verification.
    let components = CircuitComponents::new(
        &interaction_elements,
        &interaction_claim,
        &log_sizes,
        &preprocessed_circuit.preprocessed_trace.ids(),
    );
    stwo::core::verifier::verify_ex(
        &components.components(),
        verifier_channel,
        commitment_scheme,
        proof.proof,
        true,
    )
    .unwrap();

    assert_eq!(lookup_sum(&claim, &interaction_claim, &interaction_elements,), QM31::zero());
}

#[test]
fn test_prove_and_stark_verify_poseidon252_channel() {
    let mut fibonacci_context = build_fibonacci_context().finalize(false);
    fibonacci_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut fibonacci_context);
    let circuit_proof = prove_circuit_assignment_with_channel::<Poseidon252MerkleChannel>(
        fibonacci_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Poseidon252MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_prove_and_stark_verify_blake_gate_context() {
    let mut blake_context = build_blake_context().finalize(false);
    blake_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut blake_context);
    let circuit_proof = prove_circuit_assignment(
        blake_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_prove_and_stark_verify_permutation_context() {
    let mut permutation_context = build_permutation_context().finalize(false);
    permutation_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut permutation_context);
    let circuit_proof = prove_circuit_assignment(
        permutation_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_owned_preprocessing_proof_verifies_against_borrowed_topology() {
    let mut assignment = build_permutation_context().finalize(false);
    assignment.validate_circuit();
    let borrowed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
    let owned =
        PreprocessedCircuit::preprocess_circuit_owned(build_permutation_context().finalize(false));
    let pcs = default_circuit_pcs_config(owned.trace_log_size());
    let expected_root = borrowed.preprocessed_root(pcs.fri_config.log_blowup_factor);
    let circuit_proof = prove_circuit_assignment(
        assignment.values(),
        &owned,
        &BaseColumnPool::<SimdBackend>::new(),
        pcs,
    )
    .unwrap();
    assert_eq!(circuit_proof.stark_proof.proof.commitments[0], expected_root);
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &borrowed);
}

#[test]
fn persistent_preprocessed_trace_source_keeps_manifest_indices_when_replaying_large_columns() {
    let context = build_two_input_sum_context(5, 8).finalize(false);
    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("static-preprocessing");
    let binding = b"circuit-prover/persistent-trace-source/v1";

    let written =
        PreprocessedCircuit::preprocess_circuit_owned_to_persistent(context, &cache_path, binding)
            .unwrap();
    let digest = written.metadata().content_digest;
    drop(written);

    let cache =
        PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &digest).unwrap();
    let complete = cache.load_in_memory().unwrap();
    let source = PersistentPreprocessedTraceSource::from_verified_cache(&cache).unwrap();
    let complete_ids = complete.preprocessed_trace.ids();
    assert_eq!(source.preprocessed_column_ids(), complete_ids.as_slice());
    assert!(
        crate::witness::trace::persistent_large_column_ids()
            .iter()
            .all(|id| !source.retained_preprocessed_trace().ids().contains(id))
    );
    let expected_retained_ids = complete_ids
        .into_iter()
        .filter(|id| !crate::witness::trace::persistent_large_column_ids().contains(id))
        .collect::<Vec<_>>();
    assert_eq!(source.retained_preprocessed_trace().ids(), expected_retained_ids);
}

#[test]
fn persistent_preprocessing_cache_warm_proves_two_distinct_assignments() {
    let mut first_assignment = build_two_input_sum_context(5, 8).finalize(false);
    let mut second_assignment = build_two_input_sum_context(13, 21).finalize(false);
    first_assignment.validate_circuit();
    second_assignment.validate_circuit();

    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("static-preprocessing");
    let binding = b"circuit-prover/warm-cache-regression/v1";

    // Retain the expected digest outside the cache, then drop both the source
    // topology and the cache writer before opening it. This is the direct
    // persistent-preprocessing path used by the large circuit: its Eq/QM31
    // columns retain their segmented layout for bounded replay.
    let expected_digest = {
        let cache_context = build_two_input_sum_context(5, 8).finalize(false);
        let written = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            cache_context,
            &cache_path,
            binding,
        )
        .unwrap();
        let digest = written.metadata().content_digest;
        drop(written);
        digest
    };

    // Pad both independently built assignments to the exact fixed shape
    // represented by the now-closed cache, without reconstructing static
    // preprocessing for either proof.
    pad_context(&mut first_assignment);
    pad_context(&mut second_assignment);

    let mut wrong_digest = expected_digest;
    wrong_digest[0] ^= 1;
    assert!(matches!(
        PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &wrong_digest),
        Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
    ));

    let warm = PersistentPreprocessedCircuit::open_verified(&cache_path, binding, &expected_digest)
        .unwrap();
    let cache_metadata = warm.metadata().clone();
    // Materialize once and retain this exact warm object for both proofs.
    let loaded = warm.load_in_memory().unwrap();
    assert_eq!(first_assignment.values().len(), loaded.n_vars);
    assert_eq!(second_assignment.values().len(), loaded.n_vars);
    let persistent_source = PersistentPreprocessedTraceSource::from_verified_cache(&warm).unwrap();
    assert_eq!(persistent_source.preprocessed_column_ids(), loaded.preprocessed_trace.ids());
    assert!(
        crate::witness::trace::persistent_large_column_ids()
            .iter()
            .all(|id| !persistent_source.retained_preprocessed_trace().ids().contains(id))
    );

    let pcs = default_circuit_pcs_config(loaded.trace_log_size());
    let pool = BaseColumnPool::<SimdBackend>::new();
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(
            loaded.trace_log_size() + std::cmp::max(pcs.fri_config.log_blowup_factor, 1),
        )
        .circle_domain()
        .half_coset,
    );
    let static_trace = loaded.preprocessed_trace.get_trace::<SimdBackend>();
    let static_polynomials = SimdBackend::interpolate_columns(static_trace, &twiddles);
    let mut static_tree = CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(
        static_polynomials,
        pcs.fri_config.log_blowup_factor,
        &twiddles,
        false,
        pcs.preprocessed_lifting_log_size,
        &pool,
    );
    assert!(static_tree.polynomials.iter().all(|polynomial| polynomial.coeffs.is_none()));
    let static_root = static_tree.commitment_root();

    // Persist the exact public LDE values and existing lifted PCS Merkle tree.
    // This is intentionally checked before use as a proving sidecar: its root
    // must be byte-for-byte the root the ordinary in-memory PCS would mix into
    // the transcript, not a raw-cache storage digest.
    let pcs_tree_path = directory.path().join("static-preprocessed-pcs-tree");
    let persisted_tree = PersistentPreprocessedPcsTree::persist_from_commitment_tree(
        &pcs_tree_path,
        &cache_metadata,
        &loaded,
        pcs,
        &static_tree,
    )
    .unwrap();
    assert_eq!(persisted_tree.root(), static_root);
    drop(persisted_tree);

    let reopened_tree = PersistentPreprocessedPcsTree::open_verified(
        &pcs_tree_path,
        &cache_metadata,
        pcs,
        static_root,
    )
    .unwrap();
    assert!(reopened_tree.is_bound_to_cache(&cache_metadata));
    let page_len = static_tree.polynomials[0].evals.domain.size().min(8);
    let mut page_reader = reopened_tree.open_lde_value_reader().unwrap();
    let persisted_page = page_reader.read_page(0, 0..page_len).unwrap();
    let expected_page = (0..page_len)
        .map(|row| static_tree.polynomials[0].evals.values.at(row))
        .collect::<Vec<_>>();
    assert_eq!(persisted_page, expected_page);
    let query_positions = [0, 1, (1_usize << pcs.preprocessed_lifting_log_size) - 1];
    let (expected_values, expected_decommitment) = static_tree.decommit(&query_positions).unwrap();
    let (persisted_values, persisted_decommitment) =
        reopened_tree.decommit(&query_positions).unwrap();
    assert_eq!(persisted_values, expected_values);
    assert_eq!(
        persisted_decommitment.decommitment.hash_witness,
        expected_decommitment.decommitment.hash_witness
    );
    assert_eq!(
        persisted_decommitment.aux.all_node_values,
        expected_decommitment.aux.all_node_values
    );

    let mut incompatible_cache_metadata = cache_metadata.clone();
    incompatible_cache_metadata.content_digest[0] ^= 1;
    assert!(!reopened_tree.is_bound_to_cache(&incompatible_cache_metadata));
    assert!(
        PersistentPreprocessedPcsTree::open_verified(
            &pcs_tree_path,
            &incompatible_cache_metadata,
            pcs,
            static_root,
        )
        .is_err()
    );
    let persistent_trace_tree = reopened_tree.clone();
    let first_paged_lde = reopened_tree.open_lde_value_reader().unwrap();
    let failing_paged_lde = reopened_tree.open_lde_value_reader().unwrap();
    static_tree.replace_commitment_with_external(Box::new(reopened_tree)).unwrap();
    assert_eq!(static_tree.commitment_root(), static_root);

    // The raw complete trace was needed only to construct and persist the
    // static PCS tree. The cache-backed proofs below must not retain it: their
    // Eq/QM31 witness inputs come from `persistent_source`, while the existing
    // static PCS tree remains the composition source.
    drop(loaded);

    let first_oods_calls = Arc::new(AtomicUsize::new(0));
    let first_page_calls = Arc::new(AtomicUsize::new(0));

    // An external-only static tree has no legitimate legacy fallback. A
    // provider that covers only the historical large-column subset must be
    // rejected before composition touches a missing static column.
    let mut incomplete_composition_pages = persistent_trace_tree
        .open_composition_pages(
            warm.metadata(),
            persistent_source.preprocessed_column_ids(),
            &crate::witness::trace::persistent_large_column_ids(),
        )
        .unwrap();
    let incomplete_provider_error =
        match prove_circuit_with_verified_persistent_preprocessed_sources::<
            Blake2sM31MerkleChannel,
            Blake2sPersistentMerkleCodec,
        >(
            &pool,
            &twiddles,
            &persistent_source,
            MaybeOwned::Owned(
                CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::from_external_storage(Box::new(
                    persistent_trace_tree.clone(),
                ))
                .unwrap(),
            ),
            Box::new(persistent_trace_tree.open_lde_value_reader().unwrap()),
            &mut incomplete_composition_pages,
            first_assignment.values(),
            pcs,
        ) {
            Ok(_) => panic!("an incomplete external composition provider must reject the proof"),
            Err(error) => error,
        };
    assert!(
        incomplete_provider_error
            .to_string()
            .contains("cannot evaluate the external preprocessed trace")
    );

    // The first two proofs replay all public static inputs from the verified
    // preprocessing cache and use the same verified PCS tree. The tracker
    // proves that composition actually reads the authenticated page source.
    let first_composition_calls = Arc::new(AtomicUsize::new(0));
    let mut first_composition_pages = TrackingCompositionPages {
        inner: persistent_trace_tree
            .open_composition_pages(
                warm.metadata(),
                persistent_source.preprocessed_column_ids(),
                persistent_source.preprocessed_column_ids(),
            )
            .unwrap(),
        page_calls: Arc::clone(&first_composition_calls),
        fail: false,
    };
    let first_proof = prove_circuit_with_verified_persistent_preprocessed_sources::<
        Blake2sM31MerkleChannel,
        Blake2sPersistentMerkleCodec,
    >(
        &pool,
        &twiddles,
        &persistent_source,
        MaybeOwned::Owned(
            CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::from_external_storage(
                Box::new(persistent_trace_tree.clone()),
            )
            .unwrap(),
        ),
        Box::new(persistent_trace_tree.open_lde_value_reader().unwrap()),
        &mut first_composition_pages,
        first_assignment.values(),
        pcs,
    )
    .unwrap();
    assert!(first_composition_calls.load(Ordering::Relaxed) > 0);

    let second_proof = prove_circuit_with_persistent_preprocessed_sources(
        &pool,
        &twiddles,
        &persistent_source,
        &persistent_trace_tree,
        second_assignment.values(),
        pcs,
    )
    .unwrap();

    let failing_composition_calls = Arc::new(AtomicUsize::new(0));
    let mut failing_composition_pages = TrackingCompositionPages {
        inner: persistent_trace_tree
            .open_composition_pages(
                warm.metadata(),
                persistent_source.preprocessed_column_ids(),
                persistent_source.preprocessed_column_ids(),
            )
            .unwrap(),
        page_calls: Arc::clone(&failing_composition_calls),
        fail: true,
    };
    let composition_error = match prove_circuit_with_verified_persistent_preprocessed_sources::<
        Blake2sM31MerkleChannel,
        Blake2sPersistentMerkleCodec,
    >(
        &pool,
        &twiddles,
        &persistent_source,
        MaybeOwned::Owned(
            CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::from_external_storage(
                Box::new(persistent_trace_tree.clone()),
            )
            .unwrap(),
        ),
        Box::new(persistent_trace_tree.open_lde_value_reader().unwrap()),
        &mut failing_composition_pages,
        second_assignment.values(),
        pcs,
    ) {
        Ok(_) => panic!("a composition page failure must reject the proof"),
        Err(error) => error,
    };
    assert!(composition_error.to_string().contains("injected persistent composition page failure"));
    assert!(failing_composition_calls.load(Ordering::Relaxed) > 0);

    // The ordinary in-memory representation is needed again only for the
    // independent legacy paged-LDE regression and verifier helper below.
    let loaded = warm.load_in_memory().unwrap();

    // Keep the direct paged-LDE regression as a distinct check: its counters
    // prove that OODS and quotient pages are read from the persisted tree,
    // rather than from retained static evaluations.
    let paged_proof =
        prove_circuit_with_precompute_and_paged_preprocessed_lde::<Blake2sM31MerkleChannel>(
            &pool,
            &twiddles,
            &loaded,
            MaybeOwned::Borrowed(&static_tree),
            Box::new(TrackingPagedLdeSource {
                reader: first_paged_lde,
                oods_calls: Arc::clone(&first_oods_calls),
                page_calls: Arc::clone(&first_page_calls),
                fail_oods: false,
            }),
            first_assignment.values(),
            pcs,
        )
        .unwrap();
    assert!(first_oods_calls.load(Ordering::Relaxed) > 0);
    assert!(first_page_calls.load(Ordering::Relaxed) > 0);

    let failing_oods_calls = Arc::new(AtomicUsize::new(0));
    let failing_page_calls = Arc::new(AtomicUsize::new(0));
    let error =
        match prove_circuit_with_precompute_and_paged_preprocessed_lde::<Blake2sM31MerkleChannel>(
            &pool,
            &twiddles,
            &loaded,
            MaybeOwned::Borrowed(&static_tree),
            Box::new(TrackingPagedLdeSource {
                reader: failing_paged_lde,
                oods_calls: Arc::clone(&failing_oods_calls),
                page_calls: Arc::clone(&failing_page_calls),
                fail_oods: true,
            }),
            second_assignment.values(),
            pcs,
        ) {
            Ok(_) => panic!("an OODS reader failure must reject the proof"),
            Err(error) => error,
        };
    assert!(error.to_string().contains("injected OODS source failure"));
    assert!(failing_oods_calls.load(Ordering::Relaxed) > 0);
    assert_eq!(failing_page_calls.load(Ordering::Relaxed), 0);
    assert_eq!(first_proof.stark_proof.proof.commitments[0], static_root);
    assert_eq!(second_proof.stark_proof.proof.commitments[0], static_root);
    assert_ne!(
        first_proof.stark_proof.proof.commitments[1], second_proof.stark_proof.proof.commitments[1],
        "distinct assignments must produce distinct assignment-trace commitments"
    );
    assert_ne!(
        first_proof.claim.output_values, second_proof.claim.output_values,
        "distinct assignments must retain distinct public output claims"
    );
    stwo_verify::<Blake2sM31MerkleChannel>(first_proof, &loaded);
    stwo_verify::<Blake2sM31MerkleChannel>(second_proof, &loaded);
    stwo_verify::<Blake2sM31MerkleChannel>(paged_proof, &loaded);
}

#[test]
fn slice_and_chunked_witness_proofs_verify_across_chunk_boundary() {
    let mut context = Context::<QM31>::default();
    // Unused filler values keep the circuit small while placing two real
    // constrained witnesses on opposite sides of the chunk boundary.
    while context.values().len() < VALUES_PER_CHUNK - 1 {
        context.new_var(QM31::zero());
    }
    let left = guess(&mut context, QM31::from(11_u32));
    let right = guess(&mut context, QM31::from(7_u32));
    assert_eq!(left.idx, VALUES_PER_CHUNK - 1);
    assert_eq!(right.idx, VALUES_PER_CHUNK);
    let sum = eval!(&mut context, (left) + (right));
    assert_eq!(context.get(sum), QM31::from(18_u32));

    let mut assignment = context.finalize(false);
    assignment.validate_circuit();
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
    let contiguous: Vec<QM31> = assignment.values().iter().copied().collect();
    assert!(contiguous.len() > VALUES_PER_CHUNK);
    assert!(assignment.circuit().check(contiguous.as_slice()).is_ok());
    assert!(assignment.circuit().check(assignment.values()).is_ok());

    // Changing the first value in the second chunk breaks the same addition
    // gate for both representations; this is a circuit check, not a proof.
    let mut changed_slice = contiguous.clone();
    let mut changed_chunks = assignment.values().clone();
    changed_slice[right.idx] += QM31::one();
    changed_chunks[right.idx] += QM31::one();
    assert!(assignment.circuit().check(changed_slice.as_slice()).is_err());
    assert!(assignment.circuit().check(&changed_chunks).is_err());

    let pcs = default_circuit_pcs_config(preprocessed.trace_log_size());
    let expected_root = preprocessed.preprocessed_root(pcs.fri_config.log_blowup_factor);
    let pool = BaseColumnPool::<SimdBackend>::new();
    let slice_proof =
        prove_circuit_assignment(contiguous.as_slice(), &preprocessed, &pool, pcs).unwrap();
    assert_eq!(slice_proof.stark_proof.proof.commitments[0], expected_root);
    stwo_verify::<Blake2sM31MerkleChannel>(slice_proof, &preprocessed);

    let chunked_proof =
        prove_circuit_assignment(assignment.values(), &preprocessed, &pool, pcs).unwrap();
    assert_eq!(chunked_proof.stark_proof.proof.commitments[0], expected_root);
    stwo_verify::<Blake2sM31MerkleChannel>(chunked_proof, &preprocessed);
}

#[test]
fn test_prove_and_stark_verify_fibonacci_context() {
    let mut fibonacci_context = build_fibonacci_context().finalize(false);
    fibonacci_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut fibonacci_context);
    let circuit_proof = prove_circuit_assignment(
        fibonacci_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_prove_and_stark_verify_triple_xor_context() {
    let mut triple_xor_context = build_triple_xor_context().finalize(false);
    triple_xor_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut triple_xor_context);
    let circuit_proof = prove_circuit_assignment(
        triple_xor_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_prove_and_stark_verify_m31_to_u32_context() {
    let mut m31_to_u32_context = build_m31_to_u32_context().finalize(false);
    m31_to_u32_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut m31_to_u32_context);
    let circuit_proof = prove_circuit_assignment(
        m31_to_u32_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

#[test]
fn test_prove_and_stark_verify_blake_g_gate_context() {
    let mut blake_g_gate_context = build_blake_g_gate_context().finalize(false);
    blake_g_gate_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut blake_g_gate_context);
    let circuit_proof = prove_circuit_assignment(
        blake_g_gate_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    stwo_verify::<Blake2sM31MerkleChannel>(circuit_proof, &preprocessed_circuit);
}

/// Verifies a [`CircuitProof`] using the circuit verifier. Requires the expected
/// `preprocessed_root` of the preprocessed trace.
fn circuit_verify(
    circuit_proof: CircuitProof<Blake2sMerkleHasher>,
    preprocessed_circuit: &PreprocessedCircuit,
    preprocessed_root: [u32; 8],
) {
    let circuit_config = CircuitConfig {
        config: circuit_proof.pcs_config,
        preprocessed_column_log_sizes: preprocessed_circuit.preprocessed_trace.log_sizes(),
    };
    let (proof, public_data) = prepare_circuit_proof_for_circuit_verifier(circuit_proof);
    verify_circuit(circuit_config, preprocessed_root.into(), proof, public_data).unwrap();
}

#[test]
fn test_prove_and_circuit_verify_triple_xor_context() {
    let mut triple_xor_context = build_triple_xor_context().finalize(false);
    triple_xor_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut triple_xor_context);
    let circuit_proof = prove_circuit_assignment(
        triple_xor_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    let preprocessed_root = preprocessed_root_from_proof(&circuit_proof);
    expect![
        "[3108580124, 1195472639, 406742981, 4043963605, 410011815, 3851714429, 3026550905, \
         53533403]"
    ]
    .assert_eq(&format!("{preprocessed_root:?}"));
    circuit_verify(circuit_proof, &preprocessed_circuit, preprocessed_root);
}

/// Extract the preprocessed-trace Merkle root (`commitments[0]`) from a `CircuitProof` as
/// `[u32; 8]`, matching the layout `ReducedHashValue<QM31>` consumes via `From<[u32; 8]>`.
fn preprocessed_root_from_proof(circuit_proof: &CircuitProof<Blake2sMerkleHasher>) -> [u32; 8] {
    let hash: Blake2sHash = circuit_proof.stark_proof.proof.commitments[0];
    le_u32s_from_bytes(hash.0)
}

#[test]
fn test_prove_and_circuit_verify_fibonacci_context() {
    let mut fibonacci_context = build_fibonacci_context().finalize(false);
    fibonacci_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut fibonacci_context);
    let circuit_proof = prove_circuit_assignment(
        fibonacci_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    let preprocessed_root = preprocessed_root_from_proof(&circuit_proof);
    expect![
        "[3839694203, 1426645878, 544260312, 942396420, 1308763733, 2376548999, 3794595096, \
         1471736858]"
    ]
    .assert_eq(&format!("{preprocessed_root:?}"));
    circuit_verify(circuit_proof, &preprocessed_circuit, preprocessed_root);
}

#[test]
fn test_prove_and_circuit_verify_m31_to_u32_context() {
    let mut m31_to_u32_context = build_m31_to_u32_context().finalize(false);
    m31_to_u32_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut m31_to_u32_context);
    let circuit_proof = prove_circuit_assignment(
        m31_to_u32_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    let preprocessed_root = preprocessed_root_from_proof(&circuit_proof);
    expect![
        "[777941867, 3859282686, 1287707509, 1563625489, 3325596128, 3095231039, 1694856643, \
         153821658]"
    ]
    .assert_eq(&format!("{preprocessed_root:?}"));
    circuit_verify(circuit_proof, &preprocessed_circuit, preprocessed_root);
}

#[test]
fn test_prove_and_circuit_verify_blake_g_gate_context() {
    let mut blake_g_gate_context = build_blake_g_gate_context().finalize(false);
    blake_g_gate_context.validate_circuit();

    let preprocessed_circuit = PreprocessedCircuit::preprocess_circuit(&mut blake_g_gate_context);
    let circuit_proof = prove_circuit_assignment(
        blake_g_gate_context.values(),
        &preprocessed_circuit,
        &BaseColumnPool::<SimdBackend>::new(),
        default_circuit_pcs_config(preprocessed_circuit.trace_log_size()),
    )
    .unwrap();
    let preprocessed_root = preprocessed_root_from_proof(&circuit_proof);
    expect![
        "[2845429778, 2218835085, 1205125096, 2501607039, 240595925, 1726247725, 2770929447, \
         238604015]"
    ]
    .assert_eq(&format!("{preprocessed_root:?}"));
    circuit_verify(circuit_proof, &preprocessed_circuit, preprocessed_root);
}

#[test]
fn test_pad_context() {
    let mut context = build_fibonacci_context().finalize(false);
    pad_context(&mut context);

    let circuit = context.circuit();
    assert!(circuit.permutation.is_empty());
    let qm31_ops = circuit.n_qm31_ops_rows();
    assert!(qm31_ops.is_power_of_two());
    context.validate_circuit();
}
