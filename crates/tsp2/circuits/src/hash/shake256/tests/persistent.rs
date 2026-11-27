use super::*;

fn small_persistent_pcs_assignment(left_value: u32, right_value: u32) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let left = guess(&mut context, QM31::from(left_value));
    let right = guess(&mut context, QM31::from(right_value));
    let sum = eval!(&mut context, (left) + (right));
    context.set_outputs(&[sum; N_RESERVED]);
    context.finalize(false)
}

#[test]
#[ignore = "qualification-only: proves SHAKE256-384 cache-backed PCS parity through the generic circuit prover"]
fn shake256_384_generic_persistent_pcs_matches_in_memory_proof() {
    use circuit_common::Qm31OpsTraceGenerator;
    use circuit_prover::prover::{
        PageBackedProverBudget, PagedOutputStorageBudget,
        prove_circuit_with_prepared_paged_output_with_channel,
    };
    use circuit_prover::witness::trace::{
        PagedTracePreparationBudget, TraceGenerator, prepare_paged_base_trace,
    };
    use stwo_constraint_framework::TransactionPrivateLogupStoreBudget;

    let cache_root = temporary_persistent_tree_root();
    let raw_cache_path = cache_root.join("raw-preprocessed");
    let pcs_tree_path = cache_root.join("static-preprocessed-pcs-tree");
    let cache_binding = b"TENRAI/TSP2/SHAKE256-384/GENERIC-PERSISTENT-PCS-TEST/V1";

    let written = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
        small_persistent_pcs_topology(),
        &raw_cache_path,
        cache_binding,
    )
    .unwrap();
    let cache_digest = written.metadata().content_digest;
    drop(written);

    let cache =
        PersistentPreprocessedCircuit::open_verified(&raw_cache_path, cache_binding, &cache_digest)
            .unwrap();
    let cache_metadata = cache.metadata().clone();
    let persistent_source = PersistentPreprocessedTraceSource::from_verified_cache(&cache)
        .expect("the verified raw cache must have a canonical source layout");

    let mut assignment = small_persistent_pcs_assignment(7, 11);
    assignment.validate_circuit();
    pad_context(&mut assignment);

    let loaded = cache
        .load_in_memory()
        .expect("the raw cache must reconstruct the reference static trace");
    assert_eq!(assignment.values().len(), loaded.n_vars);
    let config = small_persistent_pcs_config(loaded.trace_log_size());
    let twiddle_log_size = loaded.trace_log_size()
        + config
            .fri_config
            .log_blowup_factor
            .max(COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(twiddle_log_size)
            .circle_domain()
            .half_coset,
    );
    let pool = BaseColumnPool::<SimdBackend>::new();
    let static_tree = preprocessed_tree(&loaded, config, &twiddles, &pool);
    let static_root = static_tree.commitment_root();
    let identity = DirectVerifierIdentity::from_local_root(&loaded, config, static_root);

    let query_positions = [0, 1, (1_usize << config.preprocessed_lifting_log_size) - 1];
    let (in_memory_values, in_memory_decommitment) = static_tree
        .decommit(&query_positions)
        .expect("the reference static tree must decommit");

    let persisted = PersistentPreprocessedPcsTreeFor::<Shake256384PersistentMerkleCodec>::
        persist_from_commitment_tree(
            &pcs_tree_path,
            &cache_metadata,
            &loaded,
            config,
            &static_tree,
        )
        .expect("the SHAKE PCS tree must persist against the verified raw cache");
    assert_eq!(persisted.root(), static_root);
    drop(persisted);

    let persistent_tree =
        PersistentPreprocessedPcsTreeFor::<Shake256384PersistentMerkleCodec>::open_verified(
            &pcs_tree_path,
            &cache_metadata,
            config,
            static_root,
        )
        .expect("the SHAKE PCS tree must reopen with its exact raw-cache binding");
    assert!(persistent_tree.is_bound_to_cache(&cache_metadata));
    let (persistent_values, persistent_decommitment) = persistent_tree
        .decommit(&query_positions)
        .expect("the reopened SHAKE PCS tree must decommit");
    assert_eq!(persistent_values, in_memory_values);
    assert_eq!(
        persistent_decommitment.decommitment.hash_witness,
        in_memory_decommitment.decommitment.hash_witness
    );
    assert_eq!(
        persistent_decommitment.aux.all_node_values,
        in_memory_decommitment.aux.all_node_values
    );

    let mut incompatible_metadata = cache_metadata.clone();
    incompatible_metadata.content_digest[0] ^= 1;
    assert!(
        PersistentPreprocessedPcsTreeFor::<Shake256384PersistentMerkleCodec>::open_verified(
            &pcs_tree_path,
            &incompatible_metadata,
            config,
            static_root,
        )
        .is_err()
    );
    assert!(PersistentPreprocessedPcsTreeFor::<
        IncompatibleShake256384PersistentMerkleCodec,
    >::open_verified(&pcs_tree_path, &cache_metadata, config, static_root,)
    .is_err());

    let in_memory_proof = prove_circuit_with_precompute::<Shake256384MerkleChannel>(
        &pool,
        &twiddles,
        &loaded,
        MaybeOwned::Owned(static_tree),
        assignment.values(),
        config,
    )
    .expect("the in-memory SHAKE reference proof must succeed");
    drop(loaded);

    let prepared = prepare_paged_base_trace(
        assignment.values().into(),
        &cache,
        &TraceGenerator {
            qm31_ops_trace_generator: Qm31OpsTraceGenerator {
                first_permutation_row: cache.metadata().first_permutation_row,
            },
        },
        &twiddles,
        cache_root.join("private-base"),
        [0x74; 32],
        PagedTracePreparationBudget {
            maximum_base_store_bytes: 16 * 1024 * 1024,
            maximum_retained_preprocessed_bytes: 128 * 1024 * 1024,
            maximum_native_polynomial_bytes: 256 * 1024 * 1024,
        },
    )
    .unwrap();
    drop(assignment);
    let paged_started = Instant::now();
    let (persistent_proof, paged_phases) = collect_prover_phase_metrics(|| {
        prove_circuit_with_prepared_paged_output_with_channel::<
            Shake256384MerkleChannel,
            Shake256384PersistentMerkleCodec,
        >(
            &pool,
            &twiddles,
            &persistent_source,
            &persistent_tree,
            prepared,
            cache_root.join("private-pcs"),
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
        .expect("the generic SHAKE prover must use the verified persistent cache and PCS tree")
    });
    eprintln!("TSP2_SHAKE_PAGED_TRACE_PHASES\n{paged_phases}");
    let paged_proof_ms = paged_started.elapsed().as_millis();
    assert!(!cache_root.join("private-base").exists());
    assert!(!cache_root.join("private-pcs").exists());

    let in_memory_bytes =
        encode_envelope(&DirectShakeEnvelope::from_proof(in_memory_proof)).unwrap();
    let persistent_bytes =
        encode_envelope(&DirectShakeEnvelope::from_proof(persistent_proof)).unwrap();
    assert_eq!(persistent_bytes, in_memory_bytes);
    eprintln!(
        "TSP2_SHAKE_PAGED_TRACE_PARITY structural_fixture=true proof_bytes={} paged_proof_ms={} identical_proof_bytes=true",
        persistent_bytes.len(),
        paged_proof_ms
    );

    let in_memory_proof = decode_envelope(&in_memory_bytes, in_memory_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    let persistent_proof = decode_envelope(&persistent_bytes, persistent_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    let mut tampered_proof = decode_envelope(&persistent_bytes, persistent_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    tampered_proof.stark_proof.proof.0.queried_values[1][0][0] += BaseField::from(1);
    assert!(
        verify_direct_proof(
            tampered_proof,
            &identity,
            CircuitClaim {
                output_values: vec![QM31::from(18_u32); N_RESERVED],
            },
        )
        .is_err()
    );
    let changed_claim_proof = decode_envelope(&persistent_bytes, persistent_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    assert!(
        verify_direct_proof(
            changed_claim_proof,
            &identity,
            CircuitClaim {
                output_values: vec![QM31::from(19_u32); N_RESERVED],
            },
        )
        .is_err()
    );
    verify_direct_proof(
        in_memory_proof,
        &identity,
        CircuitClaim {
            output_values: vec![QM31::from(18_u32); N_RESERVED],
        },
    )
    .unwrap();
    verify_direct_proof(
        persistent_proof,
        &identity,
        CircuitClaim {
            output_values: vec![QM31::from(18_u32); N_RESERVED],
        },
    )
    .unwrap();

    drop(persistent_tree);
    drop(persistent_source);
    drop(cache);
    fs::remove_dir_all(cache_root).unwrap();
}

#[test]
#[ignore = "qualification-only: proves SHAKE256-384 persistent PCS parity"]
fn shake256_384_persistent_pcs_matches_in_memory_root_decommitments_and_proof() {
    let metrics_enabled = std::env::var_os("TSP2_SHAKE_PARITY_METRICS").is_some();
    let total_started = std::time::Instant::now();
    let binding = [0x5453_5032; circuit_common::N_RESERVED];
    let preprocessing_started = std::time::Instant::now();
    let mut topology = measure_phase("ParityBuildTopology", || build_topology(binding));
    let preprocessed = measure_phase("ParityPreprocessCircuit", || {
        PreprocessedCircuit::preprocess_circuit(&mut topology)
    });
    let preprocessing_elapsed = preprocessing_started.elapsed();
    let assignment = measure_phase("ParityBuildWitnessAssignment", || {
        build_assignment(BalanceWitness::fixture(), binding, [7; 32])
    });
    measure_phase("ParityValidateWitnessAssignment", || {
        assignment.validate_circuit()
    });

    let config = nominal_fri_config(preprocessed.trace_log_size());
    let twiddle_log_size = preprocessed.trace_log_size()
        + config
            .fri_config
            .log_blowup_factor
            .max(COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND);
    let twiddles = measure_phase("ParityPrecomputeTwiddles", || {
        SimdBackend::precompute_twiddles(
            CanonicCoset::new(twiddle_log_size)
                .circle_domain()
                .half_coset,
        )
    });
    let pool = BaseColumnPool::<SimdBackend>::new();
    let identity = DirectVerifierIdentity::from_local_preprocessed(&preprocessed);
    let expected_root = identity.preprocessed_root;
    let tree_binding = persistent_preprocessed_tree_binding(&identity);

    let baseline_tree = measure_phase("ParityBuildBaselinePreprocessedTree", || {
        preprocessed_tree(&preprocessed, config, &twiddles, &pool)
    });
    assert_eq!(baseline_tree.commitment_root(), expected_root);

    let mut paged_tree = measure_phase("ParityBuildPagedPreprocessedTree", || {
        preprocessed_tree(&preprocessed, config, &twiddles, &pool)
    });
    assert_eq!(paged_tree.commitment_root(), expected_root);
    let column_log_sizes = paged_tree
        .polynomials
        .iter()
        .map(|polynomial| polynomial.evals.domain.log_size())
        .collect::<Vec<_>>();
    let query_positions = [0, 1, (1_usize << config.preprocessed_lifting_log_size) - 1];
    let (in_memory_values, in_memory_decommitment) =
        measure_phase("ParityReadInMemoryPreprocessedDecommitment", || {
            paged_tree.decommit(&query_positions).unwrap()
        });

    let cache_root = temporary_persistent_tree_root();
    let cache_write_started = std::time::Instant::now();
    let persisted = measure_phase("ParityWritePersistentPreprocessedTree", || {
        PersistentLiftedMerkleTree::<Shake256384PersistentMerkleCodec>::write_from_rows(
            &cache_root,
            &tree_binding,
            &column_log_sizes,
            config.preprocessed_lifting_log_size,
            |column, row| Ok(paged_tree.polynomials[column].evals.values.at(row)),
        )
        .unwrap()
    });
    let cache_write_elapsed = cache_write_started.elapsed();
    assert_eq!(persisted.root(), expected_root);
    drop(persisted);

    let cache_reopen_started = std::time::Instant::now();
    let reopened = measure_phase("ParityReopenPersistentPreprocessedTree", || {
        PersistentLiftedMerkleTree::<Shake256384PersistentMerkleCodec>::open_verified(
            &cache_root,
            &tree_binding,
            expected_root,
            &column_log_sizes,
            config.preprocessed_lifting_log_size,
        )
        .unwrap()
    });
    let cache_reopen_elapsed = cache_reopen_started.elapsed();
    assert_eq!(reopened.root(), expected_root);
    let reader = measure_phase("ParityOpenPersistentValueReader", || {
        reopened.open_value_reader().unwrap()
    });
    let cache_decommit_started = std::time::Instant::now();
    let (persisted_values, persisted_decommitment) =
        measure_phase("ParityReadPersistentDecommitment", || {
            reopened.decommit(&query_positions).unwrap()
        });
    let cache_decommit_elapsed = cache_decommit_started.elapsed();
    assert_eq!(persisted_values, in_memory_values);
    assert_eq!(
        persisted_decommitment.decommitment.hash_witness,
        in_memory_decommitment.decommitment.hash_witness
    );
    assert_eq!(
        persisted_decommitment.aux.all_node_values,
        in_memory_decommitment.aux.all_node_values
    );

    let baseline_prove_started = std::time::Instant::now();
    let (baseline, baseline_phase_metrics) = measure_phase("ParityBaselineProof", || {
        if metrics_enabled {
            let (proof, phases) = collect_prover_phase_metrics(|| {
                prove_circuit_with_precompute::<Shake256384MerkleChannel>(
                    &pool,
                    &twiddles,
                    &preprocessed,
                    MaybeOwned::Owned(baseline_tree),
                    assignment.values(),
                    config,
                )
                .unwrap()
            });
            (proof, Some(phases))
        } else {
            (
                prove_circuit_with_precompute::<Shake256384MerkleChannel>(
                    &pool,
                    &twiddles,
                    &preprocessed,
                    MaybeOwned::Owned(baseline_tree),
                    assignment.values(),
                    config,
                )
                .unwrap(),
                None,
            )
        }
    });
    let baseline_prove_elapsed = baseline_prove_started.elapsed();
    paged_tree
        .replace_commitment_with_external(Box::new(reopened))
        .unwrap();
    let paged_prove_started = std::time::Instant::now();
    let (paged, paged_phase_metrics) = measure_phase("ParityPagedProof", || {
        if metrics_enabled {
            let (proof, phases) = collect_prover_phase_metrics(|| {
                prove_circuit_with_precompute_and_paged_preprocessed_lde::<
                    Shake256384MerkleChannel,
                >(
                    &pool,
                    &twiddles,
                    &preprocessed,
                    MaybeOwned::Owned(paged_tree),
                    Box::new(reader),
                    assignment.values(),
                    config,
                )
                .unwrap()
            });
            (proof, Some(phases))
        } else {
            (
                prove_circuit_with_precompute_and_paged_preprocessed_lde::<
                    Shake256384MerkleChannel,
                >(
                    &pool,
                    &twiddles,
                    &preprocessed,
                    MaybeOwned::Owned(paged_tree),
                    Box::new(reader),
                    assignment.values(),
                    config,
                )
                .unwrap(),
                None,
            )
        }
    });
    let paged_prove_elapsed = paged_prove_started.elapsed();

    let baseline_bytes = encode_envelope(&DirectShakeEnvelope::from_proof(baseline)).unwrap();
    let paged_bytes = encode_envelope(&DirectShakeEnvelope::from_proof(paged)).unwrap();
    assert_eq!(paged_bytes, baseline_bytes);

    let baseline_proof = decode_envelope(&baseline_bytes, baseline_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    let paged_proof = decode_envelope(&paged_bytes, paged_bytes.len())
        .unwrap()
        .into_proof()
        .unwrap();
    let baseline_verify_started = std::time::Instant::now();
    verify_direct_proof(baseline_proof, &identity, expected_balance_claim(binding)).unwrap();
    let baseline_verify_elapsed = baseline_verify_started.elapsed();
    let paged_verify_started = std::time::Instant::now();
    verify_direct_proof(paged_proof, &identity, expected_balance_claim(binding)).unwrap();
    let paged_verify_elapsed = paged_verify_started.elapsed();

    let cache_bytes = if metrics_enabled {
        fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum::<u64>()
    } else {
        0
    };
    if metrics_enabled {
        eprintln!(
            "TSP2_SHAKE_PERSISTENT_PCS_PARITY_METRICS preprocessing_ms={} cache_write_ms={} cache_reopen_verify_ms={} cache_decommit_ms={} cache_bytes={} baseline_prove_total_ms={} paged_prove_total_ms={} baseline_verify_ms={} paged_verify_ms={} total_ms={}",
            preprocessing_elapsed.as_millis(),
            cache_write_elapsed.as_millis(),
            cache_reopen_elapsed.as_millis(),
            cache_decommit_elapsed.as_millis(),
            cache_bytes,
            baseline_prove_elapsed.as_millis(),
            paged_prove_elapsed.as_millis(),
            baseline_verify_elapsed.as_millis(),
            paged_verify_elapsed.as_millis(),
            total_started.elapsed().as_millis(),
        );
        eprintln!(
            "TSP2_SHAKE_PERSISTENT_PCS_BASELINE_PHASES\n{}",
            baseline_phase_metrics.expect("phase metrics were collected when requested")
        );
        eprintln!(
            "TSP2_SHAKE_PERSISTENT_PCS_PAGED_PHASES\n{}",
            paged_phase_metrics.expect("phase metrics were collected when requested")
        );
    }

    fs::remove_dir_all(cache_root).unwrap();
}

#[test]
#[ignore = "manual SHAKE256-384 direct-STARK qualification measurement"]
fn shake256_384_direct_balance_roundtrip_rejects_wrong_identity_and_trailing_bytes() {
    let binding = [0x5453_5032; circuit_common::N_RESERVED];
    let mut topology = measure_phase("DirectBalanceBuildTopology", || build_topology(binding));
    let preprocessed = measure_phase("DirectBalancePreprocessCircuit", || {
        PreprocessedCircuit::preprocess_circuit(&mut topology)
    });
    let assignment = measure_phase("DirectBalanceBuildWitnessAssignment", || {
        build_assignment(BalanceWitness::fixture(), binding, [7; 32])
    });
    measure_phase("DirectBalanceValidateWitnessAssignment", || {
        assignment.validate_circuit()
    });
    let ((proof, local_root), proof_phase_metrics) = measure_phase("DirectBalanceProve", || {
        let (proof, metrics) = collect_prover_phase_metrics(|| {
            prove_circuit_assignment_with_local_preprocessed_root::<Shake256384MerkleChannel>(
                assignment.values(),
                &preprocessed,
                &BaseColumnPool::<SimdBackend>::new(),
                nominal_fri_config(preprocessed.trace_log_size()),
            )
        });
        (
            proof.expect("the valid balance relation must prove"),
            metrics,
        )
    });
    eprintln!("TSP2_DIRECT_BALANCE_PROOF_PHASES\n{proof_phase_metrics}");
    let independent_identity = DirectVerifierIdentity::from_local_preprocessed(&preprocessed);
    let identity = DirectVerifierIdentity::from_local_prover_root(&preprocessed, &local_root)
        .expect("the root is bound to the local topology and configuration");
    assert_eq!(identity.config, independent_identity.config);
    assert_eq!(
        identity.preprocessed_root,
        independent_identity.preprocessed_root
    );
    assert_eq!(identity.circuit_hash, independent_identity.circuit_hash);
    assert_eq!(
        identity.preprocessed_column_ids,
        independent_identity.preprocessed_column_ids
    );
    assert_eq!(
        identity.preprocessed_column_log_sizes,
        independent_identity.preprocessed_column_log_sizes
    );
    let mismatched_metadata = PreprocessedCircuit {
        preprocessed_trace: std::sync::Arc::clone(&preprocessed.preprocessed_trace),
        n_vars: preprocessed.n_vars,
        first_permutation_row: preprocessed.first_permutation_row + 1,
        n_outputs: preprocessed.n_outputs,
    };
    assert!(
        DirectVerifierIdentity::from_local_prover_root(&mismatched_metadata, &local_root).is_err()
    );
    let mut wrong_config = identity.config;
    wrong_config.preprocessed_lifting_log_size += 1;
    assert!(local_root.root_for(&preprocessed, wrong_config).is_none());
    let mut other_topology = build_topology(binding);
    let other_preprocessed = PreprocessedCircuit::preprocess_circuit(&mut other_topology);
    assert!(
        DirectVerifierIdentity::from_local_prover_root(&other_preprocessed, &local_root).is_err()
    );
    drop(local_root);
    drop(other_preprocessed);
    drop(preprocessed);

    let bytes = encode_envelope(&DirectShakeEnvelope::from_proof(proof))
        .expect("the lab proof must encode");
    let decoded = decode_envelope(&bytes, bytes.len())
        .expect("the exact lab proof bytes must decode")
        .into_proof()
        .expect("the decoded envelope must have a canonical claim width");
    measure_phase("DirectBalanceVerify", || {
        verify_direct_proof(decoded, &identity, expected_balance_claim(binding))
            .expect("the direct SHAKE256-384 verifier must accept its proof")
    });

    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"x");
    assert!(decode_envelope(&trailing, trailing.len()).is_err());

    let mut wrong_identity = decode_envelope(&bytes, bytes.len()).expect("valid envelope");
    wrong_identity.circuit_hash.0[0] ^= 1;
    let wrong_identity = encode_envelope(&wrong_identity).expect("modified proof encodes");
    let wrong_identity = decode_envelope(&wrong_identity, wrong_identity.len())
        .expect("structurally valid modified envelope decodes")
        .into_proof()
        .expect("canonical claim width remains intact");
    assert!(
        verify_direct_proof(wrong_identity, &identity, expected_balance_claim(binding),).is_err()
    );
}
