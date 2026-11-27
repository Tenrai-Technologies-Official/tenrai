use super::*;

#[test]
#[ignore = "manual CPU measurement of the production SHAKE query-PoW primitive"]
fn shake256_384_query_pow_primitive_throughput() {
    // This measures the nonce-hash primitive used by the 26-bit query-proof-of-work search.
    const POW_BITS: u32 = 26;
    const DEFAULT_ATTEMPTS: u64 = 1 << 20;
    let attempts = std::env::var("TSP2_SHAKE_QUERY_POW_ATTEMPTS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|attempts| *attempts > 0)
        .unwrap_or(DEFAULT_ATTEMPTS);

    let channel = Shake256384Channel {
        digest: Shake256384Hash([0x5a; SHAKE256_384_DIGEST_BYTES]),
        n_draws: 0,
    };
    let prepared = channel.pow_nonce_state(POW_BITS).unwrap();
    let available_workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let worker_counts = if available_workers == 1 {
        vec![1]
    } else {
        vec![1, available_workers]
    };

    for workers in worker_counts {
        let started = std::time::Instant::now();
        let (completed, matches) = std::thread::scope(|scope| {
            let mut tasks = Vec::with_capacity(workers);
            for worker in 0..workers {
                let prepared = &prepared;
                tasks.push(scope.spawn(move || {
                    let mut completed = 0_u64;
                    let mut matches = 0_u64;
                    for nonce in (worker as u64..attempts).step_by(workers) {
                        matches += u64::from(pow_nonce_matches(prepared, POW_BITS, nonce));
                        completed += 1;
                    }
                    (completed, matches)
                }));
            }
            tasks
                .into_iter()
                .map(|task| task.join().expect("SHAKE throughput worker panicked"))
                .fold((0_u64, 0_u64), |(total, hits), (completed, matches)| {
                    (total + completed, hits + matches)
                })
        });
        let elapsed = started.elapsed();
        assert_eq!(completed, attempts);
        eprintln!(
            "TSP2_SHAKE_QUERY_POW_THROUGHPUT pow_bits={POW_BITS} workers={workers} attempts={completed} matches={matches} elapsed_ms={} attempts_per_second={:.3}",
            elapsed.as_millis(),
            completed as f64 / elapsed.as_secs_f64(),
        );
    }
}

#[test]
#[ignore = "manual phase measurement of the persistent PCS setup before proving"]
fn shake256_384_persistent_pcs_preproof_phases() {
    let total_started = Instant::now();
    let binding = [0x5453_5032; circuit_common::N_RESERVED];
    let mut topology = measure_phase("BuildTopology", || build_topology(binding));
    let preprocessed = measure_phase("PreprocessCircuit", || {
        PreprocessedCircuit::preprocess_circuit(&mut topology)
    });

    let assignment = measure_phase("BuildWitnessAssignment", || {
        build_assignment(BalanceWitness::fixture(), binding, [7; 32])
    });
    measure_phase("ValidateWitnessAssignment", || {
        assignment.validate_circuit()
    });

    let config = nominal_fri_config(preprocessed.trace_log_size());
    let twiddle_log_size = preprocessed.trace_log_size()
        + config
            .fri_config
            .log_blowup_factor
            .max(COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND);
    let twiddles = measure_phase("PrecomputeTwiddles", || {
        SimdBackend::precompute_twiddles(
            CanonicCoset::new(twiddle_log_size)
                .circle_domain()
                .half_coset,
        )
    });
    let pool = BaseColumnPool::<SimdBackend>::new();
    let identity = DirectVerifierIdentity::from_local_preprocessed(&preprocessed);
    let tree_binding = persistent_preprocessed_tree_binding(&identity);
    let tree = measure_phase("BuildStaticPreprocessedTree", || {
        preprocessed_tree(&preprocessed, config, &twiddles, &pool)
    });
    assert_eq!(tree.commitment_root(), identity.preprocessed_root);

    let column_log_sizes = tree
        .polynomials
        .iter()
        .map(|polynomial| polynomial.evals.domain.log_size())
        .collect::<Vec<_>>();
    let cache_root = temporary_persistent_tree_root();
    let persisted = measure_phase("WritePersistentPreprocessedTree", || {
        PersistentLiftedMerkleTree::<Shake256384PersistentMerkleCodec>::write_from_rows(
            &cache_root,
            &tree_binding,
            &column_log_sizes,
            config.preprocessed_lifting_log_size,
            |column, row| Ok(tree.polynomials[column].evals.values.at(row)),
        )
        .unwrap()
    });
    assert_eq!(persisted.root(), identity.preprocessed_root);
    drop(persisted);

    let reopened = measure_phase("ReopenPersistentPreprocessedTree", || {
        PersistentLiftedMerkleTree::<Shake256384PersistentMerkleCodec>::open_verified(
            &cache_root,
            &tree_binding,
            identity.preprocessed_root,
            &column_log_sizes,
            config.preprocessed_lifting_log_size,
        )
        .unwrap()
    });
    let reader = measure_phase("OpenPersistentValueReader", || {
        reopened.open_value_reader().unwrap()
    });
    let query_positions = [0, 1, (1_usize << config.preprocessed_lifting_log_size) - 1];
    let (_values, _decommitment) = measure_phase("ReadPersistentDecommitment", || {
        reopened.decommit(&query_positions).unwrap()
    });
    drop(reader);
    drop(reopened);
    fs::remove_dir_all(cache_root).unwrap();
    eprintln!(
        "TSP2_PHASE_TOTAL name=PersistentPcsPreproof elapsed_ms={}",
        total_started.elapsed().as_millis()
    );
}

#[test]
#[ignore = "manual phase measurement of persistent circuit preprocessing"]
fn shake256_384_persistent_circuit_preprocessing_phases() {
    let binding = [0x5453_5032; circuit_common::N_RESERVED];
    let topology = measure_phase("PersistentCircuitBuildTopology", || build_topology(binding));
    let cache_root = temporary_persistent_tree_root();
    let (cache, phases) = measure_phase("PersistentCircuitPreprocess", || {
        collect_prover_phase_metrics(|| {
            PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
                topology,
                &cache_root,
                b"TENRAI/TSP2/BOUNDED-PERSISTENT-PREPROCESS-PROFILE/V1",
            )
            .unwrap()
        })
    });
    assert!(cache.metadata().n_vars > 0);
    assert!(!cache.metadata().columns.is_empty());
    eprintln!("TSP2_PERSISTENT_CIRCUIT_PREPROCESS_PHASES\n{phases}");
    drop(cache);
    fs::remove_dir_all(cache_root).unwrap();
}

#[test]
fn shake_decoder_rejects_over_limit_and_malformed_input() {
    assert!(decode_envelope(b"{}", 0).is_err());
    assert!(decode_envelope(b"{}", 2).is_err());
    assert!(decode_envelope(b"{} trailing", 32).is_err());
    let unknown_field = match decode_envelope(br#"{"unknown":1}"#, 64) {
        Err(error) => error,
        Ok(_) => panic!("the lab envelope must reject unknown fields"),
    };
    assert!(unknown_field.contains("unknown field"));
}

#[test]
fn canonical_json_sorts_nested_object_keys_without_reordering_arrays() {
    let left = serde_json::json!({
        "outer": { "z": 3, "a": 1 },
        "items": [{ "y": 2, "b": 4 }, 7],
    });
    let right = serde_json::json!({
        "items": [{ "b": 4, "y": 2 }, 7],
        "outer": { "a": 1, "z": 3 },
    });

    let left_bytes = encode_canonical_json(&left).unwrap();
    let right_bytes = encode_canonical_json(&right).unwrap();
    assert_eq!(left_bytes, right_bytes);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&left_bytes).unwrap(),
        serde_json::json!({
            "items": [{ "b": 4, "y": 2 }, 7],
            "outer": { "a": 1, "z": 3 },
        })
    );
}

#[test]
fn shake_direct_envelope_rejects_inconsistent_inner_metadata() {
    assert!(validate_direct_envelope_metadata(ENVELOPE_VERSION, BACKEND_PROFILE).is_ok());
    assert!(validate_direct_envelope_metadata(ENVELOPE_VERSION ^ 1, BACKEND_PROFILE).is_err());
    let mut other_profile = BACKEND_PROFILE;
    other_profile[0] ^= 1;
    assert!(validate_direct_envelope_metadata(ENVELOPE_VERSION, other_profile).is_err());
}

#[test]
fn shake256_384_cold_static_pcs_matches_resident_root_and_decommitment() {
    type Tree = PersistentPreprocessedPcsTreeFor<Shake256384PersistentMerkleCodec>;

    let cache_root = temporary_persistent_tree_root();
    let cache_binding = b"TENRAI/TSP2/SHAKE256-384/COLD-STATIC-PCS-TEST/V1";
    let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
        small_persistent_pcs_topology(),
        cache_root.join("raw-preprocessed"),
        cache_binding,
    )
    .unwrap();
    let metadata = cache.metadata().clone();
    let mut config = small_persistent_pcs_config(metadata.trace_log_size);
    config.preprocessed_lifting_log_size += 1;
    assert!(
        metadata
            .columns
            .iter()
            .any(|column| { column.len.ilog2() < metadata.trace_log_size })
    );
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.preprocessed_lifting_log_size).half_coset(),
    );
    let plan = Tree::resource_plan(&metadata, config, &twiddles).unwrap();
    assert_eq!(plan.storage.merkle_hash_bytes, SHAKE256_384_DIGEST_BYTES);
    assert_eq!(
        plan.storage.merkle_layer_bytes,
        ((1_u64 << (config.preprocessed_lifting_log_size + 1)) - 1)
            * SHAKE256_384_DIGEST_BYTES as u64,
    );
    let loaded = cache.load_in_memory().unwrap();
    let pool = BaseColumnPool::<SimdBackend>::new();
    let resident = preprocessed_tree(&loaded, config, &twiddles, &pool);
    let expected_root = resident.commitment_root();
    let identity = DirectVerifierIdentity::from_local_root(&loaded, config, expected_root);
    let other_verified_cache = loaded
        .persist_static_preprocessing(
            cache_root.join("other-cache-binding"),
            b"TENRAI/TSP2/SHAKE256-384/COLD-STATIC-PCS-OTHER-CACHE/V1",
        )
        .unwrap();
    let queries = [
        0,
        1,
        1 << (config.preprocessed_lifting_log_size - 1),
        (1 << config.preprocessed_lifting_log_size) - 1,
    ];
    let (expected_values, expected_decommitment) = resident.decommit(&queries).unwrap();
    drop(resident);
    drop(loaded);
    drop(pool);

    let tree_path = cache_root.join("cold-static-pcs");
    assert!(
        Tree::persist_from_preprocessing_cache(
            &tree_path,
            &cache,
            config,
            &twiddles,
            512 * 1024 * 1024,
            0,
        )
        .is_err()
    );
    assert!(!tree_path.exists());
    let started = Instant::now();
    let produced = Tree::persist_from_preprocessing_cache(
        &tree_path,
        &cache,
        config,
        &twiddles,
        512 * 1024 * 1024,
        1024 * 1024 * 1024,
    )
    .expect("cold SHAKE PCS construction must use the verified raw cache");
    assert_eq!(produced.root(), expected_root);
    assert_eq!(produced.root(), identity.preprocessed_root);
    let reopened = Tree::open_verified(&tree_path, &metadata, config, expected_root).unwrap();
    let cached_identity = DirectVerifierIdentity::from_verified_cache(&cache, &reopened, config)
        .expect(
            "verifier identity must be reconstructed from metadata without static trace loading",
        );
    assert_eq!(
        cached_identity.local_circuit_id(),
        identity.local_circuit_id()
    );
    assert_eq!(cached_identity.config, identity.config);
    assert_eq!(
        cached_identity.preprocessed_root,
        identity.preprocessed_root
    );
    assert_eq!(
        cached_identity.preprocessed_column_ids,
        identity.preprocessed_column_ids
    );
    assert_eq!(
        cached_identity.preprocessed_column_log_sizes,
        identity.preprocessed_column_log_sizes
    );
    assert_eq!(
        cached_identity.component_log_sizes,
        identity.component_log_sizes
    );
    assert_eq!(cached_identity.circuit_hash, identity.circuit_hash);
    let manifest_ids = metadata
        .columns
        .iter()
        .map(|column| column.id.clone())
        .collect::<Vec<_>>();
    let mut alphabetical_ids = manifest_ids.clone();
    alphabetical_ids.sort_by(|left, right| left.id.cmp(&right.id));
    assert_ne!(
        manifest_ids, alphabetical_ids,
        "fixture must distinguish manifest order from ID order"
    );
    assert_eq!(cached_identity.preprocessed_column_ids, manifest_ids);
    assert_eq!(
        cached_identity.preprocessed_column_log_sizes,
        metadata
            .columns
            .iter()
            .map(|column| column.len.ilog2())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        cached_identity
            .preprocessed_column_log_sizes
            .iter()
            .map(|log| log + config.fri_config.log_blowup_factor)
            .collect::<Vec<_>>(),
        stwo::prover::CommitmentTreeStorage::column_log_sizes(&reopened)
    );
    assert!(
        DirectVerifierIdentity::from_verified_cache(&other_verified_cache, &reopened, config)
            .is_err()
    );
    for changed in [
        PcsConfig {
            fri_config: FriConfig {
                pow_bits: config.fri_config.pow_bits ^ 1,
                ..config.fri_config
            },
            ..config
        },
        PcsConfig {
            fri_config: FriConfig {
                n_queries: config.fri_config.n_queries + 1,
                ..config.fri_config
            },
            ..config
        },
        PcsConfig {
            fri_config: FriConfig {
                fold_step: config.fri_config.fold_step + 1,
                ..config.fri_config
            },
            ..config
        },
        PcsConfig {
            fri_config: FriConfig {
                log_blowup_factor: config.fri_config.log_blowup_factor + 1,
                ..config.fri_config
            },
            ..config
        },
        PcsConfig {
            trace_lifting_log_size: config.trace_lifting_log_size + 1,
            ..config
        },
        PcsConfig {
            preprocessed_lifting_log_size: config.preprocessed_lifting_log_size + 1,
            ..config
        },
    ] {
        assert!(DirectVerifierIdentity::from_verified_cache(&cache, &reopened, changed).is_err());
    }
    let mut wrong_root = expected_root;
    wrong_root.0[0] ^= 1;
    assert!(Tree::open_verified(&tree_path, &metadata, config, wrong_root).is_err());
    let (values, decommitment) = reopened.decommit(&queries).unwrap();
    assert_eq!(values, expected_values);
    assert_eq!(
        decommitment.decommitment.hash_witness,
        expected_decommitment.decommitment.hash_witness,
    );
    assert_eq!(
        decommitment.aux.all_node_values,
        expected_decommitment.aux.all_node_values
    );
    assert!(PersistentPreprocessedPcsTreeFor::<
        IncompatibleShake256384PersistentMerkleCodec,
    >::open_verified(&tree_path, &metadata, config, expected_root)
    .is_err());
    let mut other_cache = metadata.clone();
    other_cache.content_digest[0] ^= 1;
    assert!(Tree::open_verified(&tree_path, &other_cache, config, expected_root).is_err());
    eprintln!(
        "TSP2_COLD_SHAKE_PCS_PARITY columns={} source_log={} lifting_log={} lde_bytes={} merkle_bytes={} working_bound_bytes={} elapsed_ms={}",
        metadata.columns.len(),
        metadata.trace_log_size,
        config.preprocessed_lifting_log_size,
        plan.storage.lde_value_bytes,
        plan.storage.merkle_layer_bytes,
        plan.working_upper_bound_bytes,
        started.elapsed().as_millis(),
    );
    drop(reopened);
    drop(produced);
    drop(other_verified_cache);
    drop(cache);
    fs::remove_dir_all(cache_root).unwrap();
}
