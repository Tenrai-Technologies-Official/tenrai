use super::*;

#[test]
#[ignore = "qualification-only: materializes the full segmented generic relation topology \
                under a fixed memory cap"]
fn topology_is_one_context_not_a_component_bundle() {
    std::thread::Builder::new()
        .name("tsp2-full-topology".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(build_one_context_topology_under_profile)
        .expect("start full topology test worker")
        .join()
        .expect("full topology test worker panicked");
}

fn build_one_context_topology_under_profile() {
    let mut allocation_profile = TestMemoryProfile::start();
    let started = std::time::Instant::now();
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    // This measurement retains the real topology under the launcher's
    // fixed RAM cap. Spilling it first would measure avoidable SSD traffic.
    let topology = build_blinded_segmented_full_relation_topology(witness, boundary);
    allocation_profile.checkpoint("topology-padding");
    report_padding("full-relation/padded-retained-topology", &topology);
    topology.circuit().check_yields();
    allocation_profile.checkpoint("topology-single-yields-checked");
    let layout = topology.circuit().layout();
    eprintln!(
        "TSP2_FULL_TOPOLOGY_JSON {}",
        serde_json::json!({
            "build_elapsed_ms": started.elapsed().as_millis(),
            "variables": layout.n_vars,
            "qm31_rows": layout.qm31_ops_rows(),
            "eq_rows": layout.eq_rows,
            "m31_to_u32_rows": layout.m31_to_u32_rows,
            "triple_xor_rows": layout.triple_xor_rows,
            "topology_retained": true,
            "single_yield_invariant_checked": true,
            "gate_spill_bytes": 0,
            "stark_proof_generated": false,
        })
    );
    // Derive costs from this measured topology before writing a replacement
    // cache. No PCS values, roots or proof are constructed by this report.
    let column_logs = circuit_common::preprocessed::layout_from_component_sizes(
        &circuit_common::finalize::raw_component_sizes(&topology),
    );
    let trace_log = *column_logs
        .values()
        .max()
        .expect("full topology has columns");
    let config = nominal_fri_config(trace_log);
    let components = circuit_verifier::statement::circuit_component_log_sizes(
        &circuit_verifier::statement::all_circuit_components::<NoValue>(),
        &column_logs,
    );
    let dynamic_logs = circuit_verifier::circuit_claim::column_log_sizes_per_tree(&components);
    let lde_bytes = |logs: &[u32]| {
        logs.iter()
            .map(|log| (1u64 << (*log + config.fri_config.log_blowup_factor)) * 4)
            .sum::<u64>()
    };
    let static_bytes = lde_bytes(&column_logs.values().copied().collect::<Vec<_>>());
    let base_bytes = lde_bytes(&dynamic_logs[0]);
    let interaction_bytes = lde_bytes(&dynamic_logs[1]);
    let composition_bytes = (1u64 << (trace_log + config.fri_config.log_blowup_factor)) * 8 * 4;
    let last_fri_log =
        config.fri_config.log_last_layer_degree_bound + config.fri_config.log_blowup_factor;
    let fri_bytes = (last_fri_log..config.trace_lifting_log_size)
        .map(|log| (1u64 << log) * 16)
        .sum::<u64>();
    eprintln!(
        "TSP2_FULL_TOPOLOGY_PAYLOAD_ESTIMATE_JSON {}",
        serde_json::json!({
            "kind": "calculated_from_measured_padded_topology_and_unchanged_profile",
            "trace_log_size": trace_log,
            "lde_blowup_factor": 1u32 << config.fri_config.log_blowup_factor,
            "static_lde_bytes": static_bytes,
            "base_lde_bytes": base_bytes,
            "interaction_lde_bytes": interaction_bytes,
            "composition_lde_bytes": composition_bytes,
            "fri_retained_secure_value_payload_bytes": fri_bytes,
            "retained_payload_bytes_without_headers_or_trace_stores":
                static_bytes + base_bytes + interaction_bytes + composition_bytes + fri_bytes,
            "stark_proof_generated": false,
            "note": "Computed retained dense payload for the implemented PCS/FRI layout, not a measured SSD peak. Headers, Merkle caps, private source stores and overlapping scratch are additional. No cache identity or commitment is established by this calculation.",
        })
    );
    drop(topology);
    allocation_profile.checkpoint("after-topology-drop");
    let final_allocation = allocation_profile.finish();
    assert!(
        !final_allocation.accounting_anomaly,
        "allocation accounting overflowed or underflowed; the builder measurement is invalid"
    );
}

#[test]
#[ignore = "qualification-only: streams the full 2-input/2-output static preprocessing cache"]
fn full_topology_streams_static_preprocessing_under_profile() {
    std::thread::Builder::new()
        .name("tsp2-full-static-preprocessing".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(stream_full_static_preprocessing_under_profile)
        .expect("start full static-preprocessing test worker")
        .join()
        .expect("full static-preprocessing test worker panicked");
}

fn stream_full_static_preprocessing_under_profile() {
    let trusted_identity = current_full_static_preprocessing_identity().ok();
    let mut allocation_profile = TestMemoryProfile::start();
    let build_started = std::time::Instant::now();
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    let cache_directory = StaticPreprocessingDirectory::create();
    let topology = build_blinded_segmented_full_relation_topology_before_padding_in_context(
        Context::<NoValue>::new(N_RESERVED),
        witness,
        boundary,
    );
    let topology_build_elapsed = build_started.elapsed();
    allocation_profile.checkpoint("topology-before-cache-padding");
    topology.circuit().check_yields();
    allocation_profile.checkpoint("topology-single-yields-checked");

    let binding = full_relation_static_preprocessing_cache_binding();
    let started = std::time::Instant::now();
    let (cache, preprocessing_phases) = collect_static_preprocessing_phase_metrics(|| {
        PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
            topology,
            cache_directory.path(),
            &binding,
        )
        .expect("stream full public static preprocessing to its persistent cache")
    });
    let preprocessing_elapsed = started.elapsed();
    allocation_profile.checkpoint("static-preprocessing-published");

    let metadata = cache.metadata().clone();
    if let Some(identity) = trusted_identity {
        assert_eq!(
            metadata.content_digest, identity.content_digest,
            "the producer must match the trusted candidate-relation cache identity"
        );
        assert_eq!(metadata.n_vars, identity.n_vars);
        assert_eq!(metadata.columns.len(), identity.columns);
        assert_eq!(metadata.trace_log_size, identity.trace_log_size);
    }
    let logical_cache_bytes = directory_file_bytes(cache.root());
    // Producer integrity does not establish a trusted proving identity.
    let reopened = PersistentPreprocessedCircuit::open_verified(
        cache.root(),
        &binding,
        &metadata.content_digest,
    )
    .expect("verify the produced cache using its observed content digest");
    assert_eq!(reopened.metadata(), &metadata);
    allocation_profile.checkpoint("static-preprocessing-reopened");
    let content_digest_hex: String = metadata
        .content_digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let report = serde_json::json!({
        "schema": "tsp2-static-preprocessing-v2",
        "cache_revision": FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION,
        "n_vars": metadata.n_vars,
        "columns": metadata.columns.len(),
        "trace_log_size": metadata.trace_log_size,
        "logical_cache_bytes": logical_cache_bytes,
        "topology_build_elapsed_ms": topology_build_elapsed.as_millis(),
        "preprocessing_elapsed_ms": preprocessing_elapsed.as_millis(),
        "gate_spill_bytes": 0,
        "content_digest_sha384": content_digest_hex,
        "matches_trusted_current_identity": trusted_identity.is_some(),
        "qualification": "unqualified_candidate",
    });
    eprintln!("TSP2_STATIC_PREPROCESSING_JSON {report}");
    eprintln!("TSP2_STATIC_PREPROCESSING_PHASES\n{preprocessing_phases}");

    drop(reopened);
    drop(cache);
    allocation_profile.checkpoint("after-static-preprocessing-drop");
    let final_allocation = allocation_profile.finish();
    assert!(
        !final_allocation.accounting_anomaly,
        "allocation accounting overflowed or underflowed; the static-preprocessing \
             measurement is invalid"
    );
}

#[test]
#[ignore = "qualification-only: reopens the published full cache in a fresh process without rebuilding topology"]
fn published_full_static_preprocessing_cache_reopens_without_builder() {
    let identity = current_full_static_preprocessing_identity()
        .expect("require a measured identity for the current full cache revision");
    let started = std::time::Instant::now();
    let cache = reopen_published_full_static_preprocessing_cache();
    let metadata = cache.metadata();
    assert_eq!(metadata.content_digest, identity.content_digest);
    assert_eq!(metadata.n_vars, identity.n_vars);
    assert_eq!(metadata.columns.len(), identity.columns);
    assert_eq!(metadata.trace_log_size, identity.trace_log_size);
    let pcs = crate::hash::shake256::full_static_pcs_storage_plan(&cache)
        .expect("derive static PCS costs without allocating full twiddles or LDE columns");
    let config = nominal_fri_config(metadata.trace_log_size);
    let capped = circuit_prover::persistent_preprocessed_tree::PersistentPreprocessedPcsTreeFor::<
        crate::hash::shake256::Shake256384PersistentMerkleCodec,
    >::storage_plan_with_cap(metadata, config, 18)
    .expect("derive cap-backed static PCS costs without allocating its values");
    let raw_logs = metadata
        .columns
        .iter()
        .map(|column| (column.id.clone(), column.len.ilog2()))
        .collect();
    let component_logs = circuit_verifier::statement::circuit_component_log_sizes(
        &circuit_verifier::statement::all_circuit_components::<NoValue>(),
        &raw_logs,
    );
    let dynamic_logs = circuit_verifier::circuit_claim::column_log_sizes_per_tree(&component_logs);
    let lde_bytes = |logs: &[u32]| {
        logs.iter()
            .map(|log| (1u64 << (*log + config.fri_config.log_blowup_factor)) * 4)
            .sum::<u64>()
    };
    let base_bytes = lde_bytes(&dynamic_logs[0]);
    let interaction_bytes = lde_bytes(&dynamic_logs[1]);
    let composition_log = metadata.trace_log_size + 1;
    let composition_spool_bytes = (1u64 << composition_log) * 16;
    let composition_lde_bytes =
        (1u64 << (composition_log - 1 + config.fri_config.log_blowup_factor)) * 8 * 4;
    let last_fri_log =
        config.fri_config.log_last_layer_degree_bound + config.fri_config.log_blowup_factor;
    let fri_values_bytes = (last_fri_log..config.trace_lifting_log_size)
        .map(|log| (1u64 << log) * 16)
        .sum::<u64>();
    eprintln!(
        "TSP2_FULL_PAGED_STORAGE_PLAN_JSON {}",
        serde_json::json!({
            "kind": "calculated_from_verified_full_cache_and_unchanged_profile",
            "merkle_cap_log_size": 18,
            "static_lde_bytes": capped.lde_value_bytes,
            "static_cap_hash_bytes": capped.merkle_layer_bytes,
            "static_storage_upper_bound_bytes": capped.storage_upper_bound_bytes,
            "base_lde_bytes": base_bytes,
            "interaction_lde_bytes": interaction_bytes,
            "composition_lde_bytes": composition_lde_bytes,
            "composition_coefficient_spool_payload_bytes": composition_spool_bytes,
            "fri_retained_secure_value_payload_bytes": fri_values_bytes,
            "initial_fri_quotients_materialized": false,
            "retained_payload_bytes_without_headers_or_trace_stores":
                capped.lde_value_bytes + base_bytes + interaction_bytes + composition_lde_bytes + fri_values_bytes,
            "note": "Payload counts for the implemented storage layout, not a measured SSD peak or a fundamental lower bound for all implementations. Headers, retained caps and private base/interaction source stores are additional; coefficient spools overlap composition construction and are removed before FRI. No proof is created by this test.",
        })
    );
    eprintln!(
        "TSP2_STATIC_PCS_STORAGE_PLAN_JSON {}",
        serde_json::json!({
            "lde_value_bytes": pcs.lde_value_bytes,
            "merkle_node_count": pcs.merkle_node_count,
            "merkle_hash_bytes": pcs.merkle_hash_bytes,
            "merkle_layer_bytes": pcs.merkle_layer_bytes,
            "storage_upper_bound_bytes": pcs.storage_upper_bound_bytes,
            "metadata_upper_bound_bytes": pcs.metadata_upper_bound_bytes,
            "kind": "calculated_from_verified_full_cache",
        }),
    );
    eprintln!(
        "TSP2_STATIC_PREPROCESSING_REUSE_JSON \\
             {{\"schema\":\"tsp2-static-preprocessing-reuse-v2\",\"n_vars\":{},\"columns\":{},\"\
             trace_log_size\":{},\"reopen_elapsed_ms\":{}}}",
        metadata.n_vars,
        metadata.columns.len(),
        metadata.trace_log_size,
        started.elapsed().as_millis(),
    );
}

pub(super) fn assert_values_only_layout_matches_verified_full_cache(
    assignment: &FinalizedValuesOnlyContext,
    cache: &PersistentPreprocessedCircuit,
) {
    let identity = current_full_static_preprocessing_identity()
        .expect("require the measured V2 cache identity");
    let metadata = cache.metadata();
    let layout = assignment.layout();

    // Dimensions do not identify a circuit; select the verified cache digest first.
    assert_eq!(metadata.content_digest, identity.content_digest);
    assert_eq!(metadata.n_vars, identity.n_vars);
    assert_eq!(metadata.columns.len(), identity.columns);
    assert_eq!(metadata.trace_log_size, identity.trace_log_size);
    assert_eq!(assignment.values().len(), layout.n_vars);
    assert_eq!(layout.n_vars, metadata.n_vars);
    assert_eq!(
        layout.first_permutation_row(),
        metadata.first_permutation_row
    );
    assert_eq!(layout.n_outputs(), metadata.n_outputs);

    for (id, rows) in [
        ("qm31_ops_in0_address", layout.qm31_ops_rows()),
        ("eq_in0_address", layout.eq_rows),
        ("m31_to_u32_input_addr", layout.m31_to_u32_rows),
        ("triple_xor_input_addr_0", layout.triple_xor_rows),
        ("blake_g_gate_input_addr_a", layout.blake_g_gate_rows),
    ] {
        let column = metadata
            .columns
            .iter()
            .find(|column| column.id.id == id)
            .expect("the fixed cache must contain each component's address column");
        assert_eq!(
            rows, column.len,
            "warm witness component differs from cache: {id}"
        );
    }

    // Values-only finalization pads each component to a power of two.
    // The cache domain must match the largest component exactly
    // to share the retained circuit's witness layout.
    let layout_trace_log_size = [
        layout.qm31_ops_rows(),
        layout.eq_rows,
        layout.m31_to_u32_rows,
        layout.triple_xor_rows,
        layout.blake_g_gate_rows,
    ]
    .into_iter()
    .map(|rows| rows.ilog2())
    .max()
    .expect("the fixed full-relation component set is non-empty");
    assert_eq!(layout_trace_log_size, metadata.trace_log_size);
}

#[test]
#[ignore = "qualification-only: assigns two full private witnesses against the current published cache without rebuilding topology"]
fn full_relation_values_only_warm_witness_reuses_published_cache() {
    std::thread::Builder::new()
        .name("tsp2-full-warm-values-only".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(check_full_relation_values_only_warm_witness)
        .expect("start full values-only warm-witness worker")
        .join()
        .expect("full values-only warm-witness worker panicked");
}

fn check_full_relation_values_only_warm_witness() {
    let mut allocation_profile = TestMemoryProfile::start();
    let started = std::time::Instant::now();
    let cache = reopen_published_full_static_preprocessing_cache();
    assert_eq!(cache.root(), StaticPreprocessingDirectory::root().as_path());
    allocation_profile.checkpoint("warm-cache-opened");

    let (witness_a, boundary_a) = core_two_recipient_encrypted_fixture();
    let first_capsule = witness_a.relation.outputs[0].capsule_bytes;
    let first_statement_digest = *boundary_a.statement_digest();
    let mut blinding_a = fresh_blinding_for(&boundary_a);
    let first_started = std::time::Instant::now();
    let assignment_a = build_blinded_segmented_full_relation_values_only_assignment(
        witness_a,
        boundary_a,
        &mut blinding_a,
    )
    .expect("the fresh blinding seed is consumed once for warm witness A");
    let first_elapsed_ms = first_started.elapsed().as_millis();
    allocation_profile.checkpoint("warm-values-only-assignment-a-built");
    assert_values_only_layout_matches_verified_full_cache(&assignment_a, &cache);
    assert!(
        assignment_a.validate_circuit().is_err(),
        "a values-only witness must never be treated as a replacement topology"
    );
    drop(assignment_a);
    allocation_profile.checkpoint("after-warm-values-only-assignment-a-drop");

    // Vary both outputs' ML-KEM encapsulation randomness.
    // Rebuild their ciphertexts, contexts, digests and public boundary.
    // Keep the relation and the verified V2 cache fixed.
    // The same keys must cover both assignments.
    let mut second_encapsulation_seeds = ENCAPSULATION_SEEDS;
    second_encapsulation_seeds[0][0] ^= 0x80;
    second_encapsulation_seeds[1][0] ^= 0x40;
    let (witness_b, boundary_b) =
        core_two_recipient_encrypted_fixture_with_encapsulation_seeds(second_encapsulation_seeds);
    assert_eq!(
        witness_b.output_encapsulation_seeds,
        second_encapsulation_seeds
    );
    assert_ne!(witness_b.relation.outputs[0].capsule_bytes, first_capsule);
    assert_ne!(*boundary_b.statement_digest(), first_statement_digest);
    let mut blinding_b = fresh_blinding_for(&boundary_b);
    let second_started = std::time::Instant::now();
    let assignment_b = build_blinded_segmented_full_relation_values_only_assignment(
        witness_b,
        boundary_b,
        &mut blinding_b,
    )
    .expect("the fresh blinding seed is consumed once for warm witness B");
    let second_elapsed_ms = second_started.elapsed().as_millis();
    allocation_profile.checkpoint("warm-values-only-assignment-b-built");
    assert_values_only_layout_matches_verified_full_cache(&assignment_b, &cache);
    assert!(
        assignment_b.validate_circuit().is_err(),
        "a values-only witness must never be treated as a replacement topology"
    );
    eprintln!(
        "TSP2_FULL_WARM_VALUES_ONLY_JSON {}",
        serde_json::json!({
            "schema": "tsp2-full-warm-values-only-v1",
            "cache_reused_for_a": true,
            "cache_reused_for_b": true,
            "topology_rebuilt": false,
            "static_preprocessing_rebuilt": false,
            "variables": assignment_b.layout().n_vars,
            "trace_log_size": cache.metadata().trace_log_size,
            "assignment_a_elapsed_ms": first_elapsed_ms,
            "assignment_b_elapsed_ms": second_elapsed_ms,
            "total_elapsed_ms": started.elapsed().as_millis(),
            "fixture_a": "existing-two-recipient-fixture",
            "fixture_b": "same-arity-distinct-ml-kem-encapsulation-seeds",
            "stark_proof_generated": false,
            "qualification": "unqualified_candidate",
        }),
    );
    drop(assignment_b);
    drop(cache);
    allocation_profile.checkpoint("after-warm-values-only-drop");
    assert!(
        !allocation_profile.finish().accounting_anomaly,
        "allocation accounting overflowed or underflowed; the warm-witness measurement is invalid"
    );
}

#[test]
#[ignore = "qualification-only: complete generic transfer circuit has unmeasured multi-GiB cost"]
fn genuine_capsules_satisfy_the_complete_relation() {
    let (witness, boundary) = core_encrypted_fixture();
    let mut blinding = fresh_blinding_for(&boundary);
    let assignment =
        build_blinded_segmented_full_relation_assignment(witness, boundary, &mut blinding)
            .expect("the fresh blinding seed is consumed once");
    assignment.circuit().check_yields();
    assert!(assignment.is_circuit_valid());
}

#[test]
#[ignore = "qualification-only: complete concrete assignment under the launcher's memory cap"]
fn two_recipient_capsules_satisfy_the_complete_relation() {
    std::thread::Builder::new()
        .name("tsp2-full-assignment".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(check_two_recipient_capsules_under_profile)
        .expect("start full assignment worker")
        .join()
        .expect("full assignment worker panicked");
}

fn check_two_recipient_capsules_under_profile() {
    let mut allocation_profile = TestMemoryProfile::start();
    let started = std::time::Instant::now();
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    let mut blinding = fresh_blinding_for(&boundary);
    let assignment = build_blinded_segmented_full_relation_assignment_in_context(
        Context::<QM31>::new(N_RESERVED),
        witness,
        boundary,
        &mut blinding,
    )
    .expect("the fresh blinding seed is consumed once");
    allocation_profile.checkpoint("full-assignment-built");
    // The pinned generic cache predates native components and cannot count their uses.
    if assignment.circuit().native.is_empty()
        && let Ok(identity) = current_full_static_preprocessing_identity()
    {
        assert_eq!(assignment.circuit().n_vars, identity.n_vars);
    }
    let build_elapsed_ms = started.elapsed().as_millis();
    assignment.circuit().check_yields();
    assert!(assignment.is_circuit_valid());
    allocation_profile.checkpoint("full-assignment-constraints-checked");
    eprintln!(
        "TSP2_FULL_ASSIGNMENT_JSON {}",
        serde_json::json!({
            "build_elapsed_ms": build_elapsed_ms,
            "build_and_check_elapsed_ms": started.elapsed().as_millis(),
            "variables": assignment.circuit().n_vars,
            "qm31_rows": assignment.circuit().n_qm31_ops_rows(),
            "eq_rows": assignment.circuit().eq.len(),
            "gate_spill_bytes": 0,
            "constraints_satisfied": true,
            "single_yield_invariant_checked": true,
            "stark_proof_generated": false,
        }),
    );
    drop(assignment);
    allocation_profile.checkpoint("after-full-assignment-drop");
    assert!(!allocation_profile.finish().accounting_anomaly);
}
