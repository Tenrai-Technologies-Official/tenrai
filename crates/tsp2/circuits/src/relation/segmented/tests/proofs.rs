use super::*;

#[test]
#[ignore = "qualification-only: constructs the complete transfer circuit twice with multi-GiB \
                cost"]
fn full_relation_rejects_other_owners_secret_for_same_source_and_statement() {
    std::thread::Builder::new()
        .name("tsp2-full-owner-binding".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(check_full_owner_binding)
        .expect("start the full owner-binding worker")
        .join()
        .expect("full owner-binding worker panicked");
}

fn check_full_owner_binding() {
    let (witness, boundary) = core_two_recipient_encrypted_fixture();
    let mut foreign_secret = witness.relation.sources[0].owner_authorization_secret;
    foreign_secret[0] ^= 1;
    assert_ne!(
        foreign_secret,
        witness.relation.sources[0].owner_authorization_secret
    );

    let mut foreign = witness;
    foreign.relation.sources[0].owner_authorization_secret = foreign_secret;
    assert_eq!(
        note_membership_root_reference(foreign.relation.sources[0].membership),
        note_membership_root_reference(witness.relation.sources[0].membership),
    );
    assert_eq!(
        recipient_record_membership_root_reference(&foreign.relation.anchor.source_recipients[0]),
        recipient_record_membership_root_reference(&witness.relation.anchor.source_recipients[0]),
    );
    assert_eq!(
        foreign.relation.sources[0].membership.leaf.note_commitment,
        witness.relation.sources[0].membership.leaf.note_commitment,
    );
    assert_eq!(
        boundary.nullifier(0),
        Some(&public_inputs_reference(witness.relation).ordered_nullifiers[0])
    );

    // Both assignments use the same verifier-selected boundary. No host preflight is used, and no
    // proof or privacy claim is made here.
    {
        let legitimate =
            build_segmented_full_relation_assignment_without_blinding(witness, boundary);
        assert!(
            legitimate.is_circuit_valid(),
            "the legitimate transfer must satisfy the circuit"
        );
    }
    let attempted = build_segmented_full_relation_assignment_without_blinding(foreign, boundary);
    assert!(
        !attempted.is_circuit_valid(),
        "another source owner's secret must not authorize the same note and nullifier"
    );
}

#[test]
#[ignore = "qualification-only: full cached transfer proof with fixed RAM and SSD admission"]
fn full_transfer_proof_binds_the_verifier_statement() {
    std::thread::Builder::new()
        .name("tsp2-full-cached-proof".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| check_full_transfer_proof(false))
        .expect("start the bounded full-proof worker")
        .join()
        .expect("full-proof worker panicked")
        .expect("full cached proof preflight or proof/verifier execution failed");
}

#[test]
#[ignore = "resource report only: derives the full prover budget from the verified cache without proving"]
fn full_cached_proof_budget_report_without_large_allocations() {
    std::thread::Builder::new()
        .name("tsp2-full-cached-proof-budget".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| check_full_transfer_proof(true))
        .expect("start the full proof budget reporter")
        .join()
        .expect("full proof budget reporter panicked")
        .expect("derive the full cached proof resource budget");
}

fn check_full_transfer_proof(plan_only: bool) -> Result<(), String> {
    use crate::hash::shake256::Shake256384PersistentMerkleCodec;
    use circuit_common::Qm31OpsTraceGenerator;
    use circuit_prover::persistent_preprocessed_tree::PersistentPreprocessedPcsTreeFor;
    use circuit_prover::prover::{
        PageBackedProverBudget, PagedOutputStorageBudget, PersistentPreprocessedTraceSource,
        prove_circuit_with_prepared_paged_output_with_channel,
    };
    use circuit_prover::witness::trace::{
        PagedTracePreparationBudget, TraceGenerator, prepare_paged_base_trace,
    };
    use stwo::core::poly::circle::CanonicCoset;
    use stwo::prover::poly::circle::PolyOps;
    use stwo::prover::vcs_lifted::persistent::PersistentLiftedMerkleTree;
    use stwo_constraint_framework::{
        TransactionInteractionStoreLayout, TransactionPrivateLogupStoreBudget,
        transaction_private_logup_page_values, transaction_private_logup_prefix_scratch_bytes,
    };

    type Codec = Shake256384PersistentMerkleCodec;
    type StaticTree = PersistentPreprocessedPcsTreeFor<Codec>;
    const GIB: u64 = 1024 * 1024 * 1024;
    const MAX_RAM: usize = 8 * 1024 * 1024 * 1024;
    const MAX_SSD: u64 = 128 * GIB;
    const CAP_LOG: u32 = 18;
    const PAGE_ROWS: usize = 1 << 14;
    const MAX_NATIVE: usize = 256 * 1024 * 1024;
    const MAX_RETAINED_STATIC: usize = 128 * 1024 * 1024;
    const MAX_OODS: usize = 64 * 1024 * 1024;

    let mut allocation_profile = TestMemoryProfile::start();
    let cache = reopen_published_full_static_preprocessing_cache();
    allocation_profile.checkpoint("full-proof-cache-verified");
    let metadata = cache.metadata();
    let config = nominal_fri_config(metadata.trace_log_size);
    let raw_logs = metadata
        .columns
        .iter()
        .map(|column| (column.id.clone(), column.len.ilog2()))
        .collect();
    let component_logs = circuit_verifier::statement::circuit_component_log_sizes(
        &circuit_verifier::statement::all_circuit_components::<NoValue>(),
        &raw_logs,
    );
    let [base_logs, interaction_logs] =
        circuit_verifier::circuit_claim::column_log_sizes_per_tree(&component_logs);
    let committed = |logs: &[u32]| {
        logs.iter()
            .map(|log| log + config.fri_config.log_blowup_factor)
            .collect::<Vec<_>>()
    };
    let base_pcs = PersistentLiftedMerkleTree::<Codec>::cap_storage_footprint(
        &committed(&base_logs),
        config.trace_lifting_log_size,
        CAP_LOG.min(config.trace_lifting_log_size),
    )
    .map_err(|error| error.to_string())?;
    let interaction_pcs = PersistentLiftedMerkleTree::<Codec>::cap_storage_footprint(
        &committed(&interaction_logs),
        config.trace_lifting_log_size,
        CAP_LOG.min(config.trace_lifting_log_size),
    )
    .map_err(|error| error.to_string())?;
    let static_pcs = StaticTree::storage_plan_with_cap(metadata, config, CAP_LOG)
        .map_err(|error| error.to_string())?;
    let private_store = |log, columns| -> Result<u64, String> {
        TransactionInteractionStoreLayout {
            row_count: 1usize
                .checked_shl(log)
                .ok_or_else(|| "private store domain overflows".to_owned())?,
            column_count: columns,
            page_values: transaction_private_logup_page_values(log)
                .map_err(|error| error.to_string())?,
        }
        .encoded_size_bytes()
        .map_err(|error| error.to_string())
    };
    let base_store_bytes = private_store(component_logs.eq, 1)?
        + private_store(component_logs.qm31_ops, 3)?
        + private_store(component_logs.triple_xor, 5)?
        + private_store(component_logs.m_31_to_u_32, 1)?;
    let interaction_store_bytes = private_store(component_logs.eq, 1)?
        + private_store(component_logs.qm31_ops, 2)?
        + private_store(component_logs.triple_xor, 6)?
        + private_store(component_logs.m_31_to_u_32, 3)?;
    let interaction_scratch = [
        (component_logs.eq, 1),
        (component_logs.qm31_ops, 2),
        (component_logs.triple_xor, 6),
        (component_logs.m_31_to_u_32, 3),
    ]
    .into_iter()
    .map(|(log, columns)| {
        private_store(log, columns)?
            .checked_add(
                transaction_private_logup_prefix_scratch_bytes(log)
                    .map_err(|error| error.to_string())?,
            )
            .ok_or_else(|| "interaction scratch size overflows".to_owned())
    })
    .collect::<Result<Vec<_>, String>>()?
    .into_iter()
    .max()
    .unwrap_or(0);
    let composition_log = metadata.trace_log_size + 1;
    let composition_lde_logs = [composition_log - 1 + config.fri_config.log_blowup_factor; 8];
    let composition_pcs = PersistentLiftedMerkleTree::<Codec>::cap_storage_footprint(
        &composition_lde_logs,
        config.trace_lifting_log_size,
        CAP_LOG.min(config.trace_lifting_log_size),
    )
    .map_err(|error| error.to_string())?;
    let coefficient_spools = TransactionInteractionStoreLayout {
        row_count: (1usize << (composition_log - 1)).div_ceil(4),
        column_count: 4,
        page_values: PAGE_ROWS,
    }
    .encoded_size_bytes()
    .map_err(|error| error.to_string())?
    .checked_mul(2)
    .ok_or_else(|| "coefficient spool size overflows".to_owned())?;
    let mut by_log = vec![0u64; composition_log as usize + 1];
    let mut retained = 0u64;
    let mut composition_accumulator_peak = 0u64;
    for log in component_logs.into_array().map(|log| log + 1) {
        let bytes = TransactionInteractionStoreLayout {
            row_count: 1usize << log,
            column_count: 1,
            page_values: PAGE_ROWS,
        }
        .encoded_size_bytes()
        .map_err(|error| error.to_string())?;
        let peak = retained
            .checked_add(bytes)
            .ok_or_else(|| "composition accumulation size overflows".to_owned())?;
        composition_accumulator_peak = composition_accumulator_peak.max(peak);
        retained = peak - by_log[log as usize];
        by_log[log as usize] = bytes;
    }
    let composition_bytes = composition_accumulator_peak
        .checked_add(coefficient_spools)
        .and_then(|bytes| bytes.checked_add(composition_pcs.total_ssd_bytes))
        .and_then(|bytes| bytes.checked_add(16 * 1024 * 1024))
        .ok_or_else(|| "composition storage size overflows".to_owned())?;
    // Include every possible retained FRI layer. This is an upper bound, not a measured peak.
    let last_fri_log =
        config.fri_config.log_last_layer_degree_bound + config.fri_config.log_blowup_factor;
    let mut fri_bytes = 0u64;
    for log in last_fri_log.max(1)..=config.trace_lifting_log_size {
        let secure_bytes = if log == config.trace_lifting_log_size {
            0
        } else {
            TransactionInteractionStoreLayout {
                row_count: 1usize << log,
                column_count: 1,
                page_values: PAGE_ROWS,
            }
            .encoded_size_bytes()
            .map_err(|error| error.to_string())?
        };
        let cap = PersistentLiftedMerkleTree::<Codec>::cap_storage_footprint(
            &[log; 4],
            log,
            CAP_LOG.min(log),
        )
        .map_err(|error| error.to_string())?;
        fri_bytes = fri_bytes
            .checked_add(secure_bytes)
            .and_then(|bytes| bytes.checked_add(cap.retained_layer_bytes))
            .and_then(|bytes| bytes.checked_add(1024 * 1024))
            .ok_or_else(|| "FRI storage size overflows".to_owned())?;
    }
    let private_pcs_bytes = base_pcs
        .total_ssd_bytes
        .checked_add(interaction_pcs.total_ssd_bytes)
        .and_then(|bytes| bytes.checked_add(8 * 1024 * 1024))
        .ok_or_else(|| "private PCS size overflows".to_owned())?;
    let total_ssd = [
        static_pcs.storage_upper_bound_bytes,
        base_store_bytes,
        interaction_store_bytes,
        interaction_scratch,
        private_pcs_bytes,
        composition_bytes,
        fri_bytes,
    ]
    .into_iter()
    .try_fold(0u64, |total, bytes| total.checked_add(bytes))
    .ok_or_else(|| "total SSD size overflows".to_owned())?;
    use circuit_verifier::circuit_components::ComponentList;
    let paged_components = [
        ComponentList::Eq.idx(),
        ComponentList::Qm31Ops.idx(),
        ComponentList::TripleXor.idx(),
        ComponentList::M31ToU32.idx(),
    ];
    let native_log = component_logs
        .into_array()
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !paged_components.contains(index))
        .map(|(_, log)| log)
        .max()
        .ok_or_else(|| "missing native components".to_owned())?;
    let components = circuit_verifier::statement::all_circuit_components::<NoValue>();
    let resident_native_bytes = |interaction: bool| {
        components
            .values()
            .zip(component_logs.into_array())
            .enumerate()
            .filter(|(index, _)| !paged_components.contains(index))
            .try_fold(0usize, |total, (_, (component, log))| {
                let columns = if interaction {
                    component.interaction_columns()
                } else {
                    component.trace_columns()
                };
                (1usize << log)
                    .checked_mul(columns)?
                    .checked_mul(4)?
                    .checked_add(total)
            })
            .ok_or_else(|| "resident native trace memory overflows".to_owned())
    };
    let native_base_bytes = resident_native_bytes(false)?;
    let native_interaction_bytes = resident_native_bytes(true)?;
    let retained_static = metadata
        .columns
        .iter()
        .filter(|column| {
            !column.id.id.starts_with("eq_")
                && !column.id.id.starts_with("qm31_ops_")
                && !column.id.id.starts_with("m31_to_u32_")
        })
        .try_fold(0usize, |total, column| {
            column
                .len
                .checked_mul(4)
                .and_then(|bytes| total.checked_add(bytes))
        })
        .ok_or_else(|| "retained static memory overflows".to_owned())?;
    let preparation_memory = metadata
        .n_vars
        .next_power_of_two()
        .checked_mul(16)
        .and_then(|bytes| bytes.checked_add(native_base_bytes))
        .and_then(|bytes| bytes.checked_add(retained_static))
        .and_then(|bytes| bytes.checked_add((1usize << native_log) * 4))
        .and_then(|bytes| bytes.checked_add(1024 * 1024 * 1024))
        .ok_or_else(|| "witness preparation memory overflows".to_owned())?;
    eprintln!(
        "TSP2_FULL_CACHED_PROOF_PREFLIGHT_JSON {}",
        serde_json::json!({
            "kind": "calculated_upper_bound_not_measured_prover_peak", "maximum_ram_bytes": MAX_RAM,
            "maximum_temporary_ssd_bytes": MAX_SSD, "planned_temporary_ssd_bytes": total_ssd,
            "static_pcs_bytes": static_pcs.storage_upper_bound_bytes, "base_raw_bytes": base_store_bytes,
            "interaction_raw_bytes": interaction_store_bytes, "interaction_scratch_bytes": interaction_scratch,
            "private_pcs_bytes": private_pcs_bytes, "composition_bytes": composition_bytes, "fri_bytes": fri_bytes,
            "witness_preparation_memory_bytes": preparation_memory, "native_preparation_twiddle_log": native_log,
            "native_base_bytes": native_base_bytes, "native_interaction_bytes": native_interaction_bytes,
            "maximum_native_trace_bytes": MAX_NATIVE, "retained_static_bytes": retained_static,
            "maximum_retained_static_bytes": MAX_RETAINED_STATIC,
            "full_twiddle_log": config.trace_lifting_log_size, "merkle_cap_log_size": CAP_LOG,
            "topology_rebuilt": false, "static_preprocessing_rebuilt": false, "proof_generated": false,
        })
    );
    if plan_only {
        allocation_profile.checkpoint("full-proof-budget-report-without-proving");
        assert!(!allocation_profile.finish().accounting_anomaly);
        return Ok(());
    }
    if total_ssd > MAX_SSD
        || preparation_memory > MAX_RAM
        || retained_static > MAX_RETAINED_STATIC
        || native_base_bytes.max(native_interaction_bytes) > MAX_NATIVE
    {
        allocation_profile.checkpoint("full-proof-preflight-rejected-before-large-allocation");
        let _ = allocation_profile.finish();
        return Err(format!(
            "full cached proof resource preflight rejected: SSD {total_ssd}/{MAX_SSD}, witness preparation RAM {preparation_memory}/{MAX_RAM}, native base {native_base_bytes}/{MAX_NATIVE}, native interaction {native_interaction_bytes}/{MAX_NATIVE}, retained static {retained_static}/{MAX_RETAINED_STATIC}; no full twiddles, witness, PCS or proof were allocated"
        ));
    }

    struct PrivateAttempt(std::path::PathBuf);
    impl Drop for PrivateAttempt {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let parent =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/tsp2-full-proof-attempts");
    std::fs::create_dir_all(&parent).map_err(|error| error.to_string())?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let attempt_path = std::fs::canonicalize(parent)
        .map_err(|error| error.to_string())?
        .join(format!("proof-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&attempt_path).map_err(|error| error.to_string())?;
    let attempt = PrivateAttempt(attempt_path);
    // Compute the cache root locally for this profile.
    // Use it to verify reopen independently of the manifest.
    let static_started = std::time::Instant::now();
    let static_twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size).half_coset(),
    );
    let static_tree_path = attempt.0.join("static-pcs");
    let locally_built = StaticTree::persist_from_preprocessing_cache_with_cap(
        &static_tree_path,
        &cache,
        config,
        &static_twiddles,
        MAX_RAM - 256 * 1024 * 1024,
        static_pcs.storage_upper_bound_bytes,
        CAP_LOG,
    )
    .map_err(|error| error.to_string())?;
    let trusted_local_root = locally_built.root();
    drop(locally_built);
    let static_tree = StaticTree::open_verified(
        &static_tree_path,
        cache.metadata(),
        config,
        trusted_local_root,
    )
    .map_err(|error| error.to_string())?;
    drop(static_twiddles);
    let identity = DirectVerifierIdentity::from_verified_cache(&cache, &static_tree, config)?;
    allocation_profile.checkpoint("full-proof-static-pcs-published-and-reopened");
    eprintln!(
        "TSP2_FULL_STATIC_PCS elapsed_ms={} bytes={}",
        static_started.elapsed().as_millis(),
        directory_file_bytes(&static_tree_path)
    );

    let (witness, verifier_boundary) = core_two_recipient_encrypted_fixture();
    let statement_digest = *verifier_boundary.statement_digest();
    let expected_claim = |digest| CircuitClaim {
        output_values: Tsp2StatementDigestBinding::from_sha384_digest(digest)
            .words()
            .to_vec(),
    };

    let native_twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(native_log).half_coset());
    let mut blinding = fresh_blinding_for(&verifier_boundary);
    let assignment = build_blinded_segmented_full_relation_values_only_assignment(
        witness,
        verifier_boundary,
        &mut blinding,
    )
    .expect("the fresh blinding seed is consumed once");
    assert_values_only_layout_matches_verified_full_cache(&assignment, &cache);
    allocation_profile.checkpoint("assignment-blinding");
    let mut nonsecret_context = [0u8; 32];
    nonsecret_context.copy_from_slice(&statement_digest[..32]);
    let prepared = prepare_paged_base_trace(
        assignment.values().into(),
        &cache,
        &TraceGenerator {
            qm31_ops_trace_generator: Qm31OpsTraceGenerator {
                first_permutation_row: cache.metadata().first_permutation_row,
            },
        },
        &native_twiddles,
        attempt.0.join("private-base"),
        nonsecret_context,
        PagedTracePreparationBudget {
            maximum_base_store_bytes: base_store_bytes,
            maximum_retained_preprocessed_bytes: MAX_RETAINED_STATIC,
            maximum_native_polynomial_bytes: MAX_NATIVE,
        },
    )
    .map_err(|error| error.to_string())?;
    assert_eq!(prepared.claim(), &expected_claim(statement_digest));
    drop(assignment);
    drop(native_twiddles);
    allocation_profile.checkpoint("after-assignment-drop");
    let source = PersistentPreprocessedTraceSource::from_verified_cache(&cache)
        .map_err(|error| error.to_string())?;
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size).half_coset(),
    );
    allocation_profile.checkpoint("before-cached-full-proof");
    let proof =
        prove_circuit_with_prepared_paged_output_with_channel::<Shake256384MerkleChannel, Codec>(
            &BaseColumnPool::<SimdBackend>::new(),
            &twiddles,
            &source,
            &static_tree,
            prepared,
            attempt.0.join("private-pcs"),
            config,
            PageBackedProverBudget {
                maximum_working_bytes: MAX_RAM
                    - MAX_RETAINED_STATIC
                    - 2 * MAX_NATIVE
                    - 128 * 1024 * 1024,
                maximum_private_pcs_bytes: private_pcs_bytes,
                maximum_native_polynomial_bytes: MAX_NATIVE,
                maximum_oods_weight_cache_bytes: MAX_OODS,
                interaction: TransactionPrivateLogupStoreBudget {
                    maximum_scratch_bytes: interaction_scratch,
                    maximum_final_bytes: interaction_store_bytes,
                },
            },
            PagedOutputStorageBudget {
                maximum_composition_bytes: composition_bytes,
                maximum_fri_bytes: fri_bytes,
                merkle_cap_log_size: CAP_LOG,
            },
        )
        .map_err(|error| error.to_string())?;
    allocation_profile.checkpoint("after-cached-full-proof");
    drop(twiddles);
    drop(source);
    let byte_verifier = SegmentedFullRelationVerifier::from_local_identity(identity.clone());

    let encoded = encode_envelope(&DirectShakeEnvelope::from_proof(proof))
        .expect("the candidate laboratory proof encodes");
    allocation_profile.checkpoint("after-serialization");
    let decode = || {
        serde_json::from_slice::<DirectShakeEnvelope>(&encoded)
            .expect("the candidate laboratory proof decodes")
            .into_proof()
            .expect("the candidate proof contains the fixed claim layout")
    };
    let mut wrong_digest = statement_digest;
    wrong_digest[0] ^= 1;
    allocation_profile.checkpoint("before-verification");
    assert!(
        verify_direct_proof(decode(), &identity, expected_claim(wrong_digest)).is_err(),
        "a verifier-selected different statement must be rejected"
    );
    let mut wrong_relation = witness.relation;
    wrong_relation.statement.intent_nonce[0] ^= 1;
    let wrong_boundary = boundary_from_relation(wrong_relation);
    assert!(
        byte_verifier
            .verify_envelope_bytes(&encoded, &wrong_boundary, encoded.len())
            .is_err(),
        "the exact segmented byte verifier must reject another canonical statement"
    );
    let mut altered_proof = decode();
    altered_proof.stark_proof.proof.0.commitments[0].0[0] ^= 1;
    assert!(
        verify_direct_proof(altered_proof, &identity, expected_claim(statement_digest)).is_err(),
        "a changed preprocessed circuit commitment must be rejected"
    );
    verify_direct_proof(decode(), &identity, expected_claim(statement_digest))
        .expect("the direct verifier must accept the proof for its exact statement");
    byte_verifier
        .verify_envelope_bytes(&encoded, &verifier_boundary, encoded.len())
        .expect("the exact segmented byte verifier must accept the locally bound proof");
    allocation_profile.checkpoint("after-verification");
    let final_allocation = allocation_profile.finish();
    assert!(
        !final_allocation.accounting_anomaly,
        "allocation accounting overflowed or underflowed; the memory profile is invalid"
    );
    Ok(())
}

#[test]
#[ignore = "qualification-only: complete generic transfer circuit has unmeasured multi-GiB cost"]
fn mismatched_encapsulation_seed_is_rejected_by_the_relation() {
    reject_modified_full_proof(|witness| witness.output_encapsulation_seeds[0][0] ^= 1);
}

#[test]
#[ignore = "qualification-only: complete generic transfer circuit has unmeasured multi-GiB cost"]
fn substituted_recipient_path_is_rejected_by_the_relation() {
    reject_modified_full_proof(|witness| {
        witness.relation.anchor.output_recipients[0].siblings[0][0] ^= 1;
    });
}

#[test]
#[ignore = "qualification-only: complete generic transfer circuit has unmeasured multi-GiB cost"]
fn altered_sealed_capsule_is_rejected_by_the_relation() {
    reject_modified_full_proof(|witness| {
        witness.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_BYTES - 1] ^= 1;
    });
}

fn reject_modified_full_proof(modify: fn(&mut SegmentedFullRelationWitness)) {
    // Match the existing full-builder/prover worker's bounded stack;
    // Windows' small libtest threads cannot hold the matrix temporaries.
    std::thread::Builder::new()
        .name("tsp2-full-mutation".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let (mut witness, boundary) = core_two_recipient_encrypted_fixture();
            modify(&mut witness);
            let mut blinding = fresh_blinding_for(&boundary);
            let assignment =
                build_blinded_segmented_full_relation_assignment(witness, boundary, &mut blinding)
                    .expect("the fresh blinding seed is consumed once");
            assignment.circuit().check_yields();
            assert!(!assignment.is_circuit_valid());
        })
        .expect("start full mutation test worker")
        .join()
        .expect("full mutation test worker panicked");
}
