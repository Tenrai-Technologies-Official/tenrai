use super::*;

#[test]
fn prover_phase_metrics_collect_classified_spans() {
    let (_, metrics) = collect_prover_phase_metrics(|| {
        let span =
            tracing::span!(tracing::Level::INFO, "lab metric probe", class = "LabProbe").entered();
        drop(span);
    });
    assert!(metrics.lines().any(|line| line.starts_with("LabProbe,")));
}

#[test]
fn verifier_identity_rejects_untrusted_proof_metadata() {
    let config = nominal_fri_config(16);
    let root = Shake256384Hash([0x31; SHAKE256_384_DIGEST_BYTES]);
    let circuit_hash = Shake256384Hash([0x54; SHAKE256_384_DIGEST_BYTES]);
    let identity = DirectVerifierIdentity {
        config,
        preprocessed_root: root,
        preprocessed_column_ids: vec![],
        preprocessed_column_log_sizes: vec![],
        component_log_sizes: PerComponent::default(),
        circuit_hash,
    };
    let expected = CircuitClaim {
        output_values: vec![QM31::from(42_u32)],
    };
    let commitments = [
        root,
        Shake256384Hash::default(),
        Shake256384Hash::default(),
        Shake256384Hash::default(),
    ];
    let fields = DirectProofIdentityFields {
        config,
        inner_config: config,
        channel_salt: 0,
        commitments: &commitments,
        circuit_hash,
        claim: &expected,
    };
    assert!(identity.validate_proof_fields(fields, &expected).is_ok());
    let mut other_config = config;
    other_config.trace_lifting_log_size += 1;
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    config: other_config,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    inner_config: other_config,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    channel_salt: 1,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    commitments: &commitments[..3],
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    let mut wrong_root = commitments;
    wrong_root[0].0[0] ^= 1;
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    commitments: &wrong_root,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    let mut wrong_hash = circuit_hash;
    wrong_hash.0[0] ^= 1;
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    circuit_hash: wrong_hash,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
    let wrong_claim = CircuitClaim {
        output_values: vec![QM31::from(43_u32)],
    };
    assert!(
        identity
            .validate_proof_fields(
                DirectProofIdentityFields {
                    claim: &wrong_claim,
                    ..fields
                },
                &expected
            )
            .is_err()
    );
}

#[test]
fn rowwise_shake_merkle_matches_cpu_reference() {
    fn compare(lengths: &[usize], lifting_log_size: u32) {
        let cpu_columns: Vec<Vec<BaseField>> = lengths
            .iter()
            .enumerate()
            .map(|(column, length)| {
                (0..*length)
                    .map(|row| BaseField::from((1 + column * 101 + row * 17) as u32))
                    .collect()
            })
            .collect();
        let simd_columns: Vec<BaseColumn> = cpu_columns
            .iter()
            .map(|column| BaseColumn::from_cpu(column))
            .collect();
        let cpu_refs: Vec<_> = cpu_columns.iter().collect();
        let simd_refs: Vec<_> = simd_columns.iter().collect();

        let expected = <CpuBackend as MerkleOpsLifted<Shake256384MerkleHasher>>::build_leaves(
            &cpu_refs,
            lifting_log_size,
        );
        let actual_single = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| {
                <SimdBackend as MerkleOpsLifted<Shake256384MerkleHasher>>::build_leaves(
                    &simd_refs,
                    lifting_log_size,
                )
            });
        let actual_parallel = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap()
            .install(|| {
                <SimdBackend as MerkleOpsLifted<Shake256384MerkleHasher>>::build_leaves(
                    &simd_refs,
                    lifting_log_size,
                )
            });
        assert_eq!(
            actual_single, expected,
            "leaves for {lengths:?}, lift={lifting_log_size}"
        );
        assert_eq!(
            actual_parallel, expected,
            "parallel leaves for {lengths:?}, lift={lifting_log_size}"
        );
        assert_eq!(
            actual_parallel, actual_single,
            "worker count changed leaves"
        );

        let cpu_tree = MerkleProverLifted::<CpuBackend, Shake256384MerkleHasher>::commit(
            cpu_refs,
            lifting_log_size,
            0,
        );
        let simd_tree = MerkleProverLifted::<SimdBackend, Shake256384MerkleHasher>::commit(
            simd_refs,
            lifting_log_size,
            0,
        );
        assert_eq!(simd_tree.layers, cpu_tree.layers, "all Merkle layers");
        let row_count = 1_usize << lifting_log_size;
        let queries = if row_count == 1 {
            vec![0]
        } else {
            vec![0, 1, row_count - 1, row_count / 2, 1]
        };
        let (expected_values, expected_opening) =
            cpu_tree.decommit(&queries, cpu_columns.iter().collect());
        let (actual_values, actual_opening) =
            simd_tree.decommit(&queries, simd_columns.iter().collect());
        assert_eq!(actual_values, expected_values, "opened values");
        assert_eq!(
            actual_opening.decommitment.hash_witness, expected_opening.decommitment.hash_witness,
            "Merkle opening hashes"
        );
        assert_eq!(
            actual_opening.aux.all_node_values, expected_opening.aux.all_node_values,
            "auxiliary opening nodes"
        );
    }

    // FRI packs four consecutive QM31 rows (four coordinates each) into
    // a 16-column Merkle leaf before calling the same SHAKE leaf backend.
    fn compare_fri(input_len: usize, extra_lifting: u32) {
        use stwo::prover::vcs_lifted::ops::PackLeavesOps;

        let cpu_columns: [Vec<BaseField>; 4] = std::array::from_fn(|coord| {
            (0..input_len)
                .map(|row| BaseField::from((1 + coord * 101 + row * 17) as u32))
                .collect()
        });
        let simd_columns = cpu_columns
            .each_ref()
            .map(|column| BaseColumn::from_cpu(column));
        let cpu_refs = cpu_columns.each_ref();
        let simd_refs = simd_columns.each_ref();
        let cpu_packed = <CpuBackend as PackLeavesOps>::pack_leaves_input(&cpu_refs);
        let simd_packed = <SimdBackend as PackLeavesOps>::pack_leaves_input(&simd_refs);
        for (actual, expected) in simd_packed.iter().zip(&cpu_packed) {
            assert_eq!(
                actual.as_slice(),
                expected.as_slice(),
                "FRI packed coordinates"
            );
        }

        let lifting_log_size = (input_len / 4).ilog2() + extra_lifting;
        let cpu_tree = MerkleProverLifted::<CpuBackend, Shake256384MerkleHasher>::commit(
            cpu_refs.to_vec(),
            lifting_log_size,
            2,
        );
        let simd_tree = MerkleProverLifted::<SimdBackend, Shake256384MerkleHasher>::commit(
            simd_refs.to_vec(),
            lifting_log_size,
            2,
        );
        assert_eq!(
            simd_tree.layers, cpu_tree.layers,
            "FRI Merkle layers and root"
        );
        let row_count = 1_usize << lifting_log_size;
        let queries = [0, 1, row_count - 1, row_count / 2, 1];
        // FRI obtains its opened evaluations separately, and asks the tree only for hashes.
        let (cpu_values, cpu_opening) = cpu_tree.decommit(&queries, vec![]);
        let (simd_values, simd_opening) = simd_tree.decommit(&queries, vec![]);
        assert_eq!(simd_values, cpu_values);
        assert_eq!(
            simd_opening.decommitment.hash_witness, cpu_opening.decommitment.hash_witness,
            "FRI opening hashes"
        );
        assert_eq!(
            simd_opening.aux.all_node_values,
            cpu_opening.aux.all_node_values
        );
    }

    compare(&[], 0);
    compare(&[2], 1);
    compare(&[2], 5);
    compare(&[2, 2, 4, 8, 16, 16], 4);
    compare(&[2, 4, 4, 8, 16], 6);
    let mut many_columns = vec![2, 2];
    many_columns.extend(std::iter::repeat_n(4, 17));
    many_columns.extend(std::iter::repeat_n(16, 18));
    compare(&many_columns, 6);
    for input_len in [8, 16, 32, 64, 128] {
        compare_fri(input_len, 0);
        compare_fri(input_len, 1);
    }
}

#[test]
fn shake_merkle_opens_noncanonical_simd_zero_as_canonical_zero() {
    use stwo::core::vcs_lifted::verifier::MerkleVerifierLifted;
    use stwo::prover::backend::{Column, simd::m31::PackedBaseField};

    // Packed negation is a valid SIMD operation which leaves P as an alternate
    // representation of zero. The opening accessor normalizes that lane to 0.
    let zero = BaseField::from(0);
    let simd_zero = BaseColumn::from_simd(vec![-PackedBaseField::broadcast(zero)]);
    assert_eq!(simd_zero.as_slice()[0].0, P);
    assert_eq!(simd_zero.at(0), zero);
    let other: Vec<_> = (0..simd_zero.length)
        .map(|i| BaseField::from(i + 1))
        .collect();
    let cpu_columns = [vec![zero; simd_zero.length], other.clone()];
    let simd_columns = [simd_zero, BaseColumn::from_cpu(&other)];
    let lifting_log_size = 5;
    let cpu_tree = MerkleProverLifted::<CpuBackend, Shake256384MerkleHasher>::commit(
        cpu_columns.iter().collect(),
        lifting_log_size,
        0,
    );
    let simd_tree = MerkleProverLifted::<SimdBackend, Shake256384MerkleHasher>::commit(
        simd_columns.iter().collect(),
        lifting_log_size,
        0,
    );
    assert_eq!(
        simd_tree.layers, cpu_tree.layers,
        "canonical-zero Merkle tree"
    );

    let queries = [0, 3, 15, 16, 31, 3];
    let (cpu_values, cpu_opening) = cpu_tree.decommit(&queries, cpu_columns.iter().collect());
    let (simd_values, simd_opening) = simd_tree.decommit(&queries, simd_columns.iter().collect());
    assert_eq!(simd_values, cpu_values);
    assert!(simd_values[0].iter().all(|value| *value == zero));
    assert_eq!(
        simd_opening.decommitment.hash_witness,
        cpu_opening.decommitment.hash_witness
    );
    MerkleVerifierLifted::<Shake256384MerkleHasher>::new(
        simd_tree.root(),
        vec![4, 4],
        lifting_log_size,
    )
    .verify(&queries, simd_values, simd_opening.decommitment)
    .expect("canonicalized SIMD zero must verify against its Merkle root");
}

#[test]
fn transcript_constants_match_the_fingerprinted_suite() {
    use crate::proof_profile::{
        SHAKE256_384_CHANNEL_DIGEST_BYTES, SHAKE256_384_CHANNEL_LABELS,
        SHAKE256_384_CHANNEL_SUITE_ID,
    };

    assert_eq!(PROFILE_LABEL, SHAKE256_384_CHANNEL_SUITE_ID);
    assert_eq!(SHAKE256_384_DIGEST_BYTES, SHAKE256_384_CHANNEL_DIGEST_BYTES);
    assert_eq!(
        [
            MERKLE_LEAF_LABEL,
            MERKLE_NODE_LABEL,
            HASH_U32S_LABEL,
            HASH_U32S_DIGEST_LABEL,
            MIX_FELTS_LABEL,
            MIX_U32S_LABEL,
            DRAW_U32S_LABEL,
            SHAKE256_384_MIX_COMMITMENT_LABEL,
            POW_PREFIX_LABEL,
            POW_NONCE_LABEL,
        ],
        SHAKE256_384_CHANNEL_LABELS
    );
}

#[test]
fn merkle_commitment_transition_matches_shake256_vector() {
    let mut channel = Shake256384Channel::default();
    Shake256384MerkleChannel::mix_hash(&mut channel, Shake256384Hash([0xa5; 48]));
    // Independently computed with Python hashlib.shake_256 over the
    // profile label, length-prefixed transition label, prior zero digest,
    // and the length-prefixed Merkle commitment.
    assert_eq!(
        channel.digest.0,
        [
            0x27, 0x4d, 0x0d, 0x70, 0x8e, 0x12, 0xb5, 0x3d, 0x88, 0xf9, 0x46, 0x9a, 0x99, 0xe9,
            0xf0, 0x4c, 0x48, 0xcd, 0xbd, 0x32, 0xab, 0x9f, 0x57, 0xab, 0x1f, 0xc3, 0x2b, 0xc7,
            0x1b, 0x29, 0xcf, 0x5d, 0x9a, 0xde, 0xb2, 0x4b, 0xcd, 0xb5, 0xe8, 0x36, 0xc6, 0xd3,
            0x42, 0x48, 0xb8, 0xa1, 0x53, 0xcf,
        ]
    );
}

#[test]
fn prepared_pow_matches_original_grammar_and_fixed_vector() {
    fn original_nonce_check(channel: &Shake256384Channel, n_bits: u32, nonce: u64) -> bool {
        if n_bits > u128::BITS {
            return false;
        }
        let mut prefix = start_xof(POW_PREFIX_LABEL);
        prefix.update(channel.digest.as_bytes());
        prefix.update(&n_bits.to_le_bytes());
        let prefix = finish_xof(prefix);
        let mut state = start_xof(POW_NONCE_LABEL);
        state.update(prefix.as_bytes());
        state.update(&nonce.to_le_bytes());
        let hash = finish_xof(state);
        let low = u128::from_le_bytes(hash.0[..16].try_into().unwrap());
        low.trailing_zeros() >= n_bits
    }

    for digest in [[0_u8; 48], [0xa5_u8; 48]] {
        let channel = Shake256384Channel {
            digest: Shake256384Hash(digest),
            n_draws: 0,
        };
        for bits in [0, 1, 7, 8, 26, 64, 127, 128, 129] {
            for nonce in (0..64).chain([333, u64::MAX]) {
                assert_eq!(
                    channel.verify_pow_nonce(bits, nonce),
                    original_nonce_check(&channel, bits, nonce),
                    "digest={digest:?}, bits={bits}, nonce={nonce}"
                );
            }
        }
    }

    let channel = Shake256384Channel {
        digest: Shake256384Hash([0xa5; 48]),
        n_draws: 0,
    };
    let state = channel.pow_nonce_state(8).unwrap();
    let mut candidate = state.clone();
    candidate.update(&333_u64.to_le_bytes());
    // Independently computed with Python's hashlib.shake_256.
    assert_eq!(
        finish_xof(candidate).0,
        [
            0x00, 0x0a, 0xc2, 0xd3, 0x91, 0x37, 0xc6, 0xe4, 0x14, 0x0d, 0xa4, 0x74, 0x38, 0xa0,
            0x23, 0x04, 0xc3, 0x00, 0x4f, 0x8a, 0xec, 0xfb, 0x1a, 0x70, 0xa3, 0xd0, 0x21, 0x52,
            0xdc, 0x30, 0xe5, 0x00, 0xa6, 0x7c, 0xc0, 0xdc, 0x7b, 0x2f, 0xa3, 0x0d, 0x73, 0xeb,
            0xe4, 0x0f, 0x94, 0x54, 0xdd, 0xaf,
        ]
    );
    assert_eq!(
        <SimdBackend as GrindOps<Shake256384Channel>>::grind(&channel, 8),
        333
    );
    let zero_batch = channel.pow_nonce_batch(0).unwrap();
    let batch = channel.pow_nonce_batch(8).unwrap();
    assert_eq!(
        <SimdBackend as GrindOps<Shake256384Channel>>::grind(&channel, 0),
        0
    );
    let serial = sequential_pow_nonce(&state, 8);
    assert_eq!(serial, 333);
    for scheduling_round in 0..8 {
        for workers in [0, 1, 2, 3, 8] {
            assert_eq!(
                deterministic_parallel_pow_nonce_with_chunk(&zero_batch, 0, workers, 4),
                0,
                "round {scheduling_round}, worker count {workers} did not retain the lowest of several valid nonces"
            );
            assert_eq!(
                deterministic_parallel_pow_nonce(&batch, 8, workers),
                serial,
                "round {scheduling_round}, worker count {workers} changed the selected proof-of-work nonce"
            );
            assert_eq!(
                deterministic_parallel_pow_nonce_with_chunk(&batch, 8, workers, 4),
                serial,
                "round {scheduling_round}, worker count {workers} changed the selected nonce across fixed windows"
            );
        }
    }
    assert!(channel.verify_pow_nonce(8, 333));
    assert!(!channel.verify_pow_nonce(129, 333));
}

#[test]
#[ignore = "manual CPU measurement of the batched proof-of-work search"]
fn shake256_384_batched_pow_throughput() {
    const ATTEMPTS: u64 = 1 << 26;
    let channel = Shake256384Channel {
        digest: Shake256384Hash([0x5a; SHAKE256_384_DIGEST_BYTES]),
        n_draws: 0,
    };
    let batch = channel.pow_nonce_batch(64).unwrap();
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    for workers in [1, workers] {
        let started = std::time::Instant::now();
        std::thread::scope(|scope| {
            for worker in 0..workers as u64 {
                let batch = &batch;
                scope.spawn(move || {
                    let mut nonce = worker;
                    while nonce < ATTEMPTS {
                        let candidates =
                            std::array::from_fn(|way| nonce + way as u64 * workers as u64);
                        std::hint::black_box(batch.matches(candidates, 64));
                        nonce += 4 * workers as u64;
                    }
                });
            }
        });
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "{workers} workers: {:.1} million nonces per second",
            ATTEMPTS as f64 / elapsed / 1e6
        );
    }
}
