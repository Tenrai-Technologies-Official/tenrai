use super::*;
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuit_verifier::{statement::circuit_verifier_proof_config, verify::CircuitPublicData};
use std::time::{Duration, Instant};
use stwo::core::vcs::blake2_hash::Blake2sHash;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GateMeasurement {
    trace_root: Blake2sHash,
    proof_body_bytes: usize,
    prove_time: Duration,
    backend_verify_time: Duration,
}

fn prove_balance_gate(
    witness: BalanceWitness,
    binding: BalanceBinding,
    blinding_seed: [u8; 32],
) -> Result<GateMeasurement, String> {
    let mut topology = build_topology(binding);
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut topology);

    let assignment = build_assignment(witness, binding, blinding_seed);
    assignment.validate_circuit();
    let prove_started = Instant::now();
    let proof = prove_circuit_assignment(
        assignment.values(),
        &preprocessed,
        &BaseColumnPool::<SimdBackend>::new(),
        nominal_fri_config(preprocessed.trace_log_size()),
    )
    .map_err(|error| error.to_string())?;
    let prove_time = prove_started.elapsed();
    let trace_root = proof.stark_proof.proof.commitments[1];
    let verify_started = Instant::now();
    let proof_body_bytes = verify_balance_proof(proof, &preprocessed)?;
    let backend_verify_time = verify_started.elapsed();
    Ok(GateMeasurement {
        trace_root,
        proof_body_bytes,
        prove_time,
        backend_verify_time,
    })
}

fn verify_balance_proof(
    proof: circuit_prover::prover::CircuitProof<Blake2sMerkleHasher>,
    preprocessed: &PreprocessedCircuit,
) -> Result<usize, String> {
    let expected_config = nominal_fri_config(preprocessed.trace_log_size());
    if proof.pcs_config != expected_config {
        return Err("proof uses an unexpected FRI configuration".to_owned());
    }
    let expected_root =
        preprocessed.preprocessed_root(expected_config.fri_config.log_blowup_factor);
    if proof.stark_proof.proof.commitments[0] != expected_root {
        return Err("proof uses an unexpected preprocessed circuit".to_owned());
    }
    let preprocessed_root: HashValue<QM31> = expected_root.into();
    let config = CircuitConfig {
        config: expected_config,
        preprocessed_column_log_sizes: preprocessed.preprocessed_trace.log_sizes(),
    };
    let (proof, public_data) = prepare_circuit_proof_for_circuit_verifier(proof);
    let mut proof_body = Vec::new();
    proof.serialize(&mut proof_body);
    verify_circuit(config, preprocessed_root, proof, public_data)?;
    Ok(proof_body.len())
}

struct QualificationCase {
    witness: BalanceWitness,
    binding: BalanceBinding,
}

fn canonical_statement_digest() -> [u8; Tsp2StatementDigestBinding::DIGEST_BYTES] {
    let hex =
        include_str!("../../../../../protocol/test-vectors/tsp2-transfer-v1.statement-digest.hex")
            .trim();
    assert_eq!(hex.len(), Tsp2StatementDigestBinding::DIGEST_BYTES * 2);
    std::array::from_fn(|index| {
        let byte = &hex[index * 2..index * 2 + 2];
        u8::from_str_radix(byte, 16).expect("canonical test vector contains hexadecimal")
    })
}

#[test]
fn statement_digest_binding_is_lossless_and_canonical() {
    let digest = canonical_statement_digest();
    let binding = Tsp2StatementDigestBinding::from_sha384_digest(digest);
    assert_eq!(
        Tsp2StatementDigestBinding::decode(binding.words()),
        Ok(binding)
    );
    assert_eq!(
        binding.words()[0]
            .to_m31_array()
            .map(|coordinate| coordinate.0),
        [0x00CD_22B1, 0x00A1_2D15, 0x0054_EF4F, 0x00CF_9A84]
    );

    let mut altered_digest = digest;
    altered_digest[0] ^= 1;
    assert_ne!(
        binding.words(),
        Tsp2StatementDigestBinding::from_sha384_digest(altered_digest).words()
    );

    let mut noncanonical_limb = binding.words();
    noncanonical_limb[0] = qm31_from_u32s(1 << 24, 0, 0, 0);
    assert_eq!(
        Tsp2StatementDigestBinding::decode(noncanonical_limb),
        Err(Tsp2StatementDigestBindingError::NonCanonicalLimb)
    );

    let mut nonzero_tail = binding.words();
    nonzero_tail[Tsp2StatementDigestBinding::ENCODED_WORDS] = qm31_from_u32s(1, 0, 0, 0);
    assert_eq!(
        Tsp2StatementDigestBinding::decode(nonzero_tail),
        Err(Tsp2StatementDigestBindingError::NonZeroTail)
    );
}

fn qualification_case(ordinal: u32) -> QualificationCase {
    let delta = u16::try_from(ordinal).unwrap();
    let witness = BalanceWitness {
        inputs: [
            [1_000 + 4 * delta, 0, 0, 0, 0, 0, 0, 0],
            [2_000 + 3 * delta, 0, 0, 0, 0, 0, 0, 0],
        ],
        outputs: [
            [2_500 + 5 * delta, 0, 0, 0, 0, 0, 0, 0],
            [400 + delta, 0, 0, 0, 0, 0, 0, 0],
        ],
        fee: [100 + delta, 0, 0, 0, 0, 0, 0, 0],
        carry_codes: [BALANCE_CARRY_ZERO; LIMBS],
    };
    let values = [
        0x5453_5032,
        ordinal,
        u32::from(witness.inputs[0][0]),
        u32::from(witness.inputs[1][0]),
        u32::from(witness.outputs[0][0]),
        u32::from(witness.outputs[1][0]),
        u32::from(witness.fee[0]),
        u32::from(witness.inputs[0][0])
            ^ u32::from(witness.inputs[1][0])
            ^ u32::from(witness.outputs[0][0])
            ^ u32::from(witness.outputs[1][0])
            ^ u32::from(witness.fee[0]),
    ];
    let binding = std::array::from_fn(|index| {
        values.get(index).copied().unwrap_or(
            0x5453_5032_u32
                .wrapping_add(index as u32)
                .wrapping_add(ordinal),
        )
    });
    QualificationCase { witness, binding }
}

#[test]
#[ignore = "manual candidate-backend qualification measurement"]
fn backend_verifies_two_input_two_output_balance_with_fresh_blinding() {
    let binding = [0x5453_5032; N_RESERVED];
    let witness = BalanceWitness::fixture();
    let first = prove_balance_gate(witness, binding, [1; 32]).unwrap();
    let second = prove_balance_gate(witness, binding, [2; 32]).unwrap();
    eprintln!(
        "candidate backend gate: first proof_body={} bytes, prove={:?}, backend_verify={:?}; second proof_body={} bytes, prove={:?}, backend_verify={:?}",
        first.proof_body_bytes,
        first.prove_time,
        first.backend_verify_time,
        second.proof_body_bytes,
        second.prove_time,
        second.backend_verify_time,
    );
    assert!(first.proof_body_bytes > 0);
    assert_eq!(first.proof_body_bytes, second.proof_body_bytes);
    assert_ne!(first.trace_root, second.trace_root);
}

#[test]
fn backend_rejects_an_invalid_balance_before_proving() {
    let binding = [0x5453_5032; N_RESERVED];
    let mut witness = BalanceWitness::fixture();
    witness.outputs[0][0] += 1;
    let assignment = build_assignment(witness, binding, [3; 32]);
    assert!(!assignment.is_circuit_valid());
}

fn limbs_of(value: u128) -> [u16; LIMBS] {
    std::array::from_fn(|limb| (value >> (16 * limb)) as u16)
}

fn balance(inputs: [u128; 2], outputs: [u128; 2], fee: u128) -> BalanceWitness {
    let (inputs, outputs, fee) = (inputs.map(limbs_of), outputs.map(limbs_of), limbs_of(fee));
    let carry_codes = balance_carry_codes(inputs, outputs, fee).expect("the values balance");
    BalanceWitness {
        inputs,
        outputs,
        fee,
        carry_codes,
    }
}

fn satisfied(witness: BalanceWitness) -> bool {
    build_assignment(witness, [0x5453_5032; N_RESERVED], [3; 32]).is_circuit_valid()
}

/// Two outputs and a fee whose lowest limbs add up to `2^17` above the inputs' need a carry of -2:
/// before the carry codes reached it, about one transfer in 25 could not be proven.
#[test]
fn every_carry_two_inputs_and_three_outputs_can_need_is_provable() {
    let witness = balance([0x30000, 0x10000], [0xFFFF, 0x1FFFF], 0x10002);
    assert_eq!(witness.carry_codes[0], BALANCE_CARRY_ZERO - 2);
    assert!(satisfied(witness));
    let witness = balance([0x1FFFF, 0xFFFF], [0x2FFFD, 0], 1);
    assert_eq!(witness.carry_codes[0], BALANCE_CARRY_ZERO + 1);
    assert!(satisfied(witness));

    let mut state = 0x5eed_u128;
    let mut next = || {
        state = state
            .wrapping_mul(0x2545_f491_4f6c_dd1d_9e37_79b9_7f4a_7c15)
            .wrapping_add(1);
        state >> 40
    };
    for _ in 0..40 {
        let (first, second, fee) = (next(), next(), next() >> 30);
        let total = first + second - fee;
        let amount = next() % total;
        assert!(satisfied(balance(
            [first, second],
            [amount, total - amount],
            fee
        )));
    }
}

#[test]
fn a_carry_code_outside_its_range_or_off_the_values_is_refused() {
    let honest = balance([0x30000, 0x10000], [0xFFFF, 0x1FFFF], 0x10002);
    for (limb, code) in [(0, 4), (0, 1), (0, 3), (1, 0), (7, 3)] {
        let mut witness = honest;
        witness.carry_codes[limb] = code;
        assert!(
            !satisfied(witness),
            "carry code {code} at limb {limb} was accepted"
        );
    }
    assert_eq!(
        balance_carry_codes(honest.inputs, honest.outputs, limbs_of(0x10003)),
        Err("the inputs do not equal the outputs plus the fee".into())
    );
}

#[test]
#[ignore = "manual candidate-backend qualification measurement"]
fn backend_decodes_and_verifies_ten_distinct_leaf_proofs() {
    const COUNT: u32 = 10;

    let cases: Vec<_> = (0..COUNT).map(qualification_case).collect();
    for (index, case) in cases.iter().enumerate() {
        for other in cases.iter().skip(index + 1) {
            assert_ne!(case.witness, other.witness);
            assert_ne!(case.binding, other.binding);
        }
    }

    let mut topology = build_topology(cases[0].binding);
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut topology);
    let expected_config = nominal_fri_config(preprocessed.trace_log_size());
    let preprocessed_root: HashValue<QM31> = preprocessed
        .preprocessed_root(expected_config.fri_config.log_blowup_factor)
        .into();
    let column_log_sizes = preprocessed.preprocessed_trace.log_sizes();
    let proof_config = circuit_verifier_proof_config(&column_log_sizes, &expected_config);
    let mut encoded_proofs = Vec::with_capacity(COUNT as usize);
    for (ordinal, case) in cases.iter().enumerate() {
        let assignment = build_assignment(
            case.witness,
            case.binding,
            [u8::try_from(ordinal + 5).unwrap(); 32],
        );
        assert!(assignment.is_circuit_valid());
        let proof = prove_circuit_assignment(
            assignment.values(),
            &preprocessed,
            &BaseColumnPool::<SimdBackend>::new(),
            expected_config,
        )
        .unwrap();
        let (proof, _) = prepare_circuit_proof_for_circuit_verifier(proof);
        let mut encoded = Vec::new();
        proof.serialize(&mut encoded);
        encoded_proofs.push((encoded, case.binding));
    }
    for (index, (encoded, _)) in encoded_proofs.iter().enumerate() {
        for (other, _) in encoded_proofs.iter().skip(index + 1) {
            assert_ne!(encoded, other);
        }
    }

    let mut input = encoded_proofs[0].0.as_slice();
    let proof = deserialize_proof_with_config(&mut input, &proof_config).unwrap();
    assert!(input.is_empty());
    let wrong_public_data = CircuitPublicData {
        output_digest: HashValue(encoded_proofs[1].1.map(U32Wrapper::from)),
    };
    let config = CircuitConfig {
        config: expected_config,
        preprocessed_column_log_sizes: column_log_sizes.clone(),
    };
    assert!(verify_circuit(config, preprocessed_root.clone(), proof, wrong_public_data).is_err());

    let started = Instant::now();
    let mut samples = Vec::with_capacity(COUNT as usize);
    for (encoded, binding) in &encoded_proofs {
        let verify_started = Instant::now();
        let mut input = encoded.as_slice();
        let proof = deserialize_proof_with_config(&mut input, &proof_config).unwrap();
        assert!(input.is_empty());
        let config = CircuitConfig {
            config: expected_config,
            preprocessed_column_log_sizes: column_log_sizes.clone(),
        };
        let public_data = CircuitPublicData {
            output_digest: HashValue((*binding).map(U32Wrapper::from)),
        };
        verify_circuit(config, preprocessed_root.clone(), proof, public_data).unwrap();
        samples.push(verify_started.elapsed());
    }
    let elapsed = started.elapsed();
    let mut sorted = samples;
    sorted.sort_unstable();
    eprintln!(
        "candidate ten-distinct-leaf decode+verify: total={elapsed:?}, average={:?}, min={:?}, median={:?}, max={:?}, per_2.5s_cut={:?}",
        elapsed / COUNT,
        sorted[0],
        sorted[sorted.len() / 2],
        sorted[sorted.len() - 1],
        elapsed * 25 / COUNT,
    );
}
