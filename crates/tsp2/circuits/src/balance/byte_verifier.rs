//! Byte-level verification of a balance proof against the pinned backend.

use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_prover::prover::{
    BaseColumnPool, SimdBackend, prepare_circuit_proof_for_circuit_verifier,
    prove_circuit_assignment,
};
use circuit_serialize::{deserialize::deserialize_proof_with_config, serialize::CircuitSerialize};
use circuit_verifier::{
    statement::circuit_verifier_proof_config,
    verify::{CircuitConfig, CircuitPublicData, verify_circuit},
};
use circuits::{blake::HashValue, context::FinalizedContext, wrappers::U32Wrapper};
use stwo::core::fields::qm31::QM31;

use crate::{
    balance::BalanceBinding, balance::BalanceWitness, balance::build_assignment,
    balance::build_topology, balance::nominal_fri_config,
};

/// Pinned source revision of the backend.
pub use crate::proof_profile::GENERIC_BACKEND_REVISION as BACKEND_REVISION;

/// Version of the in-memory envelope.
pub const BALANCE_ENVELOPE_VERSION: u16 = 1;

/// Proof bytes and the backend revision. The verifier reconstructs the
/// topology, FRI parameters, root and public binding locally.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BalanceProof {
    envelope_version: u16,
    backend_revision: &'static str,
    proof_body: Vec<u8>,
}

impl BalanceProof {
    /// Returns the raw proof body of the backend, so that tests can check byte decoding and the
    /// refusal of trailing or corrupted input. It is no TSP-2 proof format.
    pub fn proof_body(&self) -> &[u8] {
        &self.proof_body
    }

    #[cfg(test)]
    fn with_parts_for_test(
        envelope_version: u16,
        backend_revision: &'static str,
        proof_body: Vec<u8>,
    ) -> Self {
        Self {
            envelope_version,
            backend_revision,
            proof_body,
        }
    }
}

pub fn prove_balance(
    witness: BalanceWitness,
    binding: BalanceBinding,
    blinding_seed: [u8; 32],
) -> Result<BalanceProof, String> {
    prove_balance_from_assignment(build_assignment(witness, binding, blinding_seed), binding)
}

fn prove_balance_from_assignment(
    assignment: FinalizedContext<QM31>,
    binding: BalanceBinding,
) -> Result<BalanceProof, String> {
    // Drop the assignment and proving topology before reconstructing the verifier
    // topology below.
    let proof_body = {
        let preprocessed = {
            let mut topology = build_topology(binding);
            PreprocessedCircuit::preprocess_circuit(&mut topology)
        };
        let proof = {
            if !assignment.is_circuit_valid() {
                return Err("candidate balance witness does not satisfy the circuit".to_owned());
            }

            prove_circuit_assignment(
                assignment.values(),
                &preprocessed,
                &BaseColumnPool::<SimdBackend>::new(),
                nominal_fri_config(preprocessed.trace_log_size()),
            )
            .map_err(|error| error.to_string())?
        };
        let (proof, _) = prepare_circuit_proof_for_circuit_verifier(proof);
        let mut proof_body = Vec::new();
        proof.serialize(&mut proof_body);
        proof_body
    };

    let envelope = BalanceProof {
        envelope_version: BALANCE_ENVELOPE_VERSION,
        backend_revision: BACKEND_REVISION,
        proof_body,
    };
    verify_balance(&envelope, binding, envelope.proof_body.len())?;
    Ok(envelope)
}

/// Decodes and verifies one proof against a locally reconstructed balance topology and expected
/// public binding.
pub fn verify_balance(
    envelope: &BalanceProof,
    binding: BalanceBinding,
    max_proof_bytes: usize,
) -> Result<(), String> {
    if envelope.envelope_version != BALANCE_ENVELOPE_VERSION {
        return Err("proof uses an unexpected candidate envelope version".to_owned());
    }
    if envelope.backend_revision != BACKEND_REVISION {
        return Err("proof uses an unexpected candidate backend revision".to_owned());
    }
    verify_balance_bytes(&envelope.proof_body, binding, max_proof_bytes)
}

/// Verify proof bytes against the reconstructed balance topology and expected
/// public binding. Resolve FRI parameters, the preprocessed root and component
/// sizes locally before decoding.
pub fn verify_balance_bytes(
    proof_body: &[u8],
    binding: BalanceBinding,
    max_proof_bytes: usize,
) -> Result<(), String> {
    let mut topology = build_topology(binding);
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut topology);
    let expected_public_output = HashValue(binding.map(U32Wrapper::from));
    verify_proof_body(
        proof_body,
        max_proof_bytes,
        &preprocessed,
        expected_public_output,
    )
}

fn verify_proof_body(
    proof_body: &[u8],
    max_proof_bytes: usize,
    preprocessed: &PreprocessedCircuit,
    expected_public_output: HashValue<QM31>,
) -> Result<(), String> {
    verify_proof_body_with_root(
        proof_body,
        max_proof_bytes,
        preprocessed,
        expected_preprocessed_root(preprocessed),
        expected_public_output,
    )
}

/// Test-only byte boundary for one circuit component.
///
/// The caller must rebuild the topology and expected public output locally.
#[cfg(test)]
pub(crate) fn verify_bounded_component_bytes(
    proof_body: &[u8],
    max_proof_bytes: usize,
    preprocessed: &PreprocessedCircuit,
    expected_public_output: HashValue<QM31>,
) -> Result<(), String> {
    verify_proof_body(
        proof_body,
        max_proof_bytes,
        preprocessed,
        expected_public_output,
    )
}

fn expected_preprocessed_root(preprocessed: &PreprocessedCircuit) -> HashValue<QM31> {
    let expected_config = nominal_fri_config(preprocessed.trace_log_size());
    preprocessed
        .preprocessed_root(expected_config.fri_config.log_blowup_factor)
        .into()
}

fn verify_proof_body_with_root(
    proof_body: &[u8],
    max_proof_bytes: usize,
    preprocessed: &PreprocessedCircuit,
    preprocessed_root: HashValue<QM31>,
    expected_public_output: HashValue<QM31>,
) -> Result<(), String> {
    if max_proof_bytes == 0 || proof_body.len() > max_proof_bytes {
        return Err("proof exceeds the caller-provided laboratory byte limit".to_owned());
    }

    let expected_config = nominal_fri_config(preprocessed.trace_log_size());
    let column_log_sizes = preprocessed.preprocessed_trace.log_sizes();
    let proof_config = circuit_verifier_proof_config(&column_log_sizes, &expected_config);
    let mut input = proof_body;
    let proof = deserialize_proof_with_config(&mut input, &proof_config)
        .map_err(|error| format!("candidate proof decoding failed: {error}"))?;
    if !input.is_empty() {
        return Err("candidate proof contains trailing bytes".to_owned());
    }

    let config = CircuitConfig {
        config: expected_config,
        preprocessed_column_log_sizes: column_log_sizes,
    };
    let public_data = CircuitPublicData {
        output_digest: expected_public_output,
    };
    verify_circuit(config, preprocessed_root, proof, public_data)
        .map(|_| ())
        .map_err(|error| format!("candidate proof verification failed: {error}"))
}

#[cfg(test)]
pub(crate) fn verify_full_relation_bytes(
    proof_body: &[u8],
    statement_digest: [u8; crate::balance::Tsp2StatementDigestBinding::DIGEST_BYTES],
    max_proof_bytes: usize,
) -> Result<(), String> {
    let mut topology = crate::relation::full::build_topology();
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut topology);
    let binding = crate::balance::Tsp2StatementDigestBinding::from_sha384_digest(statement_digest);
    verify_proof_body(
        proof_body,
        max_proof_bytes,
        &preprocessed,
        HashValue(binding.words().map(U32Wrapper::new_unsafe)),
    )
}

#[cfg(test)]
mod tests;
