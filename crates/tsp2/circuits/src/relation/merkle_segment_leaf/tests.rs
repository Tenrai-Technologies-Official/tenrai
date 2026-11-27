use std::time::Instant;

use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_prover::prover::{
    BaseColumnPool, SimdBackend, prepare_circuit_proof_for_circuit_verifier,
    prove_circuit_assignment,
};
use circuit_serialize::serialize::CircuitSerialize;
use sha2::{Digest, Sha384};

use super::*;
use crate::{
    balance::nominal_fri_config,
    cost_trace::{GateCounts, report_inclusive_total, report_padding},
    hash::sha384::sha384_digest_from_public_prefix_midstate_reference,
};

mod chain;
use chain::*;
mod segments;
