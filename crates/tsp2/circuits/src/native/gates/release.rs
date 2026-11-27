//! The only way a private transaction reaches the proof system.
//!
//! These functions take no profile. A private transaction has one protocol, and whatever else the
//! crate can prove or verify is out of reach from here. The unhardened profile reveals
//! a function of the xor rows at the out-of-domain point (docs/tsp2/zk-protocol-spec.md), so that a proof, a key
//! or a statement of it is refused before any work on it starts.

use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{
    encoding::{VerifierKey, decode_proof, encode_proof},
    proving::{
        DEGENERATE_CHALLENGES, GateProfile, GateProverInputs, fresh_blinding_seed, prove_gates,
        q1_profile, verify_gates,
    },
    statement::GateStatement,
};

/// A fresh seed changes the challenges; two degenerate draws in a row have a probability of `2^-118`.
const SEED_ATTEMPTS: usize = 3;

fn private_transfer_profile() -> GateProfile {
    q1_profile()
}

/// A proof of a private transfer, in its one encoding. Every value comes from a fresh seed of the
/// operating system, and the prover verifies its own proof before it returns it.
pub(crate) fn prove_private_transfer(
    statement: &GateStatement<'_>,
    wires: &[M31],
    public: &[QM31],
) -> Result<Vec<u8>, String> {
    let profile = private_transfer_profile();
    if statement.blinding != profile.blinding {
        return Err("this statement cannot hide a private transfer".to_owned());
    }
    for _ in 0..SEED_ATTEMPTS {
        let seed = fresh_blinding_seed()?;
        let inputs = GateProverInputs {
            wires,
            public,
            blinding_seed: *seed,
            tamper: None,
            unchecked: false,
        };
        match prove_gates(statement, inputs, profile) {
            Ok(proof) => return encode_proof(&proof, &profile),
            Err(error) if error == DEGENERATE_CHALLENGES => {}
            Err(error) => return Err(error),
        }
    }
    Err(DEGENERATE_CHALLENGES.to_owned())
}

/// Accepts the encoding of a proof under the one protocol, for this key and these outputs.
pub(crate) fn verify_private_transfer(
    key: &VerifierKey,
    proof: &[u8],
    public: &[QM31],
) -> Result<(), String> {
    let profile = private_transfer_profile();
    if key.shape.blinding != profile.blinding {
        return Err(
            "this key belongs to a protocol that cannot hide a private transfer".to_owned(),
        );
    }
    let proof = decode_proof(proof, &profile)?;
    verify_gates(&key.shape, proof, public, profile, key.preprocessed_root)
}
