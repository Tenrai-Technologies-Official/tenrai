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
        AttemptError, DEGENERATE_CHALLENGES, GateProfile, GateProverInputs, fresh_blinding_seed,
        prove_gates, q1_profile, verify_gates,
    },
    statement::GateStatement,
};

/// Restart from a new commitment on a degenerate draw.
const SEED_ATTEMPTS: usize = 5;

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
    let proof = with_fresh_seed(fresh_blinding_seed, |seed| {
        let inputs = GateProverInputs {
            wires,
            public,
            blinding_seed: *seed,
            tamper: None,
            unchecked: false,
        };
        prove_gates(statement, inputs, profile)
    })?;
    encode_proof(&proof, &profile)
}

fn with_fresh_seed<T>(
    mut draw: impl FnMut() -> Result<zeroize::Zeroizing<[u8; 32]>, String>,
    mut attempt: impl FnMut(&[u8; 32]) -> Result<T, AttemptError>,
) -> Result<T, String> {
    for _ in 0..SEED_ATTEMPTS {
        let seed = draw()?;
        match attempt(&seed) {
            Ok(value) => return Ok(value),
            Err(AttemptError::Degenerate) => continue,
            Err(AttemptError::Fatal(error)) => return Err(error),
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

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn only_degenerate_draws_restart_the_attempt() {
        let mut draws = 0u8;
        let mut draw = || {
            draws += 1;
            Ok(zeroize::Zeroizing::new([draws; 32]))
        };
        let mut used = Vec::new();
        let result = with_fresh_seed(&mut draw, |seed| {
            used.push(seed[0]);
            if seed[0] < 3 {
                Err(AttemptError::Degenerate)
            } else {
                Ok(7)
            }
        });
        assert_eq!(result, Ok(7));
        assert_eq!(used, [1, 2, 3]);
        let result = with_fresh_seed(&mut draw, |_| Err::<(), _>(AttemptError::Degenerate));
        assert_eq!(result.unwrap_err(), DEGENERATE_CHALLENGES);
        let result = with_fresh_seed(&mut draw, |_| {
            Err::<(), _>(AttemptError::Fatal(DEGENERATE_CHALLENGES.into()))
        });
        assert_eq!(result.unwrap_err(), DEGENERATE_CHALLENGES);
        assert_eq!(draws, 3 + SEED_ATTEMPTS as u8 + 1);
    }

    #[test]
    fn entropy_failure_stops_a_retry() {
        let mut n = 0;
        let result = with_fresh_seed(
            || {
                n += 1;
                if n == 1 {
                    Ok(zeroize::Zeroizing::new([1u8; 32]))
                } else {
                    Err("entropy".to_owned())
                }
            },
            |_| Err::<(), _>(AttemptError::Degenerate),
        );
        assert_eq!(result.unwrap_err(), "entropy");
        assert_eq!(n, 2);
    }
}
