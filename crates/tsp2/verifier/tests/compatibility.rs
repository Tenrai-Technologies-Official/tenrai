//! The verifier against proofs of the circuits prover, one per circuit, and seeded mutations of
//! every input.
//!
//! `vectors/q1` holds what the qualification in `crates/tsp2/circuits` wrote (fixed blinding seeds,
//! so the proofs are reproducible): for each circuit a proof, its canonical statement and the
//! SHA-384 statement digest, for transfer also its two capsules, from which the node's tests
//! build the artifact frame. The keys are the ones the release carries (`keys/`).

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    time::{Duration, Instant},
};

use tenrai_tsp2_verifier::{
    MAX_PROOF_BYTES, STATEMENT_DIGEST_BYTES, Tsp2Circuit, Tsp2Verifier, Tsp2VerifyError,
};

struct Vector {
    circuit: Tsp2Circuit,
    key: &'static [u8],
    proof: &'static [u8],
    digest_hex: &'static str,
}

const VECTORS: [Vector; 5] = [
    Vector {
        circuit: Tsp2Circuit::Transfer,
        key: include_bytes!("../keys/transfer-verifier-key.bin"),
        proof: include_bytes!("vectors/q1/transfer-proof.bin"),
        digest_hex: include_str!("vectors/q1/transfer-statement-digest.hex"),
    },
    Vector {
        circuit: Tsp2Circuit::Enter1,
        key: include_bytes!("../keys/enter-1-verifier-key.bin"),
        proof: include_bytes!("vectors/q1/enter-1-proof.bin"),
        digest_hex: include_str!("vectors/q1/enter-1-statement-digest.hex"),
    },
    Vector {
        circuit: Tsp2Circuit::Enter2,
        key: include_bytes!("../keys/enter-2-verifier-key.bin"),
        proof: include_bytes!("vectors/q1/enter-2-proof.bin"),
        digest_hex: include_str!("vectors/q1/enter-2-statement-digest.hex"),
    },
    Vector {
        circuit: Tsp2Circuit::Exit1,
        key: include_bytes!("../keys/exit-1-verifier-key.bin"),
        proof: include_bytes!("vectors/q1/exit-1-proof.bin"),
        digest_hex: include_str!("vectors/q1/exit-1-statement-digest.hex"),
    },
    Vector {
        circuit: Tsp2Circuit::Exit2,
        key: include_bytes!("../keys/exit-2-verifier-key.bin"),
        proof: include_bytes!("vectors/q1/exit-2-proof.bin"),
        digest_hex: include_str!("vectors/q1/exit-2-statement-digest.hex"),
    },
];

impl Vector {
    fn digest(&self) -> [u8; STATEMENT_DIGEST_BYTES] {
        let text = self.digest_hex.trim();
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex digest")
        })
    }

    fn verifier(&self) -> Tsp2Verifier {
        Tsp2Verifier::pinned(self.circuit).expect("the release carries the pinned key")
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// A refusal within a time bound and without a panic; a panic would abort a release node.
fn refused(
    verifier: &Tsp2Verifier,
    proof: &[u8],
    digest: &[u8; STATEMENT_DIGEST_BYTES],
    what: &str,
) -> Tsp2VerifyError {
    let started = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| verifier.verify(proof, digest)));
    let elapsed = started.elapsed();
    let error = match result {
        Ok(Ok(())) => panic!("{what} was accepted"),
        Ok(Err(error)) => error,
        Err(_) => panic!("{what} panicked"),
    };
    assert!(elapsed < Duration::from_secs(2), "{what} took {elapsed:?}");
    error
}

#[test]
fn every_laboratory_proof_verifies_under_the_pinned_key_of_its_circuit() {
    for vector in &VECTORS {
        let verifier = vector.verifier();
        assert_eq!(verifier.circuit(), vector.circuit);
        let mut times: Vec<f64> = (0..5)
            .map(|_| {
                let started = Instant::now();
                verifier
                    .verify(vector.proof, &vector.digest())
                    .expect("the laboratory proof verifies");
                started.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        times.sort_by(f64::total_cmp);
        println!(
            "{:?}: {} proof bytes, verified in a median of {:.1} ms",
            vector.circuit,
            vector.proof.len(),
            times[2]
        );
    }
}

#[test]
fn no_proof_verifies_under_the_key_of_another_circuit() {
    for vector in &VECTORS {
        for other in VECTORS
            .iter()
            .filter(|other| other.circuit != vector.circuit)
        {
            refused(
                &other.verifier(),
                vector.proof,
                &vector.digest(),
                &format!(
                    "the {:?} proof under the {:?} key",
                    vector.circuit, other.circuit
                ),
            );
        }
    }
}

#[test]
fn another_statement_is_refused() {
    let mut rng = Rng(0x5eed_00a0);
    for vector in &VECTORS {
        let verifier = vector.verifier();
        for case in 0..4 {
            let mut other = vector.digest();
            other[rng.below(STATEMENT_DIGEST_BYTES)] ^= 1 << rng.below(8);
            let what = format!("{:?} statement {case}", vector.circuit);
            let error = refused(&verifier, vector.proof, &other, &what);
            assert!(
                matches!(error, Tsp2VerifyError::Rejected(_)),
                "{what}: {error}"
            );
        }
    }
}

#[test]
fn only_the_pinned_key_of_each_circuit_is_accepted() {
    let mut digests: Vec<[u8; 48]> = Tsp2Circuit::ALL
        .iter()
        .map(|circuit| circuit.pinned_key_digest())
        .collect();
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(
        digests.len(),
        Tsp2Circuit::ALL.len(),
        "two circuits pin one key"
    );
    for vector in &VECTORS {
        let circuit = vector.circuit;
        for position in 0..vector.key.len() {
            let mut changed = vector.key.to_vec();
            changed[position] ^= 1;
            let result = catch_unwind(|| Tsp2Verifier::from_pinned_key(circuit, &changed));
            match result {
                Ok(Ok(_)) => panic!("{circuit:?}: a key changed at byte {position} was accepted"),
                Ok(Err(Tsp2VerifyError::UnpinnedKey | Tsp2VerifyError::MalformedKey(_))) => {}
                Ok(Err(error)) => panic!("{circuit:?}: byte {position}: {error}"),
                Err(_) => panic!("{circuit:?}: a key changed at byte {position} panicked"),
            }
        }
        for changed in [
            &vector.key[..0],
            &vector.key[..vector.key.len() - 1],
            &[vector.key, &[0][..]].concat()[..],
        ] {
            assert!(
                Tsp2Verifier::from_pinned_key(circuit, changed).is_err(),
                "{circuit:?}: {} key bytes were accepted",
                changed.len()
            );
        }
        for other in VECTORS.iter().filter(|other| other.circuit != circuit) {
            assert_eq!(
                Tsp2Verifier::from_pinned_key(circuit, other.key).err(),
                Some(Tsp2VerifyError::UnpinnedKey),
                "the {:?} key was accepted for {circuit:?}",
                other.circuit
            );
        }
    }
}

#[test]
fn malformed_lengths_and_other_profiles_are_refused_before_decoding() {
    for vector in &VECTORS {
        let verifier = vector.verifier();
        let digest = vector.digest();
        for (proof, what) in [
            (Vec::new(), "an empty proof"),
            (vector.proof[..21].to_vec(), "a header only"),
            (vec![0_u8; MAX_PROOF_BYTES + 1], "an oversized proof"),
        ] {
            let error = refused(&verifier, &proof, &digest, what);
            assert!(
                matches!(error, Tsp2VerifyError::MalformedProof(_)),
                "{:?}, {what}: {error}",
                vector.circuit
            );
        }
        for position in 0..22 {
            let mut other = vector.proof.to_vec();
            other[position] ^= 0x10;
            let what = format!("{:?} header byte {position}", vector.circuit);
            let error = refused(&verifier, &other, &digest, &what);
            assert!(
                matches!(error, Tsp2VerifyError::MalformedProof(_)),
                "{what}: {error}"
            );
        }
    }
}

#[test]
fn seeded_mutations_of_the_proofs_are_refused_without_panic() {
    let mut rng = Rng(0x5eed_00a1);
    let mut kinds = [0_usize; 6];
    for case in 0..600 {
        let vector = &VECTORS[case % VECTORS.len()];
        let mut proof = vector.proof.to_vec();
        let kind = (case / VECTORS.len()) % 6;
        match kind {
            0 => {
                let position = 22 + rng.below(proof.len() - 22);
                proof[position] ^= 1 << rng.below(8);
            }
            1 => {
                let length = 1 + rng.below(16);
                let start = 22 + rng.below(proof.len() - 22 - length);
                for byte in &mut proof[start..start + length] {
                    *byte = rng.next() as u8;
                }
            }
            2 => proof.truncate(22 + rng.below(proof.len() - 22)),
            3 => proof.extend((0..1 + rng.below(64)).map(|_| rng.next() as u8)),
            4 => {
                // A length prefix of a vector set to a huge count must not allocate it.
                let start = 22 + 8 * rng.below((proof.len() - 30) / 8);
                let huge = (rng.next() >> 1) | (1 << 40);
                proof[start..start + 8].copy_from_slice(&huge.to_le_bytes());
            }
            _ => {
                let (a, b) = (
                    22 + rng.below(proof.len() - 26),
                    22 + rng.below(proof.len() - 26),
                );
                for offset in 0..4 {
                    proof.swap(a + offset, b + offset);
                }
            }
        }
        if proof == vector.proof {
            continue;
        }
        refused(
            &vector.verifier(),
            &proof,
            &vector.digest(),
            &format!("{:?} mutation {case} of kind {kind}", vector.circuit),
        );
        kinds[kind] += 1;
    }
    println!(
        "refused {kinds:?} mutations by kind: bit, bytes, truncation, extension, length prefix, swap"
    );
}
