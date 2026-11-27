use std::hint::black_box;
use std::time::{Duration, Instant};

use super::*;
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65SigningKey};

const MESSAGE: &[u8] = b"tenrai-auth test message";
const CONTEXT: &[u8] = b"tenrai/auth/test";

fn seed(byte: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([byte; ML_DSA65_KEYGEN_SEED_BYTES])
}

fn signature(seed: &MlDsa65KeygenSeed) -> MlDsa65Signature {
    seed.sign(MESSAGE, CONTEXT, [7_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .expect("fixed test inputs sign")
}

#[test]
fn deterministic_seed_derives_the_same_public_key() {
    assert_eq!(seed(3).public_key(), seed(3).public_key());
    assert_ne!(seed(3).public_key(), seed(4).public_key());
}

#[test]
fn signature_round_trip() {
    let seed = seed(5);
    let public_key = seed.public_key();
    let signature = signature(&seed);

    assert_eq!(public_key.verify(MESSAGE, CONTEXT, &signature), Ok(()));
}

#[test]
fn tampered_signature_is_rejected() {
    let seed = seed(6);
    let public_key = seed.public_key();
    let mut bytes = signature(&seed).to_bytes();
    bytes[0] ^= 1;
    let signature = MlDsa65Signature::from_bytes(bytes);

    assert_eq!(
        public_key.verify(MESSAGE, CONTEXT, &signature),
        Err(VerificationError::InvalidSignature)
    );
}

#[test]
fn context_is_bound_and_bounded() {
    let seed = seed(7);
    let public_key = seed.public_key();
    let signature = signature(&seed);

    assert_eq!(
        public_key.verify(MESSAGE, b"tenrai/auth/other", &signature),
        Err(VerificationError::InvalidSignature)
    );

    let oversized = [0_u8; ML_DSA65_CONTEXT_MAX_BYTES + 1];
    assert_eq!(
        seed.sign(MESSAGE, &oversized, [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES]),
        Err(SigningError::ContextTooLong {
            actual: oversized.len(),
            maximum: ML_DSA65_CONTEXT_MAX_BYTES,
        })
    );
    assert_eq!(
        public_key.verify(MESSAGE, &oversized, &signature),
        Err(VerificationError::ContextTooLong {
            actual: oversized.len(),
            maximum: ML_DSA65_CONTEXT_MAX_BYTES,
        })
    );
}

fn dispatched_verify(
    public_key: &MlDsa65PublicKey,
    message: &[u8],
    context: &[u8],
    signature: &MlDsa65Signature,
) -> Result<(), VerificationError> {
    let verification_key = ml_dsa_65::MLDSA65VerificationKey::new(*public_key.as_bytes());
    let signature = ml_dsa_65::MLDSA65Signature::new(*signature.as_bytes());
    ml_dsa_65::verify(&verification_key, message, context, &signature)
        .map_err(|_| VerificationError::InvalidSignature)
}

fn portable_sign(
    seed: &MlDsa65KeygenSeed,
    message: &[u8],
    context: &[u8],
    randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
) -> MlDsa65Signature {
    let mut signing_key = MLDSA65SigningKey::zero();
    let mut public_key = [0_u8; ML_DSA65_PUBLIC_KEY_BYTES];
    ml_dsa_65::portable::generate_key_pair_mut(
        *seed.as_bytes(),
        signing_key.as_ref_mut(),
        &mut public_key,
    );
    let mut signature = [0_u8; ML_DSA65_SIGNATURE_BYTES];
    ml_dsa_65::portable::sign_mut(
        signing_key.as_ref(),
        message,
        context,
        randomness,
        &mut signature,
    )
    .expect("fixed test inputs sign");
    MlDsa65Signature::from_bytes(signature)
}

#[test]
fn the_dispatched_backend_signs_exactly_like_portable() {
    for byte in 0..48_u8 {
        let seed = seed(byte);
        let randomness = [byte.wrapping_mul(7); ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        let message = [byte; 97];
        let dispatched = seed
            .expand()
            .sign(&message, CONTEXT, randomness)
            .expect("fixed test inputs sign");
        assert_eq!(
            dispatched.to_bytes(),
            portable_sign(&seed, &message, CONTEXT, randomness).to_bytes(),
            "signature differs from portable for seed {byte}"
        );
        assert_eq!(
            seed.public_key().to_bytes(),
            seed.expand().public_key().to_bytes()
        );
    }
}

#[test]
fn consensus_verification_never_dispatches_on_hardware() {
    let signer = seed(11);
    let public_key = signer.public_key();
    let signature = signature(&signer);
    let mut verification_key = ml_dsa_65::MLDSA65VerificationKey::new(*public_key.as_bytes());
    let raw = ml_dsa_65::MLDSA65Signature::new(*signature.as_bytes());

    assert_eq!(public_key.verify(MESSAGE, CONTEXT, &signature), Ok(()));
    assert!(ml_dsa_65::portable::verify(&verification_key, MESSAGE, CONTEXT, &raw).is_ok());

    verification_key.as_ref_mut()[0] ^= 1;
    assert!(ml_dsa_65::portable::verify(&verification_key, MESSAGE, CONTEXT, &raw).is_err());
}

#[test]
fn every_backend_agrees_on_the_verdict() {
    for byte in 0..48_u8 {
        let signer = seed(byte);
        let public_key = signer.public_key();
        let message = [byte; 61];
        let signature = signer
            .sign(
                &message,
                CONTEXT,
                [byte ^ 0x5a; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .expect("fixed test inputs sign");
        let other = seed(byte.wrapping_add(1)).public_key();

        let mut cases = vec![
            (
                public_key.clone(),
                message.to_vec(),
                CONTEXT.to_vec(),
                signature.clone(),
            ),
            (other, message.to_vec(), CONTEXT.to_vec(), signature.clone()),
            (
                public_key.clone(),
                message.to_vec(),
                b"tenrai/auth/wrong".to_vec(),
                signature.clone(),
            ),
            (
                public_key.clone(),
                [byte.wrapping_add(1); 61].to_vec(),
                CONTEXT.to_vec(),
                signature.clone(),
            ),
        ];
        for bit in [0_usize, 1, 1_000, ML_DSA65_SIGNATURE_BYTES - 1] {
            let mut bytes = signature.to_bytes();
            bytes[bit] ^= 1 << (bit % 8);
            cases.push((
                public_key.clone(),
                message.to_vec(),
                CONTEXT.to_vec(),
                MlDsa65Signature::from_bytes(bytes),
            ));
        }

        for (key, message, context, signature) in cases {
            assert_eq!(
                key.verify(&message, &context, &signature),
                dispatched_verify(&key, &message, &context, &signature),
                "verdict differs between backends for seed {byte}"
            );
        }
    }
}

#[test]
#[ignore = "local ML-DSA-65 verification performance probe"]
fn verify_benchmark() {
    const SAMPLES: usize = 200;
    const BATCH: usize = 16;

    let seed = seed(8);
    let public_key = seed.public_key();
    let signature = signature(&seed);
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut total = Duration::ZERO;

    for _ in 0..SAMPLES {
        let started = Instant::now();
        for _ in 0..BATCH {
            assert!(black_box(
                public_key.verify(MESSAGE, CONTEXT, &signature).is_ok()
            ));
        }
        let elapsed = started.elapsed();
        total += elapsed;
        samples.push(elapsed);
    }

    samples.sort_unstable();
    let median = samples[SAMPLES / 2] / BATCH as u32;
    let operations = (SAMPLES * BATCH) as f64;
    let per_second = operations / total.as_secs_f64();
    eprintln!(
        "ML-DSA-65 portable verify: median {:?}/op, {:.0} ops/s ({} operations)",
        median, per_second, operations as usize
    );

    let mut dispatched_total = Duration::ZERO;
    for _ in 0..SAMPLES {
        let started = Instant::now();
        for _ in 0..BATCH {
            assert!(black_box(
                dispatched_verify(&public_key, MESSAGE, CONTEXT, &signature).is_ok()
            ));
        }
        dispatched_total += started.elapsed();
    }
    eprintln!(
        "ML-DSA-65 dispatched verify: {:.0} ops/s, {:.2}x the consensus path",
        operations / dispatched_total.as_secs_f64(),
        total.as_secs_f64() / dispatched_total.as_secs_f64()
    );
}
