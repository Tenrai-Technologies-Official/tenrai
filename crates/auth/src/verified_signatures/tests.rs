use super::VerifiedSignatures;
use crate::mldsa65::{
    ML_DSA65_KEYGEN_SEED_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    MlDsa65PublicKey, MlDsa65Signature, VerificationError,
};

const MESSAGE: &[u8] = b"tenrai-auth remembered message";
const CONTEXT: &[u8] = b"tenrai/auth/remembered";

fn signed(byte: u8) -> (MlDsa65PublicKey, MlDsa65Signature) {
    let seed = MlDsa65KeygenSeed::from_bytes([byte; ML_DSA65_KEYGEN_SEED_BYTES]);
    let signature = seed
        .sign(MESSAGE, CONTEXT, [byte; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .expect("fixed test inputs sign");
    (seed.public_key(), signature)
}

fn key(
    passed: &VerifiedSignatures,
    public_key: &MlDsa65PublicKey,
    context: &[u8],
    message: &[u8],
    signature: &MlDsa65Signature,
) -> [u8; 48] {
    passed.key(
        public_key.as_bytes(),
        context,
        message,
        signature.as_bytes(),
    )
}

#[test]
fn a_key_changes_with_every_input_of_the_check() {
    let passed = VerifiedSignatures::new(16).unwrap();
    let (public_key, signature) = signed(1);
    let base = key(&passed, &public_key, CONTEXT, MESSAGE, &signature);
    assert_eq!(
        base,
        key(&passed, &public_key, CONTEXT, MESSAGE, &signature)
    );

    let mut other_key = public_key.to_bytes();
    other_key[100] ^= 1;
    let mut other_signature = signature.to_bytes();
    other_signature[200] ^= 1;
    let changed = [
        key(
            &passed,
            &MlDsa65PublicKey::from_bytes(other_key),
            CONTEXT,
            MESSAGE,
            &signature,
        ),
        key(
            &passed,
            &public_key,
            b"tenrai/auth/elsewhere",
            MESSAGE,
            &signature,
        ),
        key(
            &passed,
            &public_key,
            CONTEXT,
            b"tenrai-auth other message",
            &signature,
        ),
        key(
            &passed,
            &public_key,
            CONTEXT,
            MESSAGE,
            &MlDsa65Signature::from_bytes(other_signature),
        ),
        key(
            &passed,
            &public_key,
            b"",
            [CONTEXT, MESSAGE].concat().as_slice(),
            &signature,
        ),
    ];
    for changed in changed {
        assert_ne!(changed, base);
    }

    let elsewhere = VerifiedSignatures::new(16).unwrap();
    assert_ne!(
        key(&elsewhere, &public_key, CONTEXT, MESSAGE, &signature),
        base,
        "each process salts its keys"
    );
}

#[test]
fn a_pass_answers_only_the_same_check() {
    let passed = VerifiedSignatures::new(16).unwrap();
    let (public_key, signature) = signed(2);
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    assert!(passed.contains(&key(&passed, &public_key, CONTEXT, MESSAGE, &signature)));
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &signature),
        Ok(())
    );

    assert_eq!(
        public_key.verify_with(
            Some(&passed),
            b"tenrai-auth other message",
            CONTEXT,
            &signature
        ),
        Err(VerificationError::InvalidSignature)
    );
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, b"tenrai/auth/elsewhere", &signature),
        Err(VerificationError::InvalidSignature)
    );
    let (other_key, other_signature) = signed(3);
    assert_eq!(
        other_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &signature),
        Err(VerificationError::InvalidSignature)
    );
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &other_signature),
        Err(VerificationError::InvalidSignature)
    );
}

#[test]
fn a_failed_check_is_never_kept() {
    let passed = VerifiedSignatures::new(16).unwrap();
    let (public_key, signature) = signed(4);
    let mut bytes = signature.to_bytes();
    bytes[0] ^= 1;
    let tampered = MlDsa65Signature::from_bytes(bytes);
    for _ in 0..2 {
        assert_eq!(
            public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &tampered),
            Err(VerificationError::InvalidSignature)
        );
    }
    assert!(!passed.contains(&key(&passed, &public_key, CONTEXT, MESSAGE, &tampered)));
}

#[test]
fn a_kept_pass_is_what_answers_the_next_check() {
    let passed = VerifiedSignatures::new(16).unwrap();
    let (public_key, signature) = signed(5);
    let mut bytes = signature.to_bytes();
    bytes[0] ^= 1;
    let tampered = MlDsa65Signature::from_bytes(bytes);
    passed.insert(key(&passed, &public_key, CONTEXT, MESSAGE, &tampered));
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &tampered),
        Ok(()),
        "only a pass is ever inserted, so a hit skips the arithmetic"
    );
    assert_eq!(
        public_key.verify_with(None, MESSAGE, CONTEXT, &tampered),
        Err(VerificationError::InvalidSignature)
    );
}

#[test]
fn the_oldest_passes_age_out_and_a_used_one_moves_back() {
    let passed = VerifiedSignatures::new(4).unwrap();
    let keys: Vec<[u8; 48]> = (0..4_u8).map(|byte| [byte; 48]).collect();
    passed.insert(keys[0]);
    passed.insert(keys[1]);
    passed.insert(keys[2]);
    assert!(
        passed.contains(&keys[0]),
        "moves back to the newer generation"
    );
    passed.insert(keys[3]);
    assert!(passed.contains(&keys[0]));
    assert!(passed.contains(&keys[2]));
    assert!(passed.contains(&keys[3]));
    assert!(!passed.contains(&keys[1]), "two turnovers without a use");
}

#[test]
fn a_pass_that_aged_out_is_checked_in_full_again() {
    let passed = VerifiedSignatures::new(4).unwrap();
    let (public_key, signature) = signed(6);
    let mut bytes = signature.to_bytes();
    bytes[1] ^= 1;
    let tampered = MlDsa65Signature::from_bytes(bytes);
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    for filler in 0..4_u8 {
        passed.insert([filler; 48]);
    }
    let kept = key(&passed, &public_key, CONTEXT, MESSAGE, &signature);
    assert!(!passed.contains(&kept));
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &signature),
        Ok(())
    );
    assert!(passed.contains(&kept));
    assert_eq!(
        public_key.verify_with(Some(&passed), MESSAGE, CONTEXT, &tampered),
        Err(VerificationError::InvalidSignature)
    );
}

#[test]
fn threads_share_the_passes_and_get_every_verdict_right() {
    let passed = VerifiedSignatures::new(8).unwrap();
    let signers: Vec<_> = (20..24_u8).map(signed).collect();
    std::thread::scope(|scope| {
        for thread in 0..4_usize {
            let (passed, signers) = (&passed, &signers);
            scope.spawn(move || {
                for round in 0..12_usize {
                    let (public_key, signature) = &signers[(thread + round) % signers.len()];
                    assert_eq!(
                        public_key.verify_with(Some(passed), MESSAGE, CONTEXT, signature),
                        Ok(())
                    );
                    let mut bytes = signature.to_bytes();
                    bytes[round] ^= 1;
                    assert_eq!(
                        public_key.verify_with(
                            Some(passed),
                            MESSAGE,
                            CONTEXT,
                            &MlDsa65Signature::from_bytes(bytes)
                        ),
                        Err(VerificationError::InvalidSignature)
                    );
                    for filler in 0..6_u8 {
                        passed.insert(
                            [thread as u8, round as u8, filler, 0xee]
                                .repeat(12)
                                .try_into()
                                .unwrap(),
                        );
                    }
                }
            });
        }
    });
}
