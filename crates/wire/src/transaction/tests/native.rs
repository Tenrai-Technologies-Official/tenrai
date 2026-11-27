use super::*;
use crate::{Decoder, Encoder};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, NativeBranch, NativeLock, SpendLock, native_hash};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 47_104,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn owner(seed: &MlDsa65KeygenSeed) -> SpendLock {
    SpendLock::for_mldsa65(seed.public_key().as_bytes())
}

fn body(version: u16, from: u64, until: u64, output: SpendLock) -> TransactionBody {
    TransactionBody::new(
        version,
        Hash384([2; 48]),
        Hash384([3; 48]),
        TransactionType::Payment,
        from,
        until,
        vec![OutPoint {
            transaction_id: Hash384([4; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 90_000,
            lock: output,
        }],
        None,
        limits(),
    )
    .unwrap()
}

fn transaction(
    descriptor: NativeLock,
    branch: NativeBranch,
    preimage: Vec<u8>,
    seed: &MlDsa65KeygenSeed,
    from: u64,
    until: u64,
) -> (WireTransaction, AnchorInput) {
    let anchor = AnchorInput {
        amount: 100_000,
        lock: descriptor.lock(),
    };
    let body = body(2, from, until, SpendLock::BURN);
    let message = body.spend_message(0, anchor.amount, anchor.lock).unwrap();
    let signature = seed
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let witness = Witness::native(
        descriptor,
        branch,
        preimage,
        seed.public_key().to_bytes(),
        signature.to_bytes(),
    )
    .unwrap();
    (
        WireTransaction::new(body, vec![witness], limits()).unwrap(),
        anchor,
    )
}

#[test]
fn native_timelock_requires_the_whole_signed_interval_to_mature() {
    let seed = MlDsa65KeygenSeed::from_bytes([51; 32]);
    let descriptor = NativeLock::Timelock {
        owner: owner(&seed),
        not_before_height: 100,
    };
    for (from, until, expected) in [(99, 100, false), (100, 100, true), (100, 101, true)] {
        let (tx, anchor) = transaction(descriptor, NativeBranch::Claim, vec![], &seed, from, until);
        assert_eq!(
            verify_input_authorizations(&tx, &[anchor]).is_ok(),
            expected
        );
    }
}

#[test]
fn native_hashlock_requires_both_secret_and_the_committed_owner_signature() {
    let seed = MlDsa65KeygenSeed::from_bytes([52; 32]);
    let thief = MlDsa65KeygenSeed::from_bytes([53; 32]);
    let secret = vec![42; 32];
    let descriptor = NativeLock::Hashlock {
        owner: owner(&seed),
        hash: native_hash(&secret),
    };
    let (valid, anchor) = transaction(
        descriptor,
        NativeBranch::Claim,
        secret.clone(),
        &seed,
        10,
        20,
    );
    assert_eq!(verify_input_authorizations(&valid, &[anchor]), Ok(()));
    let (wrong_secret, _) =
        transaction(descriptor, NativeBranch::Claim, vec![43; 32], &seed, 10, 20);
    assert_eq!(
        verify_input_authorizations(&wrong_secret, &[anchor]),
        Err(AuthorizationError::NativeCondition)
    );
    let (wrong_owner, _) = transaction(descriptor, NativeBranch::Claim, secret, &thief, 10, 20);
    assert_eq!(
        verify_input_authorizations(&wrong_owner, &[anchor]),
        Err(AuthorizationError::LockMismatch)
    );
}

#[test]
fn native_htlc_claim_and_refund_intervals_never_overlap() {
    let claim = MlDsa65KeygenSeed::from_bytes([54; 32]);
    let refund = MlDsa65KeygenSeed::from_bytes([55; 32]);
    let secret = vec![44; 32];
    let descriptor = NativeLock::Htlc {
        claim: owner(&claim),
        refund: owner(&refund),
        hash: native_hash(&secret),
        refund_height: 100,
    };
    for (branch, preimage, seed, from, until, expected) in [
        (NativeBranch::Claim, secret.clone(), &claim, 99, 99, true),
        (NativeBranch::Claim, secret.clone(), &claim, 99, 100, false),
        (NativeBranch::Claim, secret, &claim, 100, 100, false),
        (NativeBranch::Refund, vec![], &refund, 99, 100, false),
        (NativeBranch::Refund, vec![], &refund, 100, 100, true),
        (NativeBranch::Refund, vec![], &claim, 100, 100, false),
    ] {
        let (tx, anchor) = transaction(descriptor, branch, preimage, seed, from, until);
        assert_eq!(
            verify_input_authorizations(&tx, &[anchor]).is_ok(),
            expected
        );
    }
}

#[test]
fn native_htlc_rejects_nonstandard_secret_sizes_despite_matching_hash_and_owner_signature() {
    let seed = MlDsa65KeygenSeed::from_bytes([61; 32]);
    for length in [0, 1, 31, 33, 64, 65] {
        let secret = vec![45; length];
        let descriptor = NativeLock::Htlc {
            claim: owner(&seed),
            refund: SpendLock::BURN,
            hash: native_hash(&secret),
            refund_height: 100,
        };
        let body = body(2, 99, 99, SpendLock::BURN);
        let message = body.spend_message(0, 100_000, descriptor.lock()).unwrap();
        let signature = seed
            .sign(
                message.as_bytes(),
                SPEND_CONTEXT,
                [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        seed.public_key()
            .verify(message.as_bytes(), SPEND_CONTEXT, &signature)
            .unwrap();
        let witness = Witness::Native {
            descriptor,
            branch: NativeBranch::Claim,
            preimage: secret.clone(),
            public_key: Box::new(seed.public_key().to_bytes()),
            signature: signature.to_bytes(),
        };
        assert_eq!(
            Witness::native(
                descriptor,
                NativeBranch::Claim,
                secret,
                seed.public_key().to_bytes(),
                signature.to_bytes(),
            ),
            Err(TransactionError::InvalidNativeWitness)
        );
        assert_eq!(
            WireTransaction::new(body.clone(), vec![witness.clone()], limits()),
            Err(TransactionError::InvalidNativeWitness)
        );
        let mut encoder = Encoder::default();
        encoder.bytes(&body.canonical_bytes());
        encoder.u32(1);
        witness.encode(&mut encoder);
        assert_eq!(
            WireTransaction::from_bytes(&encoder.finish(), limits()),
            Err(TransactionError::InvalidNativeWitness),
            "matching secret and valid owner signature cannot admit length {length}"
        );
    }
}

#[test]
fn native_htlc_decoder_requires_complete_canonical_transactions() {
    let seed = MlDsa65KeygenSeed::from_bytes([62; 32]);
    let secret = vec![46; HTLC_PREIMAGE_BYTES];
    let descriptor = NativeLock::Htlc {
        claim: owner(&seed),
        refund: SpendLock::BURN,
        hash: native_hash(&secret),
        refund_height: 100,
    };
    let (tx, anchor) = transaction(descriptor, NativeBranch::Claim, secret, &seed, 99, 99);
    assert_eq!(verify_input_authorizations(&tx, &[anchor]), Ok(()));
    let bytes = tx.canonical_bytes();
    assert_eq!(WireTransaction::from_bytes(&bytes, limits()), Ok(tx));
    for length in 0..bytes.len() {
        assert!(WireTransaction::from_bytes(&bytes[..length], limits()).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        WireTransaction::from_bytes(&trailing, limits()),
        Err(TransactionError::NonCanonicalEncoding)
    );
}

#[test]
fn native_hashlock_preserves_its_variable_length_secret_range() {
    let seed = MlDsa65KeygenSeed::from_bytes([63; 32]);
    for length in [1, 31, 32, 33, 64] {
        let secret = vec![47; length];
        let descriptor = NativeLock::Hashlock {
            owner: owner(&seed),
            hash: native_hash(&secret),
        };
        let (tx, anchor) = transaction(descriptor, NativeBranch::Claim, secret, &seed, 99, 99);
        assert_eq!(verify_input_authorizations(&tx, &[anchor]), Ok(()));
        assert_eq!(
            WireTransaction::from_bytes(&tx.canonical_bytes(), limits()),
            Ok(tx)
        );
    }
}

#[test]
fn native_witness_cannot_be_replayed_for_another_amount_lock_body_or_context() {
    let seed = MlDsa65KeygenSeed::from_bytes([56; 32]);
    let descriptor = NativeLock::Timelock {
        owner: owner(&seed),
        not_before_height: 100,
    };
    let (tx, anchor) = transaction(descriptor, NativeBranch::Claim, vec![], &seed, 100, 101);
    assert_eq!(
        verify_input_authorizations(
            &tx,
            &[AnchorInput {
                amount: anchor.amount + 1,
                ..anchor
            }]
        ),
        Err(AuthorizationError::Signature)
    );
    let other = NativeLock::Timelock {
        owner: owner(&seed),
        not_before_height: 99,
    };
    assert_eq!(
        verify_input_authorizations(
            &tx,
            &[AnchorInput {
                lock: other.lock(),
                ..anchor
            }]
        ),
        Err(AuthorizationError::LockMismatch)
    );
    let changed = WireTransaction::new(
        body(2, 101, 101, SpendLock::BURN),
        tx.witnesses().to_vec(),
        limits(),
    )
    .unwrap();
    assert_eq!(
        verify_input_authorizations(&changed, &[anchor]),
        Err(AuthorizationError::Signature)
    );
    let message = tx
        .body()
        .spend_message(0, anchor.amount, anchor.lock)
        .unwrap();
    assert_eq!(
        verify_spend_authorization(
            &tx.witnesses()[0],
            anchor.lock,
            message,
            SPEND_CONTEXT,
            None
        ),
        Err(AuthorizationError::NativeContextRequired)
    );
    assert_eq!(
        verify_spend_authorization(
            &tx.witnesses()[0],
            owner(&seed),
            message,
            SPEND_CONTEXT,
            None
        ),
        Err(AuthorizationError::LockMismatch)
    );
}

#[test]
fn native_wire_round_trip_and_resource_accounting_bind_every_witness_byte() {
    let seed = MlDsa65KeygenSeed::from_bytes([57; 32]);
    let descriptor = NativeLock::Hashlock {
        owner: owner(&seed),
        hash: native_hash(b"atomic swap"),
    };
    let (tx, anchor) = transaction(
        descriptor,
        NativeBranch::Claim,
        b"atomic swap".to_vec(),
        &seed,
        100,
        101,
    );
    assert_eq!(
        WireTransaction::from_bytes(&tx.canonical_bytes(), limits()),
        Ok(tx.clone())
    );
    assert_eq!(tx.signature_check_count(), 1);
    assert_eq!(tx.authorization_count(), 1);
    let mut changed = tx.witnesses().to_vec();
    let Witness::Native { preimage, .. } = &mut changed[0] else {
        panic!("native witness")
    };
    preimage[0] ^= 1;
    let changed = WireTransaction::new(tx.body().clone(), changed, limits()).unwrap();
    assert_eq!(tx.transaction_id(), changed.transaction_id());
    assert_ne!(tx.witness_id(), changed.witness_id());
    assert_eq!(
        verify_input_authorizations(&changed, &[anchor]),
        Err(AuthorizationError::NativeCondition)
    );
    let mut small = limits();
    small.max_wire_bytes = tx.canonical_bytes().len() - 1;
    assert_eq!(tx.validate(small), Err(TransactionError::WireTooLarge));
}

#[test]
fn native_outputs_and_witnesses_require_protocol_two() {
    let seed = MlDsa65KeygenSeed::from_bytes([58; 32]);
    let descriptor = NativeLock::Timelock {
        owner: owner(&seed),
        not_before_height: 100,
    };
    let mut bytes = body(2, 100, 101, descriptor.lock()).canonical_bytes();
    bytes[..2].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        TransactionBody::decode(&mut Decoder::new(&bytes), limits()),
        Err(TransactionError::NativeLocksUnavailable)
    );
    let (tx, _) = transaction(descriptor, NativeBranch::Claim, vec![], &seed, 100, 101);
    assert_eq!(
        WireTransaction::new(
            body(1, 100, 101, SpendLock::BURN),
            tx.witnesses().to_vec(),
            limits()
        ),
        Err(TransactionError::NativeLocksUnavailable)
    );
}

#[test]
fn native_witness_decoder_rejects_unknown_tags_oversized_lengths_and_truncations() {
    let seed = MlDsa65KeygenSeed::from_bytes([59; 32]);
    let descriptor = NativeLock::Hashlock {
        owner: owner(&seed),
        hash: native_hash(b"secret"),
    };
    let (tx, _) = transaction(
        descriptor,
        NativeBranch::Claim,
        b"secret".to_vec(),
        &seed,
        100,
        101,
    );
    let mut encoder = Encoder::default();
    tx.witnesses()[0].encode(&mut encoder);
    let bytes = encoder.finish();
    assert_eq!(bytes[0], 5);
    assert_eq!(&bytes[1..3], &75u16.to_be_bytes());
    for length in [0, 1, 2, 3, bytes.len() - 1] {
        assert!(Witness::decode(&mut Decoder::new(&bytes[..length])).is_err());
    }
    let mut changed = bytes.clone();
    changed[1..3].copy_from_slice(&125u16.to_be_bytes());
    assert_eq!(
        Witness::decode(&mut Decoder::new(&changed)),
        Err(TransactionError::InvalidNativeWitness)
    );
    let branch_offset = 3 + descriptor.canonical_bytes().len();
    changed = bytes.clone();
    changed[branch_offset] = 2;
    assert_eq!(
        Witness::decode(&mut Decoder::new(&changed)),
        Err(TransactionError::InvalidNativeWitness)
    );
    changed = bytes.clone();
    changed[branch_offset + 1] = 65;
    assert_eq!(
        Witness::decode(&mut Decoder::new(&changed)),
        Err(TransactionError::InvalidNativeWitness)
    );
    changed = bytes;
    changed[3] = 2;
    assert_eq!(
        Witness::decode(&mut Decoder::new(&changed)),
        Err(TransactionError::InvalidNativeWitness)
    );
}

#[test]
fn native_witness_constructor_rejects_ambiguous_branches_and_preimages() {
    let owner = SpendLock::key_mldsa65([7; 40]).unwrap();
    let time = NativeLock::Timelock {
        owner,
        not_before_height: 100,
    };
    let hash = NativeLock::Hashlock {
        owner,
        hash: native_hash(b"secret"),
    };
    let key = [0; tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES];
    let sig = [0; MLDSA65_SIGNATURE_BYTES];
    for (descriptor, branch, preimage) in [
        (time, NativeBranch::Refund, vec![]),
        (time, NativeBranch::Claim, vec![1]),
        (hash, NativeBranch::Claim, vec![]),
        (hash, NativeBranch::Claim, vec![1; 65]),
        (hash, NativeBranch::Refund, vec![]),
    ] {
        assert_eq!(
            Witness::native(descriptor, branch, preimage, key, sig),
            Err(TransactionError::InvalidNativeWitness)
        );
    }
}

#[test]
fn native_locks_are_rejected_in_pos_authority_and_reward_roles() {
    let direct = SpendLock::key_mldsa65([7; 40]).unwrap();
    let native = NativeLock::Timelock {
        owner: direct,
        not_before_height: 100,
    }
    .lock();
    let operations = [
        NativeOperation::Bond {
            validator_id: Hash384([8; 48]),
            owner_lock: native,
            reward_lock: direct,
            amount: 100_000,
        },
        NativeOperation::Bond {
            validator_id: Hash384([8; 48]),
            owner_lock: direct,
            reward_lock: native,
            amount: 100_000,
        },
        NativeOperation::RewardLock {
            position_id: Hash384([8; 48]),
            expected_position_nonce: 0,
            new_reward_lock: native,
        },
    ];
    for operation in operations {
        assert_eq!(
            TransactionBody::new(
                2,
                Hash384([2; 48]),
                Hash384([3; 48]),
                operation.transaction_type(),
                100,
                101,
                vec![OutPoint {
                    transaction_id: Hash384([4; 48]),
                    output_index: 0
                }],
                vec![TxOutput {
                    amount: 90_000,
                    lock: direct
                }],
                Some(operation),
                limits(),
            ),
            Err(TransactionError::InvalidOperation)
        );
    }
}
