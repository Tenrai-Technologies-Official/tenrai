//! Spends checked while the process keeps passed signature checks, as a node does: a kept pass
//! answers only the very same key, message and signature, and the checks of the lock, the
//! resolved key and the anchored input still run every time.

use tenrai_auth::{
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, remember_verified_signatures,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_wire::{
    AnchorInput, AuthorizationError, Mldsa65KeyResolver, OutPoint, SPEND_CONTEXT, TransactionBody,
    TransactionLimits, TransactionType, TxOutput, WireTransaction, Witness,
    verify_input_authorizations, verify_input_authorizations_with_resolver,
};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn seed(byte: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([byte; 32])
}

fn lock_of(byte: u8) -> SpendLock {
    SpendLock::for_mldsa65(seed(byte).public_key().as_bytes())
}

fn body(amount: u128) -> TransactionBody {
    TransactionBody::new(
        1,
        Hash384([7; 48]),
        Hash384([8; 48]),
        TransactionType::Payment,
        1,
        10,
        vec![OutPoint {
            transaction_id: Hash384([9; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount,
            lock: lock_of(2),
        }],
        None,
        limits(),
    )
    .unwrap()
}

fn spend(
    body: TransactionBody,
    owner: &MlDsa65KeygenSeed,
    input: AnchorInput,
    referenced: bool,
) -> WireTransaction {
    let message = body.spend_message(0, input.amount, input.lock).unwrap();
    let signature = owner
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let witness = if referenced {
        Witness::referenced(*signature.as_bytes())
    } else {
        Witness::inline(*owner.public_key().as_bytes(), *signature.as_bytes())
    };
    WireTransaction::new(body, vec![witness], limits()).unwrap()
}

/// The key registry at an anchor: at most one lock and its key.
struct Registry(Option<(SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES])>);

impl Mldsa65KeyResolver for Registry {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0
            .filter(|(known, _)| *known == lock)
            .map(|(_, public_key)| public_key)
    }
}

#[test]
fn a_kept_pass_never_stands_in_for_another_spend() {
    remember_verified_signatures(1_024).unwrap();
    let owner = seed(1);
    let input = AnchorInput {
        amount: 1_000,
        lock: lock_of(1),
    };
    let paid = spend(body(900), &owner, input, false);
    for _ in 0..2 {
        assert_eq!(verify_input_authorizations(&paid, &[input]), Ok(()));
    }

    let other_value = AnchorInput {
        amount: 1_001,
        ..input
    };
    assert_eq!(
        verify_input_authorizations(&paid, &[other_value]),
        Err(AuthorizationError::Signature),
        "the anchored value is part of the signed message"
    );
    let other_owner = AnchorInput {
        lock: lock_of(4),
        ..input
    };
    assert_eq!(
        verify_input_authorizations(&paid, &[other_owner]),
        Err(AuthorizationError::LockMismatch)
    );
    let moved = WireTransaction::new(body(800), paid.witnesses().to_vec(), limits()).unwrap();
    assert_eq!(
        verify_input_authorizations(&moved, &[input]),
        Err(AuthorizationError::Signature),
        "a signature carried onto another body"
    );
    let message = paid
        .body()
        .spend_message(0, input.amount, input.lock)
        .unwrap();
    let mut forged = owner
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
        .to_bytes();
    forged[7] ^= 1;
    let tampered = WireTransaction::new(
        paid.body().clone(),
        vec![Witness::inline(*owner.public_key().as_bytes(), forged)],
        limits(),
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            verify_input_authorizations(&tampered, &[input]),
            Err(AuthorizationError::Signature)
        );
    }
}

#[test]
fn a_referenced_witness_still_needs_the_key_its_lock_names() {
    remember_verified_signatures(1_024).unwrap();
    let owner = seed(5);
    let input = AnchorInput {
        amount: 1_000,
        lock: lock_of(5),
    };
    let paid = spend(body(900), &owner, input, true);
    let registered = Registry(Some((input.lock, *owner.public_key().as_bytes())));
    for _ in 0..2 {
        assert_eq!(
            verify_input_authorizations_with_resolver(&paid, &[input], &registered),
            Ok(())
        );
    }

    assert_eq!(
        verify_input_authorizations_with_resolver(&paid, &[input], &Registry(None)),
        Err(AuthorizationError::ReferencedKeyUnavailable)
    );
    let impostor = Registry(Some((input.lock, *seed(6).public_key().as_bytes())));
    assert_eq!(
        verify_input_authorizations_with_resolver(&paid, &[input], &impostor),
        Err(AuthorizationError::LockMismatch)
    );
    assert_eq!(
        verify_input_authorizations(&paid, &[input]),
        Err(AuthorizationError::ReferencedKeyResolverRequired)
    );
}
