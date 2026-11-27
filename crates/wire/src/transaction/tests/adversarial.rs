//! Deterministic hostile-input coverage for the public transparent wire decoder.
use super::*;
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, NativeBranch, NativeLock, SpendLock, ThresholdDescriptor,
    ThresholdPolicy,
};

fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 65_536,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 16,
    }
}

fn corpus() -> Vec<WireTransaction> {
    let public_key = [1; MLDSA65_PUBLIC_KEY_BYTES];
    let owner = SpendLock::for_mldsa65(&public_key);
    let signature = [3; MLDSA65_SIGNATURE_BYTES];
    let members = vec![
        public_key,
        [2; MLDSA65_PUBLIC_KEY_BYTES],
        [3; MLDSA65_PUBLIC_KEY_BYTES],
    ];
    let policy = ThresholdPolicy::from_parts(2, members.len()).unwrap();
    let signatures = vec![
        IndexedSignature::new(0, signature),
        IndexedSignature::new(2, signature),
    ];
    let mut witnesses = vec![
        Witness::inline(public_key, signature),
        Witness::referenced(signature),
        Witness::threshold_inline(
            ThresholdDescriptor::from_canonical_members(policy, members.clone()).unwrap(),
            signatures.clone(),
        ),
        Witness::threshold_referenced(
            policy,
            members.iter().map(SpendLock::for_mldsa65).collect(),
            signatures,
        ),
    ];
    for (descriptor, branch, preimage) in [
        (
            NativeLock::Timelock {
                owner,
                not_before_height: 5,
            },
            NativeBranch::Claim,
            vec![],
        ),
        (
            NativeLock::Hashlock {
                owner,
                hash: [4; 32],
            },
            NativeBranch::Claim,
            vec![7; 64],
        ),
        (
            NativeLock::Htlc {
                claim: owner,
                refund: owner,
                hash: [4; 32],
                refund_height: 10,
            },
            NativeBranch::Claim,
            vec![7; 32],
        ),
        (
            NativeLock::Htlc {
                claim: owner,
                refund: owner,
                hash: [4; 32],
                refund_height: 5,
            },
            NativeBranch::Refund,
            vec![],
        ),
    ] {
        witnesses
            .push(Witness::native(descriptor, branch, preimage, public_key, signature).unwrap());
    }
    witnesses
        .into_iter()
        .map(|witness| {
            let body = TransactionBody::new(
                2,
                Hash384([1; 48]),
                Hash384([2; 48]),
                TransactionType::Payment,
                5,
                5,
                vec![OutPoint {
                    transaction_id: Hash384([3; 48]),
                    output_index: 0,
                }],
                vec![TxOutput {
                    amount: 1,
                    lock: owner,
                }],
                None,
                limits(),
            )
            .unwrap();
            WireTransaction::new(body, vec![witness], limits()).unwrap()
        })
        .collect()
}

fn round_trip_or_reject(bytes: &[u8]) {
    if let Ok(parsed) = WireTransaction::from_bytes(bytes, limits()) {
        assert_eq!(
            parsed.canonical_bytes(),
            bytes,
            "accepted a noncanonical wire alias"
        );
        assert_eq!(
            WireTransaction::from_bytes(&parsed.canonical_bytes(), limits()).unwrap(),
            parsed
        );
    }
}

#[test]
fn every_witness_form_rejects_every_truncated_prefix_and_trailing_data() {
    for transaction in corpus() {
        let bytes = transaction.canonical_bytes();
        assert_eq!(
            WireTransaction::from_bytes(&bytes, limits()).unwrap(),
            transaction
        );
        for end in 0..bytes.len() {
            assert!(
                WireTransaction::from_bytes(&bytes[..end], limits()).is_err(),
                "accepted truncated prefix {end}/{}",
                bytes.len()
            );
        }
        for suffix in [&[0][..], &[0, 0, 0, 0][..], &[255][..]] {
            let mut appended = bytes.clone();
            appended.extend_from_slice(suffix);
            assert!(WireTransaction::from_bytes(&appended, limits()).is_err());
        }
    }
}

#[test]
fn hostile_lengths_tags_and_byte_mutations_never_normalize_into_another_wire() {
    for transaction in corpus() {
        let bytes = transaction.canonical_bytes();
        let witness_count = transaction.body().canonical_bytes().len();
        // Full framing header, every witness-tag/header byte, and a distributed
        // sample of key/signature bytes exercise all structural decoder paths.
        let positions = (0..witness_count + 16)
            .chain((0..128).map(|index| index * (bytes.len() - 1) / 127))
            .collect::<std::collections::BTreeSet<_>>();
        for position in positions
            .into_iter()
            .filter(|position| *position < bytes.len())
        {
            for value in [0, 1, 0x7f, 0x80, 0xff] {
                let mut changed = bytes.clone();
                changed[position] = value;
                round_trip_or_reject(&changed);
            }
        }
        // These are the count/length fields of this one-input/one-output body.
        for position in [115, 171, 232, 236, witness_count] {
            let mut oversized = bytes.clone();
            oversized[position..position + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            assert!(WireTransaction::from_bytes(&oversized, limits()).is_err());
        }
    }
}
