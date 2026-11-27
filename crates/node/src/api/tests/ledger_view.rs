use super::*;
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, ThresholdDescriptor};
use tenrai_traidag::{IndexedSignature, MLDSA65_SIGNATURE_BYTES, Witness};

#[test]
fn native_authorization_metadata_exposes_the_committed_conditions_and_public_secret() {
    let descriptor = tenrai_primitives::NativeLock::Htlc {
        claim: SpendLock::for_mldsa65(&[1; MLDSA65_PUBLIC_KEY_BYTES]),
        refund: SpendLock::for_mldsa65(&[2; MLDSA65_PUBLIC_KEY_BYTES]),
        hash: tenrai_primitives::native_hash(&[3; 32]),
        refund_height: 100,
    };
    let witness = Witness::native(
        descriptor,
        tenrai_primitives::NativeBranch::Claim,
        vec![3; 32],
        [1; MLDSA65_PUBLIC_KEY_BYTES],
        [4; MLDSA65_SIGNATURE_BYTES],
    )
    .unwrap();
    let metadata = input_authorization_view(0, &witness, descriptor.lock()).unwrap();
    let document = serde_json::to_value(&metadata).unwrap();
    assert_eq!(document["profile"], "native_lock");
    assert_eq!(document["lock_type"], "htlc");
    assert_eq!(document["branch"], "claim");
    assert_eq!(
        document["descriptor_hex"],
        hex::encode(descriptor.canonical_bytes())
    );
    assert_eq!(document["preimage_hex"], hex::encode([3; 32]));
    assert_eq!(
        serde_json::from_value::<InputAuthorizationView>(document).unwrap(),
        metadata
    );
    assert!(input_authorization_view(0, &witness, SpendLock::BURN).is_none());
}

#[test]
fn authorization_metadata_keeps_threshold_members_private() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let witness = Witness::threshold_inline(
        descriptor.clone(),
        vec![
            IndexedSignature::new(0, [4; MLDSA65_SIGNATURE_BYTES]),
            IndexedSignature::new(2, [5; MLDSA65_SIGNATURE_BYTES]),
        ],
    );
    let lock = SpendLock::for_threshold_mldsa65(&descriptor);
    let view = input_authorization_view(1, &witness, lock).unwrap();
    let document = serde_json::to_value(view).unwrap();

    assert_eq!(document["profile"], "threshold_mldsa65");
    assert_eq!(document["input_index"], 1);
    assert_eq!(document["threshold"], 2);
    assert_eq!(document["member_count"], 3);
    assert_eq!(document["signature_count"], 2);
    assert_eq!(document["lock_commitment"], hex::encode(lock.commitment()));
    assert!(document.get("members").is_none());
    assert!(document.get("public_key").is_none());
    assert!(document.get("signature").is_none());
}

#[test]
fn metadata_is_not_emitted_for_a_mismatched_witness_profile() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let witness = Witness::threshold_inline(
        descriptor,
        vec![
            IndexedSignature::new(0, [4; MLDSA65_SIGNATURE_BYTES]),
            IndexedSignature::new(2, [5; MLDSA65_SIGNATURE_BYTES]),
        ],
    );
    let direct_lock = SpendLock::for_mldsa65(&[9; MLDSA65_PUBLIC_KEY_BYTES]);

    assert!(input_authorization_view(0, &witness, direct_lock).is_none());
}
