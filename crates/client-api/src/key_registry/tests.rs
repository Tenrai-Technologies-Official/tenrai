use super::*;
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

fn anchor(marker: u8) -> FinalizedCut {
    FinalizedCut {
        height: u64::from(marker),
        cut_id: id(marker),
        state_root: id(marker.wrapping_add(1)),
        validator_set_id: id(marker.wrapping_add(2)),
    }
}

fn lock(marker: u8) -> SpendLockCommitmentHex {
    SpendLockCommitmentHex::from_bytes([marker; 40])
}

fn entry(marker: u8) -> KeyRegistryProofEntry {
    KeyRegistryProofEntry {
        lock_commitment: lock(marker),
        record: None,
        proof: KeyRegistryProofHex::from_bytes(&[marker]).unwrap(),
    }
}

#[test]
fn proof_hex_rejects_noncanonical_and_oversized_input() {
    assert_eq!(
        KeyRegistryProofHex::parse("AA"),
        Err(KeyRegistryProofHexError::NonCanonical)
    );
    assert_eq!(
        KeyRegistryProofHex::parse("0"),
        Err(KeyRegistryProofHexError::OddLength)
    );
    assert_eq!(
        KeyRegistryProofHex::from_bytes(&vec![0; MAX_KEY_REGISTRY_PROOF_BYTES + 1]),
        Err(KeyRegistryProofHexError::TooLarge)
    );
}

#[test]
fn request_rejects_duplicate_key_locks() {
    let value = serde_json::json!({
        "api_version": 1,
        "anchor": anchor(4),
        "lock_commitments": [lock(3), lock(3)]
    });

    assert!(serde_json::from_value::<FinalizedKeyRegistryProofRequest>(value).is_err());
}

#[test]
fn response_stays_bound_to_the_requested_anchor_and_locks() {
    let request = FinalizedKeyRegistryProofRequest {
        api_version: ApiVersion::V1,
        anchor: anchor(4),
        lock_commitments: vec![lock(1)],
    };
    let response = FinalizedKeyRegistryProofResponse {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        chain_id: id(9),
        anchor: anchor(4),
        state_commitment: FinalizedStateCommitmentHex::from_bytes(
            [7; crate::FINALIZED_STATE_COMMITMENT_BYTES],
        ),
        proofs: vec![entry(1)],
    };

    assert_eq!(response.validate_for(&request), Ok(()));

    let wrong_anchor = FinalizedKeyRegistryProofRequest {
        anchor: anchor(5),
        ..request
    };
    assert_eq!(
        response.validate_for(&wrong_anchor),
        Err(FinalizedKeyRegistryProofResponseError::AnchorChanged)
    );
}
