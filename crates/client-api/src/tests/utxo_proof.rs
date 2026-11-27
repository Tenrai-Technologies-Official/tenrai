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

fn outpoint(marker: u8, output_index: u32) -> OutPointDto {
    OutPointDto {
        transaction_id: id(marker),
        output_index,
    }
}

fn record(marker: u8) -> UtxoMembershipRecordHex {
    UtxoMembershipRecordHex::from_bytes([marker; UTXO_MEMBERSHIP_RECORD_BYTES])
}

fn proof(marker: u8) -> UtxoMembershipProof {
    UtxoMembershipProof {
        outpoint: outpoint(marker, 0),
        record: record(marker),
        proof: UtxoMembershipProofHex::from_bytes(&[marker]).unwrap(),
    }
}

#[test]
fn proof_hex_rejects_noncanonical_and_oversized_input() {
    assert_eq!(
        UtxoMembershipProofHex::parse("AA"),
        Err(UtxoMembershipProofHexError::NonCanonical)
    );
    assert_eq!(
        UtxoMembershipProofHex::parse("0"),
        Err(UtxoMembershipProofHexError::OddLength)
    );
    assert_eq!(
        UtxoMembershipProofHex::from_bytes(&vec![0; MAX_UTXO_MEMBERSHIP_PROOF_BYTES + 1]),
        Err(UtxoMembershipProofHexError::TooLarge)
    );
}

#[test]
fn request_rejects_duplicate_outpoints() {
    let value = serde_json::json!({
        "api_version": 1,
        "anchor": anchor(4),
        "outpoints": [outpoint(3, 0), outpoint(3, 0)]
    });

    assert!(serde_json::from_value::<FinalizedUtxoProofRequest>(value).is_err());
}

#[test]
fn response_stays_bound_to_the_requested_anchor_and_outpoints() {
    let request = FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor: anchor(4),
        outpoints: vec![outpoint(1, 0)],
    };
    let response = FinalizedUtxoProofResponse {
        api_version: ApiVersion::V1,
        network: Network::Mainnet,
        chain_id: id(9),
        anchor: anchor(4),
        state_commitment: FinalizedStateCommitmentHex::from_bytes(
            [7; FINALIZED_STATE_COMMITMENT_BYTES],
        ),
        proofs: vec![proof(1)],
    };

    assert_eq!(response.validate_for(&request), Ok(()));

    let wrong_anchor = FinalizedUtxoProofRequest {
        anchor: anchor(5),
        ..request
    };
    assert_eq!(
        response.validate_for(&wrong_anchor),
        Err(FinalizedUtxoProofResponseError::AnchorChanged)
    );
}
