use super::*;
use tenrai_auth::{
    ADDRESS_PROOF_CONTEXT, ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed, address_proof_message,
    verify_address_proof,
};
use tenrai_primitives::{AddressNetwork, SpendLock};

fn signed(request: &AddressProofRequest) -> AddressProofDocument {
    let key = MlDsa65KeygenSeed::from_bytes([3; ML_DSA65_KEYGEN_SEED_BYTES]);
    let (target, challenge) = request.parts().unwrap();
    let message = address_proof_message(
        target.network,
        &target.address,
        &challenge,
        request.expires_at,
    );
    let signature = key
        .sign(&message.0, ADDRESS_PROOF_CONTEXT, [4; 32])
        .unwrap()
        .to_bytes();
    AddressProofDocument::from_proof(&AddressProof {
        network: target.network,
        address: target.address,
        challenge,
        expires_at: request.expires_at,
        public_key: key.public_key().to_bytes(),
        signature,
    })
}

fn request() -> AddressProofRequest {
    let key = MlDsa65KeygenSeed::from_bytes([3; ML_DSA65_KEYGEN_SEED_BYTES]);
    let address = Address::new(SpendLock::for_mldsa65(key.public_key().as_bytes()));
    AddressProofRequest::new(&address, AddressNetwork::Testnet, [0xab; 32], 2_000_000_000)
}

#[test]
fn a_document_round_trips_through_json_and_verifies() {
    let request = request();
    let json = serde_json::to_string(&request).unwrap();
    assert!(
        json.starts_with(r#"{"type":"tenrai-address-proof-request","version":1,"address":"ttrai1"#)
    );
    let document = signed(&serde_json::from_str(&json).unwrap());
    let parsed: AddressProofDocument =
        serde_json::from_str(&serde_json::to_string(&document).unwrap()).unwrap();
    assert!(parsed.answers(&request));
    assert_eq!(verify_address_proof(&parsed.to_proof().unwrap(), 1), Ok(()));
}

#[test]
fn malformed_documents_are_named() {
    let document = signed(&request());
    let mut kind = document.clone();
    kind.kind = ADDRESS_PROOF_REQUEST_TYPE.to_owned();
    assert_eq!(
        kind.to_proof(),
        Err(AddressProofFormatError::WrongType(ADDRESS_PROOF_TYPE))
    );
    let mut version = document.clone();
    version.version = 2;
    assert_eq!(
        version.to_proof(),
        Err(AddressProofFormatError::WrongVersion(2))
    );
    let mut challenge = document.clone();
    challenge.challenge = challenge.challenge.to_uppercase();
    assert_eq!(
        challenge.to_proof(),
        Err(AddressProofFormatError::Challenge)
    );
    let mut key = document.clone();
    key.public_key.pop();
    assert_eq!(key.to_proof(), Err(AddressProofFormatError::PublicKey));
    let mut expiry = document.clone();
    expiry.expires_at = MAX_ADDRESS_PROOF_EXPIRES_AT + 1;
    assert_eq!(expiry.to_proof(), Err(AddressProofFormatError::ExpiresAt));
    let mut signature = document;
    signature.signature.push('0');
    assert_eq!(
        signature.to_proof(),
        Err(AddressProofFormatError::Signature)
    );
    assert!(serde_json::from_str::<AddressProofRequest>(
        r#"{"type":"tenrai-address-proof-request","version":1,"address":"x","challenge":"00","expires_at":1,"extra":1}"#
    )
    .is_err());
}

#[test]
fn a_proof_for_another_request_does_not_answer_it() {
    let document = signed(&request());
    let mut other = request();
    other.challenge = "cd".repeat(32);
    assert!(!document.answers(&other));
}
