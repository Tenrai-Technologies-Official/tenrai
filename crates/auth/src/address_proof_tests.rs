use super::*;
use crate::mldsa65::{ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::ThresholdDescriptor;

fn proof(seed: u8, expires_at: u64) -> AddressProof {
    let key = MlDsa65KeygenSeed::from_bytes([seed; ML_DSA65_KEYGEN_SEED_BYTES]);
    let public_key = key.public_key().to_bytes();
    let address = Address::new(SpendLock::for_mldsa65(&public_key));
    let challenge = [0x5a; ADDRESS_PROOF_CHALLENGE_BYTES];
    let message = address_proof_message(
        AddressNetwork::Development,
        &address,
        &challenge,
        expires_at,
    );
    let signature = key
        .sign(&message.0, ADDRESS_PROOF_CONTEXT, [9; 32])
        .unwrap()
        .to_bytes();
    AddressProof {
        network: AddressNetwork::Development,
        address,
        challenge,
        expires_at,
        public_key,
        signature,
    }
}

#[test]
fn the_owner_proves_the_address_until_it_expires() {
    let proof = proof(1, 1_000);
    assert_eq!(verify_address_proof(&proof, 999), Ok(()));
    assert_eq!(verify_address_proof(&proof, 1_000), Ok(()));
    assert_eq!(
        verify_address_proof(&proof, 1_001),
        Err(AddressProofError::Expired)
    );
}

#[test]
fn every_signed_field_is_bound() {
    let good = proof(1, 1_000);
    let mut challenge = good.clone();
    challenge.challenge[0] ^= 1;
    let mut expiry = good.clone();
    expiry.expires_at += 1;
    let mut network = good.clone();
    network.network = AddressNetwork::Mainnet;
    for changed in [challenge, expiry, network] {
        assert_eq!(
            verify_address_proof(&changed, 0),
            Err(AddressProofError::BadSignature)
        );
    }
}

#[test]
fn another_key_cannot_speak_for_the_address() {
    let mut swapped = proof(1, 1_000);
    swapped.public_key = proof(2, 1_000).public_key;
    assert_eq!(
        verify_address_proof(&swapped, 0),
        Err(AddressProofError::KeyMismatch)
    );
    let mut stolen = proof(1, 1_000);
    stolen.signature = proof(2, 1_000).signature;
    assert_eq!(
        verify_address_proof(&stolen, 0),
        Err(AddressProofError::BadSignature)
    );
}

#[test]
fn a_spend_signature_is_no_proof() {
    let key = MlDsa65KeygenSeed::from_bytes([1; ML_DSA65_KEYGEN_SEED_BYTES]);
    let mut forged = proof(1, 1_000);
    let message = address_proof_message(
        forged.network,
        &forged.address,
        &forged.challenge,
        forged.expires_at,
    );
    forged.signature = key
        .sign(&message.0, b"TRAI/UTXO/SPEND/1", [9; 32])
        .unwrap()
        .to_bytes();
    assert_eq!(
        verify_address_proof(&forged, 0),
        Err(AddressProofError::BadSignature)
    );
}

#[test]
fn threshold_addresses_are_refused() {
    let members = (1..=3_u8)
        .map(|seed| [seed; ML_DSA65_PUBLIC_KEY_BYTES])
        .collect::<Vec<_>>();
    let descriptor = ThresholdDescriptor::new(2, members).unwrap();
    let mut proof = proof(1, 1_000);
    proof.address = Address::from_threshold_descriptor(&descriptor);
    assert_eq!(
        verify_address_proof(&proof, 0),
        Err(AddressProofError::NotSingleKey)
    );
}
