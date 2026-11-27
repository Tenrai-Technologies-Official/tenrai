use crate::manifest::Context;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Address, AddressNetwork};

mod address_proof;
mod messenger;
mod multisig;
mod native;
mod payment;
mod private_send;
mod recipients;
mod service;
mod staking;
mod text;
mod utxo_proof;
mod vault;
mod vectors;
mod vectors_text;

pub(super) fn manifest(chain_marker: u8) -> String {
    let id = |marker: u8| format!("{marker:02x}").repeat(48);
    format!(
        r#"{{
            "api_version": 1,
            "network": "testnet100",
            "chain_id": "{}",
            "protocol_version": 1,
            "params_hash": "{}",
            "ledger_rules_hash": "7b41e97b403a23784f306eee8c0d608f59c1f1302eb37aaccf41851cdc2193e3774f4a7dfe691cf8f87e37ea6b55c62a",
            "finalized": {{
                "height": 40,
                "cut_id": "{}",
                "state_root": "{}",
                "validator_set_id": "{}"
            }},
            "transaction_limits": {{
                "max_wire_bytes": 47104,
                "max_inputs": 8,
                "max_outputs": 8,
                "max_operation_bytes": 10000,
                "max_witnesses": 10,
                "max_signature_checks": 10
            }},
            "transaction_mass_rules": {{
                "wire_byte_mass": 1,
                "input_mass": 2,
                "output_mass": 3,
                "witness_mass": 4,
                "operation_byte_mass": 5,
                "payload_byte_mass": 6
            }},
            "minimum_fee_per_mass": "1",
            "max_transaction_mass": 95999,
            "max_transparent_payload_bytes": 1024,
            "max_validity_cuts": 1800
        }}"#,
        id(chain_marker),
        id(2),
        id(4),
        id(5),
        id(6),
    )
}

pub(super) fn context(chain_marker: u8) -> Context {
    Context::parse(&manifest(chain_marker)).unwrap()
}

pub(super) fn key(marker: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([marker; 32])
}

pub(super) fn address(key: &MlDsa65KeygenSeed) -> String {
    Address::from_mldsa65_public_key(key.public_key().as_bytes()).to_text(AddressNetwork::Testnet)
}

pub(super) fn sign(key: &MlDsa65KeygenSeed, message: &[u8], context: &[u8]) -> Vec<u8> {
    let signature = key
        .sign(message, context, [9; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap();
    crate::authorize::encode_witness(key.public_key().as_bytes(), signature.as_bytes()).unwrap()
}

#[test]
fn a_manifest_with_broken_rules_is_refused() {
    let broken = manifest(1).replace(r#""witness_mass": 4"#, r#""witness_mass": 0"#);
    assert!(Context::parse(&broken).is_err());
    assert!(Context::parse("{}").is_err());
}
