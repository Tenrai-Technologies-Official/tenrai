use super::{
    tests::{descriptor, fixture},
    *,
};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::params::consensus::{
    MAX_INPUTS, MAX_OUTPUTS, MAX_SIGNATURE_CHECKS, MAX_WIRE_BYTES, MAX_WITNESSES,
};

const TRAI: u128 = 100_000_000;

/// The byte, input and witness limits every Tenrai network uses.
fn network_rules() -> Rules {
    let id = |marker: u8| format!("{marker:02x}").repeat(48);
    let mut manifest: TransactionManifest = serde_json::from_value(serde_json::json!({
        "api_version": 1,
        "network": "development",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "ledger_rules_hash": id(3),
        "finalized": { "height": 40, "cut_id": id(4), "state_root": id(5), "validator_set_id": id(6) },
        "transaction_limits": { "max_wire_bytes": MAX_WIRE_BYTES, "max_inputs": MAX_INPUTS, "max_outputs": MAX_OUTPUTS, "max_operation_bytes": 10000, "max_witnesses": MAX_WITNESSES, "max_signature_checks": MAX_SIGNATURE_CHECKS },
        "transaction_mass_rules": { "wire_byte_mass": 1, "input_mass": 2, "output_mass": 3, "witness_mass": 4, "operation_byte_mass": 5, "payload_byte_mass": 6 },
        "minimum_fee_per_mass": "1",
        "max_transaction_mass": 1000000,
        "max_transparent_payload_bytes": 1024,
        "max_validity_cuts": 1800
    }))
    .unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    Rules::from_manifest(&manifest).unwrap()
}

fn paying(
    rules: &Rules,
    descriptor: &ThresholdDescriptor,
    coins: &[MultisigCoin],
    amount: u128,
) -> Result<MultisigPlan, MultisigError> {
    let destination = SpendLock::for_threshold_mldsa65(descriptor);
    build_payment_package(
        rules,
        &MultisigPaymentRequest {
            descriptor,
            coins,
            payments: vec![TxOutput {
                amount,
                lock: destination,
            }],
            change: destination,
            policy: FeePolicy::PerMass(2),
            payload: Vec::new(),
            valid_from: rules.finalized_height,
        },
    )
}

/// Each 2-of-3 input carries three keys and two signatures, so three fit where the checks allow five.
#[test]
fn a_threshold_payment_stops_at_the_inputs_whose_signatures_still_fit() {
    let first = fixture("size-first");
    let second = fixture("size-second");
    let third = fixture("size-third");
    let rules = network_rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let coins = (0..5_u8)
        .map(|marker| MultisigCoin {
            outpoint: OutPoint {
                transaction_id: Hash384([0x40 + marker; 48]),
                output_index: 0,
            },
            amount: TRAI,
        })
        .collect::<Vec<_>>();

    let planned = paying(&rules, &descriptor, &coins, 2 * TRAI).unwrap();
    let signed = [&first.wallet, &second.wallet].map(|member| {
        planned
            .package
            .clone()
            .sign_member(member, DerivationPath::DEFAULT)
            .unwrap()
    });
    let complete = MultisigPackage::combine(signed.to_vec())
        .unwrap()
        .complete(&rules)
        .unwrap();
    assert!(complete.bytes.len() <= MAX_WIRE_BYTES);

    assert!(matches!(
        paying(&rules, &descriptor, &coins, 4 * TRAI),
        Err(MultisigError::InputLimit)
    ));
}
