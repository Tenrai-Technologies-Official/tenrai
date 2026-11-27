use super::{
    tests::{coin, coin_at, fixture, lock, request},
    *,
};
use crate::AddressBranch;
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

fn stake<'a>(wallet: &Wallet, coins: &'a [Coin], amount: u128) -> Request<'a> {
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let mut stake = request(coins, lock(wallet, AddressBranch::Change, 0));
    stake.reserved = amount;
    stake.operation = Some(bond(Hash384([9; 48]), owner, owner, amount));
    stake
}

#[test]
fn a_stake_that_eight_inputs_would_overfill_asks_for_compounding() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let coins = (0..8)
        .map(|marker| coin(wallet, marker, 140 * TRAI))
        .collect::<Vec<_>>();
    assert!(matches!(
        plan(&network_rules(), &stake(wallet, &coins, 1_000 * TRAI)),
        Err(SpendError::CompoundNeeded)
    ));
}

#[test]
fn a_stake_takes_fewer_inputs_from_two_addresses_when_one_address_would_overfill_it() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = network_rules();
    let mut coins = (0..8)
        .map(|marker| coin(wallet, marker, 140 * TRAI))
        .collect::<Vec<_>>();
    coins.push(coin_at(wallet, 0x30, 300 * TRAI, AddressBranch::Receive, 1));
    let planned = plan(&rules, &stake(wallet, &coins, 1_000 * TRAI)).unwrap();
    assert!(planned.inputs.len() < 8, "{} inputs", planned.inputs.len());
    let owner = lock(wallet, AddressBranch::Receive, 0);
    let path = DerivationPath::new(0, AddressBranch::Receive, 0).unwrap();
    let signed = sign(&rules, &planned, wallet, Some((path, owner))).unwrap();
    assert!(signed.bytes.len() <= MAX_WIRE_BYTES);
}

#[test]
fn a_payment_still_spends_eight_inputs() {
    let fixture = fixture();
    let wallet = &fixture.wallet;
    let rules = network_rules();
    let coins = (0..8)
        .map(|marker| coin(wallet, marker, 140 * TRAI))
        .collect::<Vec<_>>();
    let mut payment = request(&coins, lock(wallet, AddressBranch::Change, 0));
    payment.payments = vec![TxOutput {
        amount: 1_000 * TRAI,
        lock: lock(wallet, AddressBranch::Receive, 5),
    }];
    let planned = plan(&rules, &payment).unwrap();
    assert_eq!(planned.inputs.len(), 8);
    let signed = sign(&rules, &planned, wallet, None).unwrap();
    assert!(signed.bytes.len() <= MAX_WIRE_BYTES);
}
