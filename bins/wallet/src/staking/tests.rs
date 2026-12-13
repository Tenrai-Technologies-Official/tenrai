use super::*;
use tenrai_client_api::{
    Hash384Hex, ValidatorPendingCommission, ValidatorPendingEndpoint, ValidatorView,
};
use tenrai_wallet::AddressBranch;

#[test]
fn identifiers_are_canonical_hexadecimal() {
    let id = "ab".repeat(48);
    assert_eq!(parse_id(&id, "--position").unwrap(), Hash384([0xab; 48]));
    assert!(parse_id(&"AB".repeat(48), "--position").is_err());
    assert!(parse_id("ab", "--position").is_err());
    assert!(parse_id(&"zz".repeat(48), "--position").is_err());
}

#[test]
fn states_use_the_api_names() {
    assert_eq!(
        position_state(StakePositionState::Withdrawable),
        "withdrawable"
    );
    assert_eq!(
        position_state(StakePositionState::ExitRequested),
        "exit_requested"
    );
    assert_eq!(
        validator_state(ValidatorState::ExitRequested),
        "exit_requested"
    );
}

#[test]
fn validator_keys_use_the_reserved_derivation_range() {
    let path = consensus_key_path(4, DEFAULT_CONSENSUS_KEY_INDEX).unwrap();
    assert_eq!(path.account(), 4);
    assert_eq!(path.branch(), AddressBranch::Change);
    assert_eq!(path.index(), DEFAULT_CONSENSUS_KEY_INDEX);
    assert!(consensus_key_path(0, MIN_CONSENSUS_KEY_INDEX - 1).is_err());
    assert!(consensus_key_path(0, u32::MAX).is_err());
}

#[test]
fn heartbeat_fee_keys_use_a_separate_reserved_derivation_range() {
    let path = heartbeat_fee_key_path(4, DEFAULT_HEARTBEAT_FEE_KEY_INDEX).unwrap();
    assert_eq!(path.account(), 4);
    assert_eq!(path.branch(), AddressBranch::Change);
    assert_eq!(path.index(), DEFAULT_HEARTBEAT_FEE_KEY_INDEX);
    assert!(heartbeat_fee_key_path(0, MIN_HEARTBEAT_FEE_KEY_INDEX - 1).is_err());
    assert!(heartbeat_fee_key_path(0, MIN_CONSENSUS_KEY_INDEX).is_err());
}

#[test]
fn stake_amounts_are_exact_nonzero_atom_amounts() {
    assert_eq!(parse_stake_amount("1.00000001").unwrap(), 100_000_001);
    assert!(parse_stake_amount("0").is_err());
    assert!(parse_stake_amount("0.000000001").is_err());
}

#[test]
fn commission_is_an_exact_protocol_integer() {
    assert_eq!(validate_commission_bps(0).unwrap(), 0);
    assert_eq!(validate_commission_bps(10).unwrap(), 10);
    assert_eq!(validate_commission_bps(260).unwrap(), 260);
    assert_eq!(validate_commission_bps(1_000).unwrap(), 1_000);
    assert!(validate_commission_bps(1).is_err());
    assert!(validate_commission_bps(99).is_err());
    assert!(validate_commission_bps(1_001).is_err());
    assert_eq!(DEFAULT_VALIDATOR_COMMISSION_BPS, 500);
}

#[test]
fn validator_output_includes_the_pending_commission_activation_height() {
    let validator = ValidatorView {
        validator_id: Hash384Hex::new(Hash384([1; 48])),
        owner_address: "trai1owner".to_owned(),
        owner_nonce: 3,
        state: ValidatorState::Eligible,
        exit_request_height: None,
        is_active: true,
        inactive_reasons: Vec::new(),
        self_bond_position_id: Hash384Hex::new(Hash384([2; 48])),
        position_capacity: 256,
        live_positions: 4,
        available_position_slots: 252,
        accepting_delegations: true,
        consensus_key_version: 1,
        consensus_public_key: String::new(),
        overlay_endpoint_hex: "ab".to_owned(),
        pending_endpoint: Some(ValidatorPendingEndpoint {
            overlay_endpoint_hex: "cd".to_owned(),
            activate_after_epoch: 42,
            activate_after_height: 123_456,
        }),
        commission_bps: 100,
        pending_commission: Some(ValidatorPendingCommission {
            bps: 250,
            activate_after_epoch: 42,
            activate_after_height: 123_456,
        }),
        last_heartbeat_epoch: 40,
        last_attendance_epoch: Some(41),
        jailed_until_epoch: None,
        activation_epoch: 2,
        activation_height: 10,
        penalty_generation: 0,
        pending_key_activation_epoch: None,
    };

    let row = serde_json::to_value(validator_row(&validator)).unwrap();
    assert_eq!(row["is_active"], true);
    assert_eq!(row["accepting_delegations"], true);
    assert_eq!(row["pending_commission"]["bps"], 250);
    assert_eq!(row["pending_commission"]["activate_after_epoch"], 42);
    assert_eq!(row["pending_commission"]["activate_after_height"], 123_456);
    assert_eq!(row["pending_endpoint"]["overlay_endpoint_hex"], "cd");
}
