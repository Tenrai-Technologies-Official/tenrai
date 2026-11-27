use crate::{
    StakePositionList, StakePositionState, UnbondingPositions, ValidatorInactiveReason,
    ValidatorState, ValidatorView,
};

fn id(marker: u8) -> String {
    format!("{marker:02x}").repeat(48)
}

#[test]
fn an_unbonding_answer_says_when_the_principal_comes_back() {
    let document = serde_json::json!({
        "api_version": 1,
        "address": "dtrai1owner",
        "finalized_height": 150,
        "target_cut_interval_millis": 2500,
        "unbonding_delay_cuts": 345600,
        "estimated_unbonding_millis": 864000000,
        "unbonding": "700",
        "withdrawable": "300",
        "next_cursor": null,
        "positions": [{
            "position_id": id(1),
            "validator_id": id(2),
            "owner_address": "dtrai1owner",
            "reward_address": "dtrai1owner",
            "principal": "700",
            "position_nonce": 2,
            "kind": "delegated",
            "state": "unbonding",
            "future_rewards_eligible": false,
            "exit_request_height": 150,
            "withdrawable_after_height": 1140,
            "cuts_until_withdrawable": 990,
            "estimated_millis_until_withdrawable": 2475000
        }]
    });
    let parsed: UnbondingPositions = serde_json::from_value(document.clone()).unwrap();
    let position = &parsed.positions[0];
    assert_eq!(position.state, StakePositionState::Unbonding);
    assert_eq!(position.cuts_until_withdrawable, Some(990));
    assert_eq!(
        position.estimated_millis_until_withdrawable,
        Some(2_475_000)
    );
    assert_eq!(serde_json::to_value(&parsed).unwrap(), document);
}

#[test]
fn a_bonded_position_carries_no_withdrawal_time() {
    let document = serde_json::json!({
        "position_id": id(1),
        "validator_id": id(2),
        "owner_address": "dtrai1owner",
        "reward_address": "dtrai1owner",
        "principal": "700",
        "position_nonce": 2,
        "kind": "self_bond",
        "state": "bonded",
        "future_rewards_eligible": true,
        "exit_request_height": null,
        "withdrawable_after_height": null,
        "cuts_until_withdrawable": null,
        "estimated_millis_until_withdrawable": null
    });
    let position: crate::StakePositionView = serde_json::from_value(document).unwrap();
    assert_eq!(position.state, StakePositionState::Bonded);
    assert_eq!(position.cuts_until_withdrawable, None);
}

#[test]
fn stake_position_pages_carry_an_opaque_continuation() {
    let document = serde_json::json!({
        "api_version": 1,
        "finalized_height": 150,
        "positions": [],
        "next_cursor": id(3)
    });
    let page: StakePositionList = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(page.next_cursor.as_ref().unwrap().as_str(), id(3));
    assert_eq!(serde_json::to_value(&page).unwrap(), document);
}

#[test]
fn retired_validator_states_are_rejected() {
    assert!(serde_json::from_value::<ValidatorState>(serde_json::json!("jailed")).is_err());
}

#[test]
fn validator_activity_keeps_lifecycle_and_current_inactivity_separate() {
    let document = serde_json::json!({
        "validator_id": id(1),
        "owner_address": "dtrai1owner",
        "owner_nonce": 2,
        "state": "eligible",
        "exit_request_height": null,
        "is_active": false,
        "inactive_reasons": ["activation_pending", "heartbeat_expired", "jailed"],
        "self_bond_position_id": id(2),
        "position_capacity": 256,
        "live_positions": 3,
        "available_position_slots": 253,
        "accepting_delegations": true,
        "consensus_key_version": 4,
        "consensus_public_key": "ab",
        "overlay_endpoint_hex": "cd",
        "pending_endpoint": {
            "overlay_endpoint_hex": "ef",
            "activate_after_epoch": 21,
            "activate_after_height": 725_760
        },
        "commission_bps": 250,
        "pending_commission": {
            "bps": 400,
            "activate_after_epoch": 21,
            "activate_after_height": 725_760
        },
        "last_heartbeat_epoch": 5,
        "last_attendance_epoch": null,
        "jailed_until_epoch": 8,
        "activation_epoch": 6,
        "activation_height": 207_360,
        "penalty_generation": 7,
        "pending_key_activation_epoch": null
    });
    let view: ValidatorView = serde_json::from_value(document.clone()).unwrap();

    assert_eq!(view.state, ValidatorState::Eligible);
    assert!(!view.is_active);
    assert_eq!(
        view.inactive_reasons,
        vec![
            ValidatorInactiveReason::ActivationPending,
            ValidatorInactiveReason::HeartbeatExpired,
            ValidatorInactiveReason::Jailed,
        ]
    );
    assert_eq!(view.last_attendance_epoch, None);
    assert_eq!(view.jailed_until_epoch, Some(8));
    assert_eq!(view.commission_bps, 250);
    assert_eq!(view.pending_commission.unwrap().bps, 400);
    assert_eq!(view.overlay_endpoint_hex, "cd");
    assert_eq!(
        view.pending_endpoint
            .as_ref()
            .unwrap()
            .activate_after_height,
        725_760
    );
    assert_eq!(view.available_position_slots, 253);
    assert_eq!(view.activation_height, 207_360);
    assert_eq!(serde_json::to_value(view).unwrap(), document);
}
