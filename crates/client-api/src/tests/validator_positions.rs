use crate::{StakePositionKindName, ValidatorPositionList};

fn id(marker: u8) -> String {
    format!("{marker:02x}").repeat(48)
}

#[test]
fn a_validator_page_carries_its_totals_and_positions() {
    let document = serde_json::json!({
        "api_version": 1,
        "finalized_height": 150,
        "validator_id": id(2),
        "total_bonded": "1700",
        "self_bonded": "1000",
        "delegated": "700",
        "stakers": 2,
        "position_capacity": 256,
        "live_positions": 3,
        "available_position_slots": 253,
        "next_cursor": id(3),
        "positions": [{
            "position_id": id(3),
            "validator_id": id(2),
            "owner_address": "dtrai1owner",
            "reward_address": "dtrai1owner",
            "principal": "700",
            "position_nonce": 0,
            "kind": "delegated",
            "state": "bonded",
            "future_rewards_eligible": true,
            "exit_request_height": null,
            "withdrawable_after_height": null,
            "cuts_until_withdrawable": null,
            "estimated_millis_until_withdrawable": null
        }]
    });
    let parsed: ValidatorPositionList = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(parsed.total_bonded.atoms(), 1_700);
    assert_eq!(parsed.stakers, 2);
    assert_eq!(parsed.position_capacity, 256);
    assert_eq!(parsed.available_position_slots, 253);
    assert_eq!(parsed.positions[0].kind, StakePositionKindName::Delegated);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), document);

    let mut extra = document;
    extra["weight"] = serde_json::json!("1700");
    assert!(serde_json::from_value::<ValidatorPositionList>(extra).is_err());
}
