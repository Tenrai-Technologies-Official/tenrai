use super::routes::api_with_cuts;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use serde_json::Value;
use std::net::SocketAddr;
use tower::ServiceExt;

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    let mut request = Request::get(path).body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_001))));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_validator_lists_its_positions_with_totals_over_all_of_them() {
    let (router, _, path) = api_with_cuts("api-validator-positions", 1);
    let (_, validators) = get(&router, "/v1/staking/validators").await;
    assert!(validators["validator_capacity"].as_u64().is_some());
    assert!(validators["available_validator_slots"].as_u64().is_some());
    assert!(validators["position_capacity"].as_u64().is_some());
    assert!(validators["live_positions"].as_u64().is_some());
    assert!(validators["available_position_slots"].as_u64().is_some());
    let validator = &validators["validators"][0];
    assert!(validator["activation_epoch"].as_u64().is_some());
    assert_eq!(validator["state"], "eligible");
    assert!(validator["commission_bps"].as_u64().is_some());
    assert_eq!(validator["pending_commission"], Value::Null);
    assert!(validator["position_capacity"].as_u64().is_some());
    assert!(validator["available_position_slots"].as_u64().is_some());
    assert_eq!(validator["accepting_delegations"], true);
    assert!(validator["activation_height"].as_u64().is_some());
    assert!(validator["exit_request_height"].is_null());
    assert_eq!(validator["last_attendance_epoch"], Value::Null);
    assert_eq!(validator["jailed_until_epoch"], Value::Null);
    assert_eq!(validator["is_active"], true);
    assert_eq!(validator["inactive_reasons"], serde_json::json!([]));
    let id = validator["validator_id"].as_str().unwrap().to_owned();
    let (_, detail) = get(&router, &format!("/v1/staking/validators/{id}")).await;
    assert_eq!(detail["validator"]["state"], validator["state"]);
    assert_eq!(
        detail["validator"]["commission_bps"],
        validator["commission_bps"]
    );
    assert_eq!(detail["validator"]["pending_commission"], Value::Null);
    assert_eq!(
        detail["validator"]["position_capacity"],
        validator["position_capacity"]
    );
    assert_eq!(
        detail["validator"]["available_position_slots"],
        validator["available_position_slots"]
    );
    assert_eq!(
        detail["validator"]["activation_height"],
        validator["activation_height"]
    );
    assert_eq!(detail["validator"]["last_attendance_epoch"], Value::Null);
    assert_eq!(detail["validator"]["jailed_until_epoch"], Value::Null);
    assert_eq!(detail["validator"]["is_active"], true);
    assert_eq!(
        detail["validator"]["inactive_reasons"],
        serde_json::json!([])
    );
    assert!(detail["validator"]["exit_request_height"].is_null());
    let (status, slash) = get(&router, &format!("/v1/staking/validators/{id}/slash")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(slash["api_version"], 1);
    assert_eq!(slash["validator_id"], id.as_str());
    assert!(slash["active_forfeiture"].is_null());
    let unknown = "ff".repeat(48);
    let (status, error) = get(&router, &format!("/v1/staking/validators/{unknown}/slash")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error["code"], "not_found");
    let self_bond = &detail["self_bond"]["principal"];

    let (status, list) = get(&router, &format!("/v1/staking/validators/{id}/positions")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["api_version"], 1);
    assert_eq!(list["finalized_height"], 1);
    assert_eq!(list["validator_id"], id.as_str());
    assert_eq!(list["live_positions"], validator["live_positions"]);
    assert_eq!(list["position_capacity"], validator["position_capacity"]);
    assert_eq!(
        list["available_position_slots"],
        validator["available_position_slots"]
    );
    assert_eq!(list["self_bonded"], *self_bond);
    assert_eq!(list["delegated"], "0");
    assert_eq!(list["total_bonded"], *self_bond);
    assert_eq!(list["stakers"], 1);
    assert!(list["next_cursor"].is_null());
    let positions = list["positions"].as_array().unwrap();
    assert_eq!(
        positions.len(),
        usize::try_from(validator["live_positions"].as_u64().unwrap()).unwrap()
    );
    assert!(
        positions
            .iter()
            .any(|position| position["position_id"] == validator["self_bond_position_id"])
    );
    assert!(
        positions
            .iter()
            .all(|position| position["validator_id"] == id.as_str())
    );
    assert!(
        positions
            .iter()
            .all(|position| position["future_rewards_eligible"] == true)
    );
    if validators["validators"].as_array().unwrap().len() == 1 {
        assert_eq!(list["total_bonded"], validators["total_bonded"]);
    }

    let last = positions.last().unwrap()["position_id"].as_str().unwrap();
    let (status, after) = get(
        &router,
        &format!("/v1/staking/validators/{id}/positions?cursor={last}&limit=0"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["positions"], serde_json::json!([]));
    assert!(after["next_cursor"].is_null());
    assert_eq!(after["total_bonded"], list["total_bonded"]);
    assert_eq!(after["stakers"], list["stakers"]);

    let unknown = "ab".repeat(48);
    let (status, _) = get(
        &router,
        &format!("/v1/staking/validators/{unknown}/positions"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(&router, "/v1/staking/validators/not-an-id/positions").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(
        &router,
        &format!("/v1/staking/validators/{id}/positions?cursor=not-an-identifier"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}
