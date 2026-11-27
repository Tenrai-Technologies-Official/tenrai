use super::*;
use serde_json::json;
use tenrai_primitives::Hash384;

fn id(marker: u8) -> String {
    Hash384([marker; 48]).to_hex()
}

fn finalized(height: u64, marker: u8) -> serde_json::Value {
    json!({
        "height": height,
        "cut_id": id(marker),
        "state_root": id(marker + 1),
        "validator_set_id": id(marker + 2),
    })
}

fn checkpoint(height: u64) -> serde_json::Value {
    json!({
        "type": "checkpoint",
        "data": {
            "api_version": 1,
            "finalized": finalized(height, 2),
        }
    })
}

fn finalized_event(height: u64) -> serde_json::Value {
    json!({
        "type": "cut_finalized",
        "data": {
            "api_version": 1,
            "cut": finalized(height, 3),
            "registered_work": 1,
            "executed_work": 1,
            "rewards": [],
        }
    })
}

fn resync_event() -> serde_json::Value {
    json!({
        "type": "resync_required",
        "data": {
            "api_version": 1,
            "reason": "stream_lagged",
        }
    })
}

fn apply(state: &mut StreamState, frame: serde_json::Value) -> Result<()> {
    validate_event(serde_json::from_value(frame).unwrap(), state)
}

#[test]
fn event_urls_follow_the_node_scheme() {
    assert_eq!(
        event_url(&crate::node::node_url("http://127.0.0.1:28702").unwrap()).as_str(),
        "ws://127.0.0.1:28702/v1/events"
    );
    assert_eq!(
        event_url(&crate::node::node_url("https://node.example").unwrap()).as_str(),
        "wss://node.example/v1/events"
    );
}

#[test]
fn active_event_stream_is_ordered_and_bounded() {
    let mut state = StreamState::default();
    apply(&mut state, checkpoint(0)).unwrap();
    apply(&mut state, finalized_event(1)).unwrap();
    assert!(apply(&mut state, finalized_event(1)).is_err());
    assert!(apply(&mut state, finalized_event(3)).is_err());
    apply(&mut state, finalized_event(2)).unwrap();
    assert!(apply(&mut state, checkpoint(2)).is_err());
}

#[test]
fn events_before_the_checkpoint_are_refused() {
    let mut state = StreamState::default();
    assert!(apply(&mut state, finalized_event(1)).is_err());
    assert!(apply(&mut state, resync_event()).is_err());
}

#[test]
fn resync_follows_the_checkpoint() {
    let mut state = StreamState::default();
    apply(&mut state, checkpoint(4)).unwrap();
    apply(&mut state, finalized_event(5)).unwrap();
    apply(&mut state, resync_event()).unwrap();
    assert_eq!(state.finalized.map(|cut| cut.height), Some(5));
}

#[test]
fn client_contract_rejects_unsupported_or_unknown_event_frames() {
    let unsupported = json!({"kind": "cut_finalized"});
    assert!(serde_json::from_value::<NodeEvent>(unsupported).is_err());

    let mut malformed = finalized_event(1);
    malformed["data"]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<NodeEvent>(malformed).is_err());

    let mut wrong_version = finalized_event(1);
    wrong_version["data"]["api_version"] = json!(2);
    assert!(serde_json::from_value::<NodeEvent>(wrong_version).is_err());
}
