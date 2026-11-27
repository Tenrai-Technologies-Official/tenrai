use super::*;
use crate::stratum::PROTOCOL;

fn job() -> JobNotice {
    JobNotice {
        job_id: "ab".repeat(8),
        header: "00".repeat(4),
        share_target: "ff".repeat(32),
        target: "0f".repeat(32),
        registration_height: 42,
        network: "development".into(),
        clean: true,
        single_block: false,
    }
}

#[test]
fn client_requests_round_trip() {
    for message in [
        ClientMessage::Subscribe {
            id: json!(1),
            agent: "tenrai-miner/0.1.0".into(),
            tag: "Tenrai Ref v0.1.0".into(),
            pow_algorithm_id: tenrai_traidag::TENQ_ALGORITHM_ID,
            spec_revision: tenrai_traidag::TENQ_SPEC_REVISION,
        },
        ClientMessage::Authorize {
            id: json!(2),
            login: "rig-1".into(),
            password: "secret".into(),
        },
        ClientMessage::Submit {
            id: json!(3),
            worker: "rig-1".into(),
            job_id: "abcd".into(),
            nonce: "11".repeat(32),
        },
    ] {
        assert_eq!(ClientMessage::parse(&message.to_line()).unwrap(), message);
    }
}

#[test]
fn server_messages_round_trip() {
    for message in [
        ServerMessage::Notify(job()),
        ServerMessage::SetTarget("ff".repeat(32)),
        ServerMessage::reply(json!(7), json!(true)),
        ServerMessage::reject(json!("x"), RejectReason::StaleJob),
        ServerMessage::Other("client.reconnect".into()),
    ] {
        assert_eq!(ServerMessage::parse(&message.to_line()).unwrap(), message);
    }
}

#[test]
fn unknown_methods_keep_their_id() {
    let parsed =
        ClientMessage::parse(r#"{"id":9,"method":"mining.extranonce","params":[]}"#).unwrap();
    assert_eq!(
        parsed,
        ClientMessage::Unknown {
            id: json!(9),
            method: "mining.extranonce".into()
        }
    );
}

#[test]
fn malformed_lines_are_refused() {
    assert!(ClientMessage::parse("not json").is_err());
    assert!(ClientMessage::parse(r#"{"id":1}"#).is_err());
    assert!(ClientMessage::parse(r#"{"id":1,"method":"mining.submit","params":["w"]}"#).is_err());
    assert!(ClientMessage::parse(r#"{"id":{"a":1},"method":"mining.subscribe"}"#).is_err());
    let mut notice = serde_json::to_value(job()).unwrap();
    notice.as_object_mut().unwrap().remove("share_target");
    let line = json!({"id": null, "method": "mining.notify", "params": notice}).to_string();
    assert!(ServerMessage::parse(&line).is_err());
}

#[test]
fn other_bridges_may_add_fields_notifications_and_error_objects() {
    let mut notice = serde_json::to_value(job()).unwrap();
    notice["algorithm"] = json!("tenq");
    let line = json!({"id": null, "method": "mining.notify", "params": notice}).to_string();
    assert_eq!(
        ServerMessage::parse(&line).unwrap(),
        ServerMessage::Notify(job())
    );
    let shown = r#"{"id":null,"method":"client.show_message","params":["maintenance"]}"#;
    assert_eq!(
        ServerMessage::parse(shown).unwrap(),
        ServerMessage::Other("client.show_message".into())
    );
    let failed = r#"{"id":4,"result":null,"error":{"code":23,"message":"low difficulty"}}"#;
    assert_eq!(
        ServerMessage::parse(failed).unwrap(),
        ServerMessage::Response {
            id: json!(4),
            outcome: Err((23, "low difficulty".into()))
        }
    );
}

#[test]
fn reject_codes_are_stable() {
    for reason in [
        RejectReason::Unsupported,
        RejectReason::StaleJob,
        RejectReason::Duplicate,
        RejectReason::LowDifficulty,
        RejectReason::Unauthorized,
        RejectReason::RateLimited,
        RejectReason::Malformed,
        RejectReason::InvalidAddress,
        RejectReason::InvalidTag,
        RejectReason::Banned,
    ] {
        assert_eq!(RejectReason::from_code(reason.code()), reason);
    }
}

#[test]
fn the_single_block_note_is_optional_both_ways() {
    let plain = serde_json::to_value(job()).unwrap();
    assert!(plain.get("single_block").is_none());
    let older: JobNotice = serde_json::from_value(plain).unwrap();
    assert!(!older.single_block);

    let single = JobNotice {
        single_block: true,
        ..job()
    };
    let text = serde_json::to_value(&single).unwrap();
    assert_eq!(text["single_block"], true);
    assert_eq!(serde_json::from_value::<JobNotice>(text).unwrap(), single);
}

#[test]
fn subscribe_requires_an_explicit_typed_work_identity() {
    for params in [
        json!([]),
        json!(["agent", "tag"]),
        json!(["agent", "tag", 3]),
        json!(["agent", "tag", "3", 8]),
        json!(["agent", "tag", 3, "8"]),
        json!(["agent", "tag", -1, 8]),
        json!(["agent", "tag", 256, 8]),
        json!(["agent", "tag", 3, 4294967296_u64]),
        json!(["agent", "tag", 3, 8, 0]),
    ] {
        let line = json!({"id": 1, "method": "mining.subscribe", "params": params}).to_string();
        assert!(ClientMessage::parse(&line).is_err(), "{line}");
    }
    let old = json!({"protocol": PROTOCOL, "nonce_prefix": "ab"});
    assert!(serde_json::from_value::<SubscribeResult>(old).is_err());
}
