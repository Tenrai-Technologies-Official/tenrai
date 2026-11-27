use crate::{error::ApiError, recipients};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../wallet/tests/vectors/recipient-payloads-v1.json"
    ))
    .unwrap()
}

#[test]
fn recipient_payloads_follow_the_shared_vectors() {
    let vectors = vectors();
    for case in vectors["valid"].as_array().unwrap() {
        let entries = case["entries"].to_string();
        let payload = case["payload_hex"].as_str().unwrap();
        assert_eq!(
            recipients::encode(&entries).as_deref(),
            Ok(payload),
            "{}",
            case["name"]
        );
        let read: Value =
            serde_json::from_str(&recipients::decode(payload).unwrap().unwrap()).unwrap();
        assert_eq!(read, case["entries"], "{}", case["name"]);
    }
    for case in vectors["invalid"].as_array().unwrap() {
        assert_eq!(
            recipients::decode(case["payload_hex"].as_str().unwrap()),
            Ok(None),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn recipient_payloads_stay_within_the_payload_limit() {
    let entries = format!(
        r#"[{{"output": 0, "payload_hex": "{}"}}]"#,
        "61".repeat(1_020)
    );
    assert_eq!(
        recipients::encode(&entries),
        Err(ApiError::Range("payload"))
    );
    assert_eq!(
        recipients::encode(r#"[{"output": 1, "payload_hex": "zz"}]"#),
        Err(ApiError::Field("payload_hex"))
    );
    assert_eq!(recipients::encode("[]"), Err(ApiError::Field("entries")));
    assert_eq!(
        recipients::decode("abc"),
        Err(ApiError::Field("payload_hex"))
    );
}
