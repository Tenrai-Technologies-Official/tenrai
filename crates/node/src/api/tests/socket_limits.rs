use super::*;

const PING: &str = r#"{"type":"ping","data":{"id":73}}"#;

#[test]
fn malformed_frames_consume_the_parse_budget_before_a_valid_ping_can_run() {
    let mut budget = FrameBudget::new();
    let now = budget.window_started;
    let malformed = [
        "{",
        "[]",
        r#"{"type":"ping","data":{"id":1,"extra":true}}"#,
        r#"{"type":"request","data":{"id":1,"path":3}}"#,
    ];
    for index in 0..REQUESTS_PER_SECOND {
        assert!(matches!(
            budget.decode_at(malformed[index as usize % malformed.len()], now),
            Err(FrameFailure::Invalid)
        ));
    }
    assert!(matches!(
        budget.decode_at(PING, now),
        Err(FrameFailure::RateLimited)
    ));
    assert_eq!(budget.window_requests, REQUESTS_PER_SECOND);
}

#[test]
fn an_exhausted_budget_does_not_parse_more_json_and_the_next_window_recovers() {
    let mut budget = FrameBudget::new();
    let now = budget.window_started;
    for _ in 0..REQUESTS_PER_SECOND {
        assert!(matches!(
            budget.decode_at(PING, now),
            Ok(ClientFrame::Ping(_))
        ));
    }
    assert!(matches!(
        budget.decode_at("not even JSON", now),
        Err(FrameFailure::RateLimited)
    ));
    assert!(matches!(
        budget.decode_at(PING, now + Duration::from_secs(1)),
        Ok(ClientFrame::Ping(PingRequest { id: 73 }))
    ));
    assert_eq!(budget.window_requests, 1);
}
