use super::*;

/// Other tests of the crate may write events while one traces, so each check follows its own
/// block and every part runs in this one test: tracing is process-wide.
#[tokio::test]
async fn a_trace_runs_for_one_client_while_it_streams_and_counts_what_did_not_fit() {
    let block = Hash384([0xa7; 48]);
    let own = |batch: &str| {
        batch
            .lines()
            .filter(|line| line.contains(&"a7".repeat(12)))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    note(&block, Stage::Submitted, format_args!("before"));
    let mut trace = subscribe().expect("nobody traces yet");
    assert!(on());
    assert!(subscribe().is_none(), "one client at a time");

    note(&block, Stage::Registered, format_args!("height=7"));
    let mut lines = Vec::new();
    while lines.is_empty() {
        lines = own(&trace.next_batch(64).await.unwrap());
    }
    let fields = lines[0].split(' ').collect::<Vec<_>>();
    assert_eq!(fields.len(), 4, "{}", lines[0]);
    assert!(fields[0].parse::<u128>().unwrap() > 1_700_000_000_000);
    assert_eq!(fields[1], "a7".repeat(12));
    assert_eq!(&fields[2..], ["registered", "height=7"]);
    drop(trace);
    assert!(!on(), "tracing stops with its client");

    let small = subscribe_with(2).expect("the first client left");
    for _ in 0..5 {
        note(&block, Stage::Dropped, format_args!("past_window"));
    }
    assert!(small.lost() >= 3, "{}", small.lost());
    drop(small);
    let again = subscribe().expect("a new client traces from the start");
    assert_eq!(again.lost(), 0);
    drop(again);

    // The route streams until its time is up and always closes with an `end` status line.
    use crate::api::trace_routes::{TraceQuery, blocks};
    let response = blocks(axum::extract::Query(TraceQuery { seconds: Some(1) })).await;
    assert!(response.status().is_success());
    let busy = blocks(axum::extract::Query(TraceQuery { seconds: Some(1) })).await;
    assert_eq!(busy.status(), axum::http::StatusCode::CONFLICT);
    note(&block, Stage::Executed, format_args!("height=8"));
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        own(&text)
            .iter()
            .any(|line| line.ends_with("executed height=8")),
        "{text}"
    );
    let last = text.lines().last().unwrap();
    assert!(
        last.contains(" - trace lost=") && last.ends_with(" end"),
        "{last}"
    );
    assert!(!on(), "the finished stream let go of the trace");
}

#[test]
fn a_short_name_keeps_the_last_six_characters() {
    assert_eq!(short("12D3KooWHbqNhnoJ"), "qNhnoJ");
    assert_eq!(short("abc"), "abc");
    assert_eq!(short("äöüßxyz"), "öüßxyz");
}
