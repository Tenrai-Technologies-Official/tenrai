use crate::block_trace;
use axum::{
    body::{Body, Bytes},
    extract::Query,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{convert::Infallible, time::Duration};
use tokio::time::Instant;

const DEFAULT_SECONDS: u64 = 900;
const MAX_SECONDS: u64 = 7_200;
const BATCH_LINES: usize = 512;
const STATUS_EVERY: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
pub(crate) struct TraceQuery {
    pub(crate) seconds: Option<u64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Running,
    Closing,
    Done,
}

/// Stream block events to one local client, with an `end` marker on completion.
pub(crate) async fn blocks(Query(query): Query<TraceQuery>) -> Response {
    let Some(subscription) = block_trace::subscribe() else {
        return (StatusCode::CONFLICT, "another client traces blocks\n").into_response();
    };
    let seconds = query
        .seconds
        .unwrap_or(DEFAULT_SECONDS)
        .clamp(1, MAX_SECONDS);
    let end = Instant::now() + Duration::from_secs(seconds);
    let lines = futures_util::stream::unfold(
        (subscription, Phase::Running),
        move |(mut trace, phase)| async move {
            let text = match phase {
                Phase::Done => return None,
                Phase::Closing => status(&trace, true),
                Phase::Running => {
                    let wake = end.min(Instant::now() + STATUS_EVERY);
                    match tokio::time::timeout_at(wake, trace.next_batch(BATCH_LINES)).await {
                        Ok(Some(batch)) => batch,
                        Ok(None) => return None,
                        Err(_) => status(&trace, false),
                    }
                }
            };
            let next = match phase {
                Phase::Running if Instant::now() < end => Phase::Running,
                Phase::Running => Phase::Closing,
                Phase::Closing | Phase::Done => Phase::Done,
            };
            Some((Ok::<_, Infallible>(Bytes::from(text)), (trace, next)))
        },
    );
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        Body::from_stream(lines),
    )
        .into_response()
}

fn status(trace: &block_trace::Subscription, end: bool) -> String {
    format!(
        "{} - trace lost={}{}\n",
        block_trace::unix_millis(),
        trace.lost(),
        if end { " end" } else { "" }
    )
}
