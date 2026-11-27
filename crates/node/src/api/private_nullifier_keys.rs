use super::{error::Failure, state::ApiState};
use crate::p2p::host::NodeHost;
use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{ApiVersion, Hash384Hex, PrivateNullifierKeyPage};
use tenrai_traidag_storage::{
    MAX_NULLIFIER_KEYS_PAGE, NullifierKeyIndexError, NullifierKeyMaintenance,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyQuery {
    at_height: u64,
    after: Option<Hash384Hex>,
    limit: Option<usize>,
}

pub(super) async fn keys(
    State(state): State<ApiState>,
    Query(query): Query<KeyQuery>,
) -> Result<Json<PrivateNullifierKeyPage>, Failure> {
    let limit = query
        .limit
        .unwrap_or(MAX_NULLIFIER_KEYS_PAGE)
        .clamp(1, MAX_NULLIFIER_KEYS_PAGE);
    state
        .query(move |chain| {
            let page = chain
                .store()
                .private_nullifier_key_page(
                    query.at_height,
                    query.after.map(|key| key.hash()),
                    limit,
                )
                .map_err(|error| match error {
                    NullifierKeyIndexError::HistoryNotHeld => Failure::not_held(
                        "the private nullifier key index does not cover this height",
                    ),
                    _ => Failure::unavailable("the private nullifier key index is unavailable"),
                })?;
            Ok(PrivateNullifierKeyPage {
                api_version: ApiVersion::V1,
                at_height: page.at_height,
                keys: page.keys.into_iter().map(Hash384Hex::new).collect(),
                next: page.next.map(Hash384Hex::new),
            })
        })
        .await
        .map(Json)
}

/// A legacy store is repaired in bounded background passes; the API never triggers an
/// unbounded rebuild and a cold peer cannot make consensus wait for the whole index.
pub(super) struct Worker(tokio::task::JoinHandle<()>);

impl Worker {
    pub(super) fn start(node: NodeHost) -> Self {
        Self(tokio::spawn(async move {
            let mut timer = tokio::time::interval(std::time::Duration::from_secs(1));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_warning = None;
            loop {
                timer.tick().await;
                let shared = node.shared_engine();
                let chain = match shared.read() {
                    Ok(engine) => engine.chain().clone(),
                    Err(_) => return,
                };
                let result = tokio::task::spawn_blocking(move || {
                    chain
                        .store()
                        .maintain_private_nullifier_keys(chain.genesis(), chain.rules())
                })
                .await;
                match result {
                    Ok(Ok(NullifierKeyMaintenance::Ready | NullifierKeyMaintenance::Building)) => {}
                    Ok(Ok(NullifierKeyMaintenance::Unavailable)) => {}
                    Ok(Err(error)) => {
                        let now = std::time::Instant::now();
                        if last_warning.is_none_or(|last: std::time::Instant| {
                            now.duration_since(last) >= std::time::Duration::from_secs(60)
                        }) {
                            tracing::warn!(%error, "private nullifier key index remains unavailable");
                            last_warning = Some(now);
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "private nullifier key index maintenance stopped");
                        return;
                    }
                }
            }
        }))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.0.abort();
    }
}
