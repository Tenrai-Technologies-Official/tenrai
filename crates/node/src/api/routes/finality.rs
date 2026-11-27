//! Serves epoch bridges, cut certificates and spend proofs for independent
//! verification from a client's trust anchor.

use super::{error::Failure, state::ApiState};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    ApiVersion, FinalityBridge, FinalizedCutProofAnswer, PrivateNullifierUpdate,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::FinalizedHead;

use crate::chain::private_updates::{self, NullifierUpdateError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BridgeQuery {
    /// The finalized head record of the epoch end the client verified last, hexadecimal.
    after: String,
    /// Upper link limit; the byte budget may return a shorter complete prefix. Defaults to one.
    max_links: Option<u32>,
}

/// The bridge that continues from the epoch end the client names.
pub(crate) async fn bridge(
    State(state): State<ApiState>,
    Query(query): Query<BridgeQuery>,
) -> Result<Json<FinalityBridge>, Failure> {
    let maximum_links = query.max_links.unwrap_or(1);
    if !(1..=tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS).contains(&maximum_links) {
        return Err(Failure::invalid("max_links must be between one and 64"));
    }
    let bytes =
        hex::decode(&query.after).map_err(|_| Failure::invalid("the head is not hexadecimal"))?;
    let head = FinalizedHead::decode_record(&bytes)
        .map_err(|_| Failure::invalid("the head is malformed"))?
        .into_head();
    state
        .proof_query(move |chain| {
            let (source, target, bytes) = chain
                .store()
                .certified_snapshot_bridge_prefix_after(chain.rules(), head, maximum_links)
                .map_err(|error| match error {
                    tenrai_traidag_storage::CertifiedSnapshotBridgeStoreError::ProjectionSourceContext
                    | tenrai_traidag_storage::CertifiedSnapshotBridgeStoreError::ProjectionSourceMismatch => {
                        Failure::invalid("the bridge does not continue from that exact chain head")
                    }
                    _ => Failure::internal(),
                })?
                .ok_or(Failure::not_held(
                    "this node holds no bridge from that head; it may not have it yet",
                ))?;
            Ok(Json(FinalityBridge {
                api_version: ApiVersion::V1,
                source_height: source.height(),
                target_height: target.height(),
                bytes: hex::encode(bytes),
            }))
        })
        .await
}

/// The proof that the cut at `height` is final.
pub(crate) async fn cut(
    State(state): State<ApiState>,
    Path(height): Path<u64>,
) -> Result<Json<FinalizedCutProofAnswer>, Failure> {
    state
        .proof_query(move |chain| {
            let proof = chain
                .store()
                .finalized_cut_proof_at(chain.genesis(), chain.rules(), height)
                .map_err(|_| Failure::not_held("this node holds no proof of that cut"))?
                .ok_or(Failure::not_held("this node holds no such cut"))?;
            let bytes = proof.encode().map_err(|_| Failure::internal())?;
            Ok(Json(FinalizedCutProofAnswer {
                api_version: ApiVersion::V1,
                height,
                proof: hex::encode(bytes),
            }))
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NullifierUpdateQuery {
    from_height: u64,
    at_height: u64,
    /// The root the client's spends so far lead to, hexadecimal.
    root: String,
}

/// The next spends with the proof that they follow on the client's root. Rows this node does not
/// hold, as before the height it synced from, are refused, so a client never misses a spend.
pub(crate) async fn nullifier_update(
    State(state): State<ApiState>,
    Query(query): Query<NullifierUpdateQuery>,
) -> Result<Json<PrivateNullifierUpdate>, Failure> {
    let bytes =
        hex::decode(&query.root).map_err(|_| Failure::invalid("the root is not hexadecimal"))?;
    let earlier = Hash384(
        bytes
            .try_into()
            .map_err(|_| Failure::invalid("the root is malformed"))?,
    );
    let (from, at) = (query.from_height, query.at_height);
    state
        .proof_query(move |chain| {
            let (proof, next_height) = private_updates::nullifier_update(&chain, from, at, earlier)
                .map_err(|error| match error {
                    NullifierUpdateError::Unavailable => {
                        Failure::not_held("this node cannot prove the spends from there")
                    }
                    NullifierUpdateError::Store(_) => Failure::internal(),
                })?;
            Ok(Json(PrivateNullifierUpdate {
                api_version: ApiVersion::V1,
                proof: hex::encode(proof.encode()),
                next_height,
            }))
        })
        .await
}
