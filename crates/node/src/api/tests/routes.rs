use crate::api::{
    BrowserAccess, PublicApi, build_with_mining_control,
    feed::Feed,
    snapshot,
    socket::{MAX_SOCKET_RESPONSE_BYTES, route},
};
use crate::chain::engine::EngineLock;
use crate::chain::{
    api_limits::RpcLimits,
    engine::tests::{directory, engine},
};
use crate::p2p::{
    host::NodeHost,
    network_status::{NetworkStatus, PeerStatus},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    routing::get as route_get,
};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};
use tenrai_client_api::{
    AtomAmount, FinalizedCut, FinalizedUtxoProofResponse, Hash384Hex, HistorySyncStatus,
    RewardReference, ServerFrame, SocketRequest, SyncStatus,
};
use tenrai_primitives::{Address, Hash384};
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, OutPoint, verify_finalized_utxo_membership,
};
use tower::ServiceExt;

mod body_budgets;
mod browser_access;
mod mining_templates;
mod sockets_and_history;
mod state_query_lane;
pub(in crate::api::tests) use browser_access::*;

const PEER: ([u8; 4], u16) = ([127, 0, 0, 1], 40_000);

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    let mut request = Request::get(path).body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(PEER)));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn post(router: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(PEER)));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

pub(super) fn api_with_cuts(label: &str, cuts: usize) -> (Router, Arc<Feed>, std::path::PathBuf) {
    let (public, _, feed, path) = api_routers_with_cuts(label, cuts);
    (public, feed, path)
}

fn api_routers_with_cuts(
    label: &str,
    cuts: usize,
) -> (Router, Router, Arc<Feed>, std::path::PathBuf) {
    api_routers_with_cuts_with_limits(label, cuts, RpcLimits::default())
}

fn api_routers_with_cuts_with_limits(
    label: &str,
    cuts: usize,
    limits: RpcLimits,
) -> (Router, Router, Arc<Feed>, std::path::PathBuf) {
    api_routers(label, cuts, limits, PublicApi::default())
}

pub(super) fn api_routers_with_node(
    label: &str,
    cuts: usize,
    limits: RpcLimits,
    public: PublicApi,
) -> (Router, Router, NodeHost, Arc<Feed>, std::path::PathBuf) {
    let path = directory(label);
    let mut engine = engine(&path);
    for _ in 0..cuts {
        engine.advance().unwrap();
    }
    let chain = engine.chain().clone();
    let anchor = engine.work_anchor();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (public, mining, feed) =
        build_with_mining_control(node.clone(), signer, limits, public).unwrap();
    feed.store_snapshot(snapshot::build(&chain, anchor).unwrap());
    (public, mining, node, feed, path)
}

pub(super) fn api_routers(
    label: &str,
    cuts: usize,
    limits: RpcLimits,
    public: PublicApi,
) -> (Router, Router, Arc<Feed>, std::path::PathBuf) {
    let (public, mining, _, feed, path) = api_routers_with_node(label, cuts, limits, public);
    (public, mining, feed, path)
}

mod private_funding;
