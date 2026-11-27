use crate::api::{build, snapshot};
use crate::chain::engine::EngineLock;
use crate::chain::{
    api_limits::RpcLimits,
    engine::tests::{directory, engine},
};
use crate::p2p::host::NodeHost;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use std::sync::Arc;
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, ResponseEnvelope,
        ResponseSigner, body_digest, fresh_nonce, verify,
    },
};
use tower::ServiceExt;

#[tokio::test]
async fn a_nonce_turns_on_a_verifiable_ml_dsa_signature() {
    let path = directory("api-signing");
    let mut engine = engine(&path);
    engine.advance().unwrap();
    let chain = engine.chain().clone();
    let chain_id = chain.genesis().chain_id();
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([3; 32])));
    let public_key = *signer.public_key();
    let identity = *signer.identity();
    let (router, feed) = build(node, signer, RpcLimits::default()).unwrap();
    feed.store_snapshot(snapshot::build(&chain, None).unwrap());

    let plain = router
        .clone()
        .oneshot(Request::get("/v1/chain/head").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(plain.headers().get(HEADER_SIGNATURE).is_none());

    let nonce = fresh_nonce().unwrap();
    let response = router
        .oneshot(
            Request::get("/v1/chain/head?view=1")
                .header(HEADER_NONCE, hex::encode(nonce))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = |name: &str| headers.get(name).unwrap().to_str().unwrap().to_owned();
    assert_eq!(text(HEADER_IDENTITY), hex::encode(identity));
    assert_eq!(text(HEADER_NONCE), hex::encode(nonce));
    let signature: [u8; ML_DSA65_SIGNATURE_BYTES] = hex::decode(text(HEADER_SIGNATURE))
        .unwrap()
        .try_into()
        .unwrap();
    let envelope = ResponseEnvelope {
        chain_id,
        method: "GET",
        target: "/v1/chain/head?view=1",
        request_digest: body_digest(b""),
        status,
        response_digest: body_digest(&body),
        identity,
        nonce,
        tip_height: text(HEADER_HEIGHT).parse().unwrap(),
    };
    verify(&public_key, &envelope, &signature).unwrap();

    let mut tampered = envelope;
    tampered.target = "/v1/chain/head";
    assert!(verify(&public_key, &tampered, &signature).is_err());
    let _ = std::fs::remove_dir_all(&path);
}
