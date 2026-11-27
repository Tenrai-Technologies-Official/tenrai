use super::{
    routes::api_routers_with_node,
    socket::{remove_served_store, serve_router},
};
use crate::api::PublicApi;
use crate::chain::api_limits::RpcLimits;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::time::Duration;
use tenrai_client_api::NODE_API_PROTOCOL;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::HeaderValue};

/// A cut install holds the engine for a moment; a watch asked for meanwhile waits instead of hearing busy.
#[tokio::test]
async fn a_transaction_watch_waits_out_a_short_engine_lock() {
    let (router, _, node, _, path) = api_routers_with_node(
        "api-watch-wait",
        1,
        RpcLimits::default(),
        PublicApi::default(),
    );
    let (address, task) = serve_router(router).await;
    let mut request = format!("ws://{address}/v1/ws")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(NODE_API_PROTOCOL),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    let engine = node.shared_engine();
    let (held, holding) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _engine = engine.write().unwrap();
        held.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
    });
    holding.recv().unwrap();
    let subscribe = json!({
        "type": "subscribe",
        "data": { "id": 1, "topic": "transaction", "transaction_id": "55".repeat(48) },
    });
    socket
        .send(Message::Text(subscribe.to_string().into()))
        .await
        .unwrap();
    let answer = loop {
        if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
            let frame: Value = serde_json::from_str(&text).unwrap();
            if frame["data"]["id"] == 1 {
                break frame;
            }
        }
    };
    holder.join().unwrap();

    assert_eq!(answer["type"], "error", "{answer}");
    assert_eq!(answer["data"]["error"]["code"], "not_found", "{answer}");
    task.abort();
    let _ = task.await;
    drop(node);
    remove_served_store(&path).await;
}
