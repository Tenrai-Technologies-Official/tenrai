use super::routes::{api_with_cuts, api_with_cuts_and_browser_access};
use crate::{
    api::{BrowserAccess, socket::routable},
    chain::events::EVENT_PROTOCOL,
};
use axum::serve;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::{net::SocketAddr, time::Duration};
use tenrai_client_api::{ClientFrame, NODE_API_PROTOCOL, PingRequest, TRANSACTION_STATUS_PROTOCOL};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest, http::HeaderValue};

#[test]
fn request_frames_reach_only_plain_routes() {
    assert!(routable("/v1/chain/head"));
    assert!(routable("/v1/cuts?before=10&limit=5"));
    assert!(!routable("/v1/ws"));
    assert!(!routable("/v1/events"));
    assert!(!routable("/v1/transactions/ab/status/stream"));
    assert!(!routable("/health"));
    assert!(!routable("/v1/../health"));
    assert!(!routable(&format!("/v1/{}", "a".repeat(2_000))));
}

pub(super) async fn serve_router(router: axum::Router) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (address, task)
}

/// Removes the store of a router that was served. A connection the server took on holds it a
/// moment after the server stopped, and Windows keeps the files of an open store.
pub(super) async fn remove_served_store(path: &std::path::Path) {
    for _ in 0..100 {
        if std::fs::remove_dir_all(path).is_ok() || !path.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn websocket_status(
    address: SocketAddr,
    route: &str,
    protocol: &str,
    origin: Option<&str>,
) -> [u8; 12] {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let origin = origin
        .map(|value| format!("Origin: {value}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "GET {route} HTTP/1.1\r\n\
         Host: {address}\r\n\
         {origin}\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: {protocol}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut status = [0; 12];
    stream.read_exact(&mut status).await.unwrap();
    status
}

#[tokio::test]
async fn default_browser_access_rejects_web_sockets() {
    let (router, _, path) = api_with_cuts("api-socket-origin", 1);
    let (address, task) = serve_router(router).await;

    for (route, protocol) in [
        ("/v1/ws", NODE_API_PROTOCOL),
        ("/v1/events", EVENT_PROTOCOL),
    ] {
        let status =
            websocket_status(address, route, protocol, Some("https://explorer.example")).await;
        assert_eq!(&status, b"HTTP/1.1 403", "{route}");
    }
    let native = websocket_status(address, "/v1/ws", NODE_API_PROTOCOL, None).await;
    assert_eq!(&native, b"HTTP/1.1 101");
    task.abort();
    let _ = task.await;
    remove_served_store(&path).await;
}

#[tokio::test]
async fn listed_browser_origins_limit_the_sockets() {
    let access = BrowserAccess::from_origins(vec!["https://explorer.example".into()]).unwrap();
    let (router, _, path) = api_with_cuts_and_browser_access("api-socket-listed", 1, access);
    let (address, task) = serve_router(router).await;

    for (route, protocol) in [
        ("/v1/ws", NODE_API_PROTOCOL),
        ("/v1/events", EVENT_PROTOCOL),
    ] {
        let listed =
            websocket_status(address, route, protocol, Some("https://explorer.example")).await;
        assert_eq!(&listed, b"HTTP/1.1 101", "{route}");
    }
    let status_route = format!("/v1/transactions/{}/status/stream", "00".repeat(48));
    for (route, protocol) in [
        ("/v1/ws", NODE_API_PROTOCOL),
        ("/v1/events", EVENT_PROTOCOL),
        (&status_route, TRANSACTION_STATUS_PROTOCOL),
    ] {
        let other = websocket_status(address, route, protocol, Some("https://other.example")).await;
        assert_eq!(&other, b"HTTP/1.1 403", "{route}");
    }

    let status = websocket_status(address, "/v1/ws", NODE_API_PROTOCOL, None).await;
    assert_eq!(&status, b"HTTP/1.1 101");
    task.abort();
    let _ = task.await;
    remove_served_store(&path).await;
}

async fn event_frames(address: SocketAddr, query: &str, count: usize) -> Vec<Value> {
    let mut request = format!("ws://{address}/v1/events{query}")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(EVENT_PROTOCOL),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let mut frames = Vec::new();
    while frames.len() < count {
        if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
            frames.push(serde_json::from_str(&text).unwrap());
        }
    }
    frames
}

#[tokio::test]
async fn event_stream_replays_the_cuts_after_a_height() {
    let (router, _, path) = api_with_cuts("api-events-replay", 3);
    let (address, task) = serve_router(router).await;

    let frames = event_frames(address, "?after_height=1", 3).await;
    assert_eq!(frames[0]["type"], "checkpoint");
    assert_eq!(frames[0]["data"]["finalized"]["height"], 3);
    assert_eq!(frames[1]["type"], "cut_finalized");
    assert_eq!(frames[1]["data"]["cut"]["height"], 2);
    assert_eq!(frames[2]["data"]["cut"]["height"], 3);
    assert_eq!(frames[2]["data"]["cut"], frames[0]["data"]["finalized"]);

    let frames = event_frames(address, "?after_height=0", 4).await;
    let heights = frames[1..]
        .iter()
        .map(|frame| frame["data"]["cut"]["height"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(heights, [1, 2, 3]);
    task.abort();
    let _ = task.await;
    remove_served_store(&path).await;
}

#[tokio::test]
async fn event_stream_refuses_a_malformed_resume_height() {
    let (router, _, path) = api_with_cuts("api-events-query", 1);
    let (address, task) = serve_router(router).await;

    for route in ["/v1/events?after_height=x", "/v1/events?after=1"] {
        let status = websocket_status(address, route, EVENT_PROTOCOL, None).await;
        assert_eq!(&status, b"HTTP/1.1 400", "{route}");
    }
    let status = websocket_status(address, "/v1/events?after_height=9", EVENT_PROTOCOL, None).await;
    assert_eq!(&status, b"HTTP/1.1 101");
    task.abort();
    let _ = task.await;
    remove_served_store(&path).await;
}

type LiveSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn live_socket(address: SocketAddr, route: &str, protocol: &'static str) -> LiveSocket {
    let mut request = format!("ws://{address}{route}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static(protocol));
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio_tungstenite::connect_async(request),
    )
    .await
    .unwrap()
    .unwrap()
    .0
}

async fn api_ping(socket: &mut LiveSocket, id: u64) {
    let frame = serde_json::to_string(&ClientFrame::Ping(PingRequest { id })).unwrap();
    socket.send(Message::Text(frame.into())).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Text(text) => {
                    let frame: Value = serde_json::from_str(&text).unwrap();
                    if frame["type"] == "pong" && frame["data"]["id"] == id {
                        return;
                    }
                }
                Message::Ping(_) => socket.flush().await.unwrap(),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_open_socket_without_control_pongs_releases_its_stream_slot() {
    use super::routes::api_routers;
    use crate::{api::PublicApi, chain::api_limits::RpcLimits};

    for (label, route, protocol) in [
        ("api-pong-deadline", "/v1/ws", NODE_API_PROTOCOL),
        ("events-pong-deadline", "/v1/events", EVENT_PROTOCOL),
    ] {
        let limits = RpcLimits {
            per_ip_stream_slots: 1,
            event_stream_slots: 1,
            ..RpcLimits::default()
        };
        let (router, _, feed, path) = api_routers(label, 1, limits, PublicApi::default());
        let (address, task) = serve_router(router).await;
        let mut socket = live_socket(address, route, protocol).await;
        if route == "/v1/ws" {
            api_ping(&mut socket, 0).await;
        } else {
            let first = socket.next().await.unwrap().unwrap();
            assert!(matches!(first, Message::Text(_)), "the event stream starts");
            // The checkpoint precedes the receive loop's initial heartbeat tick.
            // A real Ping proves that loop and its PongDeadline are now armed.
            let ping = tokio::time::timeout(
                crate::chain::stream::HEARTBEAT + Duration::from_secs(5),
                socket.next(),
            )
            .await
            .expect("/v1/events sends its first control Ping")
            .expect("/v1/events stays open until its first control Ping")
            .expect("/v1/events sends a valid WebSocket frame");
            assert!(
                matches!(ping, Message::Ping(_)),
                "/v1/events heartbeat arms the deadline"
            );
            // Tungstenite queued a Pong; no further read/write/flush sends it.
        }
        let full = websocket_status(address, route, protocol, None).await;
        assert_eq!(
            &full, b"HTTP/1.1 429",
            "{route}: the first socket holds its slot"
        );

        // No further client I/O can flush an automatic control Pong.
        tokio::time::pause();
        tokio::time::sleep(crate::chain::stream::PONG_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let status = websocket_status(address, route, protocol, None).await;
                if &status == b"HTTP/1.1 101" {
                    break;
                }
                assert_eq!(
                    &status, b"HTTP/1.1 429",
                    "{route}: the release is still in progress"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|error| {
            panic!("{route}: a socket that stopped replying releases its stream slot: {error}")
        });
        drop(socket);
        task.abort();
        let _ = task.await;
        drop(feed);
        remove_served_store(&path).await;
    }
}

#[tokio::test]
async fn control_pongs_keep_an_open_socket_alive_on_a_quiet_chain() {
    let (router, feed, path) = api_with_cuts("api-pong-quiet", 1);
    let (address, task) = serve_router(router).await;
    let mut socket = live_socket(address, "/v1/ws", NODE_API_PROTOCOL).await;
    api_ping(&mut socket, 0).await;

    for id in 1..=3 {
        // Resume real time before socket I/O so paused-time auto-advance cannot
        // race the operating system's delivery of a real loopback frame.
        tokio::time::pause();
        tokio::time::advance(crate::chain::stream::HEARTBEAT).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(socket.next().await.unwrap().unwrap(), Message::Ping(_)) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        socket.flush().await.unwrap();
        // This reply follows the automatic control pong on the same TCP stream.
        api_ping(&mut socket, id).await;
    }

    drop(socket);
    task.abort();
    let _ = task.await;
    drop(feed);
    remove_served_store(&path).await;
}
