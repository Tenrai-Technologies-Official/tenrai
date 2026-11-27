use super::*;
use axum::routing::get;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn connections_are_capped_in_total_and_per_address() {
    let connections = Connections::new(3, 2);
    let first: IpAddr = "192.0.2.1".parse().unwrap();
    let second: IpAddr = "192.0.2.2".parse().unwrap();

    let a = connections.admit(first).unwrap();
    let _b = connections.admit(first).unwrap();
    assert!(connections.admit(first).is_none());
    let _c = connections.admit(second).unwrap();
    assert!(connections.admit(second).is_none());
    drop(a);
    assert!(connections.admit(first).is_some());
}

#[test]
fn an_ipv6_network_shares_one_count() {
    let connections = Connections::new(8, 1);
    let _held = connections.admit("2001:db8::1".parse().unwrap()).unwrap();
    assert!(connections.admit("2001:db8::2".parse().unwrap()).is_none());
    assert!(
        connections
            .admit("2001:db8:0:1::1".parse().unwrap())
            .is_some()
    );
}

async fn listening(connections: Arc<Connections>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    tokio::spawn(serve(
        listener,
        app,
        connections,
        Duration::from_millis(200),
    ));
    address
}

async fn closed_within(stream: &mut tokio::net::TcpStream, limit: Duration) -> bool {
    let mut buffer = [0_u8; 64];
    matches!(
        tokio::time::timeout(limit, stream.read(&mut buffer)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn a_silent_connection_is_closed_after_the_header_deadline() {
    let address = listening(Connections::new(8, 8)).await;
    let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
    let started = Instant::now();
    assert!(closed_within(&mut silent, Duration::from_secs(5)).await);
    assert!(started.elapsed() >= Duration::from_millis(150));

    let mut asking = tokio::net::TcpStream::connect(address).await.unwrap();
    asking
        .write_all(b"GET /health HTTP/1.1\r\nhost: node\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    asking.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn a_connection_over_the_cap_is_closed_at_once() {
    let address = listening(Connections::new(1, 1)).await;
    let _held = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut refused = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(closed_within(&mut refused, Duration::from_millis(150)).await);
}
