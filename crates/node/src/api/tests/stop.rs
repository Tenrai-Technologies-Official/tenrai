use crate::api::{PublicApi, serve_with_mining_control_limits_and_public_api};
use crate::chain::api_limits::RpcLimits;
use crate::chain::engine::{
    EngineLock,
    tests::{directory, engine},
};
use crate::p2p::host::NodeHost;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};

fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_server_ends_the_api_runtime_and_lets_go_of_the_node() {
    let path = directory("api-stop");
    let node = NodeHost::new(Arc::new(EngineLock::new(engine(&path))));
    let engine = node.shared_engine();
    let held = Arc::strong_count(&engine);
    let public = free_address();
    let server = tokio::spawn(serve_with_mining_control_limits_and_public_api(
        node.clone(),
        public,
        free_address(),
        Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([5; 32]))),
        RpcLimits::default(),
        PublicApi::default(),
    ));
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(public).is_err() {
        assert!(Instant::now() < deadline, "the API never listened");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(Arc::strong_count(&engine) > held);

    let stopping = Instant::now();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    assert!(stopping.elapsed() < Duration::from_secs(5));
    assert_eq!(
        Arc::strong_count(&engine),
        held,
        "the API tasks still hold the node"
    );
    assert!(TcpStream::connect(public).is_err(), "the API still listens");
    drop((engine, node));
    let _ = std::fs::remove_dir_all(path);
}
