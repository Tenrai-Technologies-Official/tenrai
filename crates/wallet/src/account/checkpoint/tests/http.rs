//! Real signed service responses exercise the persisted inventory's forward-only refresh path.
use super::*;
use std::{
    io::{BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, ResponseEnvelope,
        ResponseSigner, body_digest,
    },
};
use tenrai_client_api::{AddressChanges, AddressChangesRequest, ApiVersion, Network};

struct Server {
    url: String,
    trust: crate::Trust,
    stop: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}
impl Server {
    fn new(chain: Hash384) -> Self {
        Self::answering(chain, 6)
    }
    /// A node whose address index stands at `indexed`.
    fn answering(chain: Hash384, indexed: u64) -> Self {
        let signer = ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([73; 32]));
        let trust = crate::Trust {
            identity: *signer.identity(),
            public_key: Box::new(*signer.public_key()),
            chain_id: chain,
            network: Network::Mainnet,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let stopping = Arc::clone(&stop);
        let called = Arc::clone(&calls);
        let thread = std::thread::spawn(move || {
            for _ in 0..1000 {
                if stopping.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((socket, _)) => {
                        called.fetch_add(1, Ordering::Release);
                        reply(socket, &signer, chain, indexed);
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("test server failed: {error}"),
                }
            }
            panic!("bounded test server received no refresh request")
        });
        Self {
            url,
            trust,
            stop,
            calls,
            thread: Some(thread),
        }
    }
    fn service(&self) -> Service {
        let mut service = Service::new(&self.url).unwrap();
        service.pin(self.trust.clone());
        service
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            if std::thread::panicking() {
                let _ = thread.join();
            } else {
                thread.join().unwrap();
            }
        }
    }
}
fn reply(mut socket: TcpStream, signer: &ResponseSigner, chain: Hash384, indexed: u64) {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut reader = std::io::BufReader::new(socket.try_clone().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let mut parts = first.split_whitespace();
    assert_eq!(parts.next(), Some("POST"));
    let target = parts.next().unwrap();
    assert_eq!(
        target, "/v1/address/changes",
        "a restored snapshot must not restart an output-page or full-UTXO walk"
    );
    let mut length = None;
    let mut nonce = None;
    let mut header_bytes = first.len();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        header_bytes += line.len();
        assert!(header_bytes <= 65536);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
        if name.eq_ignore_ascii_case(HEADER_NONCE) {
            nonce = Some(hex::decode(value.trim()).unwrap().try_into().unwrap());
        }
    }
    let length = length.unwrap();
    assert!(length <= 65536);
    let mut request = vec![0; length];
    reader.read_exact(&mut request).unwrap();
    let document: AddressChangesRequest = serde_json::from_slice(&request).unwrap();
    assert_eq!(document.after_height, 5);
    assert_eq!(document.addresses.len(), 2);
    let body = serde_json::to_vec(&AddressChanges {
        api_version: ApiVersion::V1,
        after_height: 5,
        indexed_height: indexed,
        changes: Vec::new(),
        resync: Vec::new(),
    })
    .unwrap();
    let nonce = nonce.unwrap();
    let signature = signer
        .sign(&ResponseEnvelope {
            chain_id: chain,
            method: "POST",
            target,
            request_digest: body_digest(&request),
            status: 200,
            response_digest: body_digest(&body),
            identity: *signer.identity(),
            nonce,
            tip_height: 6,
        })
        .unwrap();
    write!(socket,"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: 6\r\nx-tenrai-envelope-version: 1\r\n\r\n",
        body.len(),HEADER_IDENTITY,hex::encode(signer.identity()),HEADER_NONCE,hex::encode(nonce),HEADER_SIGNATURE,hex::encode(signature),HEADER_HEIGHT).unwrap();
    socket.write_all(&body).unwrap();
    socket.flush().unwrap();
}

#[tokio::test]
async fn reopened_inventory_refresh_uses_one_real_authenticated_tail_request_and_no_network_output_walk()
 {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    assert!(reopened.total().is_err());
    let server = Server::new(f.trust.rules().chain_id());
    reopened.refresh(&server.service()).await.unwrap();
    assert_eq!(reopened.total().unwrap(), 300);
    assert_eq!(reopened.outputs().unwrap(), 2);
    assert_eq!(reopened.indexed_height(), 6);
    assert_eq!(server.calls.load(Ordering::Acquire), 1);
    drop(reopened);
    let mut last = f.fresh(0);
    assert!(f.attach(&mut last).await);
    assert_eq!(last.indexed_height(), 6);
    assert!(!last.ready);
}

/// A service pinned like `trust` whose port no longer listens, as a restarting node.
fn unreachable(trust: &crate::Trust) -> Service {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let mut service = Service::new(&url).unwrap();
    service.pin(trust.clone());
    service
}

fn row_streams() -> usize {
    inventory::ROW_STREAMS.with(std::cell::Cell::get)
}

#[tokio::test]
async fn a_refresh_the_node_does_not_answer_resumes_without_reading_every_row_again() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    let server = Server::new(f.trust.rules().chain_id());
    assert!(reopened.refresh(&unreachable(&server.trust)).await.is_err());
    let streams = row_streams();
    reopened.refresh(&server.service()).await.unwrap();
    assert_eq!(
        row_streams(),
        streams,
        "the rolled-back store was not read again"
    );
    assert_eq!(reopened.total().unwrap(), 300);
    assert_eq!(reopened.outputs().unwrap(), 2);
    assert_eq!(reopened.indexed_height(), 6);
    assert_eq!(server.calls.load(Ordering::Acquire), 1);
    drop(reopened);
    let mut last = f.fresh(0);
    assert!(f.attach(&mut last).await);
    assert_eq!(
        row_streams(),
        streams + 1,
        "a reopened store still checks every row"
    );
    assert_eq!(last.indexed_height(), 6);
}

#[tokio::test]
async fn an_index_behind_the_inventory_is_named_and_leaves_the_inventory_as_it_was() {
    let f = Fixture::new();
    let mut first = f.fresh(0);
    f.attach(&mut first).await;
    f.seed(&mut first).await;
    drop(first);
    let mut reopened = f.fresh(0);
    assert!(f.attach(&mut reopened).await);
    let server = Server::answering(f.trust.rules().chain_id(), 4);
    let error = reopened.refresh(&server.service()).await.unwrap_err();
    assert!(
        matches!(
            error,
            AccountError::IndexBehind {
                indexed: 4,
                read: 5
            }
        ),
        "{error}"
    );
    drop(reopened);
    let mut last = f.fresh(0);
    assert!(f.attach(&mut last).await);
    assert_eq!(last.indexed_height(), 5);
}

#[tokio::test]
async fn foreign_service_identity_is_rejected_before_creating_or_replacing_a_retained_cache() {
    let f = Fixture::new();
    let server = Server::new(Hash384([99; 48]));
    let mut account = f.fresh(0);
    assert!(matches!(
        account
            .retain_cache(&f.wallet, &server.service(), &f.vault, &f.trust)
            .await,
        Err(AccountError::UtxoNetwork)
    ));
    assert!(account.checkpoint.is_none());
    assert!(!f.database(0).exists());
    assert!(account.total().is_err());
}
