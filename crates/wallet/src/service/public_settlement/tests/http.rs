//! A bounded real TCP server signs the exact nonce/method/path/request bytes.
use super::super::*;
use super::fixture::Proofs;
use crate::Trust;
use serde_json::Value;
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, ResponseEnvelope,
        ResponseSigner, body_digest,
    },
};
use tenrai_client_api::Network;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::{Duration, timeout},
};

#[expect(
    clippy::large_enum_variant,
    reason = "test replies, sent one at a time"
)]
pub(super) enum Reply {
    Cut(u64, Value),
    Presence {
        source: Proofs,
        poison: Option<fn(&mut Value)>,
    },
    Bridge(Value),
}
pub(super) struct Request {
    pub method: String,
    pub target: String,
    pub nonce: [u8; 32],
    pub body: Vec<u8>,
}
async fn receive(socket: &mut TcpStream) -> Request {
    let mut all = Vec::new();
    let end = loop {
        let mut part = [0; 1024];
        let count = socket.read(&mut part).await.unwrap();
        assert!(count > 0, "client ended its bounded request early");
        all.extend_from_slice(&part[..count]);
        assert!(all.len() <= 32 * 1024, "test request exceeded its bound");
        if let Some(at) = all.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let header = std::str::from_utf8(&all[..end]).unwrap();
    let mut lines = header.lines();
    let first = lines.next().unwrap().split_whitespace().collect::<Vec<_>>();
    let mut length = 0;
    let mut nonce = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>().unwrap();
            }
            if name.eq_ignore_ascii_case(HEADER_NONCE) {
                nonce = Some(hex::decode(value.trim()).unwrap().try_into().unwrap());
            }
        }
    }
    assert!(length <= 16 * 1024);
    let method = first[0].to_owned();
    let target = first[1].to_owned();
    while all.len() < end + length {
        let mut part = [0; 1024];
        let count = socket.read(&mut part).await.unwrap();
        assert!(count > 0);
        all.extend_from_slice(&part[..count]);
        assert!(all.len() <= 32 * 1024);
    }
    assert_eq!(all.len(), end + length);
    Request {
        method,
        target,
        nonce: nonce.expect("pinned service must challenge each reply"),
        body: all[end..].to_vec(),
    }
}
pub(super) struct Server {
    pub service: Service,
    task: Option<JoinHandle<usize>>,
}
impl Server {
    pub async fn start(chain: Hash384, replies: Vec<Reply>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let signer = ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([83; 32]));
        let mut service =
            Service::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        service.pin(Trust {
            identity: *signer.identity(),
            public_key: Box::new(*signer.public_key()),
            chain_id: chain,
            network: Network::Development,
        });
        let task = tokio::spawn(async move {
            let count = replies.len();
            for reply in replies {
                let (mut socket, _) = timeout(Duration::from_secs(10), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let request = timeout(Duration::from_secs(10), receive(&mut socket))
                    .await
                    .unwrap();
                let (answer, height) = match reply {
                    Reply::Cut(at, value) => {
                        assert_eq!(request.method, "GET");
                        assert_eq!(request.target, format!("/v1/finality/cuts/{at}"));
                        let height = value["height"].as_u64().unwrap();
                        (value, height)
                    }
                    Reply::Presence { source, poison } => {
                        assert_eq!(request.method, "POST");
                        assert_eq!(request.target, "/v1/proofs/utxo-presence");
                        let document: FinalizedUtxoProofRequest =
                            serde_json::from_slice(&request.body).unwrap();
                        let mut value = source.presence(&document);
                        if let Some(poison) = poison {
                            poison(&mut value);
                        }
                        (value, source.head.height())
                    }
                    Reply::Bridge(value) => {
                        assert_eq!(request.method, "GET");
                        assert!(request.target.starts_with("/v1/finality/bridge?after="));
                        assert!(request.target.ends_with("&max_links=64"));
                        (value, 0)
                    }
                };
                let body = answer.to_string();
                let signature = signer
                    .sign(&ResponseEnvelope {
                        chain_id: chain,
                        method: &request.method,
                        target: &request.target,
                        request_digest: body_digest(&request.body),
                        status: 200,
                        response_digest: body_digest(body.as_bytes()),
                        identity: *signer.identity(),
                        nonce: request.nonce,
                        tip_height: height,
                    })
                    .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n{}: {}\r\n\r\n{}",
                    body.len(),
                    HEADER_IDENTITY,
                    hex::encode(signer.identity()),
                    HEADER_NONCE,
                    hex::encode(request.nonce),
                    HEADER_HEIGHT,
                    height,
                    HEADER_SIGNATURE,
                    hex::encode(signature),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            count
        });
        Self {
            service,
            task: Some(task),
        }
    }
    pub async fn finish(mut self) -> usize {
        self.task.take().unwrap().await.unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
pub(super) fn replies(source: &Proofs, inputs: bool) -> Vec<Reply> {
    let mut rows = vec![
        Reply::Cut(source.head.height(), source.cut.clone()),
        Reply::Presence {
            source: source.clone(),
            poison: None,
        },
    ];
    if inputs {
        rows.push(Reply::Presence {
            source: source.clone(),
            poison: None,
        });
    }
    rows
}
