use super::*;
use reqwest::header::HeaderValue;
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{HEADER_HEIGHT, ResponseSigner},
};
use tenrai_client_api::KeyReference;

const CHAIN: Hash384 = Hash384([7; 48]);

fn finalized_native_proof_fixture() -> (FinalizedUtxoProofRequest, FinalizedUtxoProofResponse) {
    use tenrai_client_api::{
        FinalizedCut, FinalizedStateCommitmentHex, OutPointDto, UtxoMembershipProof,
        UtxoMembershipProofHex, UtxoMembershipRecordHex,
    };
    use tenrai_primitives::{NativeLock, SpendLock};
    use tenrai_traidag::{
        AvailabilityQueue, OutPoint, StateCommitment, UtxoMap, UtxoMemoryNodeStore, UtxoRecord,
        UtxoSource, encode_utxo_membership_proof,
    };
    let descriptor = NativeLock::Timelock {
        owner: SpendLock::BURN,
        not_before_height: 101,
    };
    let records = [1_000, 9_000]
        .into_iter()
        .enumerate()
        .map(|(index, amount)| {
            UtxoRecord::new(
                OutPoint {
                    transaction_id: Hash384([8; 48]),
                    output_index: index as u32,
                },
                amount,
                descriptor.lock(),
                1,
                UtxoSource::Regular,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut store = UtxoMemoryNodeStore::default();
    let mut map = UtxoMap::empty();
    for record in &records {
        let update = map.insert(&store, *record).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
    }
    let id = |marker| Hash384([marker; 48]);
    let state = StateCommitment::new(
        2,
        100,
        map.commitment(&store).unwrap(),
        id(1),
        AvailabilityQueue::empty_root(),
        id(2),
        id(3),
        id(4),
        id(5),
        id(6),
        id(7),
        id(8),
        id(9),
        id(10),
        id(11),
        id(12),
        id(13),
        id(14),
    );
    let anchor = FinalizedCut {
        height: 100,
        cut_id: Hash384Hex::new(id(1)),
        state_root: Hash384Hex::new(state.root()),
        validator_set_id: Hash384Hex::new(id(2)),
    };
    let selected = records[1];
    let outpoint = OutPointDto {
        transaction_id: Hash384Hex::new(selected.outpoint().transaction_id),
        output_index: selected.outpoint().output_index,
    };
    let request = FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor,
        outpoints: vec![outpoint],
    };
    let response = FinalizedUtxoProofResponse {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(CHAIN),
        anchor,
        state_commitment: FinalizedStateCommitmentHex::from_bytes(state.encode()),
        proofs: vec![UtxoMembershipProof {
            outpoint,
            record: UtxoMembershipRecordHex::from_bytes(selected.encode()),
            proof: UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
                &map.prove(&store, selected.outpoint()).unwrap(),
            ))
            .unwrap(),
        }],
    };
    (request, response)
}

#[test]
fn finalized_native_selected_proof_authenticates_one_output_of_a_larger_map() {
    let (request, response) = finalized_native_proof_fixture();
    let records = verify_finalized_utxo_response(&trust(&signer(1)), &request, &response).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].amount(), 9_000);
    assert_eq!(records[0].outpoint().output_index, 1);
    assert_eq!(records[0].lock().profile(), 3);
}

#[test]
fn finalized_native_selected_proof_rejects_modified_records_and_wrong_anchors_or_chains() {
    let (request, response) = finalized_native_proof_fixture();
    let trusted = trust(&signer(1));
    let mut altered = response.clone();
    let mut record = *altered.proofs[0].record.as_bytes();
    record[67] ^= 1;
    altered.proofs[0].record = tenrai_client_api::UtxoMembershipRecordHex::from_bytes(record);
    assert!(verify_finalized_utxo_response(&trusted, &request, &altered).is_err());
    altered = response.clone();
    altered.chain_id = Hash384Hex::new(Hash384([9; 48]));
    assert!(verify_finalized_utxo_response(&trusted, &request, &altered).is_err());
    altered = response.clone();
    altered.proofs[0].outpoint.output_index = 0;
    assert!(verify_finalized_utxo_response(&trusted, &request, &altered).is_err());
    let mut wrong_anchor = request.clone();
    wrong_anchor.anchor.height = 99;
    altered = response;
    altered.anchor = wrong_anchor.anchor;
    assert!(verify_finalized_utxo_response(&trusted, &wrong_anchor, &altered).is_err());
}

fn signer(seed: u8) -> ResponseSigner {
    ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([seed; 32]))
}

fn trust(signer: &ResponseSigner) -> Trust {
    Trust {
        identity: *signer.identity(),
        public_key: Box::new(*signer.public_key()),
        chain_id: CHAIN,
        network: Network::Development,
    }
}

fn signed(signer: &ResponseSigner, target: &str, body: &[u8], nonce: [u8; 32]) -> HeaderMap {
    let signature = signer
        .sign(&ResponseEnvelope {
            chain_id: CHAIN,
            method: "POST",
            target,
            request_digest: body_digest(b"{}"),
            status: 200,
            response_digest: body_digest(body),
            identity: *signer.identity(),
            nonce,
            tip_height: 42,
        })
        .unwrap();
    let mut headers = HeaderMap::new();
    let mut put = |name: &'static str, value: String| {
        headers.insert(name, HeaderValue::from_str(&value).unwrap());
    };
    put(HEADER_IDENTITY, hex::encode(signer.identity()));
    put(HEADER_NONCE, hex::encode(nonce));
    put(HEADER_HEIGHT, "42".to_owned());
    put(HEADER_SIGNATURE, hex::encode(signature));
    headers
}

fn check(
    trust: &Trust,
    base: &str,
    url: &str,
    body: &[u8],
    headers: &HeaderMap,
    nonce: [u8; 32],
) -> Result<(), ServiceError> {
    let base = Url::parse(base).unwrap();
    let url = Url::parse(url).unwrap();
    let answer = Answer {
        method: "POST",
        url: &url,
        request: b"{}",
        status: 200,
        body,
        headers,
    };
    verify_answer(trust, &base, &answer, nonce)
}

#[test]
fn an_answer_signed_by_the_pinned_key_is_accepted() {
    let key = signer(1);
    let nonce = [3; 32];
    let headers = signed(&key, "/v1/address/balances?limit=5", b"{\"ok\":1}", nonce);
    let result = check(
        &trust(&key),
        "https://node.example",
        "https://node.example/v1/address/balances?limit=5",
        b"{\"ok\":1}",
        &headers,
        nonce,
    );
    assert!(result.is_ok());
}

#[test]
fn a_proxy_that_strips_its_base_path_is_still_verified() {
    let key = signer(1);
    let nonce = [3; 32];
    let headers = signed(&key, "/v1/address/balances", b"{}", nonce);
    let result = check(
        &trust(&key),
        "https://gateway.example/tenrai",
        "https://gateway.example/tenrai/v1/address/balances",
        b"{}",
        &headers,
        nonce,
    );
    assert!(result.is_ok());
}

#[test]
fn a_changed_body_nonce_or_path_is_refused() {
    let key = signer(1);
    let nonce = [3; 32];
    let headers = signed(&key, "/v1/address/balances", b"{\"balance\":1}", nonce);
    let pinned = trust(&key);
    let base = "https://node.example";
    let url = "https://node.example/v1/address/balances";
    assert!(matches!(
        check(&pinned, base, url, b"{\"balance\":9}", &headers, nonce),
        Err(ServiceError::Signature)
    ));
    assert!(matches!(
        check(&pinned, base, url, b"{\"balance\":1}", &headers, [4; 32]),
        Err(ServiceError::Signature)
    ));
    assert!(matches!(
        check(
            &pinned,
            base,
            "https://node.example/v1/address/utxos",
            b"{\"balance\":1}",
            &headers,
            nonce
        ),
        Err(ServiceError::Signature)
    ));
}

#[test]
fn another_key_is_a_stranger_even_with_a_valid_signature() {
    let pinned = trust(&signer(1));
    let other = signer(2);
    let nonce = [3; 32];
    let headers = signed(&other, "/v1/node/info", b"{}", nonce);
    let result = check(
        &pinned,
        "https://node.example",
        "https://node.example/v1/node/info",
        b"{}",
        &headers,
        nonce,
    );
    assert!(matches!(result, Err(ServiceError::Stranger)));
}

#[test]
fn an_unsigned_answer_is_refused() {
    let pinned = trust(&signer(1));
    let result = check(
        &pinned,
        "https://node.example",
        "https://node.example/v1/node/info",
        b"{}",
        &HeaderMap::new(),
        [3; 32],
    );
    assert!(matches!(result, Err(ServiceError::Unsigned(_))));
}

#[test]
fn service_urls_require_https_outside_loopback() {
    for bad in [
        "ftp://node.example",
        "https://user:pw@node.example",
        "https://node.example/?x=1",
        "https://node.example/#top",
        "node.example",
    ] {
        assert!(Service::new(bad).is_err(), "accepted {bad}");
    }
    let service = Service::new(" https://node.example/api/ ").unwrap();
    assert_eq!(service.key(), "https://node.example/api");
    assert_eq!(
        service.socket_url().as_str(),
        "wss://node.example/api/v1/ws"
    );
    assert!(service.encrypted());
    let local = Service::new("http://127.0.0.1:28701").unwrap();
    assert_eq!(local.socket_url().as_str(), "ws://127.0.0.1:28701/v1/ws");
    assert!(local.encrypted());
    assert!(matches!(
        Service::new("http://node.example:28701"),
        Err(ServiceError::RemotePlaintext)
    ));
    assert!(Service::new("http://[::1]:28701").unwrap().encrypted());
}

async fn answering(answers: Vec<u16>) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for answer in answers {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            let body = match answer {
                200 => r#"{"ok":true}"#,
                429 => r#"{"message":"slow down","retry_after_millis":600}"#,
                _ => r#"{"message":"busy"}"#,
            };
            let response = format!(
                "HTTP/1.1 {answer} X
content-type: application/json
content-length: {}
connection: close

{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (url, server)
}

#[tokio::test]
async fn a_busy_service_is_asked_again_after_a_pause() {
    let (url, server) = answering(vec![503, 503, 200]).await;
    let service = Service::new(&url).unwrap();
    let answer: serde_json::Value = service
        .call(Method::GET, "/v1/node/info", &[], None, false)
        .await
        .unwrap();
    assert_eq!(answer["ok"], true);
    server.await.unwrap();
}

#[tokio::test]
async fn a_rate_limited_client_waits_as_long_as_the_service_asks() {
    let (url, server) = answering(vec![429, 200]).await;
    let service = Service::new(&url).unwrap();
    let started = Instant::now();
    let answer: serde_json::Value = service
        .call(Method::GET, "/v1/node/info", &[], None, false)
        .await
        .unwrap();
    assert_eq!(answer["ok"], true);
    assert!(started.elapsed() >= Duration::from_millis(600));
    server.await.unwrap();
}

#[test]
fn a_busy_service_names_its_pause_in_the_body_or_the_header() {
    let mut headers = HeaderMap::new();
    headers.insert("retry-after", HeaderValue::from_static("2"));
    assert_eq!(retry_after(None, &headers), Some(Duration::from_secs(2)));
    let body = serde_json::json!({ "retry_after_millis": 1_500 });
    assert_eq!(
        retry_after(Some(&body), &headers),
        Some(Duration::from_millis(1_500))
    );
    assert_eq!(retry_after(None, &HeaderMap::new()), None);
}

#[test]
fn a_pause_longer_than_ten_seconds_is_not_waited_for() {
    let asking = |seconds| ServiceError::Refused {
        status: 429,
        message: String::new(),
        authenticated: false,
        retry_after: Some(Duration::from_secs(seconds)),
        reason: None,
    };
    let backoff = Duration::from_millis(250);
    assert_eq!(pause(&asking(1), backoff), Some(Duration::from_secs(1)));
    assert_eq!(pause(&asking(0), backoff), Some(backoff));
    assert_eq!(pause(&asking(600), backoff), None);
    assert_eq!(pause(&ServiceError::Signature, backoff), Some(backoff));
}

#[tokio::test]
async fn an_unsigned_refusal_is_reported_as_the_refusal_it_is() {
    let (url, server) = answering(vec![413]).await;
    let mut service = Service::new(&url).unwrap();
    service.pin(trust(&signer(3)));
    let refused = service
        .call::<serde_json::Value>(
            Method::POST,
            "/v1/transactions/status",
            &[],
            Some(b"{}".to_vec()),
            true,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            ServiceError::Refused {
                status: 413,
                authenticated: false,
                ..
            }
        ),
        "{refused}"
    );
    server.await.unwrap();
}

#[test]
fn only_outages_and_busy_answers_are_worth_retrying() {
    let refused = |status| ServiceError::Refused {
        status,
        message: String::new(),
        authenticated: false,
        retry_after: None,
        reason: None,
    };
    assert!(ServiceError::Unreachable("timed out".into()).is_transient());
    assert!(refused(503).is_transient());
    assert!(refused(429).is_transient());
    assert!(!refused(400).is_transient());
    assert!(!refused(404).is_transient());
    assert!(!ServiceError::Signature.is_transient());
}

#[test]
fn only_authenticated_terminal_client_errors_release_a_submission() {
    let refused = |status, authenticated| ServiceError::Refused {
        status,
        message: String::new(),
        authenticated,
        retry_after: None,
        reason: None,
    };
    assert!(refused(400, true).is_definite_submission_rejection());
    assert!(refused(413, true).is_definite_submission_rejection());
    assert!(!refused(400, false).is_definite_submission_rejection());
    assert!(!refused(408, true).is_definite_submission_rejection());
    assert!(!refused(409, true).is_definite_submission_rejection());
    assert!(!refused(429, true).is_definite_submission_rejection());
    assert!(!refused(503, true).is_definite_submission_rejection());
}

#[test]
fn a_conflict_that_names_its_input_releases_a_first_send() {
    let conflict = |reason, authenticated| ServiceError::Refused {
        status: 409,
        message: String::new(),
        authenticated,
        retry_after: None,
        reason,
    };
    let pooled = Some(ApiErrorReason::InputPooled);
    let missing = Some(ApiErrorReason::InputMissing);
    let held = Some(ApiErrorReason::AlreadyPooled);
    assert!(conflict(pooled, true).is_definite_submission_rejection());
    assert!(conflict(missing, true).is_definite_submission_rejection());
    assert!(!conflict(missing, false).is_definite_submission_rejection());
    assert!(!conflict(held, true).is_definite_submission_rejection());
    assert!(!conflict(None, true).is_definite_submission_rejection());

    assert!(conflict(held, true).is_already_pooled());
    assert!(!conflict(held, false).is_already_pooled());
    assert!(!conflict(pooled, true).is_already_pooled());
    assert!(conflict(missing, true).may_be_its_own_spend());
    assert!(!conflict(pooled, true).may_be_its_own_spend());
    let elsewhere = ServiceError::Refused {
        status: 400,
        message: String::new(),
        authenticated: true,
        retry_after: None,
        reason: held,
    };
    assert!(
        !elsewhere.is_already_pooled(),
        "only a 409 carries a reason"
    );

    let named = serde_json::json!({ "code": "conflict", "reason": "input_missing" });
    assert_eq!(refusal_reason(Some(&named)), missing);
    let newer = serde_json::json!({ "code": "conflict", "reason": "something_newer" });
    assert_eq!(refusal_reason(Some(&newer)), None);
    assert_eq!(
        refusal_reason(Some(&serde_json::json!({ "reason": 7 }))),
        None
    );
    assert_eq!(refusal_reason(None), None);
}

#[test]
fn key_registration_batches_must_match_the_requested_addresses() {
    let expected = BTreeSet::from(["trai:one".to_owned(), "trai:two".to_owned()]);
    let mut registered = BTreeSet::new();
    let mut anchor = None;
    merge_registered_key_addresses(
        expected.clone(),
        key_reference_batch(
            1,
            vec![
                KeyReference {
                    address: "trai:one".to_owned(),
                    usable_at_admission_anchor: true,
                },
                KeyReference {
                    address: "trai:two".to_owned(),
                    usable_at_admission_anchor: false,
                },
            ],
        ),
        &mut anchor,
        &mut registered,
    )
    .unwrap();
    assert_eq!(registered, BTreeSet::from(["trai:one".to_owned()]));

    let error = merge_registered_key_addresses(
        expected,
        key_reference_batch(
            1,
            vec![KeyReference {
                address: "trai:one".to_owned(),
                usable_at_admission_anchor: true,
            }],
        ),
        &mut anchor,
        &mut BTreeSet::new(),
    )
    .unwrap_err();
    assert!(matches!(error, ServiceError::Document(_)));
}

#[test]
fn key_registration_batches_must_share_an_admission_anchor() {
    let mut anchor = None;
    let mut registered = BTreeSet::new();
    merge_registered_key_addresses(
        BTreeSet::from(["trai:one".to_owned()]),
        key_reference_batch(
            1,
            vec![KeyReference {
                address: "trai:one".to_owned(),
                usable_at_admission_anchor: true,
            }],
        ),
        &mut anchor,
        &mut registered,
    )
    .unwrap();
    let error = merge_registered_key_addresses(
        BTreeSet::from(["trai:two".to_owned()]),
        key_reference_batch(
            2,
            vec![KeyReference {
                address: "trai:two".to_owned(),
                usable_at_admission_anchor: true,
            }],
        ),
        &mut anchor,
        &mut registered,
    )
    .unwrap_err();
    assert!(matches!(error, ServiceError::Document(_)));
}

#[tokio::test]
async fn empty_key_address_lookups_keep_their_empty_result() {
    let service = Service::new("http://127.0.0.1:28701").unwrap();
    assert!(
        service
            .registered_key_addresses(&[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        service.registered_key_availability(&[]).await,
        Err(ServiceError::Document(_))
    ));
}

fn key_reference_batch(marker: u8, registrations: Vec<KeyReference>) -> KeyReferenceBatch {
    KeyReferenceBatch {
        api_version: ApiVersion::V1,
        admission_anchor: AdmissionAnchor {
            height: u64::from(marker),
            cut_id: Hash384Hex::new(Hash384([marker; 48])),
            work_ref: Hash384Hex::new(Hash384([marker.wrapping_add(1); 48])),
            state_root: Hash384Hex::new(Hash384([marker.wrapping_add(2); 48])),
        },
        registrations,
    }
}

#[tokio::test]
async fn a_native_finality_scan_requests_one_bridge_link_and_the_exact_head() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut block = [0; 1024];
            let count = socket.read(&mut block).await.unwrap();
            assert!(count > 0 && bytes.len() + count <= 16 * 1024);
            bytes.extend_from_slice(&block[..count]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let body = r#"{"message":"no bridge"}"#;
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(bytes).unwrap()
    });
    let after = [0xab; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
    let _ = Service::new(&url).unwrap().finality_bridge(&after).await;
    let request = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let path = request
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    let parsed = Url::parse(&format!("{url}{path}")).unwrap();
    assert_eq!(parsed.path(), "/v1/finality/bridge");
    assert_eq!(
        parsed.query_pairs().into_owned().collect::<Vec<_>>(),
        vec![
            ("after".to_owned(), hex::encode(after)),
            ("max_links".to_owned(), "64".to_owned())
        ]
    );
}
