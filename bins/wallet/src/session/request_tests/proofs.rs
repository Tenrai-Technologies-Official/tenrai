//! Genuine original-input quorum and Patricia proofs, independent of later advisory HTTP changes.
use super::*;
use public_settlement::tests::fixture::Proofs;
use tenrai_traidag::{TrustedGenesisFinalityBundle, UtxoRecord, UtxoSource};

pub(super) fn trust() -> TrustedGenesisFinalityBundle {
    static ROOT: std::sync::OnceLock<TrustedGenesisFinalityBundle> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| Proofs::new(40, |_| Vec::new()).trust)
}

pub(super) fn new(lock: SpendLock) -> Proofs {
    let proofs = Proofs::new(40, |_| {
        vec![
            UtxoRecord::new(
                OutPoint {
                    transaction_id: Hash384([61; 48]),
                    output_index: 0,
                },
                100_000_000_000,
                lock,
                0,
                UtxoSource::Genesis,
            )
            .unwrap(),
        ]
    });
    assert_eq!(proofs.trust, trust());
    proofs
}

pub(super) fn info(server: &Server) -> NodeInfo {
    let proofs = &server.proofs;
    NodeInfo {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(CHAIN),
        protocol_version: proofs.head.protocol_version(),
        params_hash: Hash384Hex::new(proofs.head.params_hash()),
        node_version: "request-proof-fixture".into(),
        identity: NodeIdentityHex::from_bytes(*server.signer.identity()),
        storage_mode: StorageModeName::Full,
        history_floor: 0,
        address_index_height: Some(proofs.head.height()),
        finalized: proofs.anchor(),
        started_at_millis: 1,
    }
}

pub(super) fn reply(server: &Server, target: &str, request: &[u8]) -> Option<live_outage::Reply> {
    let (status, document) = match target {
        "/v1/node/info" => (StatusCode::OK, serde_json::to_value(info(server)).unwrap()),
        "/v1/address/balances" | "/v1/address/utxos" if server.live.lock().unwrap().is_none() => {
            let requested: tenrai_client_api::AddressBatchRequest =
                serde_json::from_slice(request).unwrap();
            let point = OutPoint {
                transaction_id: Hash384([61; 48]),
                output_index: 0,
            };
            let record = server
                .proofs
                .map
                .get(&server.proofs.nodes, point)
                .unwrap()
                .unwrap();
            let owner = Address::new(record.lock()).to_text(AddressNetwork::Development);
            let document = if target == "/v1/address/balances" {
                json!({"api_version":1,"indexed_height":40,"balances":requested.addresses.iter().map(|address| {
                    let funded = address == &owner;
                    json!({"address":address,"balance":if funded {record.amount()} else {0}.to_string(),"utxos":u64::from(funded)})
                }).collect::<Vec<_>>()})
            } else {
                json!({"api_version":1,"indexed_height":40,"addresses":requested.addresses.iter().map(|address| {
                    let rows = if address == &owner {vec![json!({"outpoint":{"transaction_id":point.transaction_id.to_hex(),"output_index":0},
                        "amount":record.amount().to_string(),"created_finalized_height":record.created_finalized_height(),"source":"genesis"})]} else {vec![]};
                    json!({"address":address,"utxos":rows,"truncated":false})
                }).collect::<Vec<_>>()})
            };
            (StatusCode::OK, document)
        }
        "/v1/finality/cuts/40" => (StatusCode::OK, server.proofs.cut.clone()),
        "/v1/proofs/utxo-presence" => (
            StatusCode::OK,
            server
                .proofs
                .presence(&serde_json::from_slice(request).unwrap()),
        ),
        _ if target.starts_with("/v1/finality/") => (
            StatusCode::NOT_FOUND,
            json!({"message":"this fixture has no certified later head"}),
        ),
        _ => return None,
    };
    Some(live_outage::Reply {
        document,
        status,
        height: server.proofs.head.height(),
        bad_signature: false,
    })
}
