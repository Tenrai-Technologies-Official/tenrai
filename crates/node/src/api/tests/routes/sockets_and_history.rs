use super::*;
#[path = "utxo_presence.rs"]
mod presence;
use crate::chain::engine::EngineLock;

#[tokio::test]
async fn socket_handshakes_share_the_public_per_ip_budget() {
    let (router, _, _, path) = api_routers_with_cuts_with_limits(
        "api-socket-rate-limit",
        1,
        RpcLimits {
            per_ip_requests_per_second: 1,
            per_ip_request_burst: 1,
            ..RpcLimits::default()
        },
    );
    let request = || {
        let mut request = Request::get("/v1/ws")
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(PEER)));
        request
    };

    let first = router.clone().oneshot(request()).await.unwrap();
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    let second = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}

/// Without private rules a node pools no private statement and serves no private state. A body of
/// a proof's size still reaches the private routes; every other route keeps its small limit.
#[tokio::test]
async fn private_routes_refuse_while_private_transfers_are_inactive() {
    let (router, _, _, path) = api_routers_with_cuts_with_limits(
        "api-private-inactive",
        1,
        RpcLimits {
            per_ip_private_submissions_per_second: 16,
            ..RpcLimits::default()
        },
    );
    for route in [
        "/v1/private/registrations",
        "/v1/private/transfers",
        "/v1/private/enters",
        "/v1/private/exits",
    ] {
        let (status, _) = post(&router, route, serde_json::json!({ "bytes": "00" })).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route}");
        let (status, _) = post(&router, route, serde_json::json!({ "bytes": "zz" })).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{route} with a body that is not hex"
        );
        // The largest frame the release profile allows, as hexadecimal.
        let frame = "ab".repeat(1_103_546);
        let (status, _) = post(&router, route, serde_json::json!({ "bytes": frame })).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{route} with a proof-sized body"
        );
        let oversized = "ab".repeat(1_600_000);
        let (status, _) = post(&router, route, serde_json::json!({ "bytes": oversized })).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{route} above its 3 MiB limit"
        );
    }
    let oversized = "ab".repeat(1 << 20);
    let (status, _) = post(
        &router,
        "/v1/transactions",
        serde_json::json!({ "wire": oversized }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "other routes keep their limit"
    );
    for route in [
        "/v1/private/anchor",
        "/v1/private/notes",
        "/v1/private/records?from=0&limit=8",
        "/v1/private/nullifiers?from_height=0&limit=8",
    ] {
        let (status, _) = get(&router, route).await;
        assert!(
            status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::OK,
            "{route} answered {status}"
        );
    }
    let (status, body) = get(&router, "/v1/private/notes?from=0&limit=8").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["notes"],
        serde_json::json!([]),
        "an inactive chain has no notes"
    );
    let (status, _) = get(&router, "/v1/private/anchor").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn private_status_reports_the_inactive_protocol_and_its_limits() {
    let (router, _, path) = api_with_cuts("api-private-status", 1);
    let (status, body) = get(&router, "/v1/private/status").await;
    assert_eq!(status, StatusCode::OK);
    let private: tenrai_client_api::PrivateTransferStatus = serde_json::from_value(body).unwrap();
    assert!(!private.active);
    assert_eq!(private.finalized_height, 1);
    assert_eq!(
        private.protocol.verifier_keys_digest,
        hex::encode(tenrai_traidag::tsp2::profile::tsp2_verifier_keys_digest().as_bytes())
    );
    let circuits: Vec<(&str, String)> = private
        .protocol
        .circuits
        .iter()
        .map(|key| (key.circuit.as_str(), key.verifier_key_digest.clone()))
        .collect();
    let pinned: Vec<String> = tenrai_tsp2_verifier::Tsp2Circuit::ALL
        .iter()
        .map(|circuit| hex::encode(circuit.pinned_key_digest()))
        .collect();
    assert_eq!(
        circuits,
        ["transfer", "enter-1", "enter-2", "exit-1", "exit-2"]
            .into_iter()
            .zip(pinned)
            .collect::<Vec<_>>()
    );
    assert_eq!(private.limits.max_proof_bytes, 1_100_000);
    assert_eq!(private.protocol.target_security_bits, 128);
    assert_eq!(
        private.protocol.security_qualification,
        tenrai_client_api::PrivateSecurityQualification::InternallyQualified
    );
    assert_eq!(private.protocol.open_review_items.len(), 5);
    assert!(private.protocol.largest_measured_proof_bytes <= private.limits.max_proof_bytes);
    assert!(
        private.protocol.fits_consensus_limits,
        "measured Q1 proofs fit the limits of the prepared release profile"
    );
    // The frame around the proof: version, statement, two capsules, proof length.
    assert_eq!(
        private.limits.max_wire_bytes,
        1_100_000 + 2 + 700 + 2 * 1_420 + 4
    );
    assert_eq!((private.limits.sources, private.limits.outputs), (2, 2));
    assert_eq!(
        (private.fees.multiplier, private.fees.burned_percent),
        (10, 50)
    );
    assert_eq!(
        private.fees.schedule_digest, None,
        "no resource schedule is active"
    );
    assert_eq!(private.fees.minimum_fee_per_mass, None);
    assert_eq!(private.fees.minimum_note_value, None);
    assert_eq!(private.fees.transfer_fee, None);
    assert_eq!(private.notes.capacity, "18446744073709551616");
    assert_eq!((private.notes.appended, private.notes.records), (0, 0));
    assert_eq!(private.notes.confidential_atoms, AtomAmount::new(0));
    assert_eq!(
        (
            private.pool.statements,
            private.pool.registrations,
            private.pool.bytes
        ),
        (0, 0, 0)
    );
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}

/// Under private rules the status reports the schedule and the counts of the head and the pool:
/// a pooled registration, then the record the next cut registered.
#[tokio::test]
async fn private_status_reports_the_active_state_and_pool() {
    let path = directory("api-private-status-active");
    let mut fixture = crate::chain::restart_tests::funded_manifest_with(
        MlDsa65KeygenSeed::from_bytes([0x6c; 32]),
        10_000_000_000,
    );
    crate::chain::private_tests::fund_registration_sponsors(&mut fixture.manifest);
    fixture.manifest.upgrades = vec![tenrai_traidag::ManifestUpgrade {
        height: 2,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development-private".into(),
    }];
    let store = crate::chain::bootstrap::ChainStore::open(&path, &fixture.manifest).unwrap();
    let mut engine =
        crate::chain::engine::CutEngine::new(store, crate::chain::engine::tests::seats()).unwrap();
    crate::chain::engine::tests::prepare_signer(&engine);
    for _ in 0..2 {
        engine.advance().unwrap();
    }
    let chain_id = engine
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let root = tenrai_auth::WalletRoot::new(&[0x41; 32], "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), 0).unwrap();
    let account = tenrai_traidag::tsp2::wallet::Tsp2WalletAccount::new(keys).unwrap();
    let rules_hash = engine.chain().finalized_head().unwrap().params_hash();
    let registration = account
        .registration(
            rules_hash,
            [0x30; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let registration = crate::chain::private_tests::fund_registration(&engine, registration, 0x41);
    engine
        .admit_private_registration(&registration.canonical_bytes())
        .unwrap();
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(shared.clone());
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, _, feed) =
        build_with_mining_control(node, signer, RpcLimits::default(), PublicApi::default())
            .unwrap();
    let publish = |feed: &Feed| {
        let engine = shared.read().unwrap();
        feed.store_snapshot(snapshot::build(engine.chain(), engine.work_anchor()).unwrap());
    };
    publish(&feed);

    let (status, body) = get(&router, "/v1/private/status").await;
    assert_eq!(status, StatusCode::OK);
    let private: tenrai_client_api::PrivateTransferStatus = serde_json::from_value(body).unwrap();
    assert!(private.active);
    let profile = tenrai_traidag::tsp2::profile::Tsp2Profile::release();
    assert_eq!(
        private.fees.schedule_digest,
        Some(hex::encode(profile.schedule_digest().as_bytes()))
    );
    assert_eq!(
        private.fees.transfer_fee,
        Some(AtomAmount::new(profile.transfer_fee_atoms()))
    );
    assert_eq!(
        private.fees.minimum_note_value,
        Some(AtomAmount::new(profile.minimum_note_value_atoms()))
    );
    assert_eq!((private.notes.appended, private.notes.records), (0, 0));
    assert_eq!(
        (private.pool.statements, private.pool.registrations),
        (0, 1)
    );
    let (status, body) = get(&router, "/v1/private/statements").await;
    assert_eq!(status, StatusCode::OK);
    let list: tenrai_client_api::PrivateStatementList = serde_json::from_value(body).unwrap();
    assert_eq!(
        (list.statements.len(), list.next_before),
        (0, None),
        "a registration is no transaction"
    );
    assert_eq!(
        get(&router, "/v1/private/statements?before=x").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&router, "/v1/private/statements?other=1").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        (
            private.limits.statements_per_cut,
            private.limits.registrations_per_cut
        ),
        (4, 16)
    );
    let fees: u128 = private
        .fees
        .components
        .iter()
        .map(|component| component.fee.atoms())
        .sum();
    assert_eq!(
        fees,
        profile.transfer_fee_atoms(),
        "the parts add up to the fee"
    );
    assert_eq!(private.fees.components.len(), 8);
    let capacity = private.capacity;
    assert_eq!(
        capacity.statements_per_minute,
        4 * 60_000 / capacity.cut_interval_millis
    );
    assert_eq!(
        (capacity.recent_statements, capacity.recent_registrations),
        (0, 0)
    );

    shared.write().unwrap().advance().unwrap();
    publish(&feed);
    let (_, body) = get(&router, "/v1/private/status").await;
    let private: tenrai_client_api::PrivateTransferStatus = serde_json::from_value(body).unwrap();
    assert_eq!((private.notes.records, private.pool.registrations), (1, 0));
    assert_eq!(private.capacity.recent_registrations, 1);
    let head = shared
        .read()
        .unwrap()
        .chain()
        .finalized_head()
        .unwrap()
        .height();
    let (status, body) = get(&router, &format!("/v1/private/cuts/{head}")).await;
    assert_eq!(status, StatusCode::OK);
    let items: tenrai_client_api::PrivateCutItems = serde_json::from_value(body).unwrap();
    assert_eq!(
        (items.registrations.len(), items.statements.len()),
        (1, 0),
        "the cut ran the registration"
    );
    assert_eq!(
        get(&router, &format!("/v1/private/cuts/{}", head + 1))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert!(private.capacity.recent_cuts >= 2);
    let unknown = format!("/v1/private/statements/{}", "ab".repeat(48));
    assert_eq!(get(&router, &unknown).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        get(&router, "/v1/private/statements/xyz").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(private.notes.confidential_atoms, AtomAmount::new(0));
    let (status, body) = get(&router, "/v1/private/records?from=0&limit=1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["records"][0]["owner"],
        hex::encode(account.owner().as_bytes())
    );
    assert_eq!(
        body["next"], 1,
        "a full page continues after its last record"
    );
    let (status, _) = get(&router, "/v1/private/records?from=1&limit=8").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = get(&router, "/v1/private/nullifiers").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["nullifiers"],
        serde_json::json!([]),
        "no note is spent yet"
    );
    assert_eq!(body["next_height"], Value::Null);
    drop((router, shared));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn status_routes_answer_from_the_finalized_snapshot() {
    let (router, _, path) = api_with_cuts("api-status", 2);

    let (status, head) = get(&router, "/v1/chain/head").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(head["height"], 2);

    let (status, _) = get(&router, "/v1/chain/tip").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, node) = get(&router, "/v1/node/status").await;
    assert_eq!(node["finalized"]["height"], 2);
    assert_eq!(node["network"], "development");

    let (status, history_sync) = get(&router, "/v1/node/history-sync").await;
    assert_eq!(status, StatusCode::OK);
    let history_sync: HistorySyncStatus = serde_json::from_value(history_sync).unwrap();
    assert!(history_sync.blocker.is_none());

    let (status, sync) = get(&router, "/v1/node/sync").await;
    assert_eq!(status, StatusCode::OK);
    let _: SyncStatus = serde_json::from_value(sync).unwrap();

    let (_, info) = get(&router, "/v1/node/info").await;
    assert_eq!(info["address_index_height"], Value::Null);
    assert_eq!(info["identity"].as_str().unwrap().len(), 64);

    let (_, epoch) = get(&router, "/v1/chain/epoch").await;
    assert_eq!(epoch["epoch"], 0);
    assert!(epoch["active_validators"].as_u64().unwrap() >= 1);

    let (_, supply) = get(&router, "/v1/economics/supply").await;
    assert_eq!(supply["max_supply"], "20000000000000000");
    assert_eq!(supply["bonded"], epoch["bonded"]);
    let amount = |key| supply[key].as_str().unwrap().parse::<u128>().unwrap();
    assert_eq!(
        amount("total_supply"),
        [
            "circulating_supply",
            "bonded",
            "unbonding",
            "private_supply",
            "work_reserve",
            "stake_reserve",
        ]
        .into_iter()
        .map(amount)
        .sum::<u128>()
    );

    let (_, emission) = get(&router, "/v1/economics/emission").await;
    assert_ne!(emission["cut_subsidy"], "0");
    assert!(emission["cuts_until_reduction"].as_u64().unwrap() > 0);

    let (_, manifest) = get(&router, "/v1/transactions/manifest").await;
    assert_eq!(manifest["finalized"]["height"], 2);
    assert_eq!(manifest["ledger_rules_hash"].as_str().unwrap().len(), 96);

    let (_, daa) = get(&router, "/v1/chain/daa").await;
    assert!(daa["expected_hashes_per_block"].as_f64().unwrap() >= 1.0);

    let (status, storage) = get(&router, "/v1/storage").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(storage["api_version"], 1);
    assert_eq!(storage["finalized_height"], 2);
    assert_eq!(
        storage["state_history_floor"], 0,
        "a young chain keeps every state"
    );
    assert!(
        storage["history_check"].is_null(),
        "a node that did not start from a snapshot checks no history"
    );
    assert_eq!(storage["complete_history"], true);
    assert_eq!(storage["compact_history_floor"], 0);
    assert_eq!(storage["canonical_history_days"], 1);
    assert_eq!(storage["compact_history_days"], 7);
    assert!(storage["started_from_snapshot"].is_null());
    assert_eq!(storage["private_notes_from"], 0);
    let _: tenrai_client_api::StorageInfo = serde_json::from_value(storage).unwrap();

    let (status, pool) = get(&router, "/v1/work/pool").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pool["api_version"], 1);
    assert!(pool["open_anchors"].as_u64().unwrap() >= 1);

    let (status, mining) = get(&router, "/v1/network/mining").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mining["api_version"], 1);
    assert_eq!(mining["work_blocks_per_second"], 50);
    assert_eq!(mining["target_cut_interval_millis"], 2_500);

    let (status, estimate) = get(
        &router,
        "/v1/economics/estimate/mining?hashes_per_second=1000",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(estimate["network_share"].as_f64().unwrap() > 0.0);

    let (status, _) = get(&router, "/v1/economics/estimate/staking?amount=100000000").await;
    assert_eq!(status, StatusCode::OK);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}

#[tokio::test]
async fn history_sync_route_serializes_a_set_wide_advisory() {
    let (router, _, node, _, path) = api_routers_with_node(
        "api-history-sync",
        2,
        RpcLimits::default(),
        PublicApi::default(),
    );
    node.publish_network_status(NetworkStatus {
        swarm_running: true,
        peers: vec![
            PeerStatus {
                peer_id: "peer-a".to_owned(),
                address: None,
                outbound: Some(true),
                authenticated: true,
                finalized_height: Some(50),
                advertised_history_floor: Some(44),
                connected_at: None,
            },
            PeerStatus {
                peer_id: "peer-b".to_owned(),
                address: None,
                outbound: Some(false),
                authenticated: true,
                finalized_height: Some(60),
                advertised_history_floor: Some(48),
                connected_at: None,
            },
        ],
    });

    let (status, body) = get(&router, "/v1/node/history-sync").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!({
            "api_version": 1,
            "blocker": {
                "local_height": 2,
                "best_peer_height": 60,
                "lowest_advertised_floor": 44,
            },
        })
    );
    let _: HistorySyncStatus = serde_json::from_value(body).unwrap();

    drop((router, node));
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_finalized_utxo_proof_is_bound_to_its_requested_cut() {
    let (router, _, path) = api_with_cuts("api-utxo-proof", 1);
    let (_, status) = get(&router, "/v1/node/status").await;
    let anchor: FinalizedCut = serde_json::from_value(status["finalized"].clone()).unwrap();
    let manifest = crate::chain::engine::tests::manifest();
    let (rules, _) = manifest.build().unwrap();
    let allocations = manifest
        .allocations
        .iter()
        .map(|allocation| {
            GenesisAllocation::new(
                Address::parse_for_network(
                    &allocation.address,
                    tenrai_traidag::Network::Development.address_network(),
                )
                .unwrap()
                .lock(),
                allocation.amount,
            )
            .unwrap()
        })
        .collect();
    let allocations =
        GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    let bonded = Address::parse_for_network(
        &manifest.validators[0].self_bond_address,
        tenrai_traidag::Network::Development.address_network(),
    )
    .unwrap()
    .lock();
    let index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock != bonded)
        .unwrap();
    let outpoint = allocations.outpoint(index).unwrap();
    let body = serde_json::json!({
        "api_version": 1,
        "anchor": anchor,
        "outpoints": [{
            "transaction_id": Hash384Hex::new(outpoint.transaction_id),
            "output_index": outpoint.output_index,
        }]
    });

    let (status, value) = post(&router, "/v1/proofs/utxos", body).await;
    assert_eq!(status, StatusCode::OK);
    let response: FinalizedUtxoProofResponse = serde_json::from_value(value).unwrap();
    assert_eq!(response.anchor, anchor);
    assert_eq!(response.proofs.len(), 1);
    let proof = &response.proofs[0];
    let record = verify_finalized_utxo_membership(
        anchor.state_root.hash(),
        anchor.height,
        response.state_commitment.as_bytes(),
        OutPoint {
            transaction_id: proof.outpoint.transaction_id.hash(),
            output_index: proof.outpoint.output_index,
        },
        proof.record.as_bytes(),
        &proof.proof.decode(),
    )
    .unwrap();
    assert_eq!(record.outpoint(), outpoint);

    let wrong_anchor = FinalizedCut {
        state_root: Hash384Hex::new(Hash384([0x99; 48])),
        ..anchor
    };
    let (status, _) = post(
        &router,
        "/v1/proofs/utxos",
        serde_json::json!({
            "api_version": 1,
            "anchor": wrong_anchor,
            "outpoints": [{
                "transaction_id": Hash384Hex::new(outpoint.transaction_id),
                "output_index": outpoint.output_index,
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    drop(router);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn history_routes_read_retained_cuts() {
    let (router, feed, path) = api_with_cuts("api-history", 3);

    let (status, cut) = get(&router, "/v1/cuts/2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cut["cut"]["height"], 2);
    assert_eq!(cut["confirmations"], 2);
    assert_eq!(
        cut["rewards"],
        serde_json::json!([]),
        "the stored summary knows nothing was paid"
    );
    assert!(cut["finalized_at_millis"].as_u64().is_some());

    feed.push_rewards(
        2,
        vec![RewardReference {
            block_id: Hash384Hex::new(Hash384([1; 48])),
            transaction_id: Hash384Hex::new(Hash384([2; 48])),
            output_index: 0,
            amount: AtomAmount::new(781_250_000),
        }],
    );
    let (_, cut) = get(&router, "/v1/cuts/2").await;
    assert_eq!(cut["rewards"][0]["amount"], "781250000");
    let (_, other) = get(&router, "/v1/cuts/3").await;
    assert_eq!(other["rewards"], serde_json::json!([]));

    let (_, genesis) = get(&router, "/v1/cuts/0").await;
    assert_eq!(genesis["cut"]["height"], 0);

    let (status, _) = get(&router, "/v1/cuts/9").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, page) = get(&router, "/v1/cuts?limit=2").await;
    let heights = page["cuts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|cut| cut["cut"]["height"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(heights, vec![3, 2]);
    assert_eq!(page["next_before"], 2);
    drop(router);
    let _ = std::fs::remove_dir_all(&path);
}
