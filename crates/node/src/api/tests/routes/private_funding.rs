//! Real paid funding, public APIs and production history retirement; no synthetic finality.

use super::*;
use crate::chain::private_tests::{
    allocation_outpoint, open, private_manifest, proven_enter_of, registration, registration_frame,
    start_private_with,
};
use tenrai_primitives::SpendLock;
use tenrai_traidag::tsp2::{
    class_frame::Tsp2EnterFrame,
    cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
};

#[tokio::test]
async fn signed_paid_registration_pages_and_status_follow_both_retention_horizons() {
    exercise(false).await;
}

#[tokio::test]
#[ignore = "runs the production ENTER prover; include in the serial private-proof release block"]
async fn proven_enter_and_signed_registration_share_exact_cut_pages_without_a_work_block() {
    exercise(true).await;
}

async fn exercise(with_enter: bool) {
    let path = directory(if with_enter {
        "api-private-funding-enter-retention"
    } else {
        "api-private-funding-registration-retention"
    });
    let mut manifest = private_manifest();
    start_private_with(&mut manifest, true);
    let mut engine = open(&path, &manifest);
    engine.advance().unwrap();
    if with_enter {
        let (_, sender) = registration(&engine, [0x41; 32]);
        engine.admit_private_registration(&sender).unwrap();
        engine.advance().unwrap();
    }

    let (_, first) = registration(&engine, [0x70; 32]);
    let first = registration_frame(&first).unwrap();
    // Plan the second registration after reserving the first input. Separate sponsor lanes
    // also ensure neither paid path can accidentally consume the ENTER's fixture allocation.
    engine
        .admit_private_registration(&first.canonical_bytes())
        .unwrap();
    let (_, second) = registration(&engine, [0x71; 32]);
    let second = registration_frame(&second).unwrap();
    let enter = with_enter.then(|| {
        let owner = MlDsa65KeygenSeed::from_bytes([0x6c; 32]);
        let point = allocation_outpoint(
            &manifest,
            SpendLock::for_mldsa65(owner.public_key().as_bytes()),
        );
        proven_enter_of(&engine, point, &owner, 10_000_000_000)
    });
    let enter_frame = enter.as_ref().map(|bytes| {
        let profile = engine.private_state().unwrap().unwrap();
        let execution = engine
            .chain()
            .rules()
            .at(profile.head().height() + 1)
            .execution_rules();
        Tsp2EnterFrame::from_canonical_bytes(
            bytes,
            engine
                .chain()
                .rules()
                .at(profile.head().height())
                .tsp2_parameters()
                .private_profile()
                .unwrap()
                .max_proof_bytes(),
            execution.ledger().transaction_limits(),
        )
        .unwrap()
    });
    let shared = Arc::new(EngineLock::new(engine));
    let node = NodeHost::new(shared.clone());
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
    let (router, _, feed) = build_with_mining_control(
        node.clone(),
        signer,
        RpcLimits::default(),
        PublicApi::default(),
    )
    .unwrap();
    publish(&shared, &node, &feed);
    let (status, receipt) = post(
        &router,
        "/v1/private/registrations",
        serde_json::json!({"bytes": hex::encode(second.canonical_bytes())}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["id"], second.id().to_hex());
    if let Some(bytes) = &enter {
        let (status, receipt) = post(
            &router,
            "/v1/private/enters",
            serde_json::json!({"bytes": hex::encode(bytes)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        assert_eq!(
            receipt["id"],
            enter_frame.as_ref().unwrap().statement().digest().to_hex()
        );
    }
    let height = shared
        .write()
        .unwrap()
        .advance_detailed()
        .unwrap()
        .head
        .height();
    publish(&shared, &node, &feed);
    if let Some(frame) = &enter_frame {
        // An ENTER lookup must complete with one StateQuery slot.
        let one = RpcLimits {
            state_query_slots: 1,
            ..RpcLimits::default()
        };
        let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
        let (single, _, single_feed) =
            build_with_mining_control(node.clone(), signer, one, PublicApi::default()).unwrap();
        publish(&shared, &node, &single_feed);
        let path = format!(
            "/v1/private/statements/{}",
            frame.statement().digest().to_hex()
        );
        let (status, body) = get(&single, &path).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["details"]["spent"]
                .as_array()
                .is_some_and(|spent| !spent.is_empty()),
            "{body}"
        );
    }
    let mut transactions = vec![first.funding(), second.funding()];
    if let Some(frame) = &enter_frame {
        transactions.push(frame.inputs());
    }
    transactions.sort_unstable_by_key(|tx| tx.transaction_id());
    let ids = transactions
        .iter()
        .map(|tx| tx.transaction_id())
        .collect::<Vec<_>>();
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    assert_exact_pages(&router, height, &ids).await;
    assert_cut_count(&router, height, ids.len()).await;
    for transaction in &transactions {
        assert_full_and_compact(&router, transaction, height).await;
    }

    // Finish one more genuine cut so the exact target can fall below both independent floors.
    shared.write().unwrap().advance().unwrap();
    publish(&shared, &node, &feed);
    let recovery_rows = {
        let held = shared.read().unwrap();
        note_rows(held.chain().store())
    };
    if with_enter {
        assert_eq!(recovery_rows.len(), 2);
    }
    retire(&shared, height + 1, 0);
    {
        let held = shared.read().unwrap();
        assert_eq!(
            held.chain()
                .store()
                .retained_compact_history_floor(held.chain().genesis())
                .unwrap(),
            0,
            "raw retirement must not erase the independent compact query horizon"
        );
        assert_eq!(note_rows(held.chain().store()), recovery_rows);
        assert_eq!(
            held.chain().store().tsp2_rows_kept().unwrap(),
            Default::default()
        );
    }
    for transaction in &transactions {
        assert_not_held(
            get(
                &router,
                &format!("/v1/transactions/{}", transaction.transaction_id().to_hex()),
            )
            .await,
        );
        assert_compact_and_status(&router, transaction, height).await;
    }
    assert_cut_count(&router, height, ids.len()).await;
    assert_not_held(get(&router, &format!("/v1/cuts/{height}/transactions?limit=1")).await);
    let (_, items) = get(&router, &format!("/v1/private/cuts/{height}")).await;
    let registrations = items["registrations"].as_array().unwrap();
    assert_eq!(registrations.len(), 2);
    assert!(registrations.contains(&Value::String(first.id().to_hex())));
    assert!(registrations.contains(&Value::String(second.id().to_hex())));
    if let Some(frame) = &enter_frame {
        let item = Tsp2ItemId::Statement(Tsp2StatementId {
            class: Tsp2StatementClass::Enter,
            digest: frame.statement().digest(),
        });
        let held = shared.read().unwrap();
        assert!(held.chain().store().tsp2_item(item).unwrap().is_none());
        assert_eq!(
            held.chain()
                .store()
                .tsp2_statement_height(match item {
                    Tsp2ItemId::Statement(id) => id,
                    _ => unreachable!(),
                })
                .unwrap(),
            Some(height)
        );
    }

    retire(&shared, height + 1, height + 1);
    for id in &ids {
        assert_not_held(
            get(
                &router,
                &format!("/v1/transactions/{}/compact", id.to_hex()),
            )
            .await,
        );
        assert_not_held(get(&router, &format!("/v1/transactions/{}/status", id.to_hex())).await);
    }
    assert_not_held(get(&router, &format!("/v1/cuts/{height}/transactions?limit=1")).await);
    assert_not_held(get(&router, &format!("/v1/cuts/{height}")).await);
    drop((router, node, shared, feed));
    let _ = std::fs::remove_dir_all(path);
}

fn publish(shared: &crate::chain::engine::SharedCutEngine, node: &NodeHost, feed: &Feed) {
    crate::api::indexer::catch_up(node, feed).unwrap();
    let engine = shared.read().unwrap();
    feed.store_snapshot(snapshot::build(engine.chain(), engine.work_anchor()).unwrap());
}

fn retire(shared: &crate::chain::engine::SharedCutEngine, raw: u64, compact: u64) {
    let engine = shared.read().unwrap();
    let chain = engine.chain();
    for _ in 0..64 {
        if !chain
            .store()
            .retire_private_history_for_test(chain.genesis(), chain.rules(), raw, compact)
            .unwrap()
        {
            assert_eq!(chain.storage_status().unwrap().body_history_floor, raw);
            return;
        }
    }
    panic!("bounded private history retirement did not finish");
}

async fn assert_exact_pages(router: &Router, height: u64, expected: &[Hash384]) {
    let mut cursor = None;
    let mut actual = Vec::new();
    for _ in 0..expected.len() + 1 {
        let path = format!(
            "/v1/cuts/{height}/transactions?limit=1{}",
            cursor
                .as_ref()
                .map_or(String::new(), |id| format!("&cursor={id}"))
        );
        let (status, page) = get(router, &path).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page["transactions"].as_array().unwrap();
        assert_eq!(
            rows.len(),
            1,
            "each requested page contains exactly one real funding TX"
        );
        assert!(rows[0]["block_id"].is_null());
        assert!(rows[0]["work_confirmations"].is_null());
        actual.push(rows[0]["transaction_id"].as_str().unwrap().to_owned());
        match page["next_cursor"].as_str() {
            Some(next) => {
                assert_eq!(next, actual.last().unwrap());
                cursor = Some(next.to_owned());
            }
            None => break,
        }
    }
    assert_eq!(
        actual,
        expected.iter().map(|id| id.to_hex()).collect::<Vec<_>>()
    );
    let (status, exhausted) = get(
        router,
        &format!(
            "/v1/cuts/{height}/transactions?limit=1&cursor={}",
            actual.last().unwrap()
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exhausted["transactions"], serde_json::json!([]));
    assert!(exhausted["next_cursor"].is_null());
}

async fn assert_cut_count(router: &Router, height: u64, count: usize) {
    let (status, cut) = get(router, &format!("/v1/cuts/{height}")).await;
    assert_eq!(status, StatusCode::OK, "{cut}");
    assert_eq!(cut["transactions"], count);
    assert_eq!(cut["executed_blocks"], serde_json::json!([]));
}

async fn assert_full_and_compact(
    router: &Router,
    transaction: &tenrai_traidag::WireTransaction,
    height: u64,
) {
    let id = transaction.transaction_id();
    let (status, full) = get(router, &format!("/v1/transactions/{}", id.to_hex())).await;
    assert_eq!(status, StatusCode::OK, "{full}");
    assert_eq!(full["transaction_id"], id.to_hex());
    assert_eq!(full["wire_hex"], hex::encode(transaction.canonical_bytes()));
    assert_eq!(full["witness_id"], transaction.witness_id().to_hex());
    assert!(full["block_id"].is_null());
    assert!(full["work_confirmations"].is_null());
    assert_compact_and_status(router, transaction, height).await;
}

async fn assert_compact_and_status(
    router: &Router,
    transaction: &tenrai_traidag::WireTransaction,
    height: u64,
) {
    let id = transaction.transaction_id();
    let (status, compact) = get(router, &format!("/v1/transactions/{}/compact", id.to_hex())).await;
    assert_eq!(status, StatusCode::OK, "{compact}");
    assert_eq!(compact["transaction_id"], id.to_hex());
    assert_eq!(
        compact["recorded_witness_id"],
        transaction.witness_id().to_hex()
    );
    assert_eq!(
        compact["unsigned_body_hex"],
        hex::encode(transaction.body().canonical_bytes())
    );
    assert_eq!(compact["provenance"], "local_validation");
    assert!(compact["block_id"].is_null());
    assert!(compact["work_confirmations"].is_null());
    assert!(compact["private_funding"].is_object());
    let (status, finality) = get(router, &format!("/v1/transactions/{}/status", id.to_hex())).await;
    assert_eq!(status, StatusCode::OK, "{finality}");
    assert_eq!(finality["transaction_id"], id.to_hex());
    assert_eq!(finality["lifecycle"], "finalized");
    assert_eq!(finality["finalized_cut"]["height"], height);
    assert!(finality["observed_work"].is_null());
}

fn assert_not_held((status, body): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["reason"], "history_not_held", "{body}");
}

fn note_rows(
    store: &tenrai_traidag_storage::TraiDagStore,
) -> Vec<(
    u64,
    tenrai_traidag::tsp2::Tsp2PrivateNoteLogEntryBytes,
    Vec<u8>,
)> {
    store
        .tsp2_notes_from(0, 512)
        .unwrap()
        .into_iter()
        .map(|row| (row.leaf_index, row.entry, row.capsule))
        .collect()
}
