//! Managed signed exports reserve originals before returning executable bytes; no POST is implicit.
use super::*;
async fn prepared(session: &mut Session, request: Option<&str>) -> crate::transfer::Prepared {
    let rules = Rules::from_profile(profile(), 40).unwrap();
    let coin = Coin {
        outpoint: OutPoint {
            transaction_id: Hash384([61; 48]),
            output_index: 0,
        },
        amount: 100_000_000_000,
        lock: session.wallet.get().unwrap().lock(),
        path: DerivationPath::DEFAULT,
    };
    let plan = tenrai_wallet::plan(
        &rules,
        &Request {
            coins: &[coin],
            payments: vec![TxOutput {
                amount: 100_000_000,
                lock: SpendLock::BURN,
            }],
            reserved: 0,
            released: 0,
            change: coin.lock,
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            payload: vec![],
            operation: None,
            valid_from: 40,
            sweep: None,
            subtract_fee: false,
        },
    )
    .unwrap();
    crate::transfer::prepare_verified(
        session,
        &rules,
        &plan,
        crate::transfer::Outgoing {
            kind: "burn",
            sent: 100_000_000,
            signers: OperationSigners::none(),
            details: vec![],
            request: request.map(str::to_owned),
        },
    )
    .await
    .unwrap()
}
#[tokio::test]
async fn signed_export_external_post_then_same_request_recovers_only_its_original() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    session
        .begin_public_request(
            Some("signed_export"),
            crate::transfer::PublicIntent::burn("1", "minimum").unwrap(),
            None,
        )
        .unwrap();
    let prepared = prepared(&mut session, Some("signed_export")).await;
    let documents =
        crate::transfer::export_signed(&mut session, std::slice::from_ref(&prepared), &operation)
            .await
            .unwrap();
    let value = serde_json::to_value(&documents[0]).unwrap();
    assert_eq!(value["wire_hex"], hex::encode(&prepared.bytes));
    assert_eq!(value["submitted"], false);
    assert!(fixture.server.wires.lock().unwrap().is_empty());
    // An independent sender can broadcast the exported bytes; the managed journal must retain ownership.
    assert!(session.service.submit(&prepared.bytes).await.is_err());
    let original = session.waiting().next().unwrap().clone();
    drop(session);
    let mut restored = fixture.session().await;
    restored
        .begin_public_request(
            Some("signed_export"),
            crate::transfer::PublicIntent::burn("1.0", "minimum").unwrap(),
            None,
        )
        .unwrap();
    let repeated =
        crate::transfer::earlier_export(&mut restored, Some("signed_export"), &operation)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        serde_json::to_value(&repeated[0]).unwrap()["wire_hex"],
        hex::encode(&original.wire)
    );
    assert_eq!(
        fixture.server.wires.lock().unwrap().len(),
        1,
        "a repeated dry-run never POSTs"
    );
    assert!(
        crate::transfer::earlier(&mut restored, Some("signed_export"), &operation)
            .await
            .unwrap_err()
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    let wires = fixture.server.wires.lock().unwrap();
    assert_eq!(wires.len(), 2);
    assert!(
        wires
            .iter()
            .all(|wire| *wire == hex::encode(&original.wire))
    );
    drop(wires);
    assert!(
        restored
            .begin_public_request(
                Some("signed_export"),
                crate::transfer::PublicIntent::burn("2", "minimum").unwrap(),
                None
            )
            .is_err()
    );
    assert_eq!(fixture.server.wires.lock().unwrap().len(), 2);
}
#[tokio::test]
async fn signed_export_without_request_id_still_recovers_its_global_active_claim() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let prepared = prepared(&mut session, None).await;
    crate::transfer::export_signed(&mut session, std::slice::from_ref(&prepared), &operation)
        .await
        .unwrap();
    let original = session.waiting().next().unwrap().clone();
    drop(session);
    let restored = fixture.session().await;
    assert_eq!(restored.waiting().next().unwrap(), &original);
    assert_eq!(restored.reserved().len(), 1);
    assert!(fixture.server.wires.lock().unwrap().is_empty());
}
#[tokio::test]
async fn failed_signed_export_durability_returns_no_artifact_and_sends_no_post() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    session
        .begin_public_request(
            Some("signed_export"),
            crate::transfer::PublicIntent::burn("1", "minimum").unwrap(),
            None,
        )
        .unwrap();
    let prepared = prepared(&mut session, Some("signed_export")).await;
    assert_eq!(
        session.public_state.verified_height(),
        Some(40),
        "the selected input passed a genuine QC before the fault is installed"
    );
    let limits = tenrai_traidag::PaymentRules::from_execution_rules(profile().execution_rules())
        .ledger()
        .transaction_limits();
    let wire = tenrai_wire::WireTransaction::from_bytes(&prepared.bytes, limits).unwrap();
    tenrai_wire::verify_input_authorizations(
        &wire,
        &[tenrai_wire::AnchorInput {
            amount: 100_000_000_000,
            lock: session.wallet.get().unwrap().lock(),
        }],
    )
    .unwrap();
    assert_eq!(
        wire.transaction_id(),
        prepared.id,
        "a real original was signed before storage failed"
    );
    let (db_path, marker_path) = session
        .with_public_journal(|journal| Ok(journal.fixture_paths()))
        .unwrap();
    // Owned test database fault: reads/proofs succeed; the actual artifact write must fail.
    let db = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    db.execute_batch("PRAGMA synchronous=EXTRA; CREATE TRIGGER refuse_export_artifact BEFORE INSERT ON private_artifacts BEGIN SELECT RAISE(ABORT,'injected signed export artifact failure'); END;").unwrap();
    drop(db);
    let acknowledged = std::fs::read(&marker_path).unwrap();
    let result =
        crate::transfer::export_signed(&mut session, std::slice::from_ref(&prepared), &operation)
            .await;
    let Err(error) = result else {
        panic!("failed durability returned an executable export")
    };
    let Some(rusqlite::Error::SqliteFailure(code, Some(message))) =
        error.downcast_ref::<rusqlite::Error>()
    else {
        panic!("the test did not reach its injected artifact write: {error:#}");
    };
    assert_eq!(code.code, rusqlite::ErrorCode::ConstraintViolation);
    assert_eq!(code.extended_code, rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER);
    assert_eq!(message, "injected signed export artifact failure");
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        acknowledged,
        "a rolled-back write was never acknowledged"
    );
    assert!(session.ensure_private_journal_ready().is_err());
    assert!(fixture.server.wires.lock().unwrap().is_empty());
    let db =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let artifacts: i64 = db
        .query_row("SELECT COUNT(*) FROM private_artifacts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        artifacts, 0,
        "the failed transaction cannot retain a partial original"
    );
    drop(db);
    drop(session);
    let mut restored = fixture.session().await;
    restored
        .begin_public_request(
            Some("signed_export"),
            crate::transfer::PublicIntent::burn("1", "minimum").unwrap(),
            None,
        )
        .unwrap();
    assert!(
        restored
            .public_request_recovery("signed_export")
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(restored.waiting().count(), 0);
    assert!(restored.reserved().is_empty());
    assert!(fixture.server.wires.lock().unwrap().is_empty());
}
