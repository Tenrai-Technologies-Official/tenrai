//! Real temporary SQLite/sealed-root/independent-marker faults; no fake QC is created.
use super::*;

const RID: &str = "budget-request";
fn fingerprint() -> String {
    digest(
        b"test-budget-semantic-intent",
        b"recipients-and-original-cap",
    )
}
fn bind(journal: &Journal<'_>) {
    journal
        .bind_public_request(RID, &fingerprint(), &[])
        .unwrap();
}
fn no_holds(journal: &Journal<'_>) {
    assert!(journal.active().unwrap().is_empty());
    assert!(journal.public_pending().unwrap().is_empty());
    assert!(journal.public_reservations().unwrap().is_empty());
    assert!(journal.reserved_leaves().unwrap().is_empty());
    journal
        .with_db(|db, _| {
            let count: u64 =
                db.query_row("SELECT COUNT(*) FROM private_artifacts", [], |r| r.get(0))?;
            assert_eq!(
                count, 0,
                "a never-signed outcome stores no executable artifact"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn budget_terminal_is_exact_idempotent_after_reopen_and_never_reactivates() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    bind(&journal);
    let identity = journal.public_identity().unwrap();
    let receipt = journal
        .reject_public_budget(RID, &fingerprint(), 11, 10)
        .unwrap();
    assert_eq!(receipt.request_id, RID);
    assert_eq!(receipt.request_archive_id, identity);
    assert_eq!(receipt.account, 0);
    assert_eq!(
        receipt.chain_id,
        tenrai_primitives::Hash384([7; 48]).to_hex()
    );
    assert_eq!(receipt.fingerprint, fingerprint());
    assert_eq!(
        (receipt.planned_fee_atoms, receipt.maximum_fee_atoms),
        (11, 10)
    );
    let generation = journal.with_db(|_, meta| Ok(meta.generation)).unwrap();
    // A changed advisory re-quote cannot replace the permanent original rejection facts.
    assert_eq!(
        journal
            .reject_public_budget(RID, &fingerprint(), 99, 10)
            .unwrap(),
        receipt
    );
    assert_eq!(
        journal.with_db(|_, meta| Ok(meta.generation)).unwrap(),
        generation
    );
    no_holds(&journal);
    drop(journal);
    let reopened = fixture.journal();
    assert_eq!(
        reopened
            .public_budget_rejection(RID, &fingerprint())
            .unwrap(),
        Some(receipt.clone())
    );
    let fence = reopened
        .bind_public_request(RID, &fingerprint(), &[])
        .unwrap();
    assert!(fence.transactions.is_empty() && fence.artifacts.is_empty());
    assert!(fence.budget_rejection.is_some());
    assert!(
        reopened
            .public_request_recovery(RID, &fingerprint())
            .is_err(),
        "terminal is not an empty request to replan"
    );
    assert!(
        fixture
            .journal()
            .append_public_request(RID, &fingerprint(), &[public::sent(9)])
            .is_err()
    );
    assert_eq!(
        fixture
            .journal()
            .public_budget_rejection(RID, &fingerprint())
            .unwrap(),
        Some(receipt)
    );
    no_holds(&fixture.journal());
}

#[test]
fn absent_fingerprint_cap_and_account_aliases_cannot_create_a_terminal() {
    let fixture = Fixture::new();
    assert!(
        fixture
            .journal()
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .is_err()
    );
    assert!(
        fixture
            .journal()
            .public_request(RID, &fingerprint())
            .unwrap()
            .is_none()
    );
    bind(&fixture.journal());
    for (planned, maximum) in [(10, 10), (9, 10)] {
        assert!(
            fixture
                .journal()
                .reject_public_budget(RID, &fingerprint(), planned, maximum)
                .is_err()
        );
        assert!(
            fixture
                .journal()
                .public_budget_rejection(RID, &fingerprint())
                .unwrap()
                .is_none()
        );
    }
    let other = digest(b"test-budget-semantic-intent", b"other-recipients-or-cap");
    assert!(
        fixture
            .journal()
            .reject_public_budget(RID, &other, 11, 10)
            .is_err()
    );
    assert!(
        fixture
            .journal_scope(1)
            .public_budget_rejection(RID, &fingerprint())
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .journal_scope(1)
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .is_err()
    );
    let receipt = fixture
        .journal()
        .reject_public_budget(RID, &fingerprint(), 11, 10)
        .unwrap();
    assert!(
        fixture
            .journal()
            .reject_public_budget(RID, &fingerprint(), 12, 9)
            .is_err()
    );
    assert_eq!(
        fixture
            .journal()
            .public_budget_rejection(RID, &fingerprint())
            .unwrap(),
        Some(receipt)
    );
    no_holds(&fixture.journal());
}

#[test]
fn budget_terminal_preserves_full_u128_and_zero_numeric_cap() {
    for (planned, maximum) in [(1, 0), (u128::MAX, u128::MAX - 1)] {
        let fixture = Fixture::new();
        bind(&fixture.journal());
        let receipt = fixture
            .journal()
            .reject_public_budget(RID, &fingerprint(), planned, maximum)
            .unwrap();
        let actual = fixture
            .journal()
            .public_budget_rejection(RID, &fingerprint())
            .unwrap()
            .unwrap();
        assert_eq!(actual, receipt);
        assert_eq!(
            (actual.planned_fee_atoms, actual.maximum_fee_atoms),
            (planned, maximum)
        );
        no_holds(&fixture.journal());
    }
}

#[test]
fn signed_prefix_cannot_be_relabeled_never_signed_or_have_its_claims_removed() {
    let fixture = Fixture::new();
    let original = public::sent(7);
    let journal = fixture.journal();
    bind(&journal);
    journal
        .append_public_request(RID, &fingerprint(), std::slice::from_ref(&original))
        .unwrap();
    assert!(
        journal
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .is_err()
    );
    let reopened = fixture.journal();
    assert!(
        reopened
            .public_budget_rejection(RID, &fingerprint())
            .unwrap()
            .is_none()
    );
    let recovered = reopened
        .public_request_recovery(RID, &fingerprint())
        .unwrap()
        .unwrap();
    assert_eq!(recovered.len(), 1);
    let PublicRecovery::Active(actual) = &recovered[0] else {
        panic!("a signed prefix must remain active")
    };
    assert_eq!(*actual, original);
    assert_eq!(
        reopened.public_pending().unwrap(),
        std::slice::from_ref(&original)
    );
    assert_eq!(
        reopened.public_pending().unwrap()[0].spends,
        original.spends
    );
}

#[test]
fn failed_external_ack_returns_no_capability_and_reopen_recovers_the_exact_terminal() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    bind(&journal);
    journal.marker_failure.store(true, Ordering::Release);
    assert!(
        journal
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .is_err()
    );
    assert!(journal.poison.load(Ordering::Acquire));
    assert!(
        journal
            .public_budget_rejection(RID, &fingerprint())
            .is_err()
    );
    assert!(
        journal
            .bind_public_request("another-rid", &fingerprint(), &[])
            .is_err()
    );
    let reopened = fixture.journal();
    let actual = reopened
        .public_budget_rejection(RID, &fingerprint())
        .unwrap()
        .unwrap();
    assert_eq!(
        (actual.planned_fee_atoms, actual.maximum_fee_atoms),
        (11, 10)
    );
    assert!(
        reopened
            .public_request_recovery(RID, &fingerprint())
            .is_err()
    );
    no_holds(&fixture.journal());
}

#[test]
fn sqlite_update_failure_rolls_back_the_terminal_row_root_and_generation_together() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    bind(&journal);
    let before = journal.with_db(|_, meta| Ok(meta)).unwrap();
    journal.with_db(|db, _| {
        journal.prepare_journal()?;
        db.execute_batch("CREATE TRIGGER refuse_budget BEFORE UPDATE OF sealed ON private_requests BEGIN SELECT RAISE(ABORT,'injected terminal failure'); END;")?;
        Ok(())
    }).unwrap();
    assert!(
        journal
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .is_err()
    );
    let reopened = fixture.journal();
    assert_eq!(reopened.with_db(|_, meta| Ok(meta)).unwrap(), before);
    assert!(
        reopened
            .public_budget_rejection(RID, &fingerprint())
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .public_request_recovery(RID, &fingerprint())
            .unwrap()
            .unwrap()
            .is_empty()
    );
    no_holds(&reopened);
}

#[test]
fn deleted_or_modified_terminal_ciphertext_is_corruption_not_an_empty_intent() {
    for deleted in [false, true] {
        let fixture = Fixture::new();
        let journal = fixture.journal();
        bind(&journal);
        journal
            .reject_public_budget(RID, &fingerprint(), 11, 10)
            .unwrap();
        let key = request_key(0, RID).unwrap();
        journal
            .with_db(|db, _| {
                journal.prepare_journal()?;
                if deleted {
                    db.execute("DELETE FROM private_requests WHERE key=?1", [&key])?;
                } else {
                    let mut sealed: Vec<u8> = db.query_row(
                        "SELECT sealed FROM private_requests WHERE key=?1",
                        [&key],
                        |r| r.get(0),
                    )?;
                    sealed[20] ^= 1;
                    db.execute(
                        "UPDATE private_requests SET sealed=?1 WHERE key=?2",
                        params![sealed, key],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        assert!(
            journal
                .public_budget_rejection(RID, &fingerprint())
                .is_err()
        );
        assert!(
            journal
                .public_request_recovery(RID, &fingerprint())
                .is_err()
        );
        assert!(
            fixture
                .journal()
                .bind_public_request(RID, &fingerprint(), &[])
                .is_err()
        );
    }
}

#[test]
fn acknowledged_terminal_survives_database_rollback_as_a_fail_closed_restore_fence() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    bind(&journal);
    let (path, mark) = journal.fixture_paths();
    let before = fs::read(&path).unwrap();
    journal
        .reject_public_budget(RID, &fingerprint(), 11, 10)
        .unwrap();
    assert!(mark.exists());
    files::atomic(&path, &before).unwrap();
    assert!(
        fixture
            .journal()
            .public_budget_rejection(RID, &fingerprint())
            .is_err()
    );
    assert!(
        fixture
            .journal()
            .append_public_request(RID, &fingerprint(), &[public::sent(8)])
            .is_err()
    );
}

#[test]
fn operational_key_chain_or_genesis_alias_cannot_read_a_budget_receipt() {
    let fixture = Fixture::new();
    bind(&fixture.journal());
    fixture
        .journal()
        .reject_public_budget(RID, &fingerprint(), 11, 10)
        .unwrap();
    let root = tenrai_auth::WalletRoot::new(&[0x71; 32], "").unwrap();
    let wrong_chain = tenrai_auth::derive_wallet_operations_key(&root, &[8; 48], &[9; 48]).unwrap();
    let wrong_genesis =
        tenrai_auth::derive_wallet_operations_key(&root, &[7; 48], &[10; 48]).unwrap();
    for key in [&wrong_chain, &wrong_genesis] {
        assert!(
            fixture
                .journal_with(key, 0)
                .public_budget_rejection(RID, &fingerprint())
                .is_err()
        );
    }
    no_holds(&fixture.journal());
}

#[test]
fn budget_codec_requires_the_terminal_member_and_checks_cross_field_invariants() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    bind(&journal);
    let fence = journal
        .public_request(RID, &fingerprint())
        .unwrap()
        .unwrap();
    let encoded = serde_json::to_value(&fence).unwrap();
    assert!(encoded["budget_rejection"].is_null());
    assert_eq!(
        serde_json::from_value::<PublicRequestFence>(encoded.clone()).unwrap(),
        fence
    );
    let mut missing = encoded.clone();
    missing.as_object_mut().unwrap().remove("budget_rejection");
    assert!(
        serde_json::from_value::<PublicRequestFence>(missing).is_err(),
        "a first-Mainnet fence requires an explicit null or terminal value"
    );
    let mut unknown = encoded.clone();
    unknown["budget_rejection"] = serde_json::json!({
        "maximum_fee_atoms": 10, "planned_fee_atoms": 11, "transaction_id": "00"
    });
    assert!(serde_json::from_value::<PublicRequestFence>(unknown).is_err());
    journal
        .with_db(|_, meta| {
            for planned in [9, 10] {
                let mut malformed = encoded.clone();
                malformed["budget_rejection"] = serde_json::json!({
                    "maximum_fee_atoms": 10, "planned_fee_atoms": planned
                });
                let invalid: PublicRequestFence = serde_json::from_value(malformed)?;
                assert!(
                    journal
                        .validate_public_fence(&invalid, &meta, RID, &fingerprint())
                        .is_err()
                );
            }
            let mut malformed = encoded.clone();
            malformed["budget_rejection"] = serde_json::json!({
                "maximum_fee_atoms": 10, "planned_fee_atoms": 11
            });
            let mut signed: PublicRequestFence = serde_json::from_value(malformed)?;
            signed.transactions.push("ab".repeat(48));
            signed.artifacts.push("cd".repeat(48));
            assert!(
                journal
                    .validate_public_fence(&signed, &meta, RID, &fingerprint())
                    .is_err()
            );
            Ok(())
        })
        .unwrap();
    no_holds(&journal);
}
