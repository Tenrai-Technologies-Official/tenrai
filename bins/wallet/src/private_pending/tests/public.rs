use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::SpendLock;
use tenrai_wallet::Sent;
use tenrai_wire::{
    AnchorInput, SPEND_CONTEXT, TransactionBody, TransactionLimits, TransactionType, TxOutput,
    WireTransaction, Witness, verify_input_authorizations,
};
trait ActiveRows {
    fn active(self) -> Vec<Sent>;
}
impl ActiveRows for Vec<PublicRecovery> {
    fn active(self) -> Vec<Sent> {
        self.into_iter()
            .map(|row| match row {
                PublicRecovery::Active(sent) => sent,
                PublicRecovery::Closed(_) => panic!("expected a live original"),
            })
            .collect()
    }
}
pub(super) fn sent(marker: u64) -> Sent {
    let seed = MlDsa65KeygenSeed::from_bytes([201; 32]);
    let key = seed.public_key();
    let anchor = AnchorInput {
        amount: 100_000_000,
        lock: SpendLock::for_mldsa65(key.as_bytes()),
    };
    let limits = TransactionLimits {
        max_wire_bytes: 46 * 1024,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    };
    let body = TransactionBody::new(
        2,
        tenrai_primitives::Hash384([7; 48]),
        tenrai_primitives::Hash384([3; 48]),
        TransactionType::Payment,
        3,
        1800,
        vec![OutPoint {
            transaction_id: tenrai_primitives::sha384_domain_hash(
                b"test-public-point",
                &[&marker.to_be_bytes()],
            ),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 99_999_000,
            lock: anchor.lock,
        }],
        None,
        limits,
    )
    .unwrap();
    let signature = seed
        .sign(
            body.spend_message(0, anchor.amount, anchor.lock)
                .unwrap()
                .as_bytes(),
            SPEND_CONTEXT,
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let tx = WireTransaction::new(
        body,
        vec![Witness::inline(key.to_bytes(), signature.to_bytes())],
        limits,
    )
    .unwrap();
    verify_input_authorizations(&tx, &[anchor]).unwrap();
    Sent {
        transaction_id: tx.transaction_id(),
        chain_id: tx.body().chain_id(),
        account: 0,
        kind: "payment".into(),
        spends: tx.body().inputs().to_vec(),
        sent: 99_999_000,
        fee: 1000,
        change: Vec::new(),
        valid_until: 1800,
        created_at_millis: 1,
        wire: tx.canonical_bytes(),
    }
}
#[test]
fn signed_public_request_recovery_is_exact_ordered_and_prefix_immutable() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let fp = digest(b"test-public-intent", b"semantic-args");
    journal
        .bind_public_request("rpc-original", &fp, &[])
        .unwrap();
    assert!(
        journal
            .public_request_recovery("rpc-original", &fp)
            .unwrap()
            .unwrap()
            .active()
            .is_empty()
    );
    let first = sent(2);
    journal
        .append_public_request("rpc-original", &fp, std::slice::from_ref(&first))
        .unwrap();
    let second = sent(3);
    let expected = vec![first.clone(), second.clone()];
    journal
        .append_public_request("rpc-original", &fp, &expected)
        .unwrap();
    drop(journal);
    let journal = fixture.journal();
    assert_eq!(
        journal
            .public_request_recovery("rpc-original", &fp)
            .unwrap()
            .unwrap()
            .active(),
        expected
    );
    assert!(
        journal
            .append_public_request("rpc-original", &fp, &[second, first])
            .is_err()
    );
    assert_eq!(
        fixture
            .journal()
            .public_request_recovery("rpc-original", &fp)
            .unwrap()
            .unwrap()
            .active(),
        expected
    );
}

#[test]
fn preflight_deferral_survives_reopen_but_cannot_replace_the_original() {
    let fixture = Fixture::new();
    let fingerprint = digest(b"test-public-intent", b"preflight");
    let journal = fixture.journal();
    journal
        .bind_public_request("bare", &fingerprint, &[])
        .unwrap();
    journal
        .bind_public_request("deferred", &fingerprint, &[])
        .unwrap();
    assert_eq!(journal.public_deferral("bare", &fingerprint).unwrap(), None);
    assert_eq!(
        journal.public_deferral("deferred", &fingerprint).unwrap(),
        None
    );
    journal
        .defer_public_request("deferred", &fingerprint, PublicDeferral::CompoundNeeded)
        .unwrap();
    drop(journal);
    let reopened = fixture.journal();
    assert_eq!(
        reopened.public_deferral("deferred", &fingerprint).unwrap(),
        Some(PublicDeferral::CompoundNeeded)
    );
    assert_eq!(
        reopened.public_deferral("bare", &fingerprint).unwrap(),
        None
    );

    let original = sent(47);
    reopened
        .append_public_request("deferred", &fingerprint, std::slice::from_ref(&original))
        .unwrap();
    assert_eq!(
        reopened.public_deferral("deferred", &fingerprint).unwrap(),
        None
    );
    assert_eq!(
        reopened
            .public_request_recovery("deferred", &fingerprint)
            .unwrap()
            .unwrap()
            .active(),
        vec![original]
    );
}
#[test]
fn missing_sealed_artifact_is_not_replaced_from_an_advisory_archive() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let fp = digest(b"test-public-intent", b"one");
    let original = sent(2);
    journal
        .bind_public_request("rpc-original", &fp, &[])
        .unwrap();
    journal
        .append_public_request("rpc-original", &fp, std::slice::from_ref(&original))
        .unwrap();
    journal
        .with_db(|db, _| {
            journal.prepare_journal()?;
            db.execute("DELETE FROM private_artifacts", [])?;
            Ok(())
        })
        .unwrap();
    assert!(
        journal
            .public_request_recovery("rpc-original", &fp)
            .is_err()
    );
    assert!(
        journal
            .public_request_recovery("rpc-never-used", &fp)
            .is_err(),
        "poisoned session cannot start another payment"
    );
}
#[test]
fn failed_public_append_commits_neither_an_index_prefix_nor_its_artifact_blob() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let fp = digest(b"test-public-intent", b"one");
    let first = sent(2);
    let second = sent(3);
    journal
        .bind_public_request("rpc-original", &fp, &[])
        .unwrap();
    journal
        .append_public_request("rpc-original", &fp, std::slice::from_ref(&first))
        .unwrap();
    journal.with_db(|db,_|{journal.prepare_journal()?;db.execute_batch("CREATE TRIGGER refuse_blob BEFORE INSERT ON private_artifacts BEGIN SELECT RAISE(ABORT,'injected artifact failure'); END;")?;Ok(())}).unwrap();
    assert!(
        journal
            .append_public_request("rpc-original", &fp, &[first.clone(), second])
            .is_err()
    );
    assert_eq!(
        fixture
            .journal()
            .public_request_recovery("rpc-original", &fp)
            .unwrap()
            .unwrap()
            .active(),
        [first]
    );
}

#[test]
fn no_rid_public_holds_are_global_and_survive_a_missing_plaintext_outbox() {
    let fixture = Fixture::new();
    let original = sent(2);
    fixture
        .journal_scope(0)
        .reserve_public(std::slice::from_ref(&original))
        .unwrap();
    assert_eq!(
        fixture.journal_scope(1).public_pending().unwrap(),
        std::slice::from_ref(&original)
    );
    let mut alias = original.clone();
    alias.account = 1;
    assert!(
        fixture.journal_scope(1).reserve_public(&[alias]).is_err(),
        "a copied proof must not gain a second owner under another account"
    );
    assert_eq!(
        fixture.journal_scope(0).public_pending().unwrap(),
        [original]
    );
}
#[test]
fn enter_and_ordinary_public_inputs_conflict_across_accounts_in_both_orders() {
    for enter_first in [true, false] {
        let fixture = Fixture::new();
        let original = sent(2);
        let point = original.spends[0];
        let request = Request {
            kind: Kind::Enter,
            destination: "fixture-private-recipient".into(),
            amount: 100,
            leaves: Vec::new(),
        };
        let enter = Entry::intent(
            "enter-shared".into(),
            &request,
            tenrai_primitives::Hash384([3; 48]),
            3,
            100,
            vec![PublicInput {
                transaction: point.transaction_id.to_hex(),
                index: point.output_index,
                amount: 100_000_000,
            }],
            Vec::new(),
            100,
            2,
        )
        .unwrap();
        let mut public = original;
        public.account = 1;
        if enter_first {
            fixture.journal_scope(0).prepare(enter).unwrap();
            assert!(fixture.journal_scope(1).reserve_public(&[public]).is_err());
            assert!(
                fixture
                    .journal_scope(1)
                    .public_reservations()
                    .unwrap()
                    .contains(&point)
            );
        } else {
            fixture
                .journal_scope(1)
                .reserve_public(&[public.clone()])
                .unwrap();
            assert!(fixture.journal_scope(0).prepare(enter).is_err());
            assert_eq!(fixture.journal_scope(0).public_pending().unwrap(), [public]);
        }
    }
}
#[test]
fn public_and_private_methods_share_one_scoped_immutable_request_id() {
    let fixture = Fixture::new();
    fixture.journal_scope(0).prepare(intent(1)).unwrap();
    let fp = digest(b"test-public-intent", b"one");
    assert!(
        fixture
            .journal_scope(0)
            .bind_public_request("request-1", &fp, &[])
            .is_err(),
        "changing RPC method cannot reinterpret an existing private ID as a new payment"
    );
    assert!(
        fixture
            .journal_scope(1)
            .public_request_recovery("request-1", &fp)
            .unwrap()
            .is_none()
    );
    fixture
        .journal_scope(1)
        .bind_public_request("request-1", &fp, &[])
        .unwrap();
    assert_eq!(
        fixture
            .journal_scope(0)
            .lookup("request-1")
            .unwrap()
            .unwrap()
            .account,
        0
    );
}

#[test]
fn thousands_of_closed_signed_public_originals_keep_thin_receipts_without_raw_wires() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    // Exercise allocation and decoding at the storage boundary.
    // RPC closure still requires the authenticated source-closure capability.
    let mut head = vec![0; 258];
    head[..48].copy_from_slice(&[7; 48]);
    head[48..50].copy_from_slice(&2u16.to_be_bytes());
    head[50..58].copy_from_slice(&3u64.to_be_bytes());
    let fp = digest(b"test-public-gc", b"one");
    for n in 0..1024 {
        let original = sent(n + 100);
        let id = format!("closed-public-{n}");
        journal.bind_public_request(&id, &fp, &[]).unwrap();
        journal
            .append_public_request(&id, &fp, std::slice::from_ref(&original))
            .unwrap();
        let artifact = digest(
            b"TRAI/WALLET/PUBLIC-ARTIFACT",
            &original.request_artifact().unwrap(),
        );
        let key = digest(
            b"TRAI/WALLET/PUBLIC-CLOSED-KEY",
            original.transaction_id.as_bytes(),
        );
        journal
            .aux(&key, &[], std::slice::from_ref(&artifact), |_, meta, _| {
                meta.public_active.retain(|h| *h != artifact);
                let row = PublicClosedReceipt::from_original(
                    meta.id.clone(),
                    &original,
                    head.clone(),
                    ClosedOutcome::Finalized { height: 3 },
                )?;
                Ok(((), Some(journal.seal(&row, MAX_META)?)))
            })
            .unwrap();
        let recovered = journal.public_request_recovery(&id, &fp).unwrap().unwrap();
        assert_eq!(recovered.len(), 1);
        let PublicRecovery::Closed(receipt) = &recovered[0] else {
            panic!("thin closed summary")
        };
        receipt.matches(&original).unwrap();
        assert!(journal.public_original(receipt).unwrap().is_none());
    }
    journal
        .with_db(|db, _| {
            let count: u64 =
                db.query_row("SELECT COUNT(*) FROM private_artifacts", [], |r| r.get(0))?;
            assert_eq!(count, 0);
            Ok(())
        })
        .unwrap();
}
