use super::*;
use crate::{
    FinalizedTransactionLocation, FinalizedTransactionOutcome, FinalizedTransactionRecord,
};
use std::{cell::Cell, rc::Rc};

#[test]
fn a_failed_monetary_install_sync_publishes_nothing_and_retry_applies_once() {
    let (profile, bundle, nodes, genesis) = fixture();
    let path = test_directory("fault-monetary-sync-retry");
    let transaction_id = Hash384([0x71; 48]);
    let work_id = Hash384([0x72; 48]);
    let (request, receipt, before) = {
        let store = open(&path, profile, &bundle, &nodes);
        let before = money(&store, genesis, profile);
        let request =
            super::super::validated_install_tests::validated_height_one_request_with_execution(
                &store,
                profile,
                &bundle,
                vec![work_id],
            );
        let head = tenrai_traidag::FinalizedHead::from_candidate(request.certified().candidate());
        let receipt = FinalizedTransactionRecord::new(
            transaction_id,
            FinalizedTransactionLocation::new(
                head.height(),
                head.cut_id(),
                head.state_root(),
                head.validator_set_id(),
                work_id,
            ),
            FinalizedTransactionOutcome::Applied,
        );
        // The checked emission transition and its terminal record must become visible together.
        // The node suite covers signed payments.
        let request = request.with_finalized_transaction_records(vec![receipt]);
        let checked = store
            .check_validated_cut(
                genesis,
                profile.into(),
                request.clone(),
                validated_install_limits(),
            )
            .unwrap();
        let other_path = test_directory("checked-cut-store");
        let other = open(&other_path, profile, &bundle, &nodes);
        assert!(matches!(
            other.install_checked_cut(&checked),
            Err(CertifiedCutInstallError::CheckedStoreMismatch)
        ));
        assert_same_money(&before, &money(&other, genesis, profile), "different store");
        drop(other);
        crate::rocks::test_support::remove_test_directory(other_path);
        let sequence = store.db.latest_sequence_number();
        let columns = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .map(|column| count(&store, column))
            .collect::<Vec<_>>();
        let reached_sync = Rc::new(Cell::new(false));
        let reached = Rc::clone(&reached_sync);
        crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
            assert!(hook.borrow().is_none());
            *hook.borrow_mut() = Some(Box::new(move || {
                reached.set(true);
                Err(crate::StoreError::Io(std::io::Error::other(
                    "monetary install sync failure",
                )))
            }));
        });
        assert!(matches!(
            store.install_checked_cut(&checked),
            Err(CertifiedCutInstallError::Storage(crate::StoreError::Io(_)))
        ));
        assert!(
            reached_sync.get(),
            "the real install must reach the durability barrier"
        );
        assert_eq!(store.db.latest_sequence_number(), sequence);
        assert_same_money(&before, &money(&store, genesis, profile), "failed sync");
        assert_eq!(
            store
                .finalized_transaction_location(transaction_id)
                .unwrap(),
            None
        );
        assert!(
            store
                .finalized_transaction_locations_at_height(1, None, 8)
                .unwrap()
                .records()
                .is_empty()
        );
        let after = schema::COLUMN_FAMILY_NAMES
            .into_iter()
            .map(|column| count(&store, column))
            .collect::<Vec<_>>();
        assert_eq!(
            columns, after,
            "no install record may escape the failed batch"
        );
        (request, receipt, before)
    };
    let expected = {
        let store = open(&path, profile, &bundle, &nodes);
        assert_same_money(
            &before,
            &money(&store, genesis, profile),
            "reopen after failed sync",
        );
        assert_eq!(
            store
                .finalized_transaction_location(transaction_id)
                .unwrap(),
            None
        );
        let checked = store
            .check_validated_cut(
                genesis,
                profile.into(),
                request.clone(),
                validated_install_limits(),
            )
            .unwrap();
        store.install_checked_cut(&checked).unwrap();
        let expected = money(&store, genesis, profile);
        assert_eq!(expected.head.height(), 1);
        assert_eq!(expected.schedule_height, 1);
        assert!(
            expected.minted > before.minted,
            "the retry must really issue the scheduled stake subsidy"
        );
        assert!(expected.stake_reserve > before.stake_reserve);
        assert_eq!(
            store
                .finalized_transaction_location(transaction_id)
                .unwrap(),
            Some(receipt)
        );
        assert_eq!(
            store
                .finalized_transaction_locations_at_height(1, None, 8)
                .unwrap()
                .records(),
            &[receipt]
        );
        assert!(matches!(
            store.install_checked_cut(&checked),
            Err(CertifiedCutInstallError::Replay)
        ));
        assert_same_money(
            &expected,
            &money(&store, genesis, profile),
            "repeated successful install",
        );
        assert_eq!(
            store
                .finalized_transaction_locations_at_height(1, None, 8)
                .unwrap()
                .records(),
            &[receipt]
        );
        expected
    };
    let store = open(&path, profile, &bundle, &nodes);
    assert_same_money(
        &expected,
        &money(&store, genesis, profile),
        "reopen after retry",
    );
    assert_eq!(
        store
            .finalized_transaction_location(transaction_id)
            .unwrap(),
        Some(receipt)
    );
    assert_eq!(
        store
            .finalized_transaction_locations_at_height(1, None, 8)
            .unwrap()
            .records(),
        &[receipt]
    );
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}
