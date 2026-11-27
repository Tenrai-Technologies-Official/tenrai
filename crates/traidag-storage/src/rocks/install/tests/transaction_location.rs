use super::validated_install_tests::{
    validated_height_one_request_with_execution, validated_install_limits,
};
use super::*;
use super::{bundle_and_nodes, hash, test_directory};
use crate::{
    CertifiedCutInstallError, FinalizedTransactionLocation, FinalizedTransactionLocationStoreError,
    FinalizedTransactionOutcome, FinalizedTransactionRecord,
};

fn record(
    request: &ValidatedCutInstall,
    transaction_id: Hash384,
    work_id: Hash384,
    outcome: FinalizedTransactionOutcome,
) -> FinalizedTransactionRecord {
    let finalized = FinalizedHead::decode_record(&request.certified().head().encode()).unwrap();
    FinalizedTransactionRecord::new(
        transaction_id,
        FinalizedTransactionLocation::new(
            finalized.height(),
            finalized.cut_id(),
            finalized.state_root(),
            finalized.validator_set_id(),
            work_id,
        ),
        outcome,
    )
}

#[test]
fn terminal_locations_install_atomically_reopen_and_prune_by_height() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("transaction-location-install");
    let first_work = hash(20);
    let second_work = hash(21);
    let first_transaction = hash(30);
    let second_transaction = hash(31);

    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request = validated_height_one_request_with_execution(
            &store,
            profile,
            &bundle,
            vec![first_work, second_work],
        );
        let first = record(
            &request,
            first_transaction,
            first_work,
            FinalizedTransactionOutcome::Applied,
        );
        let second = record(
            &request,
            second_transaction,
            second_work,
            FinalizedTransactionOutcome::Conflict,
        );
        let request = request.with_finalized_transaction_records(vec![first, second]);

        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();
        assert_eq!(
            store
                .finalized_transaction_location(first_transaction)
                .unwrap(),
            Some(first)
        );
        assert_eq!(
            store
                .finalized_transaction_location(second_transaction)
                .unwrap(),
            Some(second)
        );
        let page = store
            .finalized_transaction_locations_at_height(1, None, 8)
            .unwrap();
        assert_eq!(page.records(), &[first, second]);
        assert_eq!(page.next_after(), None);
    }

    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        assert!(
            store
                .finalized_transaction_location(first_transaction)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .prune_finalized_transaction_locations_before(2, 1)
                .unwrap()
                .pruned_records(),
            1
        );
        assert_eq!(
            store
                .prune_finalized_transaction_locations_before(2, 1)
                .unwrap()
                .pruned_records(),
            1
        );
        assert_eq!(
            store
                .prune_finalized_transaction_locations_before(2, 1)
                .unwrap()
                .pruned_records(),
            0
        );
        assert_eq!(
            store
                .finalized_transaction_location(first_transaction)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .finalized_transaction_location(second_transaction)
                .unwrap(),
            None
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn invalid_location_cannot_publish_a_cut_or_partial_index() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("transaction-location-atomic");
    let transaction_id = hash(40);

    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request =
            validated_height_one_request_with_execution(&store, profile, &bundle, vec![hash(41)]);
        let invalid = record(
            &request,
            transaction_id,
            hash(42),
            FinalizedTransactionOutcome::Applied,
        );
        let request = request.with_finalized_transaction_records(vec![invalid]);

        assert!(matches!(
            store.install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits()
            ),
            Err(ValidatedCutInstallError::Persistence(
                CertifiedCutInstallError::TransactionLocationWork
            ))
        ));
        assert_eq!(
            store
                .finalized_state(genesis, profile.into())
                .unwrap()
                .head()
                .height(),
            0
        );
        assert_eq!(
            store
                .finalized_transaction_location(transaction_id)
                .unwrap(),
            None
        );
    }
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn missing_reverse_index_fails_closed() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("transaction-location-integrity");
    let work_id = hash(50);
    let transaction_id = hash(51);

    {
        let store =
            TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
        let request =
            validated_height_one_request_with_execution(&store, profile, &bundle, vec![work_id]);
        let location = record(
            &request,
            transaction_id,
            work_id,
            FinalizedTransactionOutcome::NoEffect,
        );
        let request = request.with_finalized_transaction_records(vec![location]);
        store
            .install_validated_cut(
                genesis,
                profile.into(),
                &request,
                validated_install_limits(),
            )
            .unwrap();

        let mut key = [0_u8; 56];
        key[0..8].copy_from_slice(&1_u64.to_be_bytes());
        key[8..].copy_from_slice(transaction_id.as_bytes());
        store
            .db
            .delete_cf(&store.cf(schema::CF_TX_LOCATION_HEIGHT).unwrap(), key)
            .unwrap();
        assert!(matches!(
            store.finalized_transaction_location(transaction_id),
            Err(FinalizedTransactionLocationStoreError::HeightIndexMissing)
        ));
    }
    let _ = std::fs::remove_dir_all(path);
}
