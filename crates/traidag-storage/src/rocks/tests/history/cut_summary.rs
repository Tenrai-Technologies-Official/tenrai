use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};

fn record() -> CutSummaryRecord {
    CutSummaryRecord::new(
        1_790_383_745_407,
        vec![
            CutReward {
                block_id: Hash384([1; 48]),
                transaction_id: Hash384([2; 48]),
                output_index: 0,
                amount: 781_250_000,
                fee_claim: 0,
                subsidy_claim: 781_250_000,
                execution_height: 7,
                payable_from_height: 7,
            },
            CutReward {
                block_id: Hash384([3; 48]),
                transaction_id: Hash384([4; 48]),
                output_index: 0,
                amount: 30_048_077,
                fee_claim: 77,
                subsidy_claim: 30_048_000,
                execution_height: 7,
                payable_from_height: 9,
            },
        ],
        781_250_000,
        vec![StakePayout {
            position_id: Hash384([5; 48]),
            transaction_id: Hash384([6; 48]),
            output_index: 1,
            amount: 12_345,
        }],
    )
}

#[test]
fn a_summary_round_trips_and_rejects_damage() {
    let encoded = record().encode();
    assert_eq!(record().encoded_len(), encoded.len());
    assert_eq!(CutSummaryRecord::decode(&encoded).unwrap(), record());
    assert!(matches!(
        CutSummaryRecord::decode(&encoded[..encoded.len() - 1]),
        Err(CutSummaryError::Malformed)
    ));
    assert_eq!(
        CutSummaryRecord::decode(&encoded).unwrap().stake_rewards(),
        781_250_000
    );
    let mut foreign = encoded;
    foreign[1] = 9;
    assert!(matches!(
        CutSummaryRecord::decode(&foreign),
        Err(CutSummaryError::UnsupportedVersion(9))
    ));
}

#[test]
fn a_stored_summary_survives_reopening_the_store() {
    let path = test_directory("cut-summary");
    let genesis = {
        let (store, genesis, ..) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
        assert!(store.cut_summary(7).unwrap().is_none());
        store
            .db
            .put_cf(
                &store.cf(schema::CF_CUT_SUMMARY).unwrap(),
                7_u64.to_be_bytes(),
                record().encode(),
            )
            .unwrap();
        genesis
    };
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(store.cut_summary(7).unwrap(), Some(record()));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_summary_rejects_a_missing_stake_section() {
    let encoded = record().encode();
    let truncated = &encoded[..encoded.len() - STAKE_HEADER_BYTES];
    assert!(matches!(
        CutSummaryRecord::decode(truncated),
        Err(CutSummaryError::Malformed)
    ));
}

#[test]
fn a_summary_rejects_a_reward_with_inconsistent_claims() {
    let invalid = CutSummaryRecord::new(
        1,
        vec![CutReward {
            block_id: Hash384([9; 48]),
            transaction_id: Hash384([10; 48]),
            output_index: 0,
            amount: 10,
            fee_claim: 4,
            subsidy_claim: 5,
            execution_height: 1,
            payable_from_height: 1,
        }],
        0,
        Vec::new(),
    );
    assert!(matches!(
        CutSummaryRecord::decode(&invalid.encode()),
        Err(CutSummaryError::Reward)
    ));
}

#[test]
fn a_paid_work_reward_survives_reopening_the_store() {
    let path = test_directory("paid-work-reward");
    let reward = record().rewards()[1];
    let genesis = {
        let (store, genesis, ..) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
        let mut batch = rocksdb::WriteBatch::default();
        store.stage_cut_summary(&mut batch, 9, &record()).unwrap();
        store.db.write(batch).unwrap();
        assert_eq!(
            store.paid_work_reward(reward.block_id).unwrap(),
            Some(StoredWorkReward {
                settlement_height: 9,
                reward,
            })
        );
        genesis
    };
    let store = TraiDagStore::open_with_genesis(&path, genesis).unwrap();
    assert_eq!(
        store.paid_work_reward(reward.block_id).unwrap(),
        Some(StoredWorkReward {
            settlement_height: 9,
            reward,
        })
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_paid_work_reward_cannot_point_to_two_finalized_cuts() {
    let path = test_directory("paid-work-reward-conflict");
    let reward = record().rewards()[0];
    let (store, _genesis, ..) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
    let mut first = rocksdb::WriteBatch::default();
    store.stage_cut_summary(&mut first, 9, &record()).unwrap();
    store.db.write(first).unwrap();

    let conflicting = CutSummaryRecord::new(2, vec![reward], 0, Vec::new());
    let mut second = rocksdb::WriteBatch::default();
    assert!(matches!(
        store.stage_cut_summary(&mut second, 10, &conflicting),
        Err(CutSummaryError::RewardIndexConflict)
    ));
    assert_eq!(
        store.paid_work_reward(reward.block_id).unwrap(),
        Some(StoredWorkReward {
            settlement_height: 9,
            reward,
        })
    );

    drop(store);
    remove_test_directory(path);
}
