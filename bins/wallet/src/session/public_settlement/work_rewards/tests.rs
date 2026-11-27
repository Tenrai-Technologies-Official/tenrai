use super::*;
use crate::session::public_settlement::tests::{fixture::Proofs, harness::Harness};
fn block() -> Hash384 {
    Hash384([77; 48])
}
fn lock() -> SpendLock {
    SpendLock::key_mldsa65([9; 40]).unwrap()
}
fn source(variant: u8) -> Proofs {
    Proofs::new(9, |_| {
        if variant == 1 {
            return vec![];
        }
        let point = tenrai_traidag::work_reward_outpoint(Hash384([1; 48]), block());
        vec![
            tenrai_traidag::UtxoRecord::new(
                point,
                if variant == 5 { u128::MAX } else { 42_000_000 },
                if variant == 3 {
                    SpendLock::key_mldsa65([8; 40]).unwrap()
                } else {
                    lock()
                },
                match variant {
                    4 => 0,
                    6 => 10,
                    _ => 2,
                },
                if variant == 2 {
                    tenrai_traidag::UtxoSource::Regular
                } else {
                    tenrai_traidag::UtxoSource::WorkReward
                },
            )
            .unwrap(),
        ]
    })
}
#[tokio::test]
async fn genuine_current_qc_proves_an_old_unspent_work_reward_without_body_history() {
    let harness = Harness::new(source(0)).await;
    let mut session = harness.session().await;
    let doc = session
        .work_reward_evidence(
            &block().to_hex(),
            Some(&hex::encode(lock().as_bytes())),
            None,
            9,
        )
        .await
        .unwrap();
    let value = serde_json::to_value(doc).unwrap();
    assert_eq!(value["evidence"], "unspent");
    assert_eq!(value["reward"]["amount_atoms"], "42000000");
    assert_eq!(value["reward"]["source"], "work_reward");
    assert_eq!(value["reward"]["created_finalized_height"], 2);
    assert_eq!(value["reward"]["mature_at_height"], 2);
    assert_eq!(value["reward"]["confirmations"], 8);
    assert_eq!(value["anchor"]["height"], 9);
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn authenticated_absence_is_unknown_and_never_historical_failure() {
    let harness = Harness::new(source(1)).await;
    let mut session = harness.session().await;
    let value = serde_json::to_value(
        session
            .work_reward_evidence(
                &block().to_hex(),
                Some(&hex::encode(lock().as_bytes())),
                None,
                0,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["evidence"], "unknown");
    assert!(value["reward"].is_null());
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn even_genuine_qc_records_cannot_substitute_wrong_work_source_lock_height_or_pool_amount() {
    for variant in [2, 3, 4, 5, 6] {
        let harness = Harness::new(source(variant)).await;
        let mut session = harness.session().await;
        assert!(
            session
                .work_reward_evidence(
                    &block().to_hex(),
                    Some(&hex::encode(lock().as_bytes())),
                    None,
                    0
                )
                .await
                .is_err(),
            "{variant}"
        );
        assert_eq!(harness.posts(), 0);
    }
}
#[tokio::test]
async fn a_pinned_resigned_wrong_proof_key_is_not_a_reward_or_an_absence() {
    let harness = Harness::new(source(0)).await;
    harness.poison_presence(|value| {
        value["proofs"][0]["outpoint"]["output_index"] = serde_json::json!(1)
    });
    let mut session = harness.session().await;
    assert!(
        session
            .work_reward_evidence(
                &block().to_hex(),
                Some(&hex::encode(lock().as_bytes())),
                None,
                0
            )
            .await
            .is_err()
    );
    assert_eq!(harness.posts(), 0);
}
#[tokio::test]
async fn minimum_certified_height_and_locked_key_gate_are_explicit_retry_or_lock_errors() {
    let harness = Harness::new(source(0)).await;
    let mut session = harness.session().await;
    assert!(
        session
            .work_reward_evidence(
                &block().to_hex(),
                Some(&hex::encode(lock().as_bytes())),
                None,
                10
            )
            .await
            .unwrap_err()
            .downcast_ref::<RewardEvidencePending>()
            .is_some()
    );
    assert_eq!(harness.cuts(), 0);
    session.wallet.lock();
    assert!(
        session
            .work_reward_evidence(
                &block().to_hex(),
                Some(&hex::encode(lock().as_bytes())),
                None,
                0
            )
            .await
            .unwrap_err()
            .downcast_ref::<crate::signing::WalletLocked>()
            .is_some()
    );
    assert_eq!(harness.cuts(), 0);
    assert_eq!(harness.posts(), 0);
}
