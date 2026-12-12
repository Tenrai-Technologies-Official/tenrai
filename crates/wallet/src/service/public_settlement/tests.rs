use super::*;
use serde_json::{Value, json};
use std::time::Duration;
mod batch;
mod bridges;
mod fixture;
mod http;
mod registration;
use fixture::{Basis, Proofs, input, output};
use http::{Reply, Server, replies};
#[tokio::test]
async fn exact_output_membership_under_genuine_quorum_settles_the_local_artifact() {
    for height in [2, 9] {
        let source = Proofs::new(height, |sent| {
            vec![output(sent, 1, 90_000_000, 2, UtxoSource::Regular)]
        });
        let server = Server::start(source.sent.chain_id, replies(&source, false)).await;
        let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
        let result = verifier
            .closure(&server.service, &source.sent, height)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.sent(), &source.sent);
        assert_eq!(result.head(), source.head);
        assert_eq!(
            result.outcome(),
            PublicClosureOutcome::Finalized { height: 2 }
        );
        assert_eq!(server.finish().await, 2);
    }
}
#[tokio::test]
async fn expiry_requires_all_exact_inputs_and_a_strictly_later_certified_height() {
    for missing in [None, Some(0), Some(1)] {
        let source = Proofs::new(9, |sent| {
            (0..2)
                .filter(|index| Some(*index) != missing)
                .map(|index| input(sent, index))
                .collect()
        });
        let server = Server::start(source.sent.chain_id, replies(&source, true)).await;
        let result = PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 9)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.outcome(),
            if missing.is_none() {
                PublicClosureOutcome::ExpiredUnused
            } else {
                PublicClosureOutcome::Unknown
            }
        );
        assert_eq!(server.finish().await, 3);
    }
    let source = Proofs::new(8, |sent| vec![input(sent, 0), input(sent, 1)]);
    let server = Server::start(source.sent.chain_id, replies(&source, false)).await;
    assert!(
        PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 8)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        server.finish().await,
        2,
        "expiry-boundary poll must not request input-release evidence"
    );
}
#[tokio::test]
async fn a_certified_output_still_must_match_value_lock_source_and_signed_validity() {
    for variant in 0..6 {
        let source = Proofs::new(9, |sent| {
            let amount = if variant == 0 { 89_999_999 } else { 90_000_000 };
            let source = if variant == 1 {
                UtxoSource::WorkReward
            } else {
                UtxoSource::Regular
            };
            let height = match variant {
                2 => 1,
                3 => 9,
                5 => 10,
                _ => 2,
            };
            let mut record = output(sent, 0, amount, height, source);
            if variant == 4 {
                record = UtxoRecord::new(
                    record.outpoint(),
                    record.amount(),
                    tenrai_primitives::SpendLock::key_mldsa65([8; 40]).unwrap(),
                    2,
                    UtxoSource::Regular,
                )
                .unwrap();
            }
            vec![record]
        });
        let server = Server::start(source.sent.chain_id, replies(&source, false)).await;
        assert!(
            PublicSendVerifier::new(source.trust)
                .unwrap()
                .closure(&server.service, &source.sent, 9)
                .await
                .is_err(),
            "{variant}"
        );
        assert_eq!(server.finish().await, 2);
    }
}
fn wrong_network(value: &mut Value) {
    value["network"] = json!("mainnet");
}
fn wrong_chain(value: &mut Value) {
    value["chain_id"] = json!(Hash384([99; 48]).to_hex());
}
fn wrong_anchor(value: &mut Value) {
    value["anchor"]["height"] = json!(10);
}
fn wrong_state(value: &mut Value) {
    let text = value["state_commitment"].as_str().unwrap();
    let mut bytes = hex::decode(text).unwrap();
    bytes[10] ^= 1;
    value["state_commitment"] = json!(hex::encode(bytes));
}
fn missing_proof(value: &mut Value) {
    value["proofs"].as_array_mut().unwrap().pop();
}
fn duplicate_proof(value: &mut Value) {
    let row = value["proofs"][0].clone();
    value["proofs"][1] = row;
}
fn wrong_point(value: &mut Value) {
    value["proofs"][0]["outpoint"]["output_index"] = json!(99);
}
fn tamper_proof(value: &mut Value) {
    let text = value["proofs"][0]["proof"].as_str().unwrap();
    let mut bytes = hex::decode(text).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    value["proofs"][0]["proof"] = json!(hex::encode(bytes));
}
fn omit_null_record(value: &mut Value) {
    value["proofs"][0].as_object_mut().unwrap().remove("record");
}
#[tokio::test]
async fn pinned_http_signature_cannot_replace_missing_or_poisoned_state_evidence() {
    let poisons: [fn(&mut Value); 9] = [
        wrong_network,
        wrong_chain,
        wrong_anchor,
        wrong_state,
        missing_proof,
        duplicate_proof,
        wrong_point,
        tamper_proof,
        omit_null_record,
    ];
    for (index, poison) in poisons.into_iter().enumerate() {
        let source = Proofs::new(9, |sent| vec![input(sent, 0), input(sent, 1)]);
        let mut answers = replies(&source, false);
        answers[1] = Reply::Presence {
            source: source.clone(),
            poison: Some(poison),
        };
        let server = Server::start(source.sent.chain_id, answers).await;
        assert!(
            PublicSendVerifier::new(source.trust)
                .unwrap()
                .closure(&server.service, &source.sent, 9)
                .await
                .is_err(),
            "{index}"
        );
        assert_eq!(server.finish().await, 2);
    }
}
#[tokio::test]
async fn a_subset_of_expired_input_proofs_never_produces_a_release_capability() {
    let source = Proofs::new(9, |sent| vec![input(sent, 0), input(sent, 1)]);
    let mut answers = replies(&source, true);
    answers[2] = Reply::Presence {
        source: source.clone(),
        poison: Some(missing_proof),
    };
    let server = Server::start(source.sent.chain_id, answers).await;
    assert!(
        PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 9)
            .await
            .is_err()
    );
    assert_eq!(server.finish().await, 3);
}
#[tokio::test]
async fn a_locator_or_resigned_json_never_replaces_a_canonical_quorum_proof() {
    for variant in 0..5 {
        let source = Proofs::new(9, |_| vec![]);
        let mut answer = source.cut.clone();
        match variant {
            0 => answer["height"] = json!(8),
            1 => {
                let mut bytes = hex::decode(answer["proof"].as_str().unwrap()).unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                answer["proof"] = json!(hex::encode(bytes));
            }
            2 => answer["proof"] = json!(format!("{}00", answer["proof"].as_str().unwrap())),
            3 => answer["proof"] = json!(answer["proof"].as_str().unwrap().to_uppercase()),
            _ => answer["proof"] = json!("00".repeat(MAX_PROOF_BYTES + 1)),
        }
        let server = Server::start(source.sent.chain_id, vec![Reply::Cut(9, answer)]).await;
        assert!(
            PublicSendVerifier::new(source.trust)
                .unwrap()
                .closure(&server.service, &source.sent, 9)
                .await
                .is_err(),
            "{variant}"
        );
        assert_eq!(server.finish().await, 1);
    }
}
#[tokio::test]
async fn no_pin_foreign_chain_or_substituted_artifact_cannot_obtain_a_capability() {
    let source = Proofs::new(9, |_| vec![]);
    let server = Server::start(source.sent.chain_id, vec![]).await;
    let mut no_pin = server.service.clone();
    no_pin.trust = None;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    assert!(verifier.closure(&no_pin, &source.sent, 9).await.is_err());
    let mut foreign_pin = server.service.clone();
    foreign_pin.trust.as_mut().unwrap().chain_id = Hash384([9; 48]);
    assert!(
        verifier
            .closure(&foreign_pin, &source.sent, 9)
            .await
            .is_err()
    );
    let mut sent = source.sent.clone();
    sent.chain_id = Hash384([9; 48]);
    assert!(verifier.closure(&server.service, &sent, 9).await.is_err());
    let mut sent = source.sent.clone();
    sent.spends.pop();
    assert!(verifier.closure(&server.service, &sent, 9).await.is_err());
    let mut sent = source.sent.clone();
    sent.valid_until += 1;
    assert!(verifier.closure(&server.service, &sent, 9).await.is_err());
    let mut sent = source.sent.clone();
    sent.wire.push(0);
    assert!(verifier.closure(&server.service, &sent, 9).await.is_err());
    assert_eq!(server.finish().await, 0);
}
#[test]
fn pure_closed_input_classifier_refuses_duplicates_reordering_foreign_and_future_records() {
    let source = Proofs::new(9, |_| vec![]);
    let wire = source.sent.public_transaction().unwrap();
    let covered = vec![
        (source.sent.spends[0], Some(input(&source.sent, 0))),
        (source.sent.spends[1], Some(input(&source.sent, 1))),
    ];
    assert_eq!(
        closed_inputs(&wire, source.head, &covered).unwrap(),
        Some(PublicClosureOutcome::ExpiredUnused)
    );
    assert!(closed_inputs(&wire, source.head, &covered[..1]).is_err());
    let mut bad = covered.clone();
    bad.reverse();
    assert!(closed_inputs(&wire, source.head, &bad).is_err());
    let mut bad = covered.clone();
    bad[1] = bad[0];
    assert!(closed_inputs(&wire, source.head, &bad).is_err());
    let mut bad = covered.clone();
    bad[0].1 = Some(input(&source.sent, 1));
    assert!(closed_inputs(&wire, source.head, &bad).is_err());
    let mut bad = covered.clone();
    let old = bad[0].1.unwrap();
    bad[0].1 = Some(
        UtxoRecord::new(
            old.outpoint(),
            old.amount(),
            old.lock(),
            10,
            UtxoSource::Regular,
        )
        .unwrap(),
    );
    assert!(closed_inputs(&wire, source.head, &bad).is_err());
    let boundary = Proofs::new(8, |_| vec![]);
    assert_eq!(closed_inputs(&wire, boundary.head, &[]).unwrap(), None);
}
#[tokio::test]
async fn a_long_history_broken_off_midway_goes_on_from_the_stored_anchor_after_a_restart() {
    const EPOCHS: usize = 40;
    const FIRST: usize = 25;
    let (source, mut answers) = bridges::chain(EPOCHS);
    let rest = answers.split_off(FIRST);
    // The first service answers 25 bridges, then one that names another source.
    answers.push(Reply::Bridge(json!({
        "api_version": 1, "source_height": 0, "target_height": 1, "bytes": "00"
    })));
    let server = Server::start(source.sent.chain_id, answers).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    assert!(
        verifier
            .closure(&server.service, &source.sent, source.head.height())
            .await
            .is_err()
    );
    let reached = verifier.finality().anchor().head().height();
    assert!(reached > 0, "the verified bridges before the break stay");
    server.finish().await;

    // The anchor reached goes through its stored record, as across a wallet restart.
    let record = verifier.finality().anchor_record();
    let tracker = FinalityTracker::from_authenticated_record(source.trust, &record).unwrap();
    assert_eq!(tracker, verifier.finality());
    assert!(FinalityTracker::from_authenticated_record(source.trust, &record[1..]).is_err());
    let mut other = record.clone();
    other[0] ^= 1;
    assert!(
        FinalityTracker::from_authenticated_record(source.trust, &other).is_err(),
        "an anchor of another Genesis is refused"
    );
    let mut restarted = PublicSendVerifier::from_finality(source.trust, tracker).unwrap();
    let server = Server::start(source.sent.chain_id, rest).await;
    let result = restarted
        .closure(&server.service, &source.sent, source.head.height())
        .await
        .unwrap()
        .expect("the rest of the long history settles in one poll");
    assert_eq!(result.outcome(), PublicClosureOutcome::ExpiredUnused);
    assert_eq!(result.head(), source.head);
    server.finish().await;
}
#[tokio::test]
async fn a_poll_whose_time_is_up_takes_no_bridge_and_keeps_its_anchor() {
    let (source, answers) = bridges::chain(2);
    let server = Server::start(source.sent.chain_id, answers).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let before = verifier.finality();
    let mut spent = FinalityPollBudget::lasting(Duration::ZERO);
    assert!(
        verifier
            .head_with_budget(&server.service, source.head.height(), &mut spent)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(verifier.finality(), before);
    let result = verifier
        .closure(&server.service, &source.sent, source.head.height())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.head(), source.head);
    server.finish().await;
}
#[tokio::test]
async fn one_answer_that_crosses_more_epoch_ends_than_a_poll_settles_at_once() {
    let (source, answers) = bridges::chain_in_one_answer(9);
    let server = Server::start(source.sent.chain_id, answers).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let result = verifier
        .closure(&server.service, &source.sent, source.head.height())
        .await
        .unwrap()
        .expect("one bridge answer reaches the head's epoch");
    assert_eq!(result.outcome(), PublicClosureOutcome::ExpiredUnused);
    assert_eq!(result.head(), source.head);
    assert_eq!(server.finish().await, 4);
}
#[tokio::test]
async fn bridge_metadata_or_bytes_cannot_move_the_verified_frontier() {
    for variant in 0..4 {
        let (source, mut answers) = bridges::chain(1);
        let Reply::Bridge(value) = &mut answers[0] else {
            unreachable!()
        };
        match variant {
            0 => value["source_height"] = json!(1),
            1 => value["target_height"] = json!(source.head.height()),
            2 => value["target_height"] = json!(0),
            _ => value["bytes"] = json!(format!("{}00", value["bytes"].as_str().unwrap())),
        }
        let server = Server::start(source.sent.chain_id, answers.drain(..1).collect()).await;
        let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
        assert!(
            verifier
                .closure(&server.service, &source.sent, source.head.height())
                .await
                .is_err(),
            "{variant}"
        );
        assert_eq!(verifier.tracker.anchor().head().height(), 0);
        assert_eq!(server.finish().await, 1);
    }
}

#[tokio::test]
async fn a_second_genuine_quorum_at_the_same_height_cannot_replace_the_known_head() {
    let source = Proofs::new(9, |sent| vec![input(sent, 0), input(sent, 1)]);
    let conflict = Proofs::new(9, |sent| vec![input(sent, 0)]);
    assert_ne!(source.head, conflict.head);
    assert_eq!(source.sent, conflict.sent);
    let mut answers = replies(&source, true);
    answers.push(Reply::Cut(9, conflict.cut));
    let server = Server::start(source.sent.chain_id, answers).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    assert_eq!(
        verifier
            .closure(&server.service, &source.sent, 9)
            .await
            .unwrap()
            .unwrap()
            .outcome(),
        PublicClosureOutcome::ExpiredUnused
    );
    assert!(
        verifier
            .closure(&server.service, &source.sent, 9)
            .await
            .is_err()
    );
    assert!(
        verifier.halted,
        "a genuine conflicting quorum must halt this verifier"
    );
    assert!(
        verifier
            .closure(&server.service, &source.sent, 9)
            .await
            .is_err()
    );
    assert!(
        verifier
            .closure(&server.service, &source.sent, 8)
            .await
            .is_err()
    );
    assert_eq!(server.finish().await, 4);
}
fn funding_change(sent: &Sent) -> UtxoRecord {
    let frame = sent.registration_frame().unwrap().unwrap();
    let output = frame.funding().body().outputs()[0];
    UtxoRecord::new(
        tenrai_wire::OutPoint {
            transaction_id: sent.transaction_id,
            output_index: 0,
        },
        output.amount,
        output.lock,
        2,
        UtxoSource::Regular,
    )
    .unwrap()
}
#[tokio::test]
async fn paid_registration_change_never_proves_which_complete_frame_executed() {
    let source = Proofs::paid(2, |sent| vec![funding_change(sent)]);
    let server = Server::start(
        source.sent.chain_id,
        vec![Reply::Cut(2, source.cut.clone())],
    )
    .await;
    assert!(
        PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 2)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(server.finish().await, 1);
    for unused in [false, true] {
        let source = Proofs::paid(9, |sent| {
            if unused {
                vec![input(sent, 0)]
            } else {
                vec![funding_change(sent)]
            }
        });
        let server = Server::start(source.sent.chain_id, replies(&source, false)).await;
        let result = PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 9)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.outcome(),
            if unused {
                PublicClosureOutcome::ExpiredUnused
            } else {
                PublicClosureOutcome::Unknown
            }
        );
        assert_eq!(
            server.finish().await,
            2,
            "paid closure queries source coverage only"
        );
    }
}
