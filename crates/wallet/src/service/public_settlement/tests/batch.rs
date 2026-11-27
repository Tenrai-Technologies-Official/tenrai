use super::*;
#[tokio::test]
async fn one_certified_batch_head_is_reused_and_never_accepts_another_presence_root() {
    let source = Proofs::new(9, |sent| {
        vec![output(sent, 0, 90_000_000, 2, UtxoSource::Regular)]
    });
    fn another_root(value: &mut Value) {
        value["anchor"]["state_root"] = json!(Hash384([95; 48]).to_hex());
    }
    let answers = vec![
        Reply::Cut(9, source.cut.clone()),
        Reply::Presence {
            source: source.clone(),
            poison: None,
        },
        Reply::Presence {
            source: source.clone(),
            poison: Some(another_root),
        },
    ];
    let server = Server::start(source.sent.chain_id, answers).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = verifier
        .head_with_budget(&server.service, 9, &mut budget)
        .await
        .unwrap()
        .unwrap();
    let result = verifier
        .closure_at_with_budget(&server.service, &source.sent, head, &mut budget)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        result.outcome(),
        PublicClosureOutcome::Finalized { height: 2 }
    );
    assert!(
        verifier
            .closure_at_with_budget(&server.service, &source.sent, head, &mut budget)
            .await
            .is_err()
    );
    assert_eq!(
        server.finish().await,
        3,
        "two coverage queries share one genuine QC fetch"
    );
}
#[tokio::test]
async fn typed_capability_binds_outbox_removal_to_the_exact_original_and_preserves_unknown() {
    for missing in [false, true] {
        let source = Proofs::new(9, |sent| {
            if missing {
                vec![input(sent, 0)]
            } else {
                vec![input(sent, 0), input(sent, 1)]
            }
        });
        let server = Server::start(source.sent.chain_id, replies(&source, true)).await;
        let proof = PublicSendVerifier::new(source.trust)
            .unwrap()
            .closure(&server.service, &source.sent, 9)
            .await
            .unwrap()
            .unwrap();
        let mut changed = source.sent.clone();
        let last = changed.wire.len() - 1;
        changed.wire[last] ^= 1;
        let mut bad = crate::Outbox::default();
        bad.add(changed).unwrap();
        assert!(bad.settle_verified(&proof).is_err());
        assert_eq!(bad.reserved_on_chain(source.sent.chain_id).len(), 2);
        let mut outbox = crate::Outbox::default();
        outbox.add(source.sent.clone()).unwrap();
        let (original, outcome) = outbox.settle_verified(&proof).unwrap().unwrap();
        assert_eq!(original, source.sent);
        assert_eq!(
            outcome,
            if missing {
                crate::Settlement::Unknown
            } else {
                crate::Settlement::Expired
            }
        );
        assert!(outbox.reserved_on_chain(source.sent.chain_id).is_empty());
        assert!(outbox.settle_verified(&proof).unwrap().is_none());
        assert_eq!(server.finish().await, 3);
    }
}
#[tokio::test]
async fn an_opaque_head_from_another_uninitialized_verifier_cannot_authorize_coverage() {
    let source = Proofs::new(9, |_| vec![]);
    let server = Server::start(
        source.sent.chain_id,
        vec![Reply::Cut(9, source.cut.clone())],
    )
    .await;
    let mut verified = PublicSendVerifier::new(source.trust).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = verified
        .head_with_budget(&server.service, 9, &mut budget)
        .await
        .unwrap()
        .unwrap();
    let other = PublicSendVerifier::new(source.trust).unwrap();
    assert!(
        other
            .closure_at_with_budget(&server.service, &source.sent, head, &mut budget)
            .await
            .is_err()
    );
    assert_eq!(
        server.finish().await,
        1,
        "no input request is sent for an unbound head"
    );
}
