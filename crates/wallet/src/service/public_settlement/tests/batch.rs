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

fn presence_replies(source: &Proofs, count: usize) -> Vec<Reply> {
    let mut rows = vec![Reply::Cut(source.head.height(), source.cut.clone())];
    rows.extend((0..count).map(|_| Reply::Presence {
        source: source.clone(),
        poison: None,
    }));
    rows
}

#[tokio::test]
async fn a_batch_judges_every_send_as_alone_in_fewer_presence_pages() {
    let basis = Basis::new();
    let finalized = basis.sent_spending(4, 5, 8);
    let open = basis.sent_spending(6, 7, 20);
    let unused = basis.sent_spending(10, 11, 8);
    let unknown = basis.sent_spending(12, 13, 8);
    let later = basis.sent_spending(14, 15, 8);
    let records = vec![
        output(&finalized, 0, 90_000_000, 2, UtxoSource::Regular),
        input(&unused, 0),
        input(&unused, 1),
        input(&unknown, 0),
        // Output 0 was spent again; output 1 still proves the payment.
        output(&later, 1, 90_000_000, 2, UtxoSource::Regular),
    ];
    let source = Proofs::of(basis, 9, finalized.clone(), records);
    let sends = vec![finalized, open, unused, unknown, later];
    let expected = [
        Some(PublicClosureOutcome::Finalized { height: 2 }),
        None,
        Some(PublicClosureOutcome::ExpiredUnused),
        Some(PublicClosureOutcome::Unknown),
        Some(PublicClosureOutcome::Finalized { height: 2 }),
    ];

    // Alone: every send asks its outputs, and past its validity its inputs.
    let server = Server::start(source.sent.chain_id, presence_replies(&source, 7)).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = verifier
        .head_with_budget(&server.service, 9, &mut budget)
        .await
        .unwrap()
        .unwrap();
    let mut alone = Vec::new();
    for sent in &sends {
        alone.push(
            verifier
                .closure_at_with_budget(&server.service, sent, head, &mut budget)
                .await
                .unwrap()
                .map(|closure| closure.outcome()),
        );
    }
    assert_eq!(server.finish().await, 1 + 7);
    assert_eq!(alone, expected);

    // Together: output 0 of all, then the other outputs of the open ones, then the inputs of the expired.
    let server = Server::start(source.sent.chain_id, presence_replies(&source, 3)).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = verifier
        .head_with_budget(&server.service, 9, &mut budget)
        .await
        .unwrap()
        .unwrap();
    let together = verifier
        .closures_at_with_budget(&server.service, &sends, head, &mut budget)
        .await
        .unwrap();
    assert_eq!(server.finish().await, 1 + 3);
    assert_eq!(together.len(), sends.len());
    for ((result, sent), outcome) in together.iter().zip(&sends).zip(expected) {
        let closure = result.as_ref().unwrap();
        assert_eq!(closure.as_ref().map(|closure| closure.outcome()), outcome);
        if let Some(closure) = closure {
            assert_eq!(closure.sent(), sent);
            assert_eq!(closure.head(), source.head);
        }
    }
}

#[tokio::test]
async fn a_batch_keeps_the_single_checks_of_each_send_and_of_its_head() {
    // A wrong amount refuses only that send; the others still settle.
    let basis = Basis::new();
    let wrong = basis.sent_spending(4, 5, 8);
    let right = basis.sent_spending(6, 7, 8);
    let records = vec![
        output(&wrong, 0, 89_999_999, 2, UtxoSource::Regular),
        output(&right, 0, 90_000_000, 2, UtxoSource::Regular),
    ];
    let source = Proofs::of(basis, 9, wrong.clone(), records);
    let server = Server::start(source.sent.chain_id, presence_replies(&source, 1)).await;
    let mut verifier = PublicSendVerifier::new(source.trust).unwrap();
    let mut budget = FinalityPollBudget::default();
    let head = verifier
        .head_with_budget(&server.service, 9, &mut budget)
        .await
        .unwrap()
        .unwrap();
    let judged = verifier
        .closures_at_with_budget(&server.service, &[wrong, right], head, &mut budget)
        .await
        .unwrap();
    assert!(
        judged[0].is_err(),
        "the certified output must match the signed payment"
    );
    assert_eq!(
        judged[1]
            .as_ref()
            .unwrap()
            .as_ref()
            .map(|closure| closure.outcome()),
        Some(PublicClosureOutcome::Finalized { height: 2 })
    );
    assert_eq!(server.finish().await, 2);
    // A head of another verifier authorizes nothing, and no page is asked.
    let other = PublicSendVerifier::new(source.trust).unwrap();
    let server = Server::start(source.sent.chain_id, vec![]).await;
    assert!(
        other
            .closures_at_with_budget(
                &server.service,
                std::slice::from_ref(&source.sent),
                head,
                &mut budget
            )
            .await
            .is_err()
    );
    assert_eq!(server.finish().await, 0);
}
