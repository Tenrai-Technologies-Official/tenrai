use super::*;

#[tokio::test]
async fn deleting_the_signed_registry_cannot_release_a_public_watch_original_or_permit_another_sender()
 {
    let harness = harness(2).await;
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let enrolled = enroll(&mut session, &operation).await;
    let original = checkpoint(&session, &enrolled, 1, 2, 8, None);
    remember(&mut session, &operation, &original);
    let before = session.waiting().next().unwrap().clone();
    std::fs::remove_file(Store::path(&harness.vault)).unwrap();
    drop(session);
    let mut restored = harness.session().await;
    assert!(restored.pending_conflicts(point(), None).unwrap());
    let intent = original.intent();
    let rules = Rules::from_profile(restored.operations_trust().unwrap().rules().at(2), 1).unwrap();
    let coin = NativeCoin {
        outpoint: intent.outpoint,
        amount: intent.amount,
        lock: intent.descriptor.lock(),
        created_height: intent.created_height,
        descriptor: intent.descriptor,
        branch: NativeBranch::Refund,
        preimage: vec![],
        path: intent.path,
    };
    let plan = build_native_sweep(
        &rules,
        &NativeSweepRequest {
            coins: &[coin],
            destination: SpendLock::key_mldsa65([88; 40]).unwrap(),
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            valid_from: 2,
            valid_until: 8,
            payload: vec![],
        },
    )
    .unwrap();
    let signed = sign_native_sweep(&rules, &plan, restored.wallet.get().unwrap()).unwrap();
    let competing = Sent {
        transaction_id: signed.id,
        chain_id: intent.chain_id,
        account: 0,
        kind: "native_sweep".into(),
        spends: vec![point()],
        sent: plan.body().outputs()[0].amount,
        fee: plan.fee(),
        change: vec![],
        valid_until: 8,
        created_at_millis: 0,
        wire: signed.bytes,
    };
    assert_ne!(competing.transaction_id, before.transaction_id);
    assert!(
        restored.remember(vec![competing], &operation).is_err(),
        "even a bypassed planner cannot spend another sealed input owner"
    );
    assert_eq!(restored.reserved(), BTreeSet::from([point()]));
    assert_eq!(harness.posts(), 0);
}

#[tokio::test]
async fn identity_signed_toxic_funding_proof_cannot_enroll_or_consume_an_attempt() {
    let harness = harness(9).await;
    harness.poison_presence(|value| {
        value["proofs"][0]["outpoint"]["output_index"] = serde_json::json!(1)
    });
    let mut session = harness.session().await;
    let operation = OperationLock::acquire(&harness.vault).unwrap();
    let descriptor = descriptor(session.wallet.get().unwrap());
    let result = refund_watch::register(
        &mut session,
        &operation,
        refund_watch::RegisterParams {
            descriptor_hex: hex::encode(descriptor.canonical_bytes()),
            outpoint: tenrai_client_api::OutPointDto {
                transaction_id: tenrai_client_api::Hash384Hex::new(point().transaction_id),
                output_index: 0,
            },
            key_branch: "receive".into(),
            index: 0,
            max_fee_atoms: "1000000".into(),
        },
    )
    .await;
    assert!(result.is_err());
    assert!(Store::load(&harness.vault).unwrap().jobs.is_empty());
    assert!(session.reserved().is_empty());
    assert!(session.ensure_private_journal_ready().is_ok());
    assert_eq!(harness.posts(), 0);
}
