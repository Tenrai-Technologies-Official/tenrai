use super::*;
use tenrai_node::EngineLock;

const CONSOLIDATION_SOURCE_FUNDING: u128 = 2_000_000_000;

fn manifest_with_threshold_funding_and_source(
    threshold_lock: SpendLock,
    source_lock: SpendLock,
) -> (TraiDagManifest, OutPoint, OutPoint) {
    let (manifest, allocations) = manifest_with_allocations(&[
        (threshold_lock, THRESHOLD_FUNDING),
        (source_lock, CONSOLIDATION_SOURCE_FUNDING),
    ]);
    let threshold_index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock == threshold_lock)
        .expect("the threshold allocation is in the manifest");
    let source_index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock == source_lock)
        .expect("the source allocation is in the manifest");
    (
        manifest,
        allocations.outpoint(threshold_index).unwrap(),
        allocations.outpoint(source_index).unwrap(),
    )
}

fn client_manifest_at_head(
    node: &NodeHost,
    engine: &Arc<EngineLock<CutEngine>>,
) -> (TransactionManifest, AdmissionAnchor) {
    let profile = engine
        .read()
        .unwrap()
        .chain()
        .rules()
        .at(node.head().unwrap().height());
    let execution = profile.execution_rules();
    let mut manifest = support::manifest();
    manifest.chain_id = Hash384Hex::new(execution.chain_id());
    manifest.protocol_version = execution.protocol_version();
    manifest.params_hash = Hash384Hex::new(profile.params_hash());
    manifest.ledger_rules_hash = Hash384Hex::new(execution.ledger().hash());
    manifest.transaction_limits =
        TransactionLimitsDto::try_from_wire(execution.ledger().transaction_limits()).unwrap();
    manifest.transaction_mass_rules =
        TransactionMassRulesDto::from_wire(execution.ledger().mass_rules());
    manifest.minimum_fee_per_mass =
        AtomAmount::new(execution.ledger().fee_rules().minimum_fee_per_mass);
    manifest.max_transaction_mass = execution
        .work_mass()
        .maximum_single_transaction_mass()
        .unwrap();
    manifest.max_transparent_payload_bytes =
        u32::try_from(execution.work_body().max_transparent_payload_bytes).unwrap();
    manifest.max_validity_cuts = MAX_TRANSACTION_VALIDITY_CUTS;
    manifest_and_admission_at_head(manifest, node, engine)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn threshold_consolidation_finalizes_a_cli_package_and_leaves_a_spendable_output() {
    let first = Scratch::new("multisig-consolidation-e2e-first");
    let second = Scratch::new("multisig-consolidation-e2e-second");
    let third = Scratch::new("multisig-consolidation-e2e-third");
    let recipient = created(&first).await;
    let _ = created(&second).await;
    let _ = created(&third).await;
    let first_key = text(&json("multisig-member", &first, &[]).await["public_key"]).to_owned();
    let second_key = text(&json("multisig-member", &second, &[]).await["public_key"]).to_owned();
    let third_key = text(&json("multisig-member", &third, &[]).await["public_key"]).to_owned();
    let descriptor = first.file("consolidation-e2e.descriptor");
    let descriptor_text = descriptor.display().to_string();
    let created_descriptor = json_arguments(vec![
        "multisig-create".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--threshold".to_owned(),
        "2".to_owned(),
        "--member-public-key".to_owned(),
        first_key,
        "--member-public-key".to_owned(),
        second_key,
        "--member-public-key".to_owned(),
        third_key,
        "--descriptor".to_owned(),
        descriptor_text.clone(),
    ])
    .await;
    let threshold_address = text(&created_descriptor["address"]).to_owned();
    let descriptor =
        tenrai_wallet::decode_multisig_descriptor(&std::fs::read(&descriptor).unwrap()).unwrap();
    let threshold_lock = SpendLock::for_threshold_mldsa65(&descriptor);
    let source_seed = MlDsa65KeygenSeed::from_bytes([0x96; 32]);
    let source_lock = SpendLock::for_mldsa65(source_seed.public_key().as_bytes());
    let (manifest, threshold_outpoint, source_outpoint) =
        manifest_with_threshold_funding_and_source(threshold_lock, source_lock);
    let store = TraiDagChainStore::open(first.file("node"), &manifest).unwrap();
    let seats = development_seats(&store).unwrap();
    let engine = Arc::new(EngineLock::new(CutEngine::new(store, seats).unwrap()));
    let node = NodeHost::new(Arc::clone(&engine));
    for _ in 0..support::HEIGHT {
        engine.write().unwrap().advance().unwrap();
    }

    let split = {
        let engine = engine.read().unwrap();
        signed_payment_to(
            &engine,
            source_outpoint,
            CONSOLIDATION_SOURCE_FUNDING,
            &source_seed,
            threshold_lock,
        )
    };
    let split_id = split.transaction_id();
    assert_eq!(
        node.submit_transaction_bytes(&split.canonical_bytes())
            .unwrap(),
        split_id
    );
    let split_block_id = mine_template(&node, &engine);
    assert_eq!(
        node.work(split_block_id)
            .unwrap()
            .expect("the source payment is retained")
            .body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![split_id]
    );
    engine.write().unwrap().advance().unwrap();
    engine.write().unwrap().advance().unwrap();
    let split_finalized_height = node.head().unwrap().height();
    let split_output = split.body().outputs()[0];
    assert_eq!(split_output.lock, threshold_lock);

    let (consolidation_manifest, _) = client_manifest_at_head(&node, &engine);
    let fake = support::start_with_fundings_and_manifest(
        29,
        vec![
            support::Funding::new(
                threshold_address.clone(),
                THRESHOLD_FUNDING,
                threshold_outpoint.transaction_id,
                threshold_outpoint.output_index,
                0,
            ),
            support::Funding::new(
                threshold_address.clone(),
                split_output.amount,
                split_id,
                0,
                split_finalized_height,
            ),
        ],
        consolidation_manifest.clone(),
    )
    .await;
    let unsigned = first.file("consolidation-e2e-unsigned.package");
    let unsigned_text = unsigned.display().to_string();
    let built = json_arguments(vec![
        "multisig-consolidate-build".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        fake.url.clone(),
        "--descriptor".to_owned(),
        descriptor_text.clone(),
        "--package".to_owned(),
        unsigned_text.clone(),
        "--max-inputs".to_owned(),
        "2".to_owned(),
    ])
    .await;
    assert_eq!(built["complete"], false);
    assert_eq!(built["inputs"], 2);
    assert_eq!(built["signatures"], 0);
    assert_eq!(built["witness_profile"], "threshold-ml-dsa-65-inline");
    assert_eq!(built["utxo_scan_complete"], true);
    assert_eq!(built["scanned_outputs"], 2);
    assert_multisig_outputs(&built, &[&threshold_address]);
    let template = text(&built["template"]).to_owned();

    let first_partial = first.file("consolidation-e2e-first.package");
    let first_partial_text = first_partial.display().to_string();
    let first_signed = json(
        "multisig-sign",
        &first,
        &[
            "--package",
            unsigned_text.as_str(),
            "--signed-package",
            first_partial_text.as_str(),
            "--approve-template",
            template.as_str(),
        ],
    )
    .await;
    assert_eq!(first_signed["signatures"], 2);
    assert_eq!(first_signed["complete"], false);

    let second_partial = second.file("consolidation-e2e-second.package");
    let second_partial_text = second_partial.display().to_string();
    let second_signed = json(
        "multisig-sign",
        &second,
        &[
            "--package",
            unsigned_text.as_str(),
            "--signed-package",
            second_partial_text.as_str(),
            "--approve-template",
            template.as_str(),
        ],
    )
    .await;
    assert_eq!(second_signed["signatures"], 2);
    assert_eq!(second_signed["complete"], false);

    let complete = third.file("consolidation-e2e-complete.package");
    let complete_text = complete.display().to_string();
    let combined = json_arguments(vec![
        "multisig-combine".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--package".to_owned(),
        first_partial_text,
        "--package".to_owned(),
        second_partial_text,
        "--combined-package".to_owned(),
        complete_text.clone(),
    ])
    .await;
    assert_eq!(combined["complete"], true);
    assert_eq!(combined["signatures"], 4);
    assert_multisig_outputs(&combined, &[&threshold_address]);

    let submitted = json_arguments(vec![
        "multisig-submit".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        fake.url.clone(),
        "--package".to_owned(),
        complete_text,
    ])
    .await;
    assert_eq!(submitted["submitted"], true);
    let consolidation_bytes = {
        let submitted = fake.shared.submitted.lock().unwrap();
        assert_eq!(submitted.len(), 1);
        submitted[0].clone()
    };
    let consolidation = WireTransaction::from_bytes(
        &consolidation_bytes,
        consolidation_manifest.wire_limits().unwrap(),
    )
    .unwrap();
    assert_eq!(consolidation.body().inputs().len(), 2);
    assert!(
        consolidation
            .witnesses()
            .iter()
            .all(|witness| { matches!(witness, Witness::ThresholdInline { .. }) })
    );
    let consolidation_id = consolidation.transaction_id();
    assert_eq!(
        node.submit_transaction_bytes(&consolidation_bytes).unwrap(),
        consolidation_id
    );
    let consolidation_block_id = mine_template(&node, &engine);
    assert_eq!(
        node.work(consolidation_block_id)
            .unwrap()
            .expect("the consolidation is retained")
            .body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![consolidation_id]
    );
    engine.write().unwrap().advance().unwrap();
    engine.write().unwrap().advance().unwrap();
    let consolidated = consolidation.body().outputs()[0];
    assert_eq!(consolidated.lock, threshold_lock);

    let (follow_up_manifest, _) = client_manifest_at_head(&node, &engine);
    let follow_up_fake = support::start_with_funding_and_manifest(
        30,
        support::Funding::new(
            threshold_address.clone(),
            consolidated.amount,
            consolidation_id,
            0,
            follow_up_manifest.finalized.height,
        ),
        follow_up_manifest.clone(),
    )
    .await;
    let follow_up_unsigned = first.file("consolidation-e2e-follow-up-unsigned.package");
    let follow_up_unsigned_text = follow_up_unsigned.display().to_string();
    let follow_up_built = json_arguments(vec![
        "multisig-build".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        follow_up_fake.url.clone(),
        "--descriptor".to_owned(),
        descriptor_text,
        "--package".to_owned(),
        follow_up_unsigned_text.clone(),
        "--recipient".to_owned(),
        format!("{recipient}=1.00"),
        "--change".to_owned(),
        threshold_address,
    ])
    .await;
    assert_eq!(follow_up_built["inputs"], 1);
    assert_eq!(
        follow_up_built["witness_profile"],
        "threshold-ml-dsa-65-inline"
    );
    let follow_up_template = text(&follow_up_built["template"]).to_owned();

    let follow_up_first = first.file("consolidation-e2e-follow-up-first.package");
    let follow_up_first_text = follow_up_first.display().to_string();
    let follow_up_first_signed = json(
        "multisig-sign",
        &first,
        &[
            "--package",
            follow_up_unsigned_text.as_str(),
            "--signed-package",
            follow_up_first_text.as_str(),
            "--approve-template",
            follow_up_template.as_str(),
        ],
    )
    .await;
    assert_eq!(follow_up_first_signed["signatures"], 1);

    let follow_up_second = second.file("consolidation-e2e-follow-up-second.package");
    let follow_up_second_text = follow_up_second.display().to_string();
    let follow_up_second_signed = json(
        "multisig-sign",
        &second,
        &[
            "--package",
            follow_up_unsigned_text.as_str(),
            "--signed-package",
            follow_up_second_text.as_str(),
            "--approve-template",
            follow_up_template.as_str(),
        ],
    )
    .await;
    assert_eq!(follow_up_second_signed["signatures"], 1);

    let follow_up_complete = third.file("consolidation-e2e-follow-up-complete.package");
    let follow_up_complete_text = follow_up_complete.display().to_string();
    let follow_up_combined = json_arguments(vec![
        "multisig-combine".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--package".to_owned(),
        follow_up_first_text,
        "--package".to_owned(),
        follow_up_second_text,
        "--combined-package".to_owned(),
        follow_up_complete_text.clone(),
    ])
    .await;
    assert_eq!(follow_up_combined["complete"], true);
    assert_eq!(follow_up_combined["signatures"], 2);

    let submitted = json_arguments(vec![
        "multisig-submit".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        follow_up_fake.url.clone(),
        "--package".to_owned(),
        follow_up_complete_text,
    ])
    .await;
    assert_eq!(submitted["submitted"], true);
    let follow_up_bytes = follow_up_fake.shared.submitted.lock().unwrap().clone();
    assert_eq!(follow_up_bytes.len(), 1);
    let follow_up = WireTransaction::from_bytes(
        &follow_up_bytes[0],
        follow_up_manifest.wire_limits().unwrap(),
    )
    .unwrap();
    assert_eq!(
        follow_up.body().inputs(),
        &[OutPoint {
            transaction_id: consolidation_id,
            output_index: 0,
        }]
    );
    assert_eq!(
        node.submit_transaction_bytes(&follow_up.canonical_bytes())
            .unwrap(),
        follow_up.transaction_id()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn threshold_consolidation_uses_finalized_outputs_and_stays_offline() {
    let first = Scratch::new("multisig-consolidation-first");
    let second = Scratch::new("multisig-consolidation-second");
    let third = Scratch::new("multisig-consolidation-third");
    let _ = created(&first).await;
    let _ = created(&second).await;
    let _ = created(&third).await;
    let first_key = text(&json("multisig-member", &first, &[]).await["public_key"]).to_owned();
    let second_key = text(&json("multisig-member", &second, &[]).await["public_key"]).to_owned();
    let third_key = text(&json("multisig-member", &third, &[]).await["public_key"]).to_owned();
    let descriptor = first.file("consolidation.descriptor");
    let descriptor_text = descriptor.display().to_string();
    let created_descriptor = json_arguments(vec![
        "multisig-create".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--threshold".to_owned(),
        "2".to_owned(),
        "--member-public-key".to_owned(),
        first_key,
        "--member-public-key".to_owned(),
        second_key,
        "--member-public-key".to_owned(),
        third_key,
        "--descriptor".to_owned(),
        descriptor_text.clone(),
    ])
    .await;
    let address = text(&created_descriptor["address"]).to_owned();
    let fake = support::start_with_fundings_and_manifest(
        18,
        vec![
            support::Funding::new(
                address.clone(),
                2_000_000_000,
                Hash384([0x61; 48]),
                0,
                support::FUNDED_AT,
            ),
            support::Funding::new(
                address.clone(),
                3_000_000_000,
                Hash384([0x62; 48]),
                0,
                support::FUNDED_AT,
            ),
        ],
        support::manifest(),
    )
    .await;
    let package = first.file("consolidation.package");
    let built = json_arguments(vec![
        "multisig-consolidate-build".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        fake.url.clone(),
        "--descriptor".to_owned(),
        descriptor_text,
        "--package".to_owned(),
        package.display().to_string(),
        "--max-inputs".to_owned(),
        "2".to_owned(),
    ])
    .await;
    assert_eq!(built["complete"], false);
    assert_eq!(built["inputs"], 2);
    assert_eq!(built["utxo_scan_complete"], true);
    assert_eq!(built["scanned_outputs"], 2);
    assert_multisig_outputs(&built, &[&address]);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let package =
        tenrai_wallet::MultisigPackage::from_bytes_offline(&std::fs::read(package).unwrap())
            .unwrap();
    assert_eq!(package.body().inputs().len(), 2);
    assert_eq!(package.body().outputs().len(), 1);
    assert_eq!(
        package.body().outputs()[0].lock,
        SpendLock::for_threshold_mldsa65(package.descriptor())
    );
    assert!(package.body().payload().is_empty());
    assert!(package.body().operation().is_none());
}
