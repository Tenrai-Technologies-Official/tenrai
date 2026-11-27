use super::*;
use tenrai_node::EngineLock;

async fn failure_arguments(arguments: Vec<String>) -> String {
    let output = wallet(arguments).await;
    assert!(!output.status.success(), "command unexpectedly succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_can_take_its_fee_out_of_the_amount() {
    let scratch = Scratch::new("subtract");
    let first = created(&scratch).await;
    let fake = support::start_real(13, &scratch, (first, 5_000_000_000)).await;
    let recipient =
        text(&json("address", &scratch, &["--account", "3"]).await["address"]).to_owned();
    let atoms = |value: &Value| parse_trai_amount(text(value)).unwrap();
    let review = json(
        "send",
        &scratch,
        &[
            "--service",
            fake.url.as_str(),
            "--to",
            recipient.as_str(),
            "--amount",
            "1.5",
            "--subtract-fee",
            "--dry-run",
        ],
    )
    .await;
    let fee = atoms(&review["fee"]);
    let arrives = review["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["address"] == recipient.as_str())
        .unwrap();
    assert!(fee > 0);
    assert_eq!(atoms(&arrives["amount"]) + fee, 150_000_000);
    assert_eq!(atoms(&review["amount"]) + fee, 150_000_000);
    assert!(fake.shared.submitted.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_waits_for_a_node_that_catches_up() {
    let scratch = Scratch::new("catch-up");
    let first = created(&scratch).await;
    let fake = support::start_real(15, &scratch, (first, 5_000_000_000)).await;
    let recipient =
        text(&json("address", &scratch, &["--account", "3"]).await["address"]).to_owned();
    fake.shared.behind_reads.store(2, Ordering::SeqCst);
    let send = [
        "--service",
        fake.url.as_str(),
        "--to",
        recipient.as_str(),
        "--amount",
        "1",
    ];
    let (sent, notes) = json_with_notes("send", &scratch, &send).await;
    assert!(
        notes.contains("the node is not synchronized yet (height 40, 500 cuts behind, 3 peers)"),
        "{notes}"
    );
    assert!(
        notes.contains("the node is synchronized; sending"),
        "{notes}"
    );
    assert_eq!(sent["submitted"], true);
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_may_go_out_through_a_node_that_is_behind_when_told_so() {
    let scratch = Scratch::new("anyway");
    let first = created(&scratch).await;
    let fake = support::start_real(16, &scratch, (first, 5_000_000_000)).await;
    let recipient =
        text(&json("address", &scratch, &["--account", "3"]).await["address"]).to_owned();
    fake.shared.behind_reads.store(u64::MAX, Ordering::SeqCst);
    let send = [
        "--service",
        fake.url.as_str(),
        "--to",
        recipient.as_str(),
        "--amount",
        "1",
        "--send-when-not-synced",
    ];
    let (sent, notes) = json_with_notes("send", &scratch, &send).await;
    assert!(!notes.contains("catching up"), "{notes}");
    assert_eq!(sent["submitted"], true);
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wallet_settings_choose_the_service() {
    let scratch = Scratch::new("settings");
    let first = created(&scratch).await;
    let fake = support::start_real(11, &scratch, (first, 5_000_000_000)).await;
    let settings = format!("{}.settings.json", scratch.file("wallet.vault").display());
    std::fs::write(&settings, format!(r#"{{"service":"{}"}}"#, fake.url)).unwrap();
    let balance = json("balance", &scratch, &[]).await;
    assert_eq!(text(&balance["balance"]), "50.00000000");
}

fn manifest_with_threshold_funding(lock: SpendLock) -> (TraiDagManifest, OutPoint) {
    let (manifest, allocations) = manifest_with_allocations(&[(lock, THRESHOLD_FUNDING)]);
    let index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock == lock)
        .expect("the threshold allocation is in the manifest");
    (manifest, allocations.outpoint(index).unwrap())
}

fn signed_follow_up_payment(
    engine: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    owner: &MlDsa65KeygenSeed,
) -> WireTransaction {
    signed_payment_to(
        engine,
        outpoint,
        amount,
        owner,
        SpendLock::key_mldsa65([0x53; 40]).unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn threshold_members_create_sign_combine_submit_and_finalize_a_real_transaction() {
    let first = Scratch::new("multisig-first");
    let second = Scratch::new("multisig-second");
    let third = Scratch::new("multisig-third");
    let _ = created(&first).await;
    let recipient_seed = MlDsa65KeygenSeed::from_bytes([0x94; 32]);
    let recipient_lock = SpendLock::for_mldsa65(recipient_seed.public_key().as_bytes());
    let first_address = Address::new(recipient_lock).to_text(AddressNetwork::Development);
    let second_recipient =
        text(&json("address", &first, &["--index", "1"]).await["address"]).to_owned();
    let _ = created(&second).await;
    let _ = created(&third).await;
    let first_key = text(&json("multisig-member", &first, &[]).await["public_key"]).to_owned();
    let second_key = text(&json("multisig-member", &second, &[]).await["public_key"]).to_owned();
    let third_key = text(&json("multisig-member", &third, &[]).await["public_key"]).to_owned();
    let descriptor = first.file("team.descriptor");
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
    assert_eq!(created_descriptor["threshold"], 2);
    assert_eq!(created_descriptor["members"], 3);
    let threshold_address = text(&created_descriptor["address"]).to_owned();
    let threshold_descriptor =
        tenrai_wallet::decode_multisig_descriptor(&std::fs::read(&descriptor).unwrap()).unwrap();
    let (manifest, funding_outpoint) =
        manifest_with_threshold_funding(SpendLock::for_threshold_mldsa65(&threshold_descriptor));
    let store = TraiDagChainStore::open(first.file("node"), &manifest).unwrap();
    let seats = development_seats(&store).unwrap();
    let engine = Arc::new(EngineLock::new(CutEngine::new(store, seats).unwrap()));
    let node = NodeHost::new(Arc::clone(&engine));
    for _ in 0..support::HEIGHT {
        engine.write().unwrap().advance().unwrap();
    }
    let profile = engine
        .read()
        .unwrap()
        .chain()
        .rules()
        .at(node.head().unwrap().height());
    let execution = profile.execution_rules();
    let mut client_manifest = support::manifest();
    client_manifest.chain_id = Hash384Hex::new(execution.chain_id());
    client_manifest.protocol_version = execution.protocol_version();
    client_manifest.params_hash = Hash384Hex::new(profile.params_hash());
    client_manifest.ledger_rules_hash = Hash384Hex::new(execution.ledger().hash());
    client_manifest.transaction_limits =
        TransactionLimitsDto::try_from_wire(execution.ledger().transaction_limits()).unwrap();
    client_manifest.transaction_mass_rules =
        TransactionMassRulesDto::from_wire(execution.ledger().mass_rules());
    client_manifest.minimum_fee_per_mass =
        AtomAmount::new(execution.ledger().fee_rules().minimum_fee_per_mass);
    client_manifest.max_transaction_mass = execution
        .work_mass()
        .maximum_single_transaction_mass()
        .unwrap();
    client_manifest.max_transparent_payload_bytes =
        u32::try_from(execution.work_body().max_transparent_payload_bytes).unwrap();
    client_manifest.max_validity_cuts = MAX_TRANSACTION_VALIDITY_CUTS;
    let (client_manifest, _) = manifest_and_admission_at_head(client_manifest, &node, &engine);
    assert_eq!(
        client_manifest.finalized.height,
        node.head().unwrap().height()
    );
    assert_eq!(client_manifest.chain_id.hash(), execution.chain_id());
    assert_eq!(
        client_manifest.protocol_version,
        execution.protocol_version()
    );
    assert_eq!(client_manifest.params_hash.hash(), profile.params_hash());
    assert_eq!(
        client_manifest.ledger_rules_hash.hash(),
        execution.ledger().hash()
    );
    assert_eq!(
        client_manifest.wire_limits().unwrap(),
        execution.ledger().transaction_limits()
    );
    assert_eq!(
        client_manifest.mass_rules().unwrap(),
        execution.ledger().mass_rules()
    );
    assert_eq!(
        client_manifest.minimum_fee_per_mass.atoms(),
        execution.ledger().fee_rules().minimum_fee_per_mass
    );
    assert_eq!(
        client_manifest.max_transaction_mass,
        execution
            .work_mass()
            .maximum_single_transaction_mass()
            .unwrap()
    );
    assert_eq!(
        client_manifest.max_transparent_payload_bytes,
        u32::try_from(execution.work_body().max_transparent_payload_bytes).unwrap()
    );
    assert_eq!(
        client_manifest.max_validity_cuts,
        MAX_TRANSACTION_VALIDITY_CUTS
    );
    let fake_manifest = client_manifest.clone();
    let fake = support::start_with_funding_and_manifest(
        9,
        support::Funding::new(
            threshold_address.clone(),
            THRESHOLD_FUNDING,
            funding_outpoint.transaction_id,
            funding_outpoint.output_index,
            support::FUNDED_AT,
        ),
        client_manifest,
    )
    .await;
    let unsigned = first.file("unsigned.package");
    let unsigned_text = unsigned.display().to_string();
    let built = json_arguments(vec![
        "multisig-build".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        fake.url.clone(),
        "--descriptor".to_owned(),
        descriptor_text.clone(),
        "--package".to_owned(),
        unsigned_text.clone(),
        "--recipient".to_owned(),
        format!("{first_address}=1.25"),
        "--recipient".to_owned(),
        format!("{second_recipient}=2.50"),
        "--change".to_owned(),
        threshold_address.clone(),
        "--payload-text".to_owned(),
        "invoice 42".to_owned(),
    ])
    .await;
    assert_eq!(built["complete"], false);
    assert_eq!(built["signatures"], 0);
    assert_eq!(built["witness_profile"], "threshold-ml-dsa-65-inline");
    assert_eq!(built["recipients"], 2);
    assert_eq!(text(&built["amount"]), "3.75000000");
    assert_multisig_outputs(
        &built,
        &[&first_address, &second_recipient, &threshold_address],
    );
    assert_eq!(text(&built["outputs"][0]["amount"]), "1.25000000");
    let template = text(&built["template"]).to_owned();

    let inspected = json_arguments(vec![
        "multisig-package-inspect".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--package".to_owned(),
        unsigned_text.clone(),
    ])
    .await;
    assert_multisig_outputs(
        &inspected,
        &[&first_address, &second_recipient, &threshold_address],
    );

    let first_partial = first.file("first.package");
    let first_partial_text = first_partial.display().to_string();
    let unapproved = failure(
        "multisig-sign",
        &first,
        &[
            "--package",
            unsigned_text.as_str(),
            "--signed-package",
            first_partial_text.as_str(),
        ],
    )
    .await;
    assert!(unapproved.contains("--approve-template"), "{unapproved}");
    assert!(!first_partial.exists());
    let wrong_template = "00".repeat(48);
    let mismatched = failure(
        "multisig-sign",
        &first,
        &[
            "--package",
            unsigned_text.as_str(),
            "--signed-package",
            first_partial_text.as_str(),
            "--approve-template",
            wrong_template.as_str(),
        ],
    )
    .await;
    assert!(mismatched.contains("does not match"), "{mismatched}");
    assert!(!first_partial.exists());
    let first_options = [
        "--package",
        unsigned_text.as_str(),
        "--signed-package",
        first_partial_text.as_str(),
        "--approve-template",
        template.as_str(),
    ];
    let (signed_first, signing_review) =
        json_with_notes("multisig-sign", &first, &first_options).await;
    assert_eq!(signed_first["signatures"], 1);
    assert_eq!(signed_first["complete"], false);
    assert_multisig_outputs(
        &signed_first,
        &[&first_address, &second_recipient, &threshold_address],
    );
    assert!(signing_review.contains(text(&built["transaction"])));
    assert!(signing_review.contains(text(&built["fee"])));
    assert!(signing_review.contains(&first_address));
    assert!(signing_review.contains(&second_recipient));
    assert!(signing_review.contains(&threshold_address));
    let refused = failure_arguments(vec![
        "multisig-submit".to_owned(),
        "--service".to_owned(),
        fake.url.clone(),
        "--package".to_owned(),
        first_partial_text.clone(),
    ])
    .await;
    assert!(refused.contains("incomplete"), "{refused}");
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let second_partial = second.file("second.package");
    let second_partial_text = second_partial.display().to_string();
    let second_options = [
        "--package",
        unsigned_text.as_str(),
        "--signed-package",
        second_partial_text.as_str(),
        "--approve-template",
        template.as_str(),
    ];
    let signed_second = json("multisig-sign", &second, &second_options).await;
    assert_eq!(signed_second["signatures"], 1);
    assert_multisig_outputs(
        &signed_second,
        &[&first_address, &second_recipient, &threshold_address],
    );

    let complete = third.file("complete.package");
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
    assert_eq!(combined["signatures"], 2);
    assert_multisig_outputs(
        &combined,
        &[&first_address, &second_recipient, &threshold_address],
    );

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
    let bytes = fake.shared.submitted.lock().unwrap().clone();
    assert_eq!(bytes.len(), 1);
    let transaction =
        WireTransaction::from_bytes(&bytes[0], fake_manifest.wire_limits().unwrap()).unwrap();
    assert!(matches!(
        transaction.witnesses()[0],
        Witness::ThresholdInline { .. }
    ));
    assert_eq!(
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: THRESHOLD_FUNDING,
                lock: SpendLock::for_threshold_mldsa65(&threshold_descriptor),
            }],
        ),
        Ok(())
    );

    let transaction_id = transaction.transaction_id();
    assert_eq!(
        node.submit_transaction_bytes(&bytes[0]).unwrap(),
        transaction_id
    );
    let start_height = node.head().unwrap().height();
    let block_id = mine_template(&node, &engine);
    let mined = node
        .work(block_id)
        .unwrap()
        .expect("the mined block is retained");
    assert_eq!(
        mined
            .body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![transaction_id]
    );

    engine.write().unwrap().advance().unwrap();
    engine.write().unwrap().advance().unwrap();
    assert_eq!(node.head().unwrap().height(), start_height + 2);
    assert_eq!(
        node.has_transactions(&[transaction_id]).unwrap(),
        vec![false]
    );

    let threshold_change = transaction.body().outputs()[2];
    assert_eq!(
        threshold_change.lock,
        SpendLock::for_threshold_mldsa65(&threshold_descriptor)
    );
    let (referenced_manifest, admission_anchor) =
        manifest_and_admission_at_head(fake_manifest, &node, &engine);
    let referenced_fake = support::start_with_funding_manifest_and_registered_keys(
        10,
        support::Funding::new(
            threshold_address.clone(),
            threshold_change.amount,
            transaction_id,
            2,
            referenced_manifest.finalized.height,
        ),
        referenced_manifest.clone(),
        admission_anchor.clone(),
        threshold_descriptor.members().to_vec(),
    )
    .await;
    assert_eq!(
        admission_anchor.height,
        referenced_manifest.finalized.height
    );
    assert_eq!(
        admission_anchor.cut_id,
        referenced_manifest.finalized.cut_id
    );
    assert_eq!(
        admission_anchor.state_root,
        referenced_manifest.finalized.state_root
    );

    let referenced_unsigned = first.file("referenced-unsigned.package");
    let referenced_unsigned_text = referenced_unsigned.display().to_string();
    let referenced_built = json_arguments(vec![
        "multisig-build".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        referenced_fake.url.clone(),
        "--descriptor".to_owned(),
        descriptor_text.clone(),
        "--package".to_owned(),
        referenced_unsigned_text.clone(),
        "--recipient".to_owned(),
        format!("{first_address}=1.00"),
        "--change".to_owned(),
        threshold_address.clone(),
    ])
    .await;
    assert_eq!(
        referenced_built["witness_profile"],
        "threshold-ml-dsa-65-referenced"
    );
    assert_multisig_outputs(&referenced_built, &[&first_address, &threshold_address]);
    let referenced_template = text(&referenced_built["template"]).to_owned();

    let referenced_first = first.file("referenced-first.package");
    let referenced_first_text = referenced_first.display().to_string();
    let referenced_first_options = [
        "--package",
        referenced_unsigned_text.as_str(),
        "--signed-package",
        referenced_first_text.as_str(),
        "--approve-template",
        referenced_template.as_str(),
    ];
    let referenced_first_signed = json("multisig-sign", &first, &referenced_first_options).await;
    assert_eq!(
        referenced_first_signed["witness_profile"],
        "threshold-ml-dsa-65-referenced"
    );
    assert_eq!(referenced_first_signed["signatures"], 1);

    let referenced_second = second.file("referenced-second.package");
    let referenced_second_text = referenced_second.display().to_string();
    let referenced_second_options = [
        "--package",
        referenced_unsigned_text.as_str(),
        "--signed-package",
        referenced_second_text.as_str(),
        "--approve-template",
        referenced_template.as_str(),
    ];
    let referenced_second_signed = json("multisig-sign", &second, &referenced_second_options).await;
    assert_eq!(referenced_second_signed["signatures"], 1);

    let referenced_complete = third.file("referenced-complete.package");
    let referenced_complete_text = referenced_complete.display().to_string();
    let referenced_combined = json_arguments(vec![
        "multisig-combine".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--package".to_owned(),
        referenced_first_text,
        "--package".to_owned(),
        referenced_second_text,
        "--combined-package".to_owned(),
        referenced_complete_text.clone(),
    ])
    .await;
    assert_eq!(
        referenced_combined["witness_profile"],
        "threshold-ml-dsa-65-referenced"
    );
    assert_eq!(referenced_combined["complete"], true);
    assert_eq!(referenced_combined["signatures"], 2);

    let referenced_submitted = json_arguments(vec![
        "multisig-submit".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--service".to_owned(),
        referenced_fake.url.clone(),
        "--package".to_owned(),
        referenced_complete_text,
    ])
    .await;
    assert_eq!(referenced_submitted["submitted"], true);
    let referenced_bytes = referenced_fake.shared.submitted.lock().unwrap().clone();
    assert_eq!(referenced_bytes.len(), 1);
    let referenced_transaction = WireTransaction::from_bytes(
        &referenced_bytes[0],
        referenced_manifest.wire_limits().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        referenced_transaction.witnesses()[0],
        Witness::ThresholdReferenced { .. }
    ));
    assert!(
        verify_input_authorizations(
            &referenced_transaction,
            &[AnchorInput {
                amount: threshold_change.amount,
                lock: SpendLock::for_threshold_mldsa65(&threshold_descriptor),
            }],
        )
        .is_err()
    );

    let referenced_transaction_id = referenced_transaction.transaction_id();
    assert_eq!(
        node.submit_transaction_bytes(&referenced_bytes[0]).unwrap(),
        referenced_transaction_id
    );
    let referenced_start_height = node.head().unwrap().height();
    let referenced_block_id = mine_template(&node, &engine);
    let referenced_mined = node
        .work(referenced_block_id)
        .unwrap()
        .expect("the referenced transaction is retained");
    assert_eq!(
        referenced_mined
            .body
            .transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![referenced_transaction_id]
    );
    engine.write().unwrap().advance().unwrap();
    engine.write().unwrap().advance().unwrap();
    assert_eq!(node.head().unwrap().height(), referenced_start_height + 2);
    assert_eq!(
        node.has_transactions(&[referenced_transaction_id]).unwrap(),
        vec![false]
    );

    let recipient_output = referenced_transaction.body().outputs()[0];
    assert_eq!(recipient_output.lock, recipient_lock);
    let follow_up = {
        let engine = engine.read().unwrap();
        signed_follow_up_payment(
            &engine,
            OutPoint {
                transaction_id: referenced_transaction_id,
                output_index: 0,
            },
            recipient_output.amount,
            &recipient_seed,
        )
    };
    assert_eq!(
        node.submit_transaction_bytes(&follow_up.canonical_bytes())
            .unwrap(),
        follow_up.transaction_id()
    );
}
