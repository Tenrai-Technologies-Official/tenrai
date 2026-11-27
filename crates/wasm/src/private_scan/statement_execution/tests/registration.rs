use super::*;
use crate::manifest::Context;
use tenrai_client_api::{
    AtomAmount, TransactionLimitsDto, TransactionManifest, TransactionMassRulesDto,
};

fn manifest(f: &Fixture, at: CutCandidate) -> Context {
    let profile = f.rules.at(at.commitment().height());
    let execution = profile.execution_rules();
    let ledger = execution.ledger();
    Context {
        manifest: TransactionManifest {
            api_version: ApiVersion::V1,
            network: tenrai_client_api::Network::Development,
            chain_id: f.rules.chain_id().into(),
            protocol_version: execution.protocol_version(),
            params_hash: profile.params_hash().into(),
            ledger_rules_hash: ledger.hash().into(),
            finalized: FinalizedCut {
                height: at.commitment().height(),
                cut_id: at.id().into(),
                state_root: at.state().root().into(),
                validator_set_id: f.committee.validator_set_id().into(),
            },
            transaction_limits: TransactionLimitsDto::try_from_wire(ledger.transaction_limits())
                .unwrap(),
            transaction_mass_rules: TransactionMassRulesDto::from_wire(ledger.mass_rules()),
            minimum_fee_per_mass: AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass),
            max_transaction_mass: execution
                .work_mass()
                .maximum_single_transaction_mass()
                .unwrap(),
            max_transparent_payload_bytes: execution.work_body().max_transparent_payload_bytes
                as u32,
            max_validity_cuts: tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
        },
        limits: ledger.transaction_limits(),
        mass: ledger.mass_rules(),
        network: tenrai_primitives::AddressNetwork::Development,
    }
}

fn request() -> Value {
    json!({"coins":[
        {"transaction_id":Hash384([0x42;48]).to_hex(),"output_index":"1","amount":"100000000000",
            "account":"0","branch":"receive","index":"1"},
        {"transaction_id":Hash384([0x41;48]).to_hex(),"output_index":"0","amount":"200000000000",
            "account":"0","branch":"receive","index":"0"}],
        "change":{"account":"0","branch":"change","index":"0"},
        "maximum_fee_atoms":"1000000000"})
}

/// Genuine owner/sponsor signatures and genuine ML-DSA quorum, without a prover. These fixtures
/// check exact receipt authentication; the node fixture separately executes the real state change.
#[test]
fn paid_frame_quotes_signs_restores_and_proves_exact_execution_without_a_circuit_class() {
    let f = Fixture::new(0xb1);
    let mut scan = f.scan();
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let first = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[]);
    f.finish_scan(&mut scan, first, f.genesis_witness(), &[]);
    scan.begin_records("[]").unwrap();
    let manifest = manifest(&f, first);
    let mut request = request();
    let quote: Value = serde_json::from_str(
        &scan
            .plan_registration(&root, &manifest, &request.to_string())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(quote["kind"], "private_register");
    assert_eq!(
        quote["input_amount_atoms"],
        json!(["200000000000", "100000000000"])
    );
    assert_eq!(
        quote["inputs"][0]["transaction_id"],
        Hash384([0x41; 48]).to_hex()
    );
    request["owner_authorization"] = quote["owner_authorization"].clone();
    let prepared = scan
        .prepare_registration(&root, &manifest, &request.to_string())
        .unwrap();
    let signed_summary: Value = serde_json::from_str(prepared.summary()).unwrap();
    assert_eq!(
        signed_summary, quote,
        "the exact quoted authorization and funding body are signed"
    );
    let frame_hex = hex::encode(prepared.frame());
    let metadata = json!({"input_amount_atoms":quote["input_amount_atoms"],
        "maximum_fee_atoms":quote["maximum_fee_atoms"]})
    .to_string();
    let info: Value =
        serde_json::from_str(&scan.registration_frame_info(&frame_hex, &metadata).unwrap())
            .unwrap();
    assert_eq!(info["digest"], quote["digest"]);
    assert_eq!(info["fee_atoms"], quote["fee_atoms"]);
    assert_eq!(info["change_atoms"], quote["change_atoms"]);
    assert_eq!(info["class"], "private_register");
    let frame_id = Hash384::from_hex(info["frame_id"].as_str().unwrap()).unwrap();
    let work = [Hash384([0x51; 48])];
    let second = f.cut(2, f.bundle.state().epoch_state_root(), &work, &[frame_id]);
    let proof = f.proof(second, f.genesis_witness());
    let view = f.view(second, &work);
    let items =
        json!({"api_version":1,"height":2,"registrations":[frame_id.to_hex()],"statements":[]})
            .to_string();
    assert!(
        scan.verify_registration_execution(&frame_hex, &metadata, &proof, &view, &items)
            .is_err()
    );
    f.finish_scan(&mut scan, second, f.genesis_witness(), &[]);
    scan.registration_proof_request(2).unwrap();
    let receipt: Value = serde_json::from_str(
        &scan
            .verify_registration_execution(&frame_hex, &metadata, &proof, &view, &items)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        receipt,
        json!({"digest":quote["digest"],"class":"private_register","height":2,"cut_id":second.id().to_hex()})
    );
    for bad in [
        mutate(&items, |v| v["registrations"] = json!([])),
        mutate(&items, |v| {
            v["registrations"] = json!([Hash384([0x52; 48]).to_hex()])
        }),
        mutate(&items, |v| {
            v["registrations"] = json!([frame_id.to_hex(), frame_id.to_hex()])
        }),
        mutate(&items, |v| {
            v["statements"] = json!([{"class":"transfer","digest":frame_id.to_hex()}])
        }),
        mutate(&items, |v| v["height"] = json!(3)),
    ] {
        assert!(
            scan.verify_registration_execution(&frame_hex, &metadata, &proof, &view, &bad)
                .is_err()
        );
    }
    let unrelated = f.cut(2, f.bundle.state().epoch_state_root(), &work, &[]);
    assert!(
        scan.verify_registration_execution(
            &frame_hex,
            &metadata,
            &f.proof(unrelated, f.genesis_witness()),
            &f.view(unrelated, &work),
            &items
        )
        .is_err(),
        "a genuine quorum for another execution cannot settle this registration"
    );
    let mut altered = prepared.frame();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(
        scan.registration_frame_info(&hex::encode(altered), &metadata)
            .is_err()
    );
    for bad_metadata in [
        mutate(&metadata, |v| v["input_amount_atoms"] = json!(["1", "2"])),
        mutate(&metadata, |v| {
            v["input_amount_atoms"] = json!(["100000000000", "200000000000"])
        }),
        mutate(&metadata, |v| v["maximum_fee_atoms"] = json!("0")),
        mutate(&metadata, |v| v["maximum_fee_atoms"] = json!("1")),
    ] {
        assert!(
            scan.registration_frame_info(&frame_hex, &bad_metadata)
                .is_err()
        );
    }
}

#[test]
fn missing_or_noncanonical_cap_cannot_reach_sponsor_signing() {
    let f = Fixture::new(0xb2);
    let mut scan = f.scan();
    let first = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[]);
    f.finish_scan(&mut scan, first, f.genesis_witness(), &[]);
    scan.begin_records("[]").unwrap();
    let manifest = manifest(&f, first);
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    for cap in [
        Value::Null,
        json!("0"),
        json!("01"),
        json!("-1"),
        json!("1e9"),
    ] {
        let mut request = request();
        request["maximum_fee_atoms"] = cap;
        assert!(
            scan.prepare_registration(&root, &manifest, &request.to_string())
                .is_err()
        );
    }
    let mut request = request();
    request.as_object_mut().unwrap().remove("maximum_fee_atoms");
    assert!(
        scan.prepare_registration(&root, &manifest, &request.to_string())
            .is_err()
    );
}

fn head_only(f: &Fixture, scan: &mut PrivateScan, target: CutCandidate) {
    let head = FinalizedHead::from_candidate(target);
    let private = Tsp2ChainState::read(head, target.state(), |id| {
        f.private_values.get(&id).cloned()
    })
    .unwrap();
    scan.start_head_only();
    scan.take_anchor(&json!({"api_version":1,"height":head.height(),"head":hex::encode(head.encode()),
        "state":hex::encode(target.state().encode()),"record":hex::encode(private.record_bytes()),
        "registry":hex::encode(private.registry_bytes()),"notes":0,"records":0,"confidential_atoms":"0"}).to_string()).unwrap();
    scan.take_cut_proof(&f.proof(target, f.genesis_witness()))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&scan.next().unwrap()).unwrap()["kind"],
        "done"
    );
}

#[test]
fn cold_registration_executes_with_public_finality_without_a_note_or_nullifier_scan() {
    let f = Fixture::new(0xb3);
    let mut scan = f.scan();
    let first = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[]);
    head_only(&f, &mut scan, first);
    assert!(
        scan.verified_head().is_err(),
        "a public head never manufactures a completed private balance"
    );
    let public: Value = serde_json::from_str(&scan.registration_verified_head().unwrap()).unwrap();
    assert_eq!(public["finalized"]["height"], 1);
    scan.begin_records("[]").unwrap();
    let root = WalletRoot::new(&[14; 32], "").unwrap();
    let prepared = scan
        .prepare_registration(&root, &manifest(&f, first), &request().to_string())
        .unwrap();
    let summary: Value = serde_json::from_str(prepared.summary()).unwrap();
    let frame = hex::encode(prepared.frame());
    let metadata = json!({"input_amount_atoms":summary["input_amount_atoms"],
        "maximum_fee_atoms":summary["maximum_fee_atoms"]})
    .to_string();
    let info: Value =
        serde_json::from_str(&scan.registration_frame_info(&frame, &metadata).unwrap()).unwrap();
    let id = Hash384::from_hex(info["frame_id"].as_str().unwrap()).unwrap();
    let second = f.cut(2, f.bundle.state().epoch_state_root(), &[], &[id]);
    head_only(&f, &mut scan, second);
    scan.registration_proof_request(2).unwrap();
    let checkpoint = scan.registration_context.unwrap().checkpoint;
    let third = f.cut(3, f.bundle.state().epoch_state_root(), &[], &[]);
    head_only(&f, &mut scan, third);
    assert_eq!(
        scan.registration_context.unwrap().checkpoint,
        checkpoint,
        "forward head polls preserve independent historical registration progress"
    );
    scan.registration_proof_request(2).unwrap();
    assert_eq!(scan.registration_context.unwrap().checkpoint, checkpoint);
    let items = json!({"api_version":1,"height":2,"registrations":[id.to_hex()],"statements":[]})
        .to_string();
    let receipt: Value = serde_json::from_str(
        &scan
            .verify_registration_execution(
                &frame,
                &metadata,
                &f.proof(second, f.genesis_witness()),
                &f.view(second, &[]),
                &items,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["digest"], summary["digest"]);
    assert_eq!(receipt["height"], 2);
    assert!(scan.verified_head().is_err());
    scan.start_head_only();
    assert!(scan.registration_verified_head().is_err());
    assert!(scan.registration_proof_request(2).is_ok());
    assert!(
        scan.verify_registration_execution(
            &frame,
            &metadata,
            &f.proof(second, f.genesis_witness()),
            &f.view(second, &[]),
            &items
        )
        .is_ok()
    );
}
