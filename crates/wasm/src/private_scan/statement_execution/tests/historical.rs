use super::*;

#[test]
fn historical_statement_contexts_restart_at_genesis_and_require_each_genuine_epoch_bridge() {
    let mut f = Fixture::new(84);
    let first_end = next_snapshot_bridge_anchor_height(f.rules, 0).unwrap();
    let (epoch1_root, snapshot1) = f.extended_epoch(1);
    let end1 = f.cut(first_end, epoch1_root, &[], &[]);
    let bridge1 = f.bridge(
        f.bundle.descriptor().finalized_head(),
        f.bundle.state(),
        end1,
        f.genesis_witness(),
    );
    let second_end = next_snapshot_bridge_anchor_height(f.rules, first_end).unwrap();
    let (epoch2_root, snapshot2) = f.extended_epoch(2);
    let end2 = f.cut(second_end, epoch2_root, &[], &[]);
    let bridge2 = f.bridge(
        FinalizedHead::from_candidate(end1),
        end1.state(),
        end2,
        f.witness(epoch1_root, &snapshot1),
    );
    let third_end = next_snapshot_bridge_anchor_height(f.rules, second_end).unwrap();
    let (epoch3_root, snapshot3) = f.extended_epoch(3);
    let end3 = f.cut(third_end, epoch3_root, &[], &[]);
    let bridge3 = f.bridge(
        FinalizedHead::from_candidate(end2),
        end2.state(),
        end3,
        f.witness(epoch2_root, &snapshot2),
    );
    let receipt_height = second_end + 1;
    let (frame, digest) = f.exit_frame(receipt_height);
    let receipt_cut = f.cut(receipt_height, epoch2_root, &[], &[digest]);
    let proof = f.proof(receipt_cut, f.witness(epoch2_root, &snapshot2));
    let view = f.view(receipt_cut, &[]);
    let items = f.items(receipt_height, &[("exit", digest)]);
    let current = f.cut(third_end + 1, epoch3_root, &[], &[]);
    let mut scan = f.scan();
    f.finish_scan(
        &mut scan,
        current,
        f.witness(epoch3_root, &snapshot3),
        &[bridge1.clone(), bridge2.clone(), bridge3.clone()],
    );
    let main_anchor = scan.state.finality().anchor();
    assert_eq!(main_anchor.head().height(), third_end);
    let request: Value =
        serde_json::from_str(&scan.statement_proof_request(receipt_height).unwrap()).unwrap();
    assert_eq!(request["max_links"], 64);
    assert_eq!(
        request["after"],
        hex::encode(f.bundle.descriptor().finalized_head().encode())
    );
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_err()
    );
    assert!(scan.take_statement_bridge(&bridge2).is_err());
    let bridge_bytes = |answer: &str| {
        hex::decode(
            serde_json::from_str::<Value>(answer).unwrap()["bytes"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    };
    let parsed1 = CertifiedSnapshotBridge::decode(
        f.rules,
        &bridge_bytes(&bridge1),
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    let parsed2 = CertifiedSnapshotBridge::decode(
        f.rules,
        &bridge_bytes(&bridge2),
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    let multi = CertifiedSnapshotBridge::new(
        f.bundle.state(),
        vec![parsed1.links()[0].clone(), parsed2.links()[0].clone()],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap()
    .encode(f.rules, CertifiedSnapshotBridgeLimits::standard())
    .unwrap();
    let answer = |bytes: &[u8]| {
        json!({"api_version":1,"source_height":0,"target_height":second_end,
            "bytes":hex::encode(bytes)})
        .to_string()
    };
    // An answer may chain genuine epoch bridges, but never more links than were asked for:
    // the declared count is refused before any link is read.
    let mut too_many = multi.clone();
    too_many[2 + tenrai_traidag::STATE_COMMITMENT_BYTES..][..4]
        .copy_from_slice(&(tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS + 1).to_be_bytes());
    assert!(scan.take_statement_bridge(&answer(&too_many)).is_err());
    let multi = answer(&multi);
    let bad_range = mutate(&bridge1, |v| {
        let mut bytes = bridge_bytes(&bridge1);
        let signature = 2
            + tenrai_traidag::STATE_COMMITMENT_BYTES
            + 4
            + 4
            + tenrai_traidag::CUT_COMMITMENT_BYTES
            + tenrai_traidag::STATE_COMMITMENT_BYTES
            + 4
            + parsed1.links()[0].target_certificate().encode().len()
            + 4
            + tenrai_traidag::SNAPSHOT_BRIDGE_BODY_BYTES
            + 4
            + 17;
        bytes[signature] ^= 1;
        v["bytes"] = json!(hex::encode(bytes));
    });
    assert!(scan.take_statement_bridge(&bad_range).is_err());
    let bad = mutate(&bridge1, |v| {
        let mut bytes = hex::decode(v["bytes"].as_str().unwrap()).unwrap();
        bytes[2 + 842 + 4 + 4 + 546 + 842 + 4 + 163 + 4 + 17] ^= 1;
        v["bytes"] = json!(hex::encode(bytes));
    });
    assert!(scan.take_statement_bridge(&bad).is_err());
    assert_eq!(
        serde_json::from_str::<Value>(&scan.statement_proof_request(receipt_height).unwrap())
            .unwrap()["after"],
        request["after"]
    );
    assert!(scan.take_statement_bridge(&mutate(&bridge1, |v| v["target_height"] = json!(first_end - 1))).is_err());
    scan.take_statement_bridge(&bridge1).unwrap();
    assert!(scan.take_statement_bridge(&bridge1).is_err());
    // A caller can pause here and resume with the same receipt.
    // The next request picks up from the authenticated progress.
    let continued: Value =
        serde_json::from_str(&scan.statement_proof_request(receipt_height).unwrap()).unwrap();
    assert_eq!(continued["kind"], "bridge");
    assert_eq!(
        continued["after"],
        hex::encode(FinalizedHead::from_candidate(end1).encode())
    );
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_err()
    );
    assert!(scan.take_statement_bridge(&bridge3).is_err());
    scan.take_statement_bridge(&bridge2).unwrap();
    assert!(scan.take_statement_bridge(&bridge3).is_err());
    assert_eq!(
        serde_json::from_str::<Value>(&scan.statement_proof_request(receipt_height).unwrap())
            .unwrap()["kind"],
        "ready"
    );
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_ok()
    );
    assert_eq!(scan.state.finality().anchor(), main_anchor);
    // Reset the receipt tracker when the requested cut changes.
    // Its later anchor cannot authorize a proof for an earlier cut.
    let (early_frame, early_digest) = f.exit_frame(1);
    let early = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[early_digest]);
    assert_eq!(
        serde_json::from_str::<Value>(&scan.statement_proof_request(1).unwrap()).unwrap()["kind"],
        "ready"
    );
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_err()
    );
    assert!(
        scan.verify_statement_execution(
            &early_frame,
            &early_digest.to_hex(),
            "exit",
            &f.proof(early, f.genesis_witness()),
            &f.view(early, &[]),
            &f.items(1, &[("exit", early_digest)])
        )
        .is_ok()
    );
    // Both epochs in one answer bring a fresh context to the receipt's anchor at once.
    let mut chained = f.scan();
    f.finish_scan(
        &mut chained,
        current,
        f.witness(epoch3_root, &snapshot3),
        &[bridge1, bridge2, bridge3],
    );
    chained.statement_proof_request(receipt_height).unwrap();
    chained.take_statement_bridge(&multi).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&chained.statement_proof_request(receipt_height).unwrap())
            .unwrap()["kind"],
        "ready"
    );
    assert!(
        chained
            .verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_ok()
    );
}

#[test]
fn a_mixed_private_execution_binds_the_complete_canonical_class_order() {
    let f = Fixture::new(85);
    let first = Hash384([76; 48]);
    let second = Hash384([77; 48]);
    let target = f.cut(
        1,
        f.bundle.state().epoch_state_root(),
        &[],
        &[first, second],
    );
    let context = StatementContext {
        checkpoint: FinalizedHead::from_candidate(target),
        height: 1,
        finality: FinalityTracker::from_trust_root(f.bundle).unwrap(),
    };
    let proof = f.proof(target, f.genesis_witness());
    let view = f.view(target, &[]);
    let ordered = f.items(1, &[("transfer", first), ("exit", second)]);
    assert!(
        context
            .verify(&second.to_hex(), "exit", &proof, &view, &ordered)
            .is_ok()
    );
    let reversed = f.items(1, &[("exit", second), ("transfer", first)]);
    assert!(
        context
            .verify(&second.to_hex(), "exit", &proof, &view, &reversed)
            .is_err()
    );
    assert!(
        context
            .verify(
                &second.to_hex(),
                "exit",
                &proof,
                &view,
                &f.items(1, &[("exit", second)])
            )
            .is_err()
    );
}

#[test]
fn statement_execution_inputs_have_byte_and_element_bounds_before_proof_work() {
    let members = tenrai_primitives::params::consensus::MAINNET.max_active_validators as usize;
    assert_eq!(members, 256);
    let member_bytes = tenrai_traidag::cut::COMMITTEE_MEMBER_FIXED_BYTES
        + tenrai_wire::MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES;
    let committee = 4 + members * member_bytes;
    let cut_certificate =
        tenrai_traidag::VOTE_BODY_BYTES + 4 + members * (4 + tenrai_auth::ML_DSA65_SIGNATURE_BYTES);
    let bridge_certificate = tenrai_traidag::SNAPSHOT_BRIDGE_BODY_BYTES
        + 4
        + members * tenrai_traidag::SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES;
    let witness = 8
        + 3 * 4
        + tenrai_traidag::MAX_EPOCH_SNAPSHOT_RECORD_BYTES
        + tenrai_traidag::MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES
        + committee;
    let proof_maximum = 2
        + tenrai_traidag::CUT_COMMITMENT_BYTES
        + tenrai_traidag::STATE_COMMITMENT_BYTES
        + 4
        + cut_certificate
        + witness;
    let bridge_maximum = 2
        + tenrai_traidag::STATE_COMMITMENT_BYTES
        + 4
        + 4
        + tenrai_traidag::CUT_COMMITMENT_BYTES
        + tenrai_traidag::STATE_COMMITMENT_BYTES
        + 4
        + cut_certificate
        + 4
        + bridge_certificate
        + witness;
    assert_eq!(proof_maximum, 1_715_899);
    assert_eq!(bridge_maximum, 2_565_459);
    assert!(bridge_maximum < MAX_FINALITY_BYTES);
    assert!(2 * bridge_maximum + 1024 < MAX_FINALITY_JSON_BYTES);
    assert!(parse_json::<ExecutionItems>(&json!({"api_version":1,"height":1,"registrations":[],
        "statements":(0..5).map(|_| json!({"class":"enter","digest":Hash384([1;48]).to_hex()})).collect::<Vec<_>>()
    }).to_string(), MAX_ITEMS_JSON_BYTES).is_err());
    let too_many = vec![Hash384([2; 48]).to_hex(); MAX_EXECUTION_BLOCK_CAP as usize + 1];
    assert!(parse_json::<ExecutionCut>(&json!({"api_version":1,"protocol_version":2,
        "cut":{"height":1,"cut_id":Hash384([3;48]).to_hex(),"state_root":Hash384([4;48]).to_hex(),
            "validator_set_id":Hash384([5;48]).to_hex()},"executed_blocks":too_many
    }).to_string(), MAX_CUT_JSON_BYTES).is_err());
    assert!(bounded_hex(&"00".repeat(MAX_FINALITY_BYTES + 1)).is_err());
    assert!(
        parse_json::<FinalizedCutProofAnswer>(
            &" ".repeat(MAX_FINALITY_JSON_BYTES + 1),
            MAX_FINALITY_JSON_BYTES
        )
        .is_err()
    );
}
