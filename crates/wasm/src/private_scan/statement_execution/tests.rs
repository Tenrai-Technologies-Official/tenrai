use super::*;
mod registration;
use std::collections::BTreeMap;

use serde_json::{Value, json};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, WalletRoot};
use tenrai_traidag::{
    ActiveCommittee, Certificate, CertifiedSnapshotBridgeLink, CutCandidate, CutCommitment,
    EpochSnapshot, EpochState, GenesisManifest, GenesisState, ParentPrecommitReceipt, RuleSchedule,
    SnapshotBridgeBody, SnapshotBridgeCertificate, SnapshotBridgeCommitteeWitness,
    SnapshotBridgeSignature, StateCommitment, TrustedGenesisFinalityBundle, Vote, VoteBody,
    VotePhase, next_snapshot_bridge_anchor_height, no_transition_id,
    patricia::{MapError, NodeReader},
    tsp2::chain::{Tsp2ChainState, Tsp2CutStatements, run_private_stage},
};

#[derive(Default)]
struct Nodes(BTreeMap<Hash384, Vec<u8>>);

impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

/// Real ML-DSA quorums and Patricia witnesses rooted in a parsed, built genesis. These tests
/// exercise finality and execution-list authentication; they do not manufacture ZK proofs.
struct Fixture {
    manifest: String,
    bundle: TrustedGenesisFinalityBundle,
    rules: RuleSchedule,
    genesis: GenesisState,
    key: MlDsa65KeygenSeed,
    committee: ActiveCommittee,
    nodes: Nodes,
    compute_root: Hash384,
    private_values: BTreeMap<Hash384, Vec<u8>>,
}

impl Fixture {
    fn exit_frame(&self, height: u64) -> (String, Hash384) {
        // Use the native canonical codec to check the public statement fields.
        // The fixture carries structurally valid, opaque proof bytes for encoding tests.
        let mut encoder = tenrai_wire::Encoder::default();
        encoder.u16(tenrai_traidag::tsp2::class_statement::TSP2_CLASS_STATEMENT_VERSION);
        encoder.u16(self.rules.id_at(height - 1).protocol_version);
        encoder.hash384(self.rules.chain_id());
        encoder.hash384(self.rules.id_at(height - 1).params_hash);
        encoder.hash384(Hash384([91; 48]));
        encoder.hash384(Tsp2Profile::release().schedule_digest());
        encoder.u64(height);
        encoder.u64(height + 10);
        encoder.u128(Tsp2Profile::release().transfer_fee_atoms());
        encoder.bytes(&[92; 32]);
        encoder.u64(height - 1);
        for marker in [93, 94, 95] {
            encoder.hash384(Hash384([marker; 48]));
        }
        encoder.u128(1_000_000);
        encoder.bytes(tenrai_primitives::SpendLock::BURN.as_bytes());
        encoder.u8(1);
        encoder.hash384(Hash384([96; 48]));
        let statement =
            tenrai_traidag::tsp2::class_statement::Tsp2ExitStatement::from_canonical_bytes(
                &encoder.finish(),
            )
            .unwrap();
        let digest = statement.digest();
        let frame =
            Tsp2ExitFrame::new(statement, vec![1], Tsp2Profile::release().max_proof_bytes())
                .unwrap();
        (hex::encode(frame.canonical_bytes()), digest)
    }

    fn new(chain_marker: u8) -> Self {
        let key = MlDsa65KeygenSeed::from_bytes([23; 32]);
        let mut manifest: Value = serde_json::from_str(include_str!(
            "../../../../../config/development.traidag.json"
        ))
        .unwrap();
        manifest["params"] = json!("development-private");
        manifest["chain_id"] = json!(Hash384([chain_marker; 48]).to_hex());
        manifest["validators"][0]["consensus_public_key"] =
            json!(hex::encode(key.public_key().as_bytes()));
        let manifest = manifest.to_string();
        let (rules, genesis) = GenesisManifest::from_json(manifest.as_bytes())
            .unwrap()
            .build()
            .unwrap();
        let bundle =
            TrustedGenesisFinalityBundle::from_test_network_manifest(manifest.as_bytes()).unwrap();
        assert_eq!(bundle.state(), genesis.bundle().state());
        let committee = genesis.bundle().committee(rules.genesis()).unwrap();
        let mut nodes = Nodes(genesis.nodes().iter().cloned().collect());
        // Genesis keeps epoch Patricia nodes separately, as its persistent installer does.
        nodes.0.extend(
            genesis
                .bundle()
                .epoch_state_nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        let private = run_private_stage(
            rules.genesis().tsp2_parameters().private_profile().unwrap(),
            None,
            Tsp2CutStatements {
                registrations: &[],
                transfers: &[],
                enters: &[],
                exits: &[],
            },
            &nodes,
        )
        .unwrap();
        Self {
            manifest,
            bundle,
            rules,
            genesis,
            key,
            committee,
            nodes,
            compute_root: private.compute_root(),
            private_values: private.state_values().iter().cloned().collect(),
        }
    }

    fn state(&self, height: u64, epoch_root: Hash384) -> StateCommitment {
        let base = self.genesis.bundle().state();
        StateCommitment::new(
            base.protocol_version(),
            height,
            base.utxo(),
            base.queue_root(),
            base.availability_queue_root(),
            base.block_status_root(),
            base.validator_registry_root(),
            base.key_registry_root(),
            base.stake_state_root(),
            base.pending_exit_root(),
            base.proposer_priority_root(),
            epoch_root,
            base.emission_root(),
            base.emission_accounting_root(),
            base.daa_root(),
            base.settlement_root(),
            self.compute_root,
            base.params_hash(),
        )
        .with_attendance_root(base.attendance_root())
    }

    fn cut(
        &self,
        height: u64,
        epoch_root: Hash384,
        work: &[Hash384],
        statements: &[Hash384],
    ) -> CutCandidate {
        let mut work = work.to_vec();
        work.sort_unstable();
        let previous = Hash384([61; 48]);
        let profile = self.rules.at(height);
        let work_id = ExecutionSet::new(work).unwrap().execution_id(
            self.rules.chain_id(),
            profile.execution_rules().protocol_version(),
            height,
            previous,
        );
        let state = self.state(height, epoch_root);
        CutCandidate::new(
            CutCommitment::new(
                self.rules.chain_id(),
                profile.execution_rules().protocol_version(),
                height,
                height,
                previous,
                private_execution_id(work_id, statements),
                Hash384([62; 48]),
                state.root(),
                self.committee.validator_set_id(),
                profile.params_hash(),
                no_transition_id(),
                Hash384([63; 48]),
                Hash384([64; 48]),
                ParentPrecommitReceipt::not_sampled().id(),
            ),
            state,
        )
        .unwrap()
    }

    fn certificate(&self, target: CutCandidate) -> Certificate {
        let c = target.commitment();
        Certificate::from_votes(vec![
            Vote::sign(
                VoteBody::new(
                    c.chain_id(),
                    c.protocol_version(),
                    c.validator_set_id(),
                    c.height(),
                    3,
                    VotePhase::Precommit,
                    target.id(),
                ),
                0,
                &self.key,
                [27; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
        ])
        .unwrap()
    }

    fn witness(&self, root: Hash384, snapshot: &EpochSnapshot) -> SnapshotBridgeCommitteeWitness {
        let membership = EpochState::from_root(root)
            .prove_snapshot(&self.nodes, snapshot.epoch())
            .unwrap();
        SnapshotBridgeCommitteeWitness::new(
            snapshot,
            &membership,
            self.genesis.bundle().committee_members(),
        )
    }

    fn genesis_witness(&self) -> SnapshotBridgeCommitteeWitness {
        self.witness(
            self.bundle.state().epoch_state_root(),
            self.genesis.bundle().epoch_snapshot(),
        )
    }

    fn proof(&self, target: CutCandidate, witness: SnapshotBridgeCommitteeWitness) -> String {
        let proof = FinalizedCutProof::new(target, self.certificate(target), witness);
        json!({"api_version":1,"height":target.commitment().height(),"proof":hex::encode(proof.encode().unwrap())}).to_string()
    }

    fn items(&self, height: u64, statements: &[(&str, Hash384)]) -> String {
        json!({"api_version":1,"height":height,"registrations":[],"statements":statements.iter().map(
            |(class,digest)| json!({"class":class,"digest":digest.to_hex()})
        ).collect::<Vec<_>>()}).to_string()
    }

    fn view(&self, target: CutCandidate, work: &[Hash384]) -> String {
        let head = FinalizedHead::from_candidate(target);
        json!({"api_version":1,"protocol_version":head.protocol_version(),
            "cut":{"height":head.height(),"cut_id":head.cut_id().to_hex(),
                "state_root":head.state_root().to_hex(),"validator_set_id":head.validator_set_id().to_hex()},
            "executed_blocks":work.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "registered_blocks":[],"rewards":[],"transactions":0}).to_string()
    }

    fn scan(&self) -> PrivateScan {
        PrivateScan::open(
            &WalletRoot::new(&[14; 32], "").unwrap(),
            "development",
            Some(&self.manifest),
            0,
            None,
            None,
        )
        .unwrap()
    }

    fn finish_scan(
        &self,
        scan: &mut PrivateScan,
        target: CutCandidate,
        witness: SnapshotBridgeCommitteeWitness,
        bridges: &[String],
    ) {
        let head = FinalizedHead::from_candidate(target);
        let private = Tsp2ChainState::read(head, target.state(), |id| {
            self.private_values.get(&id).cloned()
        })
        .unwrap();
        scan.start(false).unwrap();
        scan.take_anchor(&json!({"api_version":1,"height":head.height(),"head":hex::encode(head.encode()),
            "state":hex::encode(target.state().encode()),"record":hex::encode(private.record_bytes()),
            "registry":hex::encode(private.registry_bytes()),"notes":0,"records":0,"confidential_atoms":"0"}).to_string()).unwrap();
        assert!(scan.verified_head().is_err());
        for bridge in bridges {
            let request: Value = serde_json::from_str(&scan.next().unwrap()).unwrap();
            assert_eq!(request["kind"], "bridge");
            assert_eq!(request["max_links"], 64);
            scan.take_bridge(bridge).unwrap();
        }
        scan.take_cut_proof(&self.proof(target, witness)).unwrap();
        loop {
            let request: Value = serde_json::from_str(&scan.next().unwrap()).unwrap();
            match request["kind"].as_str().unwrap() {
                "checkpoint" => {
                    let sealed = scan.seal().unwrap();
                    assert!(
                        sealed.len() <= tenrai_traidag::tsp2::wallet::TSP2_PAGED_WALLET_MAX_STATE
                    );
                    scan.checkpoint_written().unwrap();
                }
                "spend_proof" => scan.spend_proof_refused().unwrap(),
                "spend_keys" => scan
                    .take_spend_keys(
                        &json!({"api_version":1,"at_height":head.height(),"keys":[],"next":null})
                            .to_string(),
                    )
                    .unwrap(),
                "done" => break,
                _ => panic!("empty fixture requested unexpected history"),
            }
        }
        assert_eq!(
            serde_json::from_str::<Value>(&scan.summary().unwrap()).unwrap()["height"],
            head.height()
        );
    }

    fn extended_epoch(&mut self, count: u64) -> (Hash384, EpochSnapshot) {
        let mut snapshot = self.genesis.bundle().epoch_snapshot().clone();
        for _ in 0..count {
            snapshot = snapshot.extended().unwrap();
        }
        let epoch_state = EpochState::empty();
        let mut overlay = epoch_state.overlay(self.rules, &self.nodes);
        overlay.insert(snapshot.clone()).unwrap();
        let update = overlay.finish().unwrap();
        self.nodes
            .0
            .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        (update.root(), snapshot)
    }

    fn bridge(
        &self,
        source: FinalizedHead,
        source_state: StateCommitment,
        target: CutCandidate,
        witness: SnapshotBridgeCommitteeWitness,
    ) -> String {
        let head = FinalizedHead::from_candidate(target);
        let body = SnapshotBridgeBody::new(
            source,
            head,
            self.rules
                .at(head.height())
                .epoch_rules()
                .epoch_at_finalized_height(head.height()),
            self.committee.validator_set_id(),
        );
        let certificate = SnapshotBridgeCertificate::new(
            body,
            vec![
                SnapshotBridgeSignature::sign(
                    body,
                    0,
                    &self.key,
                    [29; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let bridge = CertifiedSnapshotBridge::new(
            source_state,
            vec![CertifiedSnapshotBridgeLink::new(
                target,
                self.certificate(target),
                certificate,
                witness,
            )],
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
        json!({"api_version":1,"source_height":source.height(),"target_height":head.height(),
            "bytes":hex::encode(bridge.encode(self.rules, CertifiedSnapshotBridgeLimits::standard()).unwrap())}).to_string()
    }
}

fn mutate(text: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(text).unwrap();
    change(&mut value);
    value.to_string()
}

#[test]
fn exact_statement_execution_requires_a_completed_verified_scan_and_real_quorum() {
    let f = Fixture::new(81);
    let (frame, digest) = f.exit_frame(1);
    let work = [Hash384([73; 48]), Hash384([72; 48])];
    let target = f.cut(1, f.bundle.state().epoch_state_root(), &work, &[digest]);
    let proof = f.proof(target, f.genesis_witness());
    let items = f.items(1, &[("exit", digest)]);
    let view = f.view(target, &work);
    let mut scan = f.scan();
    assert!(scan.verified_head().is_err());
    assert!(scan.statement_proof_request(1).is_err());
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_err()
    );
    f.finish_scan(&mut scan, target, f.genesis_witness(), &[]);
    let head: Value = serde_json::from_str(&scan.verified_head().unwrap()).unwrap();
    assert_eq!(head["chain_id"], f.rules.chain_id().to_hex());
    assert_eq!(head["finalized"]["cut_id"], target.id().to_hex());
    assert_eq!(
        serde_json::from_str::<Value>(&scan.statement_proof_request(1).unwrap()).unwrap()["kind"],
        "ready"
    );
    let receipt: Value = serde_json::from_str(
        &scan
            .verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        receipt,
        json!({"digest":digest.to_hex(),"class":"exit","height":1,"cut_id":target.id().to_hex()})
    );
    // An execution order in CutView is normalized to the native lexicographic set commitment.
    let reversed = f.view(target, &[work[1], work[0]]);
    assert!(
        scan.verify_statement_execution(
            &frame,
            &digest.to_hex(),
            "exit",
            &proof,
            &reversed,
            &items
        )
        .is_ok()
    );
    assert!(scan.statement_proof_request(0).is_err());
    assert!(scan.statement_proof_request(2).is_err());
    scan.start(false).unwrap();
    assert!(scan.verified_head().is_err());
    assert!(scan.take_statement_bridge("{}").is_err());
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &items)
            .is_err()
    );
}

#[test]
fn statement_receipts_reject_mutated_lists_roots_classes_certificates_and_foreign_chains() {
    let f = Fixture::new(82);
    let digest = Hash384([71; 48]);
    let work = [Hash384([72; 48])];
    let target = f.cut(1, f.bundle.state().epoch_state_root(), &work, &[digest]);
    let proof = f.proof(target, f.genesis_witness());
    let view = f.view(target, &work);
    let items = f.items(1, &[("transfer", digest)]);
    let context = StatementContext {
        checkpoint: FinalizedHead::from_candidate(target),
        height: 1,
        finality: FinalityTracker::from_trust_root(f.bundle).unwrap(),
    };
    assert!(
        context
            .verify(&digest.to_hex(), "transfer", &proof, &view, &items)
            .is_ok()
    );
    for bad_view in [
        mutate(&view, |v| {
            v["cut"]["state_root"] = json!(Hash384([1; 48]).to_hex())
        }),
        mutate(&view, |v| {
            v["cut"]["cut_id"] = json!(Hash384([2; 48]).to_hex())
        }),
        mutate(&view, |v| {
            v["cut"]["validator_set_id"] = json!(Hash384([3; 48]).to_hex())
        }),
        mutate(&view, |v| v["protocol_version"] = json!(99)),
        mutate(&view, |v| v["cut"]["height"] = json!(2)),
        f.view(target, &[]),
        f.view(target, &[work[0], work[0]]),
    ] {
        assert!(
            context
                .verify(&digest.to_hex(), "transfer", &proof, &bad_view, &items)
                .is_err()
        );
    }
    for bad_items in [
        f.items(1, &[]),
        f.items(2, &[("transfer", digest)]),
        f.items(1, &[("exit", digest)]),
        f.items(1, &[("registration", digest)]),
        f.items(1, &[("transfer", digest), ("transfer", digest)]),
        f.items(1, &[("transfer", digest), ("enter", digest)]),
        f.items(1, &[("transfer", digest), ("exit", Hash384([77; 48]))]),
        mutate(&items, |v| {
            v["registrations"] = json!([digest.to_hex()]);
        }),
        mutate(&items, |v| {
            v["registrations"] = json!([digest.to_hex()]);
            v["statements"] = json!([]);
        }),
    ] {
        assert!(
            context
                .verify(&digest.to_hex(), "transfer", &proof, &view, &bad_items)
                .is_err()
        );
    }
    assert!(
        context
            .verify(&digest.to_hex(), "registration", &proof, &view, &items)
            .is_err()
    );
    for changed in [
        mutate(&proof, |v| v["height"] = json!(2)),
        mutate(&proof, |v| {
            let mut bytes = hex::decode(v["proof"].as_str().unwrap()).unwrap();
            // Inside the real target quorum's first ML-DSA signature, after its signer index.
            bytes[2 + 546 + 842 + 4 + 163 + 4 + 17] ^= 1;
            v["proof"] = json!(hex::encode(bytes));
        }),
        mutate(&proof, |v| {
            let mut bytes = hex::decode(v["proof"].as_str().unwrap()).unwrap();
            bytes[2 + 546 + 100] ^= 1;
            v["proof"] = json!(hex::encode(bytes));
        }),
    ] {
        assert!(
            context
                .verify(&digest.to_hex(), "transfer", &changed, &view, &items)
                .is_err()
        );
    }
    let foreign = Fixture::new(83);
    let other = foreign.cut(
        1,
        foreign.bundle.state().epoch_state_root(),
        &work,
        &[digest],
    );
    assert!(
        context
            .verify(
                &digest.to_hex(),
                "transfer",
                &foreign.proof(other, foreign.genesis_witness()),
                &foreign.view(other, &work),
                &items
            )
            .is_err()
    );
}

#[test]
fn coherent_class_relabeling_cannot_override_the_original_canonical_frame() {
    let f = Fixture::new(86);
    let (frame, digest) = f.exit_frame(1);
    let target = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[digest]);
    let proof = f.proof(target, f.genesis_witness());
    let view = f.view(target, &[]);
    let mut scan = f.scan();
    f.finish_scan(&mut scan, target, f.genesis_witness(), &[]);
    scan.statement_proof_request(1).unwrap();
    let honest = f.items(1, &[("exit", digest)]);
    assert!(
        scan.verify_statement_execution(&frame, &digest.to_hex(), "exit", &proof, &view, &honest)
            .is_ok()
    );
    // private_execution_id commits only to the digest list. Relabel both the row
    // and expected class to check that the local frame rejects the change.
    for changed_class in ["enter", "transfer"] {
        let relabeled = f.items(1, &[(changed_class, digest)]);
        assert!(
            scan.verify_statement_execution(
                &frame,
                &digest.to_hex(),
                changed_class,
                &proof,
                &view,
                &relabeled
            )
            .is_err()
        );
    }
    assert!(
        scan.verify_statement_execution(
            &(frame.clone() + "00"),
            &digest.to_hex(),
            "exit",
            &proof,
            &view,
            &honest
        )
        .is_err()
    );
    assert!(
        scan.verify_statement_execution(
            "not hex",
            &digest.to_hex(),
            "exit",
            &proof,
            &view,
            &honest
        )
        .is_err()
    );
    let foreign = Fixture::new(87);
    let (foreign_frame, _) = foreign.exit_frame(1);
    assert!(
        scan.verify_statement_execution(
            &foreign_frame,
            &digest.to_hex(),
            "exit",
            &proof,
            &view,
            &honest
        )
        .is_err()
    );
    assert!(frame_identity(&"00".repeat(MAX_FRAME_HEX_BYTES / 2 + 1), f.rules).is_err());
}

#[test]
fn statement_frame_metadata_and_expiry_use_canonical_validity_and_completed_scan() {
    let f = Fixture::new(88);
    let (frame, digest) = f.exit_frame(1);
    let mut scan = f.scan();
    // Restoring durable frames can authenticate their public metadata before a network refresh.
    let metadata: Value =
        serde_json::from_str(&scan.statement_frame_info(&frame).unwrap()).unwrap();
    assert_eq!(
        metadata,
        json!({"digest":digest.to_hex(),"class":"exit",
        "valid_from_height":1,"valid_until_height":11,"inputs":[],"output_commitments":[]})
    );
    let (last_safe, _) = f.exit_frame(MAX_SAFE_JS_INTEGER - 10);
    assert_eq!(
        serde_json::from_str::<Value>(&scan.statement_frame_info(&last_safe).unwrap()).unwrap()["valid_until_height"],
        MAX_SAFE_JS_INTEGER
    );
    for height in [MAX_SAFE_JS_INTEGER, MAX_SAFE_JS_INTEGER + 1] {
        assert!(scan.statement_frame_info(&f.exit_frame(height).0).is_err());
    }
    assert!(scan.statement_sources_unspent(&frame, "[0]").is_err());
    let target = f.cut(1, f.bundle.state().epoch_state_root(), &[], &[]);
    f.finish_scan(&mut scan, target, f.genesis_witness(), &[]);
    assert!(!scan.statement_sources_unspent(&frame, "[0]").unwrap());
    // Only the frame's certified expiry can release the hold.
    // After expiry, require exact owned-nullifier membership for every source leaf.
    let later = f.cut(12, f.bundle.state().epoch_state_root(), &[], &[]);
    f.finish_scan(&mut scan, later, f.genesis_witness(), &[]);
    assert!(!scan.statement_sources_unspent(&frame, "[0]").unwrap());
    assert!(!scan.statement_sources_unspent(&frame, "[]").unwrap());
    assert!(scan.statement_sources_unspent(&frame, "[0,1,2]").is_err());
    assert!(scan.statement_frame_info(&(frame.clone() + "00")).is_err());
    let foreign = Fixture::new(89);
    assert!(scan.statement_frame_info(&foreign.exit_frame(1).0).is_err());
    scan.start(false).unwrap();
    assert!(scan.statement_sources_unspent(&frame, "[0]").is_err());
}

mod historical;

mod shared_finality;
