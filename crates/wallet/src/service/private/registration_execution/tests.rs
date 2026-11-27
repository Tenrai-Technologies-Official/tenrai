use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tenrai_auth::{MlDsa65KeygenSeed, WalletRoot, derive_tsp2_account_keys};
use tenrai_primitives::{AddressNetwork, SpendLock};
use tenrai_traidag::{
    Certificate, CutCandidate, CutCommitment, EpochState, ExecutionSet, FinalizedCutProof,
    FinalizedHead, GenesisManifest, ParentPrecommitReceipt, SnapshotBridgeCommitteeWitness,
    StateCommitment, Vote, VoteBody, VotePhase, no_transition_id,
    patricia::{MapError, NodeReader},
    tsp2::{
        chain::private_execution_id,
        wallet::{Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan, Tsp2WalletAccount},
    },
};
use tenrai_wire::{OutPoint, SPEND_CONTEXT, WireTransaction, Witness};

#[derive(Default)]
struct Nodes(BTreeMap<Hash384, Vec<u8>>);
impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

struct Fixture {
    sent: crate::Sent,
    trust: TrustedGenesisFinalityBundle,
    replies: Vec<(String, Value)>,
}

impl Fixture {
    /// The signatures/quorum are genuine. This isolated client test authenticates execution-list
    /// membership; the actual node regression separately validates the funding state transition.
    fn new() -> Self {
        let validator = MlDsa65KeygenSeed::from_bytes([23; 32]);
        let mut manifest: Value = serde_json::from_str(include_str!(
            "../../../../../../config/development.traidag.json"
        ))
        .unwrap();
        manifest["params"] = json!("development-private");
        manifest["chain_id"] = json!(Hash384([1; 48]).to_hex());
        manifest["validators"][0]["consensus_public_key"] =
            json!(hex::encode(validator.public_key().as_bytes()));
        let text = manifest.to_string();
        let (rules, genesis) = GenesisManifest::from_json(text.as_bytes())
            .unwrap()
            .build()
            .unwrap();
        let trust =
            TrustedGenesisFinalityBundle::from_test_network_manifest(text.as_bytes()).unwrap();
        let profile = rules.at(2);
        let payment = tenrai_traidag::PaymentRules::from_execution_rules(profile.execution_rules());
        let root = WalletRoot::new(&[0x61; 32], "").unwrap();
        let account = Tsp2WalletAccount::new(
            derive_tsp2_account_keys(&root, rules.chain_id().as_bytes(), 0).unwrap(),
        )
        .unwrap();
        let authorization = account
            .registration(profile.params_hash(), [3; 32])
            .unwrap();
        let sponsor = MlDsa65KeygenSeed::from_bytes([0x71; 32]);
        let lock = SpendLock::for_mldsa65(sponsor.public_key().as_bytes());
        let plan = Tsp2RegistrationFundingPlan::new(
            authorization,
            profile.params_hash(),
            payment,
            vec![Tsp2RegistrationFundingCoin {
                outpoint: OutPoint {
                    transaction_id: Hash384([4; 48]),
                    output_index: 0,
                },
                amount_atoms: 100_000_000,
                lock,
                public_key: sponsor.public_key().to_bytes(),
            }],
            lock,
            2,
            8,
            1_000_000,
        )
        .unwrap();
        let message = plan.body().spend_message(0, 100_000_000, lock).unwrap();
        let signature = sponsor
            .sign(message.as_bytes(), SPEND_CONTEXT, [4; 32])
            .unwrap();
        let funding = WireTransaction::new(
            plan.body().clone(),
            vec![Witness::inline(
                sponsor.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            payment.ledger().transaction_limits(),
        )
        .unwrap();
        let sent = crate::Sent::funded_registration(
            &plan,
            funding,
            0,
            AddressNetwork::Development,
            None,
            1,
        )
        .unwrap();
        let frame = sent.registration_frame().unwrap().unwrap();
        let base = genesis.bundle().state();
        // Genesis has the disabled sentinel. A private cut must commit the canonical activated
        // private state; otherwise even genuine signatures cannot authenticate this fixture.
        let private = tenrai_traidag::tsp2::chain::run_private_stage(
            profile.tsp2_parameters().private_profile().unwrap(),
            None,
            tenrai_traidag::tsp2::chain::Tsp2CutStatements {
                registrations: &[],
                transfers: &[],
                enters: &[],
                exits: &[],
            },
            &Nodes::default(),
        )
        .unwrap();
        let state = StateCommitment::new(
            base.protocol_version(),
            2,
            base.utxo(),
            base.queue_root(),
            base.availability_queue_root(),
            base.block_status_root(),
            base.validator_registry_root(),
            base.key_registry_root(),
            base.stake_state_root(),
            base.pending_exit_root(),
            base.proposer_priority_root(),
            base.epoch_state_root(),
            base.emission_root(),
            base.emission_accounting_root(),
            base.daa_root(),
            base.settlement_root(),
            private.compute_root(),
            base.params_hash(),
        )
        .with_attendance_root(base.attendance_root());
        let previous = Hash384([61; 48]);
        let committee = genesis.bundle().committee(rules.genesis()).unwrap();
        let work = ExecutionSet::new(Vec::new()).unwrap().execution_id(
            rules.chain_id(),
            profile.execution_rules().protocol_version(),
            2,
            previous,
        );
        let candidate = CutCandidate::new(
            CutCommitment::new(
                rules.chain_id(),
                profile.execution_rules().protocol_version(),
                2,
                2,
                previous,
                private_execution_id(work, &[frame.id()]),
                Hash384([62; 48]),
                state.root(),
                committee.validator_set_id(),
                profile.params_hash(),
                no_transition_id(),
                Hash384([63; 48]),
                Hash384([64; 48]),
                ParentPrecommitReceipt::not_sampled().id(),
            ),
            state,
        )
        .unwrap();
        let certificate = Certificate::from_votes(vec![
            Vote::sign(
                VoteBody::new(
                    rules.chain_id(),
                    profile.execution_rules().protocol_version(),
                    committee.validator_set_id(),
                    2,
                    3,
                    VotePhase::Precommit,
                    candidate.id(),
                ),
                0,
                &validator,
                [5; 32],
            )
            .unwrap(),
        ])
        .unwrap();
        let mut nodes = Nodes(genesis.nodes().iter().cloned().collect());
        nodes.0.extend(
            genesis
                .bundle()
                .epoch_state_nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        let epoch = genesis.bundle().epoch_snapshot();
        let membership = EpochState::from_root(base.epoch_state_root())
            .prove_snapshot(&nodes, epoch.epoch())
            .unwrap();
        let witness = SnapshotBridgeCommitteeWitness::new(
            epoch,
            &membership,
            genesis.bundle().committee_members(),
        );
        let proof = FinalizedCutProof::new(candidate, certificate, witness)
            .encode()
            .unwrap();
        let head = FinalizedHead::from_candidate(candidate);
        assert_eq!(
            tenrai_traidag::FinalityTracker::from_trust_root(trust)
                .unwrap()
                .verify_cut(&proof)
                .unwrap()
                .head(),
            head,
            "the unmodified fixture must authenticate before any adversarial substitution",
        );
        let cut = json!({"height":2,"cut_id":head.cut_id().to_hex(),"state_root":head.state_root().to_hex(),
            "validator_set_id":head.validator_set_id().to_hex()});
        Self {
            sent: sent.clone(),
            trust,
            replies: vec![
                (
                    format!("/v1/transactions/{}/status", sent.transaction_id.to_hex()),
                    json!({"api_version":1,
                "transaction_id":sent.transaction_id.to_hex(),"lifecycle":"finalized","observed_work":null,
                "registered_cut":cut,"finalized_cut":cut,"failure":null}),
                ),
                (
                    "/v1/finality/cuts/2".into(),
                    json!({"api_version":1,"height":2,"proof":hex::encode(proof)}),
                ),
                (
                    "/v1/cuts/2".into(),
                    json!({"api_version":1,"cut":cut,"epoch":0,"protocol_version":head.protocol_version(),
                "registered_blocks":[],"executed_blocks":[],"transactions":0,"confirmations":1,
                "work_confirmations":null,"rewards":null,"stake_rewards":null,"stake_payouts":null,"finalized_at_millis":null}),
                ),
                (
                    "/v1/private/cuts/2".into(),
                    json!({"api_version":1,"height":2,"registrations":[frame.id().to_hex()],"statements":[]}),
                ),
            ],
        }
    }
}

async fn server(replies: Vec<(String, Value)>) -> (Service, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = Service::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let task = tokio::spawn(async move {
        for (expected, answer) in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut bytes = [0u8; 1024];
                let read = socket.read(&mut bytes).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&bytes[..read]);
                assert!(request.len() <= 16 * 1024);
                if request.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            assert_eq!(
                request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap(),
                expected
            );
            let body = answer.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (service, task)
}

#[tokio::test]
async fn native_client_settles_only_the_complete_frame_in_a_genuine_private_batch() {
    let f = Fixture::new();
    let (service, task) = server(f.replies).await;
    let verified = RegistrationExecutionVerifier::new(f.trust)
        .unwrap()
        .poll(&service, &f.sent)
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap();
    let mut outbox = crate::Outbox::default();
    outbox.add(f.sent.clone()).unwrap();
    let mut substituted = f.sent.clone();
    let last = substituted.wire.len() - 1;
    substituted.wire[last] ^= 1;
    let mut wrong_frame = crate::Outbox::default();
    wrong_frame.add(substituted.clone()).unwrap();
    assert!(
        wrong_frame
            .settle_registration(substituted.transaction_id, verified)
            .is_err()
    );
    assert!(
        wrong_frame
            .reserved_on_chain(substituted.chain_id)
            .contains(&substituted.spends[0]),
        "the same unsigned funding TXID cannot substitute a different complete witness frame"
    );
    assert_eq!(
        outbox
            .settle_registration(f.sent.transaction_id, verified)
            .unwrap(),
        Some(f.sent.clone())
    );
    assert!(outbox.reserved_on_chain(f.sent.chain_id).is_empty());
    assert!(
        outbox
            .settle_registration(f.sent.transaction_id, verified)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn native_client_rejects_status_only_substitution_and_tampered_execution_evidence() {
    for variant in 0..4 {
        let mut f = Fixture::new();
        match variant {
            0 => f.replies[3].1["registrations"] = json!([]),
            1 => f.replies[3].1["registrations"] = json!([Hash384([9; 48]).to_hex()]),
            2 => f.replies[2].1["cut"]["state_root"] = json!(Hash384([8; 48]).to_hex()),
            _ => {
                let mut proof = hex::decode(f.replies[1].1["proof"].as_str().unwrap()).unwrap();
                let last = proof.len() - 1;
                proof[last] ^= 1;
                f.replies[1].1["proof"] = json!(hex::encode(proof));
            }
        }
        let (service, task) = server(f.replies).await;
        assert!(
            RegistrationExecutionVerifier::new(f.trust)
                .unwrap()
                .poll(&service, &f.sent)
                .await
                .is_err(),
            "{variant}"
        );
        task.await.unwrap();
        let mut outbox = crate::Outbox::default();
        outbox.add(f.sent.clone()).unwrap();
        assert!(
            outbox
                .reserved_on_chain(f.sent.chain_id)
                .contains(&f.sent.spends[0])
        );
    }
}
