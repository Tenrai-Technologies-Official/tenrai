//! Genuine certificate/state proofs; this fixture does not execute consensus transitions.
use super::super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_client_api::{ApiVersion, FinalizedCut, FinalizedUtxoProofRequest, Hash384Hex};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{
    ActiveCommittee, Certificate, CutCandidate, CutCommitment, EpochSnapshot, EpochState,
    ExecutionSet, FinalizedCutProof, GenesisManifest, ParentPrecommitReceipt, RuleSchedule,
    SnapshotBridgeCommitteeWitness, StateCommitment, UtxoMap, UtxoMemoryNodeStore, Vote, VoteBody,
    VotePhase, encode_utxo_membership_proof, no_transition_id,
    patricia::{MapError, NodeReader},
};
use tenrai_traidag::{
    FinalityTracker, FinalizedHead, TrustedGenesisFinalityBundle, UtxoRecord, UtxoSource,
};
use tenrai_wire::{
    OutPoint, SPEND_CONTEXT, TransactionBody, TransactionType, TxOutput, WireTransaction, Witness,
};

pub(super) fn point(mark: u8) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([mark; 48]),
        output_index: 0,
    }
}
#[derive(Clone, Default)]
pub(super) struct Nodes(pub BTreeMap<Hash384, Vec<u8>>);
impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}
pub(super) struct Basis {
    pub trust: TrustedGenesisFinalityBundle,
    pub rules: RuleSchedule,
    pub base: StateCommitment,
    pub committee: ActiveCommittee,
    pub validator: MlDsa65KeygenSeed,
    pub epoch_nodes: Nodes,
    pub snapshot: EpochSnapshot,
}
impl Basis {
    pub fn new() -> Self {
        Self::with_validator(23)
    }
    pub fn with_validator(seed: u8) -> Self {
        let validator = MlDsa65KeygenSeed::from_bytes([seed; 32]);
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
        let base = genesis.bundle().state();
        let mut epoch_nodes = Nodes(genesis.nodes().iter().cloned().collect());
        epoch_nodes.0.extend(
            genesis
                .bundle()
                .epoch_state_nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        Self {
            trust,
            rules,
            base,
            committee: genesis.bundle().committee(rules.genesis()).unwrap(),
            validator,
            epoch_nodes,
            snapshot: genesis.bundle().epoch_snapshot().clone(),
        }
    }
    pub fn sent(&self) -> Sent {
        self.sent_with_inputs([point(4), point(5)])
    }

    pub fn sent_with_inputs(&self, inputs: [OutPoint; 2]) -> Sent {
        self.signed_payment(inputs, None)
    }

    pub fn compound(&self, destination: SpendLock) -> Sent {
        self.signed_payment([point(4), point(5)], Some(destination))
    }

    fn signed_payment(
        &self,
        inputs: [OutPoint; 2],
        compound_destination: Option<SpendLock>,
    ) -> Sent {
        let signer = MlDsa65KeygenSeed::from_bytes([41; 32]);
        let lock = SpendLock::for_mldsa65(signer.public_key().as_bytes());
        let (kind, amount, sent) = if compound_destination.is_some() {
            ("compound", 180_000_000, 0)
        } else {
            ("payment", 90_000_000, 90_000_000)
        };
        let change = TxOutput {
            amount,
            lock: compound_destination.unwrap_or(lock),
        };
        let outputs = if compound_destination.is_some() {
            vec![change]
        } else {
            vec![change, change]
        };
        let profile = self.rules.at(2);
        let limits = tenrai_traidag::PaymentRules::from_execution_rules(profile.execution_rules())
            .ledger()
            .transaction_limits();
        let body = TransactionBody::new(
            profile.execution_rules().protocol_version(),
            self.rules.chain_id(),
            profile.params_hash(),
            TransactionType::Payment,
            2,
            8,
            inputs.to_vec(),
            outputs,
            None,
            limits,
        )
        .unwrap();
        let witnesses = (0..2)
            .map(|index| {
                let message = body.spend_message(index, 100_000_000, lock).unwrap();
                let signature = signer
                    .sign(message.as_bytes(), SPEND_CONTEXT, [index as u8 + 1; 32])
                    .unwrap();
                Witness::inline(signer.public_key().to_bytes(), signature.to_bytes())
            })
            .collect();
        let wire = WireTransaction::new(body, witnesses, limits).unwrap();
        Sent {
            transaction_id: wire.transaction_id(),
            chain_id: self.rules.chain_id(),
            account: 0,
            kind: kind.into(),
            spends: wire.body().inputs().to_vec(),
            sent,
            fee: 20_000_000,
            change: vec![tenrai_wallet::ChangeOutput {
                address: tenrai_primitives::Address::new(change.lock)
                    .to_text(tenrai_primitives::AddressNetwork::Development),
                amount: change.amount,
                change_index: None,
            }],
            valid_until: 8,
            created_at_millis: 1,
            wire: wire.canonical_bytes(),
        }
    }
    pub fn registration(&self) -> Sent {
        use tenrai_auth::{WalletRoot, derive_tsp2_account_keys};
        use tenrai_traidag::tsp2::wallet::{
            Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan, Tsp2WalletAccount,
        };
        let root = WalletRoot::new(&[0x61; 32], "").unwrap();
        let account = Tsp2WalletAccount::new(
            derive_tsp2_account_keys(&root, self.rules.chain_id().as_bytes(), 0).unwrap(),
        )
        .unwrap();
        let profile = self.rules.at(2);
        let payment = tenrai_traidag::PaymentRules::from_execution_rules(profile.execution_rules());
        let authorization = account
            .registration(profile.params_hash(), [3; 32])
            .unwrap();
        let signer = MlDsa65KeygenSeed::from_bytes([41; 32]);
        let lock = SpendLock::for_mldsa65(signer.public_key().as_bytes());
        let plan = Tsp2RegistrationFundingPlan::new(
            authorization,
            profile.params_hash(),
            payment,
            vec![Tsp2RegistrationFundingCoin {
                outpoint: point(4),
                amount_atoms: 100_000_000,
                lock,
                public_key: signer.public_key().to_bytes(),
            }],
            lock,
            2,
            8,
            1_000_000,
        )
        .unwrap();
        let message = plan.body().spend_message(0, 100_000_000, lock).unwrap();
        let signature = signer
            .sign(message.as_bytes(), SPEND_CONTEXT, [4; 32])
            .unwrap();
        let funding = WireTransaction::new(
            plan.body().clone(),
            vec![Witness::inline(
                signer.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            payment.ledger().transaction_limits(),
        )
        .unwrap();
        Sent::funded_registration(
            &plan,
            funding,
            0,
            tenrai_primitives::AddressNetwork::Development,
            None,
            1,
        )
        .unwrap()
    }
    pub fn state(
        &self,
        height: u64,
        map: &UtxoMap,
        nodes: &UtxoMemoryNodeStore,
        epoch_root: Hash384,
    ) -> StateCommitment {
        let profile = self.rules.at(height);
        // A private-enabled profile must have its activated compute root even in this isolated QC fixture.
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
        let base = self.base;
        StateCommitment::new(
            profile.execution_rules().protocol_version(),
            height,
            map.commitment(nodes).unwrap(),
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
            private.compute_root(),
            profile.params_hash(),
        )
        .with_attendance_root(base.attendance_root())
    }
    pub fn candidate(&self, state: StateCommitment) -> CutCandidate {
        self.candidate_private(state, &[])
    }
    pub fn candidate_private(&self, state: StateCommitment, ids: &[Hash384]) -> CutCandidate {
        let height = state.height();
        let profile = self.rules.at(height);
        let previous = Hash384([61; 48]);
        let work = ExecutionSet::new(vec![]).unwrap().execution_id(
            self.rules.chain_id(),
            profile.execution_rules().protocol_version(),
            height,
            previous,
        );
        CutCandidate::new(
            CutCommitment::new(
                self.rules.chain_id(),
                profile.execution_rules().protocol_version(),
                height,
                height,
                previous,
                if ids.is_empty() {
                    work
                } else {
                    tenrai_traidag::tsp2::chain::private_execution_id(work, ids)
                },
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
    pub fn certificate(&self, candidate: CutCandidate) -> Certificate {
        let body = candidate.commitment();
        Certificate::from_votes(vec![
            Vote::sign(
                VoteBody::new(
                    body.chain_id(),
                    body.protocol_version(),
                    body.validator_set_id(),
                    body.height(),
                    3,
                    VotePhase::Precommit,
                    candidate.id(),
                ),
                0,
                &self.validator,
                [5; 32],
            )
            .unwrap(),
        ])
        .unwrap()
    }
    pub fn witness(
        &self,
        state: StateCommitment,
        snapshot: &EpochSnapshot,
    ) -> SnapshotBridgeCommitteeWitness {
        let proof = EpochState::from_root(state.epoch_state_root())
            .prove_snapshot(&self.epoch_nodes, snapshot.epoch())
            .unwrap();
        SnapshotBridgeCommitteeWitness::new(snapshot, &proof, &self.committee.members().unwrap())
    }
}
#[derive(Clone)]
pub(crate) struct Proofs {
    pub trust: TrustedGenesisFinalityBundle,
    pub sent: Sent,
    pub head: FinalizedHead,
    pub state: StateCommitment,
    pub map: UtxoMap,
    pub nodes: UtxoMemoryNodeStore,
    pub cut: Value,
}
impl Proofs {
    pub fn new(height: u64, make: impl FnOnce(&Sent) -> Vec<UtxoRecord>) -> Self {
        let basis = Basis::new();
        let sent = basis.sent();
        Self::with_sent(basis, sent, height, make)
    }

    pub(super) fn with_sent(
        basis: Basis,
        sent: Sent,
        height: u64,
        make: impl FnOnce(&Sent) -> Vec<UtxoRecord>,
    ) -> Self {
        let (mut map, mut nodes) = (UtxoMap::empty(), UtxoMemoryNodeStore::default());
        for record in make(&sent) {
            let delta = map.insert(&nodes, record).unwrap();
            map = map.apply_to_memory_store(&mut nodes, &delta).unwrap();
        }
        let state = basis.state(height, &map, &nodes, basis.base.epoch_state_root());
        let candidate = basis.candidate(state);
        let head = FinalizedHead::from_candidate(candidate);
        let proof = FinalizedCutProof::new(
            candidate,
            basis.certificate(candidate),
            basis.witness(basis.base, &basis.snapshot),
        )
        .encode()
        .unwrap();
        assert_eq!(
            FinalityTracker::from_trust_root(basis.trust)
                .unwrap()
                .verify_cut(&proof)
                .unwrap()
                .head(),
            head
        );
        Self {
            trust: basis.trust,
            sent,
            head,
            state,
            map,
            nodes,
            cut: json!({"api_version":1,"height":height,"proof":hex::encode(proof)}),
        }
    }
    pub fn registration(height: u64, included: bool) -> Self {
        let basis = Basis::new();
        let sent = basis.registration();
        let map = UtxoMap::empty();
        let nodes = UtxoMemoryNodeStore::default();
        let state = basis.state(height, &map, &nodes, basis.base.epoch_state_root());
        let ids = if included {
            vec![sent.registration_frame().unwrap().unwrap().id()]
        } else {
            vec![]
        };
        let candidate = basis.candidate_private(state, &ids);
        let head = FinalizedHead::from_candidate(candidate);
        let proof = FinalizedCutProof::new(
            candidate,
            basis.certificate(candidate),
            basis.witness(basis.base, &basis.snapshot),
        )
        .encode()
        .unwrap();
        assert_eq!(
            FinalityTracker::from_trust_root(basis.trust)
                .unwrap()
                .verify_cut(&proof)
                .unwrap()
                .head(),
            head
        );
        Self {
            trust: basis.trust,
            sent,
            head,
            state,
            map,
            nodes,
            cut: json!({"api_version":1,"height":height,"proof":hex::encode(proof)}),
        }
    }
    pub fn registration_views(&self) -> Vec<(String, Value)> {
        let frame = self.sent.registration_frame().unwrap().unwrap();
        let cut = self.anchor();
        let height = self.head.height();
        vec![
            (
                format!(
                    "/v1/transactions/{}/status",
                    self.sent.transaction_id.to_hex()
                ),
                json!({"api_version":1,"transaction_id":self.sent.transaction_id.to_hex(),
                "lifecycle":"finalized","observed_work":null,"registered_cut":cut,"finalized_cut":cut,"failure":null}),
            ),
            (
                format!("/v1/cuts/{height}"),
                json!({"api_version":1,"cut":cut,"epoch":0,"protocol_version":self.head.protocol_version(),
                "registered_blocks":[],"executed_blocks":[],"transactions":0,"confirmations":1,"work_confirmations":null,
                "rewards":null,"stake_rewards":null,"stake_payouts":null,"finalized_at_millis":null}),
            ),
            (
                format!("/v1/private/cuts/{height}"),
                json!({"api_version":1,"height":height,"registrations":[frame.id().to_hex()],"statements":[]}),
            ),
        ]
    }
    pub fn anchor(&self) -> FinalizedCut {
        FinalizedCut {
            height: self.head.height(),
            cut_id: Hash384Hex::new(self.head.cut_id()),
            state_root: Hash384Hex::new(self.head.state_root()),
            validator_set_id: Hash384Hex::new(self.head.validator_set_id()),
        }
    }
    pub fn presence(&self, request: &FinalizedUtxoProofRequest) -> Value {
        use tenrai_client_api::{
            FinalizedStateCommitmentHex, FinalizedUtxoPresenceResponse, Network,
            UtxoMembershipProofHex, UtxoMembershipRecordHex, UtxoPresenceProof,
        };
        assert_eq!(request.anchor, self.anchor());
        let proofs = request
            .outpoints
            .iter()
            .map(|outpoint| {
                let point = OutPoint {
                    transaction_id: outpoint.transaction_id.hash(),
                    output_index: outpoint.output_index,
                };
                UtxoPresenceProof {
                    outpoint: *outpoint,
                    record: self
                        .map
                        .get(&self.nodes, point)
                        .unwrap()
                        .map(|record| UtxoMembershipRecordHex::from_bytes(record.encode())),
                    proof: UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
                        &self.map.prove(&self.nodes, point).unwrap(),
                    ))
                    .unwrap(),
                }
            })
            .collect();
        serde_json::to_value(FinalizedUtxoPresenceResponse {
            api_version: ApiVersion::V1,
            network: Network::Development,
            chain_id: Hash384Hex::new(self.sent.chain_id),
            anchor: self.anchor(),
            state_commitment: FinalizedStateCommitmentHex::from_bytes(self.state.encode()),
            proofs,
        })
        .unwrap()
    }
}
pub(super) fn input(sent: &Sent, index: usize) -> UtxoRecord {
    let lock = match sent.registration_frame().unwrap() {
        Some(frame) => frame.funding().body().outputs()[0].lock,
        None => wire(sent).body().outputs()[0].lock,
    };
    UtxoRecord::new(
        sent.spends[index],
        100_000_000,
        lock,
        1,
        UtxoSource::Regular,
    )
    .unwrap()
}

fn wire(sent: &Sent) -> WireTransaction {
    use tenrai_primitives::params::consensus as c;
    WireTransaction::from_bytes(
        &sent.wire,
        tenrai_wire::TransactionLimits {
            max_wire_bytes: c::MAX_WIRE_BYTES,
            max_inputs: c::MAX_INPUTS,
            max_outputs: c::MAX_OUTPUTS,
            max_operation_bytes: c::MAX_OPERATION_BYTES,
            max_witnesses: c::MAX_WITNESSES,
            max_signature_checks: c::MAX_SIGNATURE_CHECKS,
        },
    )
    .unwrap()
}

pub(super) fn output(sent: &Sent, index: u32) -> UtxoRecord {
    let wire = wire(sent);
    let output = wire.body().outputs()[index as usize];
    UtxoRecord::new(
        OutPoint {
            transaction_id: sent.transaction_id,
            output_index: index,
        },
        output.amount,
        output.lock,
        4,
        UtxoSource::Regular,
    )
    .unwrap()
}
