//! Validators with separate stores certify the same private cut despite receiving
//! its items in different orders. Each checks the relay bytes and proofs.

use super::*;
use crate::chain::engine::{CommitteeSeat, CutCandidateBuild, CutOutcome};
use crate::p2p::load_fixture::{
    FundedGenesis, Validator, committee_manifest, genesis_outpoints, seats_of,
};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES as RANDOMNESS;
use tenrai_traidag::tsp2::cut_items::{Tsp2CutItems, Tsp2ItemId};
use tenrai_traidag::{
    CutTransitionProof, Network, Proposal, ProposalBody, ProposalEnvelope, ProposalEnvelopeLimits,
    ProposalEnvelopeParts,
};

use crate::chain::private_stage::PrivateItemAdmission;

#[path = "validators/copies.rs"]
mod copies;
#[path = "validators/cross_pool.rs"]
mod cross_pool;

const VALIDATORS: usize = 4;
const QUORUM: usize = 3;
const BOND: u128 = 10_000_000_000_000;

struct Cluster {
    /// Holds every seat, which the availability receipts of this test need; it proposes every cut.
    proposer: CutEngine,
    voters: Vec<CutEngine>,
    follower: CutEngine,
    paths: Vec<PathBuf>,
    manifest: GenesisManifest,
    members: Vec<Validator>,
}

fn store(path: &PathBuf, manifest: &GenesisManifest) -> ChainStore {
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    ChainStore::open(path, manifest).unwrap()
}

fn engine_with(
    path: &PathBuf,
    manifest: &GenesisManifest,
    seats: impl FnOnce(&ChainStore) -> Vec<CommitteeSeat>,
) -> CutEngine {
    let chain = store(path, manifest);
    let seats = seats(&chain);
    CutEngine::new(chain, seats).unwrap()
}

impl Cluster {
    fn open(paths: Vec<PathBuf>, manifest: GenesisManifest, members: Vec<Validator>) -> Self {
        let proposer = engine_with(&paths[0], &manifest, |chain| seats_of(chain, &members));
        let voters = (1..VALIDATORS)
            .map(|index| {
                engine_with(&paths[index], &manifest, |chain| {
                    seats_of(chain, std::slice::from_ref(&members[index]))
                })
            })
            .collect();
        let follower = engine_with(&paths[VALIDATORS], &manifest, |_| Vec::new());
        Self {
            proposer,
            voters,
            follower,
            paths,
            manifest,
            members,
        }
    }

    fn start(label: &str, fixture: FundedGenesis, members: Vec<Validator>) -> Self {
        let paths = (0..=VALIDATORS)
            .map(|index| directory(&format!("{label}-{index}")))
            .collect();
        Self::open(paths, fixture.manifest, members)
    }

    fn restart(self) -> Self {
        let Self {
            proposer,
            voters,
            follower,
            paths,
            manifest,
            members,
        } = self;
        drop((proposer, voters, follower));
        Self::open(paths, manifest, members)
    }

    fn nodes(&self) -> Vec<&CutEngine> {
        std::iter::once(&self.proposer)
            .chain(&self.voters)
            .chain(std::iter::once(&self.follower))
            .collect()
    }

    /// Hands `node` the items as the relay does: the canonical bytes a peer serves.
    fn deliver(source: &CutEngine, node: &CutEngine, items: &Tsp2CutItems, reversed: bool) {
        let mut ids: Vec<Tsp2ItemId> = items.ids().collect();
        if reversed {
            ids.reverse();
        }
        for id in ids {
            let bytes = source
                .private_item(id)
                .unwrap()
                .expect("the source serves what it names");
            assert_eq!(
                node.admit_private_item(id, &bytes),
                PrivateItemAdmission::Admitted,
                "{id:?}"
            );
        }
    }

    /// The proposal of `build`, naming `items`, as it crosses the wire.
    fn proposal(&self, build: &CutCandidateBuild, items: &Tsp2CutItems) -> ProposalEnvelope {
        let head = self.proposer.chain().finalized_head().unwrap();
        let body = ProposalBody::new(
            head.chain_id(),
            head.protocol_version(),
            build.candidate().commitment().validator_set_id(),
            build.candidate().commitment().height(),
            0,
            build.candidate().id(),
            None,
            Hash384::ZERO,
        )
        .unwrap();
        let signer = seats_of(self.proposer.chain(), &self.members);
        let proposal = Proposal::sign(
            body,
            signer[0].signer_index,
            &signer[0].seed,
            [0; RANDOMNESS],
        )
        .unwrap();
        let envelope = ProposalEnvelope::new(
            ProposalEnvelopeParts {
                proposal,
                candidate: build.candidate(),
                parent_precommit_receipt: build.parent_precommit_receipt().clone(),
                transition: build.transition_proof().clone(),
                registration_ids: build
                    .registrations()
                    .iter()
                    .map(|entry| entry.registered.block_id())
                    .collect(),
                availability_receipt: build.availability_receipt().clone(),
                polc: None,
            },
            ProposalEnvelopeLimits::for_rules(self.proposer.chain().rules()).unwrap(),
        )
        .unwrap()
        .with_private(items.clone());
        let limits = ProposalEnvelopeLimits::for_rules(self.proposer.chain().rules()).unwrap();
        let envelope = ProposalEnvelope::from_bytes(&envelope.encode().unwrap(), limits).unwrap();
        assert_eq!(envelope.private(), items);
        envelope
    }

    /// One cut: every voter lacks its items at first and says so, then verifies them and reaches
    /// the proposer's candidate on its own. A quorum certifies it; the node without a seat follows.
    fn cut(&mut self) -> CutOutcome {
        let receipt = self.proposer.seated_receipt_for_test().unwrap();
        let build = self
            .proposer
            .build_receipt_candidate(CutTransitionProof::ordinary(), receipt.clone())
            .unwrap();
        let items = build.private_items().clone();
        let signer = seats_of(self.proposer.chain(), &self.members);
        let envelope = self.proposal(&build, &items);

        let mut prepared = Vec::with_capacity(self.voters.len());
        for (index, voter) in self.voters.iter().enumerate() {
            if !items.is_empty() {
                match voter.prepare_proposal_candidate(envelope.clone()) {
                    Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(missing))) => {
                        assert_eq!(missing, items);
                    }
                    other => panic!("a voter ran a cut it lacks items of: {:?}", other.err()),
                }
                // As the relay does for a proposal: what it names may take the place of what conflicts.
                assert!(
                    !voter.holds_private_items(&items, build.candidate().commitment().height())
                );
                Self::deliver(&self.proposer, voter, &items, index % 2 == 0);
            }
            let held = voter.prepare_proposal_candidate(envelope.clone()).unwrap();
            assert_eq!(
                held.candidate(),
                build.candidate(),
                "every voter reaches the same candidate"
            );
            prepared.push(held);
        }
        let own = build.into_prepared(envelope).unwrap();
        let certificate = own
            .certified_by_for_test(&self.proposer, &signer[..QUORUM])
            .unwrap();

        let certified = self
            .proposer
            .prepare_certified_proposal_candidate(own, certificate.clone(), None)
            .unwrap();
        let outcome = self.proposer.install_candidate(certified).unwrap();
        for (voter, held) in self.voters.iter_mut().zip(prepared) {
            let certified = voter
                .prepare_certified_proposal_candidate(held, certificate.clone(), None)
                .unwrap();
            voter.install_candidate(certified).unwrap();
        }

        // The node without a seat gets the items from the store of a node that ran them.
        if !items.is_empty() {
            assert!(matches!(
                self.follower.apply_certified_cut(outcome.payload.clone()),
                Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(_)))
            ));
            Self::deliver(&self.proposer, &self.follower, &items, false);
        }
        self.follower
            .apply_certified_cut(outcome.payload.clone())
            .unwrap();
        self.agree();
        outcome
    }

    /// Every node holds the same head, private state, rows and supply.
    fn agree(&self) {
        let nodes = self.nodes();
        let (first, rest) = nodes.split_first().unwrap();
        let head = first.chain().finalized_head().unwrap();
        let burned = balanced(first);
        let private = first.private_state().unwrap();
        for node in rest {
            assert_eq!(node.chain().finalized_head().unwrap(), head);
            assert_eq!(node.private_state().unwrap(), private);
            assert_eq!(balanced(node), burned);
            assert_eq!(
                node.private_notes_from(0, 512).unwrap(),
                first.private_notes_from(0, 512).unwrap()
            );
            assert_eq!(
                node.private_records_from(0, 512).unwrap(),
                first.private_records_from(0, 512).unwrap()
            );
            assert_eq!(
                node.private_nullifiers_from(0, 512).unwrap(),
                first.private_nullifiers_from(0, 512).unwrap()
            );
        }
    }

    fn close(self) {
        let Self {
            proposer,
            voters,
            follower,
            paths,
            ..
        } = self;
        drop((proposer, voters, follower));
        for path in paths {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// A false proof under the right statement digest is refused by a voter, and counts against its sender.
fn tampered_proof_is_invalid(voter: &CutEngine, id: Tsp2ItemId, frame: &[u8]) {
    let mut tampered = frame.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        voter.admit_private_item(id, &tampered),
        PrivateItemAdmission::Invalid
    );
    assert_eq!(
        voter.private_pool_counts().0,
        0,
        "nothing false entered the pool"
    );
}

/// A proven ENTER frame that spends `input`, signed by `depositor`.
fn enter_frame(
    node: &CutEngine,
    anchor: &Tsp2WalletAnchor,
    input: (OutPoint, u128),
    notes: &[(&Tsp2RecipientPath, u128)],
    depositor: &MlDsa65KeygenSeed,
) -> (Vec<u8>, Tsp2ItemId) {
    let profile = Tsp2Profile::release();
    let height = anchor.height();
    let enter = anchor
        .prepare_enter(
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2EnterPlan {
                inputs: &[input],
                notes,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let next_rules = node.chain().rules().at(height + 1).execution_rules();
    let payments = PaymentRules::from_execution_rules(next_rules);
    let limits = payments.ledger().transaction_limits();
    let rules_hash = payments
        .signed_ledger_hash(enter.statement().prefix().protocol_version)
        .unwrap();
    let transaction = signed(
        enter.transaction_body(rules_hash, limits).unwrap(),
        depositor,
        input.1,
        limits,
    );
    let frame = enter
        .frame(transaction, prove(enter.prover_input()))
        .unwrap();
    (
        frame,
        statement_item(Tsp2StatementClass::Enter, enter.statement_digest()),
    )
}

/// A committee past the start of private transfers, with two funded outputs and the seeds that spend them.
fn private_cluster(label: &str) -> (Cluster, [(OutPoint, MlDsa65KeygenSeed); 2]) {
    let (mut fixture, members) =
        committee_manifest(Network::Development, 2, FUNDING, VALIDATORS, BOND);
    crate::chain::private_tests::start_private(&mut fixture.manifest);
    let funded = genesis_outpoints(&fixture);
    let spender = |index: usize| {
        MlDsa65KeygenSeed::from_bytes(*fixture.spenders[funded[index].0].seed.as_bytes())
    };
    let coins = [(funded[0].1, spender(0)), (funded[1].1, spender(1))];
    let mut cluster = Cluster::start(label, fixture, members);
    for _ in 1..=ACTIVATION {
        cluster.cut();
    }
    (cluster, coins)
}

/// The sender and the receiver registered, and the sender holding two notes from the ENTER of `coin`.
fn sender_with_two_notes(
    cluster: &mut Cluster,
    coin: &(OutPoint, MlDsa65KeygenSeed),
) -> (Tsp2WalletAccount, Tsp2WalletAccount) {
    let chain_id = cluster
        .proposer
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let fee = Tsp2Profile::release().transfer_fee_atoms();
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let rules_hash = cluster
        .proposer
        .chain()
        .finalized_head()
        .unwrap()
        .params_hash();
    for (index, wallet) in [&sender, &receiver].into_iter().enumerate() {
        let signed = wallet
            .registration(rules_hash, [0x50 + index as u8; RANDOMNESS])
            .unwrap();
        // A registration runs only inside its sponsor-funded frame.
        let authorization =
            tenrai_traidag::tsp2::Tsp2RecipientRegistryAuthorization::from_bytes(&signed.encode())
                .unwrap();
        let funded = fund_registration(&cluster.proposer, authorization, index as u8);
        cluster
            .proposer
            .admit_private_registration(&funded.canonical_bytes())
            .unwrap();
    }
    cluster.cut();
    let anchor_cut = anchor(&cluster.proposer);
    let own = paths(&cluster.proposer, &anchor_cut, &[&sender]);
    let (frame, _) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (coin.0, FUNDING),
        &[(&own[0], FIRST_NOTE), (&own[0], FUNDING - fee - FIRST_NOTE)],
        &coin.1,
    );
    cluster.proposer.admit_private_enter(&frame).unwrap();
    cluster.cut();
    (sender, receiver)
}

/// A transfer of the sender's two notes from the head, valid for `cuts` cuts, as a wallet proves it.
fn proven_send(
    node: &CutEngine,
    sender: &Tsp2WalletAccount,
    receiver: &Tsp2WalletAccount,
    amount_atoms: u128,
    cuts: u64,
) -> (Vec<u8>, Tsp2ItemId) {
    let profile = Tsp2Profile::release();
    let anchor_cut = anchor(node);
    let recipient_paths = paths(node, &anchor_cut, &[sender, receiver]);
    let height = anchor_cut.height();
    let notes = scanned(node, &[sender]);
    let sources: Vec<u64> = notes.notes().map(|note| note.leaf_index()).collect();
    let transfer = notes
        .prepare_transfer(
            sender,
            &anchor_cut,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2TransferPlan {
                sources: [sources[0], sources[1]],
                sender: &recipient_paths[0],
                receiver: &recipient_paths[1],
                amount_atoms,
                valid_from_height: height + 1,
                valid_until_height: height + cuts,
            },
            &mut OsRng,
        )
        .unwrap();
    let artifact = transfer.artifact(prove(transfer.prover_input())).unwrap();
    (
        artifact,
        statement_item(Tsp2StatementClass::Transfer, transfer.statement_digest()),
    )
}

/// No voter can run a proposal naming `item`, whichever bytes it is offered.
fn no_voter_runs(cluster: &Cluster, item: Tsp2ItemId, bytes: &[u8]) {
    let receipt = cluster.proposer.seated_receipt_for_test().unwrap();
    let build = cluster
        .proposer
        .build_receipt_candidate(CutTransitionProof::ordinary(), receipt)
        .unwrap();
    let Tsp2ItemId::Statement(named) = item else {
        unreachable!("a transfer is a statement")
    };
    let items = Tsp2CutItems::new(Vec::new(), vec![named]).unwrap();
    let envelope = cluster.proposal(&build, &items);
    for voter in &cluster.voters {
        assert!(!voter.holds_private_items(&items, build.candidate().commitment().height()));
        assert_eq!(
            voter.admit_private_item(item, bytes),
            PrivateItemAdmission::Ignored
        );
        assert!(matches!(
            voter.prepare_proposal_candidate(envelope.clone()),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(_)))
        ));
    }
}
