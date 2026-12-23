use super::class_vectors::{
    ClassWallet, class_wallet, depositor, destination, enter_inputs, enter_transaction_limits,
    prepared_enter, prepared_exit, signed_enter,
};
use super::*;
use crate::tsp2::{
    chain::{Tsp2ArtifactError, Tsp2ChainState},
    class_admission::{Tsp2AdmittedEnter, Tsp2AdmittedExit, Tsp2FinalizedInputs},
    class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
    cut_transition::{Tsp2CutInput, Tsp2CutTransition, Tsp2CutTransitionError},
    profile::Tsp2Profile,
    transition::{Tsp2VerifiedTransfer, VerifiedTsp2Proof},
};
use crate::{
    FeeRules, KeyRegistry, KeyRegistryMemoryNodeStore, LedgerRules, OutPoint, PaymentRules,
    TransactionMassRules, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource,
};
use tenrai_primitives::SpendLock;
use tenrai_tsp2_verifier::{Tsp2Circuit, Tsp2Verifier};

const NODE_ENTER_PROOFS: [&[u8]; 2] = [
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-enter-1-proof.bin"),
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-enter-2-proof.bin"),
];
const NODE_EXIT_PROOFS: [&[u8]; 2] = [
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-exit-1-proof.bin"),
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-exit-2-proof.bin"),
];
const ENTER_CIRCUITS: [Tsp2Circuit; 2] = [Tsp2Circuit::Enter1, Tsp2Circuit::Enter2];
const EXIT_CIRCUITS: [Tsp2Circuit; 2] = [Tsp2Circuit::Exit1, Tsp2Circuit::Exit2];

/// The release profile under the suite the fixture builds its statements with.
fn profile() -> Tsp2Profile {
    Tsp2Profile::release().with_suite(suite())
}

/// The fixture's cut as a node reads it from the values it committed.
fn anchor_state(source: &SourceFixture) -> Tsp2ChainState {
    let extension = source.predecessor.extension();
    let values = [
        (extension.root(), extension.canonical_bytes().to_vec()),
        (
            source
                .predecessor
                .private_note_log_state()
                .state_commitment(),
            source
                .predecessor
                .private_note_log_state()
                .canonical_bytes()
                .to_vec(),
        ),
        (
            source.recipient_registry_state.root(),
            source.recipient_registry_state.canonical_bytes().to_vec(),
        ),
        (source.lane.root(), source.lane.canonical_bytes().to_vec()),
    ];
    Tsp2ChainState::read(source.head, source.state, |root| {
        values
            .iter()
            .find(|(id, _)| *id == root)
            .map(|(_, bytes)| bytes.clone())
    })
    .expect("the fixture's committed values read as its TSP-2 state")
}

fn payment_rules() -> PaymentRules {
    let ledger = LedgerRules::new(
        enter_transaction_limits(),
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 1,
            output_mass: 1,
            witness_mass: 1,
            operation_byte_mass: 1,
            payload_byte_mass: 1,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    PaymentRules::new(Hash384(CHAIN_ID), 7, ledger).unwrap()
}

/// The finalized transparent outputs of `inputs`, all of the depositor.
fn transparent(inputs: &[(OutPoint, u128)], lock: SpendLock) -> (UtxoMap, UtxoMemoryNodeStore) {
    let mut map = UtxoMap::empty();
    let mut store = UtxoMemoryNodeStore::default();
    for (outpoint, amount) in inputs {
        let record = UtxoRecord::new(*outpoint, *amount, lock, 3, UtxoSource::Regular).unwrap();
        let update = map.insert(&store, record).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
    }
    (map, store)
}

fn depositor_lock() -> SpendLock {
    SpendLock::for_mldsa65(depositor().public_key().as_bytes())
}

/// The ENTER frame of the vector with `outputs` notes, its transaction signed, with `proof`.
fn enter_frame(wallet: &ClassWallet, outputs: usize, proof: &[u8]) -> Tsp2EnterFrame {
    let enter = prepared_enter(wallet, outputs);
    let fee = enter.fee_atoms();
    let inputs = enter_inputs(outputs, fee);
    let rules_hash = payment_rules().signed_ledger_hash(7).unwrap();
    let bytes = enter
        .frame(signed_enter(&enter, &inputs, rules_hash), proof.to_vec())
        .unwrap();
    Tsp2EnterFrame::from_profile_bytes(&bytes, profile(), enter_transaction_limits())
        .expect("the wallet's frame parses")
}

fn admit_enter(
    wallet: &ClassWallet,
    frame: Tsp2EnterFrame,
    circuit: Tsp2Circuit,
    utxos: &(UtxoMap, UtxoMemoryNodeStore),
) -> Result<Tsp2AdmittedEnter, Tsp2ArtifactError> {
    let keys = (KeyRegistry::empty(), KeyRegistryMemoryNodeStore::default());
    let inputs = Tsp2FinalizedInputs {
        utxos: &utxos.0,
        utxo_reader: &utxos.1,
        key_registry: &keys.0,
        key_reader: &keys.1,
    };
    Tsp2AdmittedEnter::admit(
        frame,
        &Tsp2Verifier::pinned(circuit).unwrap(),
        profile(),
        &anchor_state(&wallet.fixture.source),
        payment_rules(),
        &inputs,
    )
}

fn exit_frame(wallet: &ClassWallet, sources: usize, proof: &[u8]) -> Tsp2ExitFrame {
    let bytes = prepared_exit(wallet, sources)
        .frame(proof.to_vec())
        .unwrap();
    Tsp2ExitFrame::from_canonical_bytes(&bytes, profile().max_proof_bytes())
        .expect("the wallet's frame parses")
}

fn admit_exit(
    wallet: &ClassWallet,
    frame: Tsp2ExitFrame,
    circuit: Tsp2Circuit,
) -> Result<Tsp2AdmittedExit, Tsp2ArtifactError> {
    Tsp2AdmittedExit::admit(
        frame,
        &Tsp2Verifier::pinned(circuit).unwrap(),
        profile(),
        &anchor_state(&wallet.fixture.source),
    )
}

fn honest_enter(wallet: &ClassWallet, outputs: usize) -> Tsp2AdmittedEnter {
    let fee = prepared_enter(wallet, outputs).fee_atoms();
    let utxos = transparent(&enter_inputs(outputs, fee), depositor_lock());
    admit_enter(
        wallet,
        enter_frame(wallet, outputs, NODE_ENTER_PROOFS[outputs - 1]),
        ENTER_CIRCUITS[outputs - 1],
        &utxos,
    )
    .expect("the ENTER of the vector is admitted")
}

fn honest_exit(wallet: &ClassWallet, sources: usize) -> Tsp2AdmittedExit {
    admit_exit(
        wallet,
        exit_frame(wallet, sources, NODE_EXIT_PROOFS[sources - 1]),
        EXIT_CIRCUITS[sources - 1],
    )
    .expect("the EXIT of the vector is admitted")
}

fn apply(
    source: &SourceFixture,
    schedule: Tsp2ResourceSchedule,
    enters: &[&Tsp2AdmittedEnter],
    exits: &[&Tsp2AdmittedExit],
) -> Result<Tsp2CutTransition, Tsp2CutTransitionError> {
    Tsp2CutTransition::apply(Tsp2CutInput {
        predecessor: &source.predecessor,
        registry: &source.recipient_registry_state,
        lane: source.lane,
        reader: &source.registry_store,
        schedule,
        registrations: &[],
        transfers: &[],
        enters,
        exits,
    })
}

#[test]
fn a_note_runs_once_in_a_cut_whichever_statements_name_it() {
    let wallet = class_wallet();
    let source = &wallet.fixture.source;
    let schedule = wallet.fixture.schedule;
    let one = honest_exit(&wallet, 1);
    let two = honest_exit(&wallet, 2);
    assert_ne!(one.statement_digest(), two.statement_digest());
    assert!(
        two.nullifiers().contains(&one.nullifiers()[0]),
        "both EXITs of the vectors spend the first note"
    );

    assert!(apply(source, schedule, &[], &[&one]).is_ok());
    assert!(apply(source, schedule, &[], &[&two]).is_ok());
    assert!(matches!(
        apply(source, schedule, &[], &[&one, &two]),
        Err(Tsp2CutTransitionError::Class(reason)) if reason.contains("spent twice")
    ));
    assert!(matches!(
        apply(source, schedule, &[], &[&one, &one]),
        Err(Tsp2CutTransitionError::Class(reason)) if reason.contains("named twice")
    ));
}

#[test]
fn an_exit_of_a_note_the_cut_transfers_fails_the_cut() {
    let wallet = class_wallet();
    let source = &wallet.fixture.source;
    let exit = honest_exit(&wallet, 1);
    let (instance, frame) = node_artifact(&wallet.fixture, NODE_PROOF);
    let verifier = Tsp2Verifier::pinned(Tsp2Circuit::Transfer).unwrap();
    let proof = VerifiedTsp2Proof::verify(&verifier, &instance, &frame).unwrap();
    let transfer = [Tsp2VerifiedTransfer::new(proof, instance.relation())
        .unwrap()
        .bind_output_capsules(frame.capsules().clone())
        .unwrap()
        .bind_scheduled_resources()
        .unwrap()];
    assert!(
        instance
            .relation()
            .statement()
            .nullifiers()
            .contains(&exit.nullifiers()[0]),
        "the transfer and the EXIT of the vectors spend one note"
    );
    let input = |exits| Tsp2CutInput {
        predecessor: &source.predecessor,
        registry: &source.recipient_registry_state,
        lane: source.lane,
        reader: &source.registry_store,
        schedule: wallet.fixture.schedule,
        registrations: &[],
        transfers: &transfer,
        enters: &[],
        exits,
    };
    assert!(Tsp2CutTransition::apply(input(&[])).is_ok());
    assert!(matches!(
        Tsp2CutTransition::apply(input(&[&exit])),
        Err(Tsp2CutTransitionError::Class(reason)) if reason.contains("spent twice")
    ));
}

#[test]
fn the_node_enters_and_exits_verify_and_execute_in_one_cut() {
    let wallet = class_wallet();
    let source = &wallet.fixture.source;
    let schedule = wallet.fixture.schedule;
    let enters = [honest_enter(&wallet, 1), honest_enter(&wallet, 2)];
    let exit = honest_exit(&wallet, 1);
    let fee = enters[0].fee_atoms();

    let transition =
        apply(source, schedule, &[&enters[1], &enters[0]], &[&exit]).expect("the cut applies");

    // ENTERs in digest order, then the EXIT; the notes of each ENTER in statement order.
    let mut order = [&enters[0], &enters[1]];
    order.sort_unstable_by_key(|enter| enter.statement_digest());
    let expected: Vec<Hash384> = order
        .iter()
        .map(|enter| enter.statement_digest())
        .chain([exit.statement_digest()])
        .collect();
    assert_eq!(transition.executed, expected);
    let commitments: Vec<Hash384> = transition
        .notes
        .iter()
        .map(|note| note.entry.note_commitment())
        .collect();
    let stated: Vec<Hash384> = order
        .iter()
        .flat_map(|enter| {
            enter
                .statement()
                .outputs()
                .iter()
                .map(|output| output.note_commitment())
        })
        .collect();
    assert_eq!(commitments, stated);
    assert_eq!(
        transition
            .notes
            .iter()
            .map(|note| note.leaf_index)
            .collect::<Vec<_>>(),
        [2, 3, 4]
    );
    assert_eq!(transition.nullifiers, exit.nullifiers());
    assert_eq!(
        transition
            .nullifier_update
            .as_ref()
            .map(|update| update.root()),
        None,
        "no transfer, so the EXIT's nullifiers are the only update"
    );
    let exit_update = transition
        .exit_nullifier_update
        .as_ref()
        .expect("the EXIT inserts its nullifier");
    assert_eq!(
        exit_update.base_root(),
        source.predecessor.extension().permanent_nullifier_root()
    );
    assert_eq!(
        transition.extension.permanent_nullifier_root(),
        exit_update.root()
    );

    let entered: u128 = enters
        .iter()
        .map(|enter| enter.entered_atoms() - enter.fee_atoms())
        .sum();
    let left = exit.amount_atoms() + exit.fee_atoms();
    assert_eq!(
        transition.lane.confidential_atoms(),
        source.lane.confidential_atoms() + entered - left
    );
    assert_eq!(
        transition.burned_fee_atoms + transition.distributable_fee_atoms,
        3 * fee
    );
    assert_eq!(
        transition.burned_fee_atoms,
        transition.distributable_fee_atoms
    );

    // The transparent side the producer applies.
    let spent: Vec<Vec<OutPoint>> = transition
        .enters
        .iter()
        .map(|enter| enter.inputs.clone())
        .collect();
    let stated: Vec<Vec<OutPoint>> = order.iter().map(|enter| enter.inputs().to_vec()).collect();
    assert_eq!(spent, stated);
    assert_eq!(transition.exits.len(), 1);
    assert_eq!(
        transition.exits[0].statement_digest,
        exit.statement_digest()
    );
    assert_eq!(transition.exits[0].destination, destination());
    assert_eq!(transition.exits[0].amount_atoms, exit.amount_atoms());
    assert_eq!(
        exit.outpoint(),
        OutPoint {
            transaction_id: exit.statement_digest(),
            output_index: 0
        }
    );
}

#[test]
fn an_enter_is_refused_unless_every_binding_holds() {
    let wallet = class_wallet();
    let fee = prepared_enter(&wallet, 1).fee_atoms();
    let inputs = enter_inputs(1, fee);
    let utxos = transparent(&inputs, depositor_lock());
    let refused = |frame, circuit, utxos: &(UtxoMap, UtxoMemoryNodeStore), what: &str| {
        let error = admit_enter(&wallet, frame, circuit, utxos)
            .err()
            .unwrap_or_else(|| panic!("{what} was admitted"));
        println!("{what}: {error}");
    };

    refused(
        enter_frame(&wallet, 1, NODE_ENTER_PROOFS[0]),
        Tsp2Circuit::Enter2,
        &utxos,
        "the key of another shape",
    );
    refused(
        enter_frame(&wallet, 1, NODE_ENTER_PROOFS[1]),
        Tsp2Circuit::Enter1,
        &utxos,
        "the proof of another ENTER",
    );
    let mut tampered = NODE_ENTER_PROOFS[0].to_vec();
    tampered[4_000] ^= 1;
    refused(
        enter_frame(&wallet, 1, &tampered),
        Tsp2Circuit::Enter1,
        &utxos,
        "a changed proof byte",
    );
    refused(
        enter_frame(&wallet, 1, NODE_ENTER_PROOFS[0]),
        Tsp2Circuit::Enter1,
        &transparent(&inputs[..1], depositor_lock()),
        "a spent input",
    );
    let short = [inputs[0], (inputs[1].0, inputs[1].1 - 1)];
    assert!(matches!(
        admit_enter(
            &wallet,
            enter_frame(&wallet, 1, NODE_ENTER_PROOFS[0]),
            Tsp2Circuit::Enter1,
            &transparent(&short, depositor_lock())
        ),
        Err(Tsp2ArtifactError::Malformed(_))
    ));
    let foreign = SpendLock::for_mldsa65(
        tenrai_auth::MlDsa65KeygenSeed::from_bytes([0x60; 32])
            .public_key()
            .as_bytes(),
    );
    assert!(matches!(
        admit_enter(
            &wallet,
            enter_frame(&wallet, 1, NODE_ENTER_PROOFS[0]),
            Tsp2Circuit::Enter1,
            &transparent(&inputs, foreign)
        ),
        Err(Tsp2ArtifactError::Malformed(_))
    ));

    // Bind the funding transaction's inputs and statement to the ENTER.
    let enter = prepared_enter(&wallet, 1);
    let rules_hash = payment_rules().signed_ledger_hash(7).unwrap();
    let other_enter = prepared_enter(&wallet, 2);
    let other_inputs = enter_inputs(2, fee);
    let transaction = signed_enter(&other_enter, &other_inputs, rules_hash);
    let bytes = enter
        .frame(transaction, NODE_ENTER_PROOFS[0].to_vec())
        .unwrap();
    let frame =
        Tsp2EnterFrame::from_profile_bytes(&bytes, profile(), enter_transaction_limits()).unwrap();
    refused(
        frame,
        Tsp2Circuit::Enter1,
        &transparent(&other_inputs, depositor_lock()),
        "the transaction of another ENTER",
    );

    // The admitted ENTER executes once per cut.
    let admitted = honest_enter(&wallet, 1);
    let source = &wallet.fixture.source;
    assert!(matches!(
        apply(
            source,
            wallet.fixture.schedule,
            &[&admitted, &admitted],
            &[]
        ),
        Err(Tsp2CutTransitionError::Class(_))
    ));
}

#[test]
fn an_exit_is_refused_unless_every_binding_holds() {
    let wallet = class_wallet();
    let refused = |frame, circuit, what: &str| {
        let error = admit_exit(&wallet, frame, circuit)
            .err()
            .unwrap_or_else(|| panic!("{what} was admitted"));
        println!("{what}: {error}");
    };
    refused(
        exit_frame(&wallet, 1, NODE_EXIT_PROOFS[0]),
        Tsp2Circuit::Exit2,
        "the key of another shape",
    );
    refused(
        exit_frame(&wallet, 2, NODE_EXIT_PROOFS[0]),
        Tsp2Circuit::Exit2,
        "the proof of another EXIT",
    );
    let mut tampered = NODE_EXIT_PROOFS[1].to_vec();
    tampered[9_000] ^= 0x40;
    refused(
        exit_frame(&wallet, 2, &tampered),
        Tsp2Circuit::Exit2,
        "a changed proof byte",
    );

    // Reject a mismatched suite before reading the proof.
    let other = Tsp2Profile::release();
    assert!(
        Tsp2AdmittedExit::admit(
            exit_frame(&wallet, 1, NODE_EXIT_PROOFS[0]),
            &Tsp2Verifier::pinned(Tsp2Circuit::Exit1).unwrap(),
            other,
            &anchor_state(&wallet.fixture.source),
        )
        .is_err()
    );

    // Two EXITs of one note, or an EXIT and the transfer of the same notes, cannot share a cut.
    let source = &wallet.fixture.source;
    let one = honest_exit(&wallet, 1);
    let both = honest_exit(&wallet, 2);
    assert!(matches!(
        apply(source, wallet.fixture.schedule, &[], &[&one, &both]),
        Err(Tsp2CutTransitionError::Class(_))
    ));
    let verifier = Tsp2Verifier::pinned(Tsp2Circuit::Transfer).unwrap();
    let (instance, frame) = node_artifact(&wallet.fixture, NODE_PROOF);
    let proof =
        crate::tsp2::transition::VerifiedTsp2Proof::verify(&verifier, &instance, &frame).unwrap();
    let bound = [
        crate::tsp2::transition::Tsp2VerifiedTransfer::new(proof, instance.relation())
            .unwrap()
            .bind_output_capsules(frame.capsules().clone())
            .unwrap()
            .bind_scheduled_resources()
            .unwrap(),
    ];
    let doubled = Tsp2CutTransition::apply(Tsp2CutInput {
        predecessor: &source.predecessor,
        registry: &source.recipient_registry_state,
        lane: source.lane,
        reader: &source.registry_store,
        schedule: wallet.fixture.schedule,
        registrations: &[],
        transfers: &bound,
        enters: &[],
        exits: &[&one],
    });
    assert!(matches!(doubled, Err(Tsp2CutTransitionError::Class(_))));
}

/// A relayed EXIT and transfer of the same note cannot reserve separate spend paths, whichever
/// arrives first. These are the checked-in proofs under the actual pinned circuit keys.
#[test]
fn real_transfer_and_exit_proofs_share_one_pool_reservation_in_both_orders() {
    use crate::tsp2::chain::Tsp2ParsedArtifact;
    use crate::tsp2::private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool};

    let wallet = class_wallet();
    let anchor = anchor_state(&wallet.fixture.source);
    let reader = &wallet.fixture.source.registry_store;
    let transfer_verifier = Tsp2Verifier::pinned(Tsp2Circuit::Transfer).unwrap();
    let exit_verifier = Tsp2Verifier::pinned(Tsp2Circuit::Exit1).unwrap();
    let admit_transfer = |pool: &mut Tsp2PrivatePool| {
        let (_, frame) = node_artifact(&wallet.fixture, NODE_PROOF);
        let artifact = Tsp2ParsedArtifact::parse(&frame.canonical_bytes(), profile()).unwrap();
        pool.admit_artifact(
            &transfer_verifier,
            profile(),
            artifact,
            &anchor,
            &anchor,
            reader,
        )
    };
    let admit_exit = |pool: &mut Tsp2PrivatePool| {
        pool.admit_exit(
            &exit_verifier,
            profile(),
            exit_frame(&wallet, 1, NODE_EXIT_PROOFS[0]),
            &anchor,
            &anchor,
            reader,
        )
    };

    for exit_first in [false, true] {
        let mut pool = Tsp2PrivatePool::new(
            Tsp2PoolLimits {
                max_statements: 8,
                max_bytes: 16 << 20,
                max_registrations: 8,
            },
            4,
        );
        let first = if exit_first {
            admit_exit(&mut pool)
        } else {
            admit_transfer(&mut pool)
        }
        .expect("the first genuine proof is admitted");
        let held = (pool.inventory(), pool.bytes());
        assert_eq!(pool.len(), 1);
        assert_eq!(
            if exit_first {
                admit_transfer(&mut pool)
            } else {
                admit_exit(&mut pool)
            },
            Err(Tsp2PoolError::SpentInPool)
        );
        assert_eq!((pool.inventory(), pool.bytes()), held);

        assert!(pool.remove(first));
        assert_eq!((pool.len(), pool.bytes()), (0, 0));
        let replacement = if exit_first {
            admit_transfer(&mut pool)
        } else {
            admit_exit(&mut pool)
        }
        .expect("removing the pending spender releases its exact reservation");
        assert_ne!(first, replacement);
        let held = (pool.inventory(), pool.bytes());
        assert_eq!(
            if exit_first {
                admit_exit(&mut pool)
            } else {
                admit_transfer(&mut pool)
            },
            Err(Tsp2PoolError::SpentInPool)
        );
        assert_eq!((pool.inventory(), pool.bytes()), held);
    }
}

/// Historical proofs remain valid cryptographic proofs after a spend, but reopening the committed
/// permanent nullifier root must refuse both classes even with an empty pool and proof cache.
#[test]
fn real_historical_transfer_and_exit_proofs_fail_after_reopening_the_spent_root() {
    use crate::state::StagedNodeReader;
    use crate::tsp2::chain::{Tsp2CutStatements, Tsp2ParsedArtifact, run_private_stage};
    use crate::tsp2::private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool};
    use std::collections::BTreeMap;

    let wallet = class_wallet();
    let source = &wallet.fixture.source;
    let anchor = anchor_state(source);
    let exit = honest_exit(&wallet, 1);
    let spent = exit.nullifiers()[0];
    let outcome = run_private_stage(
        profile(),
        Some(&anchor),
        Tsp2CutStatements {
            registrations: &[],
            transfers: &[],
            enters: &[],
            exits: &[&exit],
        },
        &source.registry_store,
    )
    .expect("the genuinely verified EXIT executes");
    let extension_bytes = outcome
        .state_values()
        .iter()
        .find(|(id, _)| *id == outcome.compute_root())
        .expect("the cut carries its private extension");
    let extension = Tsp2StateExtension::from_canonical_bytes(&extension_bytes.1).unwrap();
    let state = chain_state(anchor.head().height() + 1, &extension);
    let head = successor_head(anchor.head(), &state);
    let current = Tsp2ChainState::read(head, state, |root| {
        outcome
            .state_values()
            .iter()
            .find(|(id, _)| *id == root)
            .map(|(_, bytes)| bytes.clone())
    })
    .expect("the next state reopens from its canonical committed values");
    let nodes: BTreeMap<_, _> = outcome.state_nodes().iter().cloned().collect();
    let reader = StagedNodeReader::new(&source.registry_store, &nodes);
    assert!(current.is_spent(&reader, spent).unwrap());
    let expected_private = anchor.confidential_atoms() - exit.amount_atoms() - exit.fee_atoms();
    assert_eq!(current.confidential_atoms(), expected_private);
    let permanent_root = current.nullifier_root();
    let transfer_verifier = Tsp2Verifier::pinned(Tsp2Circuit::Transfer).unwrap();
    let exit_verifier = Tsp2Verifier::pinned(Tsp2Circuit::Exit1).unwrap();

    for _ in 0..3 {
        let mut pool = Tsp2PrivatePool::new(
            Tsp2PoolLimits {
                max_statements: 8,
                max_bytes: 16 << 20,
                max_registrations: 8,
            },
            4,
        );
        let (_, frame) = node_artifact(&wallet.fixture, NODE_PROOF);
        let artifact = Tsp2ParsedArtifact::parse(&frame.canonical_bytes(), profile()).unwrap();
        assert_eq!(
            pool.admit_artifact(
                &transfer_verifier,
                profile(),
                artifact,
                &anchor,
                &current,
                &reader,
            ),
            Err(Tsp2PoolError::SpentFinal)
        );
        assert_eq!(
            pool.admit_exit(
                &exit_verifier,
                profile(),
                exit_frame(&wallet, 1, NODE_EXIT_PROOFS[0]),
                &anchor,
                &current,
                &reader,
            ),
            Err(Tsp2PoolError::SpentFinal)
        );
        assert_eq!((pool.len(), pool.bytes()), (0, 0));
        assert!(pool.inventory().is_empty());
        assert_eq!(current.nullifier_root(), permanent_root);
        assert_eq!(current.confidential_atoms(), expected_private);
        assert_eq!(outcome.executed(), &[exit.statement_digest()]);
    }
}

#[test]
fn missing_local_registry_nodes_are_not_a_registration_signature_failure() {
    use crate::tsp2::Tsp2RecipientRegistryMemoryNodeStore;
    use crate::tsp2::private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool};

    let wallet = class_wallet();
    let anchor = anchor_state(&wallet.fixture.source);
    let registration = wallet
        .sender
        .registration(
            anchor.head().params_hash(),
            [0x74; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let input_fixture = crate::tsp2::registration_funding_tests::Fixture::new();
    let payments = crate::PaymentRules::new(
        anchor.head().chain_id(),
        anchor.head().protocol_version(),
        input_fixture.rules.ledger(),
    )
    .unwrap();
    let height = anchor.head().height() + 1;
    let admitted = crate::tsp2::registration_funding_tests::funded_authorization(
        registration,
        anchor.head().protocol_version(),
        height,
    )
    .unwrap();
    let registration = crate::tsp2::Tsp2RegistrationFrame::from_canonical_bytes(
        &admitted.encode(),
        payments.ledger().transaction_limits(),
    )
    .unwrap();
    let mut pool = Tsp2PrivatePool::new(
        Tsp2PoolLimits {
            max_statements: 8,
            max_bytes: 16 << 20,
            max_registrations: 8,
        },
        4,
    );
    let missing = Tsp2RecipientRegistryMemoryNodeStore::default();
    assert!(matches!(
        pool.admit_funded_registration(
            registration.clone(),
            payments,
            height,
            &anchor,
            &missing,
            &input_fixture.inputs(),
        ),
        Err(Tsp2PoolError::RegistryState(_))
    ));
    assert_eq!((pool.registrations(), pool.bytes()), (0, 0));

    // With the original nodes restored, the owner is already registered.
    assert_eq!(
        pool.admit_funded_registration(
            registration.clone(),
            payments,
            height,
            &anchor,
            &wallet.fixture.source.registry_store,
            &input_fixture.inputs(),
        ),
        Err(Tsp2PoolError::Registered)
    );
    assert!(pool.inventory().is_empty());
}

#[test]
fn enter_checks_the_profile_size_before_decoding() {
    let profile = profile();
    let bytes = vec![0; profile.max_wire_bytes() as usize + 1];
    assert!(matches!(
        Tsp2EnterFrame::from_profile_bytes(&bytes, profile, enter_transaction_limits()),
        Err(crate::tsp2::class_frame::Tsp2ClassFrameError::FrameTooLong { .. })
    ));
}
