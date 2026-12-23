//! The wallet API builds them over the chain state of the transfer vector: ENTERs of transparent
//! outputs of one fixed ML-DSA-65 key to the sender's and the receiver's records, EXITs of the
//! sender's notes to a transparent lock. All key material is public test data.

use super::*;
use crate::tsp2::wallet::{
    Tsp2EnterPlan, Tsp2ExitPlan, Tsp2PreparedEnter, Tsp2PreparedExit, Tsp2WalletAccount,
    Tsp2WalletAnchor, Tsp2WalletNotes,
};
use crate::{OutPoint, SPEND_CONTEXT, TransactionLimits, WireTransaction, Witness};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::SpendLock;

/// The key of the transparent outputs the ENTERs spend, and the key of the EXITs' destination.
const DEPOSITOR_KEY: [u8; 32] = [0x5e; 32];
const DESTINATION_KEY: [u8; 32] = [0x5f; 32];
/// Values of the notes the ENTERs create.
const ENTER_VALUES: [u128; 2] = [50_000_000, 30_000_000];
/// Randomness of the ENTERs: the intent nonce, then per note its blinding, encapsulation seed and
/// capsule nonce.
const ENTER_STEPS: [&[(usize, u8)]; 2] = [
    &[(32, 0x81), (32, 0xc1), (32, 0x4d), (24, 0x2d)],
    &[
        (32, 0x82),
        (32, 0xc2),
        (32, 0x4e),
        (24, 0x2e),
        (32, 0xc3),
        (32, 0x4f),
        (24, 0x2f),
    ],
];
/// Randomness of the EXITs: their intent nonces.
const EXIT_STEPS: [&[(usize, u8)]; 2] = [&[(32, 0x83)], &[(32, 0x84)]];
const VALID_FROM: u64 = 40;
const VALID_UNTIL: u64 = 42;

pub(super) fn depositor() -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes(DEPOSITOR_KEY)
}

pub(super) fn destination() -> SpendLock {
    SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes(DESTINATION_KEY)
            .public_key()
            .as_bytes(),
    )
}

/// The transparent outputs an ENTER with `outputs` notes spends: two of the depositor's, which
/// together hold the notes and the fee.
pub(super) fn enter_inputs(outputs: usize, fee: u128) -> [(OutPoint, u128); 2] {
    let notes: u128 = ENTER_VALUES[..outputs].iter().sum();
    let first = notes / 2;
    [
        (
            OutPoint {
                transaction_id: Hash384([0x91 + outputs as u8; 48]),
                output_index: 0,
            },
            first,
        ),
        (
            OutPoint {
                transaction_id: Hash384([0x93 + outputs as u8; 48]),
                output_index: 1,
            },
            notes - first + fee,
        ),
    ]
}

/// The checked-in class vector of `name`, built into the test so it runs wherever the test binary does.
fn checked_in(name: &str) -> &'static str {
    match name {
        "enter-1" => {
            include_str!("../../../../../../../protocol/test-vectors/tsp2-node-enter-1.json")
        }
        "enter-2" => {
            include_str!("../../../../../../../protocol/test-vectors/tsp2-node-enter-2.json")
        }
        "exit-1" => {
            include_str!("../../../../../../../protocol/test-vectors/tsp2-node-exit-1.json")
        }
        "exit-2" => {
            include_str!("../../../../../../../protocol/test-vectors/tsp2-node-exit-2.json")
        }
        other => panic!("there is no class vector {other}"),
    }
}

/// The class vector of `name`; `TSP2_WRITE_VECTORS=1` writes `input` to it instead.
fn class_vector(name: &str, input: &str) {
    let input: serde_json::Value = serde_json::from_str(input).unwrap();
    if std::env::var_os("TSP2_WRITE_VECTORS").is_some() {
        let path = format!("../../protocol/test-vectors/tsp2-node-{name}.json");
        std::fs::write(&path, serde_json::to_string_pretty(&input).unwrap() + "\n").unwrap();
        return;
    }
    let expected: serde_json::Value = serde_json::from_str(checked_in(name)).unwrap();
    assert_eq!(input, expected, "the {name} vector must stay reproducible");
}

/// The wallet of the transfer vector: the sender's account and notes, both record paths, the anchor.
pub(super) struct ClassWallet {
    pub(super) fixture: TransferFixture,
    pub(super) sender: Tsp2WalletAccount,
    pub(super) notes: Tsp2WalletNotes,
    pub(super) anchor: Tsp2WalletAnchor,
    pub(super) sender_path: crate::tsp2::wallet::Tsp2RecipientPath,
    pub(super) receiver_path: crate::tsp2::wallet::Tsp2RecipientPath,
}

pub(super) fn class_wallet() -> ClassWallet {
    let fixture = transfer_fixture();
    let sender = wallet_account(SENDER_ENTROPY);
    let mut notes = Tsp2WalletNotes::empty();
    let mut log: Vec<_> = fixture.source.sources.iter().collect();
    log.sort_unstable_by_key(|material| material.leaf_index);
    for material in log {
        notes
            .scan(
                &[&sender],
                &material.entry,
                material.capsule.canonical_bytes(),
            )
            .unwrap();
    }
    let source = &fixture.source;
    let anchor = Tsp2WalletAnchor::new(
        source.head,
        source.state,
        &source.predecessor.canonical_bytes(),
        &source.recipient_registry_state.canonical_bytes(),
    )
    .unwrap();
    let sender_path = recipient_path(&source.recipient_memberships[0]);
    let receiver_path = recipient_path(&fixture.receiver.membership);
    ClassWallet {
        fixture,
        sender,
        notes,
        anchor,
        sender_path,
        receiver_path,
    }
}

/// The ENTER of the vector with `outputs` notes.
pub(super) fn prepared_enter(wallet: &ClassWallet, outputs: usize) -> Tsp2PreparedEnter {
    let fee = covering_fee(wallet.fixture.schedule);
    prepare_with_inputs(wallet, outputs, &enter_inputs(outputs, fee))
}

#[test]
fn enter_plan_order_does_not_change_the_signed_statement() {
    let wallet = class_wallet();
    let canonical = prepared_enter(&wallet, 1);
    let mut reversed = enter_inputs(1, canonical.fee_atoms());
    reversed.reverse();
    let other = prepare_with_inputs(&wallet, 1, &reversed);
    assert_eq!(other.statement_digest(), canonical.statement_digest());
    let body = other
        .transaction_body(Hash384([7; 48]), enter_transaction_limits())
        .unwrap();
    assert_eq!(body.inputs(), &[reversed[1].0, reversed[0].0]);
}

fn prepare_with_inputs(
    wallet: &ClassWallet,
    outputs: usize,
    inputs: &[(OutPoint, u128)],
) -> Tsp2PreparedEnter {
    let recipients = [&wallet.sender_path, &wallet.receiver_path];
    let notes: Vec<_> = (0..outputs)
        .map(|index| (recipients[index], ENTER_VALUES[index]))
        .collect();
    wallet
        .anchor
        .prepare_enter(
            suite(),
            &wallet.fixture.schedule.canonical_bytes(),
            &Tsp2EnterPlan {
                inputs,
                notes: &notes,
                valid_from_height: VALID_FROM,
                valid_until_height: VALID_UNTIL,
            },
            &mut MarkerRng::new(ENTER_STEPS[outputs - 1]),
        )
        .unwrap()
}

/// The EXIT of the vector from `sources` notes of the sender.
pub(super) fn prepared_exit(wallet: &ClassWallet, sources: usize) -> Tsp2PreparedExit {
    let leaves: Vec<u64> = (0..sources as u64).collect();
    wallet
        .notes
        .prepare_exit(
            &wallet.sender,
            &wallet.anchor,
            suite(),
            &wallet.fixture.schedule.canonical_bytes(),
            &Tsp2ExitPlan {
                sources: &leaves,
                sender: &wallet.sender_path,
                destination: destination(),
                valid_from_height: VALID_FROM,
                valid_until_height: VALID_UNTIL,
            },
            &mut MarkerRng::new(EXIT_STEPS[sources - 1]),
        )
        .unwrap()
}

/// Limits large enough for an ENTER of two inputs.
pub(super) fn enter_transaction_limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

/// The `PrivateEnter` transaction of `enter`, signed by the depositor under `rules_hash`.
pub(super) fn signed_enter(
    enter: &Tsp2PreparedEnter,
    inputs: &[(OutPoint, u128)],
    rules_hash: Hash384,
) -> WireTransaction {
    let key = depositor();
    let lock = SpendLock::for_mldsa65(key.public_key().as_bytes());
    let body = enter
        .transaction_body(rules_hash, enter_transaction_limits())
        .unwrap();
    let witnesses = inputs
        .iter()
        .enumerate()
        .map(|(index, (_, amount))| {
            let message = body
                .spend_message(u32::try_from(index).unwrap(), *amount, lock)
                .unwrap();
            let signature = key
                .sign(
                    message.as_bytes(),
                    SPEND_CONTEXT,
                    [0x70 + index as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            Witness::inline(*key.public_key().as_bytes(), *signature.as_bytes())
        })
        .collect();
    WireTransaction::new(body, witnesses, enter_transaction_limits()).unwrap()
}

#[test]
fn tsp2_export_node_class_vectors() {
    let wallet = class_wallet();
    let fee = covering_fee(wallet.fixture.schedule);
    for outputs in 1..=2 {
        let enter = prepared_enter(&wallet, outputs);
        let statement = enter.statement();
        assert_eq!(statement.outputs().len(), outputs);
        assert_eq!(enter.fee_atoms(), fee);
        assert_eq!(
            enter.entered_atoms(),
            ENTER_VALUES[..outputs].iter().sum::<u128>() + fee
        );
        assert_eq!(
            statement.inputs_digest(),
            crate::tsp2::class_admission::tsp2_enter_inputs_digest(
                &enter_inputs(outputs, fee).map(|(outpoint, _)| outpoint)
            )
        );
        assert_eq!(
            crate::tsp2::class_statement::Tsp2EnterStatement::from_canonical_bytes(
                &statement.canonical_bytes()
            )
            .unwrap(),
            *statement
        );
        class_vector(&format!("enter-{outputs}"), enter.prover_input());
    }
    for sources in 1..=2 {
        let exit = prepared_exit(&wallet, sources);
        let total: u128 = SOURCE_VALUES[..sources].iter().sum();
        assert_eq!(exit.amount_atoms(), total - fee);
        assert_eq!(exit.statement().destination(), destination());
        assert_eq!(exit.nullifiers().len(), sources);
        assert!(exit.nullifiers().windows(2).all(|pair| pair[0] < pair[1]));
        class_vector(&format!("exit-{sources}"), exit.prover_input());
    }
}

#[test]
fn the_wallet_refuses_unbalanced_and_foreign_class_plans() {
    let wallet = class_wallet();
    let fee = covering_fee(wallet.fixture.schedule);
    let schedule = wallet.fixture.schedule.canonical_bytes();
    let inputs = enter_inputs(1, fee);
    let notes = [(&wallet.sender_path, ENTER_VALUES[0])];
    let dust = [(&wallet.sender_path, 1)];
    let short = [inputs[0], (inputs[1].0, inputs[1].1 - 1)];
    let twice = [inputs[0], inputs[0]];
    let exact = [(inputs[0].0, 1 + fee)];
    for (inputs, notes, what) in [
        (&short[..], &notes[..], "inputs below the notes and the fee"),
        (&twice[..], &notes[..], "one output spent twice"),
        (&exact[..], &dust[..], "a note below the floor"),
    ] {
        let plan = Tsp2EnterPlan {
            inputs,
            notes,
            valid_from_height: VALID_FROM,
            valid_until_height: VALID_UNTIL,
        };
        assert!(
            matches!(
                wallet.anchor.prepare_enter(
                    suite(),
                    &schedule,
                    &plan,
                    &mut MarkerRng::new(ENTER_STEPS[0])
                ),
                Err(crate::tsp2::wallet::Tsp2WalletError::Amount(_))
            ),
            "{what} was accepted"
        );
    }

    // An EXIT spends only notes of its own account, from its own record.
    let foreign = Tsp2ExitPlan {
        sources: &[0],
        sender: &wallet.receiver_path,
        destination: destination(),
        valid_from_height: VALID_FROM,
        valid_until_height: VALID_UNTIL,
    };
    assert!(
        wallet
            .notes
            .prepare_exit(
                &wallet.sender,
                &wallet.anchor,
                suite(),
                &schedule,
                &foreign,
                &mut MarkerRng::new(EXIT_STEPS[0])
            )
            .is_err()
    );
    let unknown = Tsp2ExitPlan {
        sources: &[7],
        sender: &wallet.sender_path,
        ..foreign
    };
    assert!(matches!(
        wallet.notes.prepare_exit(
            &wallet.sender,
            &wallet.anchor,
            suite(),
            &schedule,
            &unknown,
            &mut MarkerRng::new(EXIT_STEPS[0])
        ),
        Err(crate::tsp2::wallet::Tsp2WalletError::UnknownNote(7))
    ));
    let doubled = Tsp2ExitPlan {
        sources: &[0, 0],
        ..unknown
    };
    assert!(
        wallet
            .notes
            .prepare_exit(
                &wallet.sender,
                &wallet.anchor,
                suite(),
                &schedule,
                &doubled,
                &mut MarkerRng::new(EXIT_STEPS[1])
            )
            .is_err()
    );
}
