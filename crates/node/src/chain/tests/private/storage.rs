//! Compares compacted column-family sizes after private cuts and an empty cut.

use super::*;
use crate::p2p::load_fixture::{funded_for, genesis_outpoints};
use std::collections::BTreeMap;
use tenrai_traidag::Network;

const STATEMENTS: usize = 4;

/// The bytes of every column family once everything is written and compacted.
fn sizes(node: &CutEngine) -> BTreeMap<&'static str, u64> {
    let store = node.chain().store();
    store.flush_and_compact_for_measurement().unwrap();
    store
        .column_sizes_for_measurement()
        .unwrap()
        .into_iter()
        .collect()
}

/// What a cut added, per column family and in all, and per statement.
fn report(
    label: &str,
    before: &BTreeMap<&'static str, u64>,
    after: &BTreeMap<&'static str, u64>,
    statements: usize,
) {
    eprintln!("{label}:");
    let mut total = 0_i128;
    for (name, bytes) in after {
        let added = i128::from(*bytes) - i128::from(before.get(name).copied().unwrap_or(0));
        if added != 0 {
            eprintln!(
                "  {name:<34} {added:>11} B {:>11} B per statement",
                added / statements as i128
            );
        }
        total += added;
    }
    eprintln!(
        "  {:<34} {total:>11} B {:>11} B per statement",
        "all",
        total / statements as i128
    );
}

#[test]
#[ignore = "needs the production prover binary; runs twelve real proofs and measures the disk"]
fn private_transfers_on_disk_measured() {
    let mut fixture = funded_for(Network::Development, STATEMENTS, FUNDING);
    fixture.manifest.upgrades = vec![ManifestUpgrade {
        height: ACTIVATION,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development-private".into(),
    }];
    fund_registration_sponsors(&mut fixture.manifest);
    let funded = genesis_outpoints(&fixture);
    assert_eq!(funded.len(), STATEMENTS);
    let path = directory("private-storage");
    let mut node = open(&path, &fixture.manifest);
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let profile = Tsp2Profile::release();
    let (suite, schedule, fee) = (
        profile.suite(),
        profile.schedule_bytes(),
        profile.transfer_fee_atoms(),
    );
    for _ in 1..=ACTIVATION {
        node.advance().unwrap();
    }
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let rules_hash = node.chain().finalized_head().unwrap().params_hash();
    for wallet in [&sender, &receiver] {
        let signed = wallet
            .registration(rules_hash, [0x33; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap();
        let signed = fund_registration(&node, signed, 0x33);
        node.admit_private_registration(&signed.canonical_bytes())
            .unwrap();
    }
    node.advance().unwrap();

    let start = sizes(&node);
    node.advance().unwrap();
    let quiet = sizes(&node);
    report("an empty cut", &start, &quiet, 1);

    // Four ENTERs: each funded output becomes two of the sender's notes.
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let next_rules = node.chain().rules().at(height + 1).execution_rules();
    let payments = PaymentRules::from_execution_rules(next_rules);
    let limits = payments.ledger().transaction_limits();
    for (owner, outpoint, amount) in &funded {
        let depositor = MlDsa65KeygenSeed::from_bytes(*fixture.spenders[*owner].seed.as_bytes());
        let enter = anchor_cut
            .prepare_enter(
                suite,
                &schedule,
                &Tsp2EnterPlan {
                    inputs: &[(*outpoint, *amount)],
                    notes: &[
                        (&recipient_paths[0], FIRST_NOTE),
                        (&recipient_paths[0], amount - fee - FIRST_NOTE),
                    ],
                    valid_from_height: height + 1,
                    valid_until_height: height + 20,
                },
                &mut OsRng,
            )
            .unwrap();
        let rules_hash = payments
            .signed_ledger_hash(enter.statement().prefix().protocol_version)
            .unwrap();
        let transaction = signed(
            enter.transaction_body(rules_hash, limits).unwrap(),
            &depositor,
            *amount,
            limits,
        );
        node.admit_private_enter(
            &enter
                .frame(transaction, prove(enter.prover_input()))
                .unwrap(),
        )
        .unwrap();
    }
    assert_eq!(
        node.advance_detailed()
            .unwrap()
            .payload
            .private
            .statements()
            .len(),
        STATEMENTS
    );
    let entered = sizes(&node);
    report("four ENTERs", &quiet, &entered, STATEMENTS);

    // Four transfers, each spending the two notes of one ENTER.
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let sender_notes = scanned(&node, &[&sender]);
    let sources: Vec<u64> = sender_notes.notes().map(|note| note.leaf_index()).collect();
    assert_eq!(sources.len(), 2 * STATEMENTS);
    for pair in sources.chunks(2) {
        let transfer = sender_notes
            .prepare_transfer(
                &sender,
                &anchor_cut,
                suite,
                &schedule,
                &Tsp2TransferPlan {
                    sources: [pair[0], pair[1]],
                    sender: &recipient_paths[0],
                    receiver: &recipient_paths[1],
                    amount_atoms: TRANSFERRED,
                    valid_from_height: height + 1,
                    valid_until_height: height + 20,
                },
                &mut OsRng,
            )
            .unwrap();
        node.admit_private_transfer(&transfer.artifact(prove(transfer.prover_input())).unwrap())
            .unwrap();
    }
    assert_eq!(
        node.advance_detailed()
            .unwrap()
            .payload
            .private
            .statements()
            .len(),
        STATEMENTS
    );
    let transferred = sizes(&node);
    report("four transfers", &entered, &transferred, STATEMENTS);

    // Four EXITs, each paying one of the receiver's notes out.
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&receiver]);
    let height = anchor_cut.height();
    let receiver_notes = scanned(&node, &[&receiver]);
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    for note in receiver_notes.notes() {
        let exit = receiver_notes
            .prepare_exit(
                &receiver,
                &anchor_cut,
                suite,
                &schedule,
                &Tsp2ExitPlan {
                    sources: &[note.leaf_index()],
                    sender: &recipient_paths[0],
                    destination,
                    valid_from_height: height + 1,
                    valid_until_height: height + 20,
                },
                &mut OsRng,
            )
            .unwrap();
        node.admit_private_exit(&exit.frame(prove(exit.prover_input())).unwrap())
            .unwrap();
    }
    assert_eq!(
        node.advance_detailed()
            .unwrap()
            .payload
            .private
            .statements()
            .len(),
        STATEMENTS
    );
    let exited = sizes(&node);
    report("four EXITs", &transferred, &exited, STATEMENTS);
    balanced(&node);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
