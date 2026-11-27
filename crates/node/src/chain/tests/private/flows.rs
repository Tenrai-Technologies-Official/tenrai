use super::*;

#[test]
fn recent_private_counts_exclude_genesis_and_respect_the_cut_window() {
    let (path, mut manifest) = private_chain("private-recent-cut-counts");
    start_private_with(&mut manifest, true);
    let mut node = open(&path, &manifest);
    assert_eq!(node.private_recent_items(100).unwrap(), (0, 0, 0));

    node.advance().unwrap();
    assert_eq!(node.private_recent_items(100).unwrap(), (1, 0, 0));

    let (_, signed) = registration(&node, SENDER_ENTROPY);
    node.admit_private_registration(&signed).unwrap();
    node.advance().unwrap();
    assert_eq!(node.private_recent_items(100).unwrap(), (2, 0, 1));

    node.advance().unwrap();
    assert_eq!(node.private_recent_items(2).unwrap(), (2, 0, 1));
    assert_eq!(node.private_recent_items(1).unwrap(), (1, 0, 0));
    assert_eq!(node.private_recent_items(0).unwrap(), (0, 0, 0));

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// Two proposers that received the same registrations in opposite orders build the same cut:
/// the arrival order of a pool never reaches the state, and neither does who sent first.
#[test]
fn the_order_a_pool_received_items_in_never_reaches_the_cut() {
    let (first_path, manifest) = private_chain("private-order-first");
    let (second_path, _) = private_chain("private-order-second");
    let mut first = open(&first_path, &manifest);
    let mut second = open(&second_path, &manifest);
    for _ in 1..=ACTIVATION {
        let outcome = first.advance_detailed().unwrap();
        second.apply_certified_cut(outcome.payload).unwrap();
    }

    let signed: Vec<Vec<u8>> = (0..6_u8)
        .map(|marker| registration(&first, [0x50 + marker; 32]).1)
        .collect();
    for bytes in &signed {
        first.admit_private_registration(bytes).unwrap();
    }
    for bytes in signed.iter().rev() {
        second.admit_private_registration(bytes).unwrap();
    }
    let items = first.advance_detailed().unwrap().payload.private;
    assert_eq!(second.advance_detailed().unwrap().payload.private, items);
    assert_eq!(
        first.chain().finalized_head().unwrap().state_root(),
        second.chain().finalized_head().unwrap().state_root()
    );

    // The records hold the registrations by ascending identifier.
    let mut ordered: Vec<tenrai_traidag::tsp2::Tsp2RegistrationFrame> = signed
        .iter()
        .map(|bytes| registration_frame(bytes).unwrap())
        .collect();
    ordered.sort_unstable_by_key(|authorization| authorization.id());
    let ids: Vec<Hash384> = ordered
        .iter()
        .map(|authorization| authorization.id())
        .collect();
    assert_eq!(items.registrations(), ids);
    let rows = first.private_records_from(0, 8).unwrap();
    assert_eq!(rows, second.private_records_from(0, 8).unwrap());
    let owners: Vec<SpendLock> = rows.iter().map(|row| row.owner).collect();
    let expected: Vec<SpendLock> = ordered
        .iter()
        .map(|frame| frame.authorization().owner())
        .collect();
    assert_eq!(owners, expected);

    drop((first, second));
    let _ = std::fs::remove_dir_all(&first_path);
    let _ = std::fs::remove_dir_all(&second_path);
}

/// A follower takes exactly what the certified cut names: it waits for what it lacks, and once it
/// holds the signed registrations it reaches the same state as the proposer.
#[test]
fn a_follower_builds_the_cut_from_the_items_it_names() {
    follower_builds_named_items(false);
}

/// The same on a chain whose genesis runs private transfers.
#[test]
fn a_follower_builds_the_cut_from_the_items_it_names_from_genesis() {
    follower_builds_named_items(true);
}

fn follower_builds_named_items(from_genesis: bool) {
    let (leader_path, mut manifest) = private_chain("private-items-leader");
    let (follower_path, _) = private_chain("private-items-follower");
    let activation = start_private_with(&mut manifest, from_genesis);
    let mut leader = open(&leader_path, &manifest);
    let mut follower = open(&follower_path, &manifest);
    assert_eq!(
        leader.chain().rules().private_transfers_from(),
        Some(if from_genesis { 0 } else { ACTIVATION })
    );
    assert!(leader.private_state().unwrap().is_none());
    assert!(follower.private_state().unwrap().is_none());
    for height in 1..=activation {
        let outcome = leader.advance_detailed().unwrap();
        assert!(
            outcome.payload.private.is_empty(),
            "a cut without private items names none"
        );
        follower.apply_certified_cut(outcome.payload).unwrap();
        let leader_state = leader.private_state().unwrap();
        assert_eq!(leader_state, follower.private_state().unwrap());
        assert_eq!(leader_state.is_some(), height == activation);
    }

    let (first, first_bytes) = registration(&leader, SENDER_ENTROPY);
    let (second, second_bytes) = registration(&leader, RECEIVER_ENTROPY);
    assert_eq!(
        leader.admit_private_registration(&first_bytes).unwrap(),
        first.owner()
    );
    assert_eq!(
        leader.admit_private_registration(&second_bytes).unwrap(),
        second.owner()
    );
    let outcome = leader.advance_detailed().unwrap();
    let items = outcome.payload.private.clone();
    assert_eq!(items.registrations().len(), 2);
    assert!(items.statements().is_empty());

    // Without the registrations the follower cannot build the cut; it says which it lacks.
    let lacking = follower.apply_certified_cut(outcome.payload.clone());
    match lacking {
        Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(missing))) => {
            assert_eq!(missing, items)
        }
        other => panic!(
            "the follower ran a cut it lacks items of: {:?}",
            other.map(|_| ())
        ),
    }

    // Providing only one registration leaves the other requested.
    follower.admit_private_registration(&second_bytes).unwrap();
    match follower.apply_certified_cut(outcome.payload.clone()) {
        Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(missing))) => {
            assert_eq!(missing.registrations(), [registration_id(&first_bytes)]);
        }
        other => panic!(
            "the follower ran a cut it lacks items of: {:?}",
            other.map(|_| ())
        ),
    }

    // Canonical ordering makes both arrival orders execute identically.
    follower.admit_private_registration(&first_bytes).unwrap();
    let followed = follower.apply_certified_cut(outcome.payload).unwrap();
    assert_eq!(followed.head, leader.chain().finalized_head().unwrap());
    assert_eq!(state(&follower), state(&leader));

    // Both nodes retain the executed frames for peers replaying the cut.
    let height = followed.head.height();
    for node in [&leader, &follower] {
        let store = node.chain().store();
        assert_eq!(store.tsp2_cut_items(height).unwrap(), items);
        assert!(store.tsp2_cut_items(height - 1).unwrap().is_empty());
        for bytes in [&first_bytes, &second_bytes] {
            let id = Tsp2ItemId::Registration(registration_id(bytes));
            assert_eq!(store.tsp2_item(id).unwrap().as_ref(), Some(bytes));
        }
        let served = store
            .servable_historical_cut(node.chain().genesis(), node.chain().rules(), height)
            .unwrap()
            .expect("the cut can be served");
        assert_eq!(served.private, items);
    }
    assert_eq!(state(&follower).record_count(), 2);
    assert_eq!(
        follower.private_pool_counts().1,
        0,
        "the registrations left the pool"
    );
    assert_eq!(
        follower.private_records_from(0, 8).unwrap(),
        leader.private_records_from(0, 8).unwrap()
    );

    drop((leader, follower));
    let _ = std::fs::remove_dir_all(&leader_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

/// A cut that changes the rules runs no private item. What a pool holds under the old rules
/// leaves it instead of stalling every later proposer, and the new rules take new items.
#[test]
fn nothing_private_crosses_a_rule_change() {
    const CHANGE: u64 = ACTIVATION + 4;
    let mut fixture = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING);
    let upgrade = |height, version| ManifestUpgrade {
        height,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + version,
        params: "development-private".into(),
    };
    fixture.manifest.upgrades = vec![upgrade(ACTIVATION, 1), upgrade(CHANGE, 2)];
    let path = directory("private-rule-change");
    let mut node = open(&path, &fixture.manifest);
    for _ in 1..=CHANGE - 2 {
        node.advance().unwrap();
    }

    // One more registration than the next cut takes.
    let signed: Vec<Vec<u8>> = (0..17_u8)
        .map(|marker| registration(&node, [0x60 + marker; 32]).1)
        .collect();
    for bytes in &signed {
        node.admit_private_registration(bytes).unwrap();
    }
    let items = node.advance_detailed().unwrap().payload.private;
    assert_eq!(items.registrations().len(), 16);
    assert_eq!(
        node.private_pool_counts().1,
        0,
        "the next cut runs other rules"
    );

    // Nothing enters the pool for the cut that changes the rules, and that cut runs nothing.
    let (_, late) = registration(&node, [0x41; 32]);
    assert!(node.admit_private_registration(&late).is_err());
    assert!(node.advance_detailed().unwrap().payload.private.is_empty());
    assert_eq!(node.chain().finalized_head().unwrap().height(), CHANGE);
    assert_eq!(state(&node).record_count(), 16);

    // What was signed for the old rules stays refused; a new signature runs.
    assert!(node.admit_private_registration(&late).is_err());
    assert_eq!(
        node.admit_private_item(Tsp2ItemId::Registration(registration_id(&late)), &late),
        crate::chain::private_stage::PrivateItemAdmission::Ignored,
        "a peer may relay a genuine registration signed under the old rules"
    );
    let (_, again) = registration(&node, [0x41; 32]);
    let mut forged = again.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        node.admit_private_item(Tsp2ItemId::Registration(registration_id(&forged)), &forged),
        crate::chain::private_stage::PrivateItemAdmission::Invalid,
        "a false signature under current rules still counts against its sender"
    );
    node.admit_private_registration(&again).unwrap();
    assert_eq!(
        node.advance_detailed()
            .unwrap()
            .payload
            .private
            .registrations()
            .len(),
        1
    );
    assert_eq!(state(&node).record_count(), 17);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// A cut under rules without private transfers cannot name private items.
#[test]
fn a_cut_without_private_rules_refuses_named_items() {
    let path = directory("private-items-inactive");
    let manifest =
        funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING).manifest;
    let mut leader = open(&path, &manifest);
    let follower_path = directory("private-items-inactive-follower");
    let mut follower = open(&follower_path, &manifest);
    let mut payload = leader.advance_detailed().unwrap().payload;
    payload.private = Tsp2CutItems::new(vec![Hash384([9; 48])], Vec::new()).unwrap();
    assert!(matches!(
        follower.apply_certified_cut(payload),
        Err(CutEngineError::PrivateInactive)
    ));
    drop((leader, follower));
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

#[test]
#[ignore = "needs the production prover binary; runs three real proofs"]
fn transparent_value_enters_moves_privately_and_exits_across_a_restart() {
    enter_move_and_exit(false);
}

/// The same on a chain whose genesis runs private transfers: they start with cut 1.
#[test]
#[ignore = "needs the production prover binary; runs three real proofs"]
fn private_transfers_from_genesis_enter_move_and_exit_across_a_restart() {
    enter_move_and_exit(true);
}

fn enter_move_and_exit(from_genesis: bool) {
    let mut fixture = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING);
    let depositor = MlDsa65KeygenSeed::from_bytes([0x6c; 32]);
    let activation = start_private_with(&mut fixture.manifest, from_genesis);
    let path = directory(if from_genesis {
        "private-from-genesis"
    } else {
        "private-end-to-end"
    });
    let mut node = open(&path, &fixture.manifest);
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let profile = Tsp2Profile::release();
    let suite = profile.suite();
    let schedule = profile.schedule_bytes();
    let fee = profile.transfer_fee_atoms();

    assert_eq!(
        node.chain().rules().private_transfers_from(),
        Some(if from_genesis { 0 } else { ACTIVATION })
    );
    assert!(node.private_state().unwrap().is_none());

    // Private transfers start with the activation cut, which installs an empty state.
    for height in 1..=activation {
        node.advance().unwrap();
        assert_eq!(
            node.private_state().unwrap().is_some(),
            height == activation
        );
    }
    let started = state(&node);
    assert_eq!(started.confidential_atoms(), 0);
    assert_eq!((started.note_count(), started.record_count()), (0, 0));
    let mut burned = balanced(&node);

    // Both accounts publish their records; the next cut registers them.
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let rules_hash = started.head().params_hash();
    let mut registration_burned = 0_u128;
    for (index, wallet) in [&sender, &receiver].into_iter().enumerate() {
        let registration = wallet
            .registration(
                rules_hash,
                [0x30 + index as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        let registration = fund_registration(&node, registration, index as u8);
        let payment_rules = PaymentRules::from_execution_rules(
            node.chain()
                .rules()
                .at(started.head().height() + 1)
                .execution_rules(),
        );
        registration_burned += tenrai_traidag::tsp2::tsp2_registration_fee_quote(
            registration.funding(),
            payment_rules,
        )
        .unwrap()
        .minimum_fee_atoms
            / 2;
        assert_eq!(
            node.admit_private_registration(&registration.canonical_bytes())
                .unwrap(),
            wallet.owner()
        );
    }
    node.advance().unwrap();
    assert_eq!(state(&node).record_count(), 2);
    assert_eq!(balanced(&node), burned + registration_burned);
    burned += registration_burned;

    // ENTER: the depositor's output becomes two notes of the sender.
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let enter = anchor_cut
        .prepare_enter(
            suite,
            &schedule,
            &Tsp2EnterPlan {
                inputs: &[(fixture.outpoint, FUNDING)],
                notes: &[
                    (&recipient_paths[0], FIRST_NOTE),
                    (&recipient_paths[0], FUNDING - fee - FIRST_NOTE),
                ],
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
        &depositor,
        FUNDING,
        limits,
    );
    let frame = enter
        .frame(transaction, prove(enter.prover_input()))
        .unwrap();
    assert_eq!(
        node.admit_private_enter(&frame).unwrap(),
        enter.statement_digest()
    );
    let pooled = public_view(&node, enter.statement_digest());
    assert_eq!(
        (pooled.class.as_str(), pooled.height),
        ("enter", None),
        "it waits in the pool"
    );
    node.advance().unwrap();
    assert!(
        unspent(&node, fixture.outpoint).is_none(),
        "the ENTER spent its input"
    );
    let entered = public_view(&node, enter.statement_digest());
    let details = entered.details.expect("the node keeps what it ran");
    assert_eq!(
        entered.height,
        Some(node.chain().finalized_head().unwrap().height())
    );
    assert_eq!(details.entered, Some(AtomAmount::new(FUNDING)));
    assert_eq!(details.fee, AtomAmount::new(fee));
    assert_eq!(
        details.spent,
        [InputView {
            transaction_id: Hash384Hex::new(fixture.outpoint.transaction_id),
            output_index: fixture.outpoint.output_index,
            spends: None,
        }]
    );
    assert_eq!(details.notes.len(), 2);
    assert!(details.nullifiers.is_empty() && details.created.is_none());
    assert_eq!(details.bytes, frame.len() as u64);
    assert!(details.proof_bytes > 0 && details.proof_bytes < details.bytes);
    assert_eq!(state(&node).confidential_atoms(), FUNDING - fee);
    burned = paid_fee(&node, burned, fee);
    let mut sender_notes = scanned(&node, &[&sender]);
    assert_eq!(sender_notes.balance_atoms(0), FUNDING - fee);
    assert_eq!(sender_notes.notes().count(), 2);
    // A wallet that checks the chain itself reads this far now, and the spends to come later.
    let mut early = Tsp2ScanState::new(trust_root(&node)).unwrap();
    assert_eq!(
        scan_served(&node, &mut early, &sender, Served::Honest).unwrap(),
        ["rows"]
    );
    assert_eq!(early.notes().balance_atoms(0), FUNDING - fee);
    let early = early.seal(&sender, &mut OsRng).unwrap();

    // TRANSFER: both notes of the sender pay the receiver and the change back.
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let sources: Vec<u64> = sender_notes.notes().map(|note| note.leaf_index()).collect();
    let transfer = sender_notes
        .prepare_transfer(
            &sender,
            &anchor_cut,
            suite,
            &schedule,
            &Tsp2TransferPlan {
                sources: [sources[0], sources[1]],
                sender: &recipient_paths[0],
                receiver: &recipient_paths[1],
                amount_atoms: TRANSFERRED,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let artifact = transfer.artifact(prove(transfer.prover_input())).unwrap();
    assert_eq!(
        node.admit_private_transfer(&artifact).unwrap(),
        transfer.statement_digest()
    );
    node.advance().unwrap();
    let moved = public_view(&node, transfer.statement_digest());
    let details = moved.details.expect("the node keeps what it ran");
    assert_eq!(moved.class, "transfer");
    let nullifiers: Vec<Hash384Hex> = transfer
        .nullifiers()
        .iter()
        .map(|nullifier| Hash384Hex::new(nullifier.as_hash384()))
        .collect();
    assert_eq!(details.nullifiers, nullifiers);
    assert_eq!(
        (details.notes.len(), details.fee),
        (2, AtomAmount::new(fee))
    );
    assert!(details.entered.is_none() && details.exited.is_none() && details.spent.is_empty());
    let change = FUNDING - fee - fee - TRANSFERRED;
    assert_eq!(transfer.change_atoms(), change);
    assert_eq!(state(&node).confidential_atoms(), FUNDING - 2 * fee);
    burned = paid_fee(&node, burned, fee);
    let receiver_notes = scanned(&node, &[&receiver]);
    assert_eq!(receiver_notes.balance_atoms(0), TRANSFERRED);
    sender_notes = scanned(&node, &[&sender]);
    sender_notes.spend(&transfer.nullifiers());
    assert_eq!(sender_notes.balance_atoms(0), change);

    // EXIT: the receiver's note becomes a transparent output.
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    let anchor_cut = anchor(&node);
    let recipient_paths = paths(&node, &anchor_cut, &[&receiver]);
    let height = anchor_cut.height();
    let note = receiver_notes
        .notes()
        .next()
        .expect("the receiver holds one note")
        .leaf_index();
    let exit = receiver_notes
        .prepare_exit(
            &receiver,
            &anchor_cut,
            suite,
            &schedule,
            &Tsp2ExitPlan {
                sources: &[note],
                sender: &recipient_paths[0],
                destination,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let frame = exit.frame(prove(exit.prover_input())).unwrap();
    assert_eq!(
        node.admit_private_exit(&frame).unwrap(),
        exit.statement_digest()
    );
    node.advance().unwrap();
    let left = public_view(&node, exit.statement_digest());
    let details = left.details.expect("the node keeps what it ran");
    assert_eq!(left.class, "exit");
    assert_eq!(details.exited, Some(AtomAmount::new(TRANSFERRED - fee)));
    assert_eq!(
        details.created,
        Some(OutPointDto {
            transaction_id: Hash384Hex::new(exit.statement_digest()),
            output_index: 0
        })
    );
    let network = node
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .network()
        .address_network();
    assert_eq!(
        details.address,
        Some(tenrai_primitives::Address::new(destination).to_text(network))
    );
    assert_eq!((details.nullifiers.len(), details.notes.len()), (1, 0));
    let paid = unspent(
        &node,
        OutPoint {
            transaction_id: exit.statement_digest(),
            output_index: 0,
        },
    )
    .expect("the EXIT created its output");
    assert_eq!(paid.amount(), TRANSFERRED - fee);
    assert_eq!(paid.lock(), destination);
    assert_eq!(paid.source(), UtxoSource::PrivateExit);
    let ended = state(&node);
    assert_eq!(
        ended.confidential_atoms(),
        change,
        "only the sender's change stays private"
    );
    burned = paid_fee(&node, burned, fee);
    let spent: Vec<_> = transfer
        .nullifiers()
        .into_iter()
        .chain(exit.nullifiers().iter().copied())
        .collect();
    let all_spent = |node: &CutEngine| {
        let chain = node.chain();
        let nodes = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap()
            .state_nodes();
        spent
            .iter()
            .all(|nullifier| state(node).is_spent(&nodes, *nullifier).unwrap())
    };
    assert!(
        all_spent(&node),
        "the transfer and the EXIT spent their notes"
    );
    let listed = |node: &CutEngine| -> Vec<_> {
        let rows = node.private_nullifiers_from(0, 64).unwrap();
        rows.into_iter().map(|row| row.nullifier).collect()
    };
    let mut expected = spent.clone();
    let mut found = listed(&node);
    expected.sort_unstable_by_key(|nullifier| nullifier.as_hash384());
    found.sort_unstable_by_key(|nullifier| nullifier.as_hash384());
    assert_eq!(found, expected, "a restored wallet reads every nullifier");
    assert_eq!(
        node.private_pool_counts().0,
        0,
        "every executed statement left the pool"
    );

    // The node restarts and holds the same private state, rows, outputs and supply.
    let head = node.chain().finalized_head().unwrap();
    let notes_before = node.private_notes_from(0, 512).unwrap();
    let records_before = node.private_records_from(0, 512).unwrap();
    drop(node);
    let mut node = open(&path, &fixture.manifest);
    assert_eq!(node.chain().finalized_head().unwrap(), head);
    assert_eq!(state(&node), ended);
    assert_eq!(balanced(&node), burned);
    assert!(all_spent(&node), "the spent notes stay spent");
    assert_eq!(listed(&node).len(), spent.len());
    assert_eq!(node.private_notes_from(0, 512).unwrap(), notes_before);
    assert_eq!(node.private_records_from(0, 512).unwrap(), records_before);
    let mut restored = scanned(&node, &[&receiver]);
    assert_eq!(
        restored.balance_atoms(0),
        TRANSFERRED,
        "the receiver finds the note it spent"
    );
    restored.spend(exit.nullifiers());
    assert_eq!(restored.balance_atoms(0), 0);
    let mut restored = scanned(&node, &[&sender]);
    restored.spend(&transfer.nullifiers());
    assert_eq!(restored.balance_atoms(0), change);
    assert!(
        unspent(
            &node,
            OutPoint {
                transaction_id: exit.statement_digest(),
                output_index: 0
            }
        )
        .is_some()
    );
    node.advance().unwrap();
    assert_eq!(
        state(&node).confidential_atoms(),
        change,
        "the chain goes on with the same private value"
    );
    assert_eq!(balanced(&node), burned);

    // Resume later from the sealed state with the new rows.
    let mut stranger = Tsp2ScanState::new(trust_root(&node)).unwrap();
    assert_eq!(
        scan_served(&node, &mut stranger, &sender, Served::Honest).unwrap(),
        ["rows"]
    );
    assert_eq!(
        stranger.notes().balance_atoms(0),
        change,
        "the spent notes are gone"
    );
    let mut receiving = Tsp2ScanState::new(trust_root(&node)).unwrap();
    scan_served(&node, &mut receiving, &receiver, Served::Honest).unwrap();
    assert_eq!(
        receiving.notes().balance_atoms(0),
        0,
        "the received note was spent"
    );

    let sealed = stranger.seal(&sender, &mut OsRng).unwrap();
    node.advance().unwrap();
    let mut saved = Tsp2ScanState::unseal(trust_root(&node), &sender, &sealed).unwrap();
    assert_eq!(
        scan_served(&node, &mut saved, &sender, Served::Honest).unwrap(),
        ["proof"]
    );
    assert_eq!(saved.notes().balance_atoms(0), change);

    // Resume at ENTER and verify the pages for TRANSFER and EXIT.
    // Inconsistent node replies must leave the wallet's balance unchanged.
    let resumed = |served| {
        let mut state = Tsp2ScanState::unseal(trust_root(&node), &sender, &early).unwrap();
        let asked = scan_served(&node, &mut state, &sender, served);
        (state.notes().balance_atoms(0), asked)
    };
    assert_eq!(resumed(Served::Honest), (change, Ok(vec!["proof"])));
    assert_eq!(
        resumed(Served::HiddenSpendInProof),
        (change, Ok(vec!["proof", "rows"])),
        "the rows decide"
    );
    assert_eq!(
        resumed(Served::NoProofs),
        (change, Ok(vec!["proof", "rows"]))
    );
    assert_eq!(resumed(Served::NoRows), (change, Ok(vec!["proof"])));
    assert!(matches!(
        resumed(Served::HiddenSpendEverywhere).1,
        Err(Tsp2WalletError::Nullifiers(_))
    ));
    assert!(matches!(
        resumed(Served::ChangedCutProof).1,
        Err(Tsp2WalletError::Finality(_))
    ));
    assert!(resumed(Served::ChangedAnchorState).1.is_err());
    assert!(resumed(Served::HiddenNote).1.is_err());
    let fresh = |served| {
        let mut state = Tsp2ScanState::new(trust_root(&node)).unwrap();
        scan_served(&node, &mut state, &sender, served)
    };
    assert!(matches!(
        fresh(Served::HiddenSpendInRows),
        Err(Tsp2WalletError::Nullifiers(_))
    ));
    assert!(matches!(
        fresh(Served::NoRows),
        Err(Tsp2WalletError::SpendsUnavailable)
    ));
    assert!(fresh(Served::HiddenNote).is_err());

    // Rebuild the pruned set from the retained one and return the same result.
    // Reject roots that were never committed.
    let empty = Tsp2ScanState::new(trust_root(&node))
        .unwrap()
        .nullifier_root();
    let reader = {
        let chain = node.chain();
        chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap()
            .state_nodes()
    };
    let head_height = node.chain().finalized_head().unwrap().height();
    let every: Vec<_> = node
        .private_nullifiers_from(0, 64)
        .unwrap()
        .into_iter()
        .map(|row| row.nullifier)
        .collect();
    let (back, rebuilt) =
        Tsp2NullifierUpdateProof::build_back(&reader, state(&node).nullifier_root(), every.clone())
            .unwrap();
    assert_eq!(rebuilt, empty);
    assert_eq!(back.apply(empty).unwrap(), state(&node).nullifier_root());
    assert!(matches!(
        nullifier_update(node.chain(), 0, head_height, Hash384([0x7B; 48])),
        Err(NullifierUpdateError::Unavailable)
    ));
    assert_key_root(&every, state(&node).nullifier_root());

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// A statement as a relay names it.
/// The statement `digest` as the API shows it to anyone.
fn public_view(node: &CutEngine, digest: Hash384) -> tenrai_client_api::PrivateStatement {
    let network = node
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .network()
        .address_network();
    crate::api::private_statement_routes::view(node, Hash384Hex::new(digest), network, |_| {
        (0, None, None)
    })
    .unwrap()
    .expect("the node knows the statement")
}

pub(crate) fn statement_item(class: Tsp2StatementClass, digest: Hash384) -> Tsp2ItemId {
    Tsp2ItemId::Statement(Tsp2StatementId { class, digest })
}
