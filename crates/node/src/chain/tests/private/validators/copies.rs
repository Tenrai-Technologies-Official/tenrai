use super::*;

#[test]
#[ignore = "needs the production prover binary; runs five real proofs"]
fn two_copies_of_a_wallet_spend_the_same_notes_and_coins_and_one_statement_runs_on_every_node() {
    let (mut cluster, [coin, other_coin]) = private_cluster("private-two-copies");
    let (sender, receiver) = sender_with_two_notes(&mut cluster, &coin);
    let fee = Tsp2Profile::release().transfer_fee_atoms();
    let burned = balanced(&cluster.proposer);

    // Both wallet copies spend the same anchored notes for different amounts.
    let height = cluster.proposer.chain().finalized_head().unwrap().height();
    let (kept, kept_id) = proven_send(&cluster.proposer, &sender, &receiver, TRANSFERRED, 20);
    let (other, other_id) = proven_send(&cluster.proposer, &sender, &receiver, TRANSFERRED / 2, 20);
    assert_ne!(kept_id, other_id);

    // The chain moves on while they prove; the older anchor stays good within its validity.
    cluster.cut();
    cluster.cut();
    assert!(cluster.proposer.chain().finalized_head().unwrap().height() > height + 1);

    // Each statement reaches another node, and no pool takes both, from a wallet or from a peer.
    cluster.proposer.admit_private_transfer(&kept).unwrap();
    cluster.voters[0].admit_private_transfer(&other).unwrap();
    assert!(matches!(
        cluster.proposer.admit_private_transfer(&other),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentInPool))
    ));
    assert!(matches!(
        cluster.voters[0].admit_private_transfer(&kept),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentInPool))
    ));
    assert_eq!(
        cluster.voters[0].admit_private_item(kept_id, &kept),
        PrivateItemAdmission::Ignored
    );

    // The voter drops its competing statement and follows the proposer.
    // Local pool contents must not change the resulting candidate.
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.statements().len(), 1);
    assert_eq!(outcome.payload.private.ids().next(), Some(kept_id));
    let left = FUNDING - 2 * fee;
    for node in cluster.nodes() {
        assert_eq!(
            node.private_pool_counts().0,
            0,
            "no pool keeps a statement of spent notes"
        );
        assert_eq!(
            state(node).confidential_atoms(),
            left,
            "one fee, so one statement ran"
        );
        assert_eq!(
            scanned(node, &[&receiver]).balance_atoms(0),
            TRANSFERRED,
            "the receiver is paid once"
        );
        assert_eq!(node.private_nullifiers_from(0, 64).unwrap().len(), 2);
        assert!(matches!(
            node.admit_private_transfer(&other),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
        ));
        assert!(matches!(
            node.admit_private_transfer(&kept),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
        ));
    }
    paid_fee(&cluster.proposer, burned, fee);

    // A proposal that names the other statement now finds no voter: none can hold it.
    no_voter_runs(&cluster, other_id, &other);

    // The same with a coin: two ENTERs of one output reach different nodes, and one runs.
    let anchor_cut = anchor(&cluster.proposer);
    let own = paths(&cluster.proposer, &anchor_cut, &[&sender]);
    let (enter_kept, _) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (other_coin.0, FUNDING),
        &[(&own[0], FUNDING - fee)],
        &other_coin.1,
    );
    let (enter_other, _) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (other_coin.0, FUNDING),
        &[(&own[0], FIRST_NOTE), (&own[0], FUNDING - fee - FIRST_NOTE)],
        &other_coin.1,
    );
    cluster.proposer.admit_private_enter(&enter_kept).unwrap();
    cluster.voters[1].admit_private_enter(&enter_other).unwrap();
    assert!(matches!(
        cluster.proposer.admit_private_enter(&enter_other),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::InputInPool))
    ));
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.statements().len(), 1);
    for node in cluster.nodes() {
        assert_eq!(node.private_pool_counts().0, 0);
        assert!(unspent(node, other_coin.0).is_none());
        assert_eq!(
            state(node).confidential_atoms(),
            left + FUNDING - fee,
            "one of the two ENTERs ran"
        );
        assert!(
            node.admit_private_enter(&enter_other).is_err(),
            "its coin is gone"
        );
    }
    cluster.close();
}

#[test]
#[ignore = "needs the production prover binary; runs three real proofs"]
fn a_statement_past_its_last_valid_cut_leaves_every_pool_and_its_notes_stay_free() {
    let (mut cluster, [coin, _]) = private_cluster("private-past-validity");
    let (sender, receiver) = sender_with_two_notes(&mut cluster, &coin);
    let fee = Tsp2Profile::release().transfer_fee_atoms();

    // A statement can expire during proving or remain in a single voter's pool.
    // The proposer never includes either case while the statement is valid.
    let (late, late_id) = proven_send(&cluster.proposer, &sender, &receiver, TRANSFERRED, 2);
    cluster.voters[0].admit_private_transfer(&late).unwrap();
    assert_eq!(cluster.voters[0].private_pool_counts().0, 1);
    cluster.cut();
    assert_eq!(
        cluster.voters[0].private_pool_counts().0,
        1,
        "it may still run at the next cut"
    );
    cluster.cut();

    for node in cluster.nodes() {
        assert_eq!(
            node.private_pool_counts().0,
            0,
            "no pool keeps what can no longer run"
        );
        assert!(
            node.private_nullifiers_from(0, 64).unwrap().is_empty(),
            "its notes are not spent"
        );
        assert_eq!(state(node).confidential_atoms(), FUNDING - fee);
        // Nothing takes it again, so it cannot travel around for free; its proof is not even looked at.
        assert!(matches!(
            node.admit_private_transfer(&late),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::Expired))
        ));
        assert_eq!(
            node.admit_private_item(late_id, &late),
            PrivateItemAdmission::Ignored
        );
        assert_eq!(node.private_pool_counts().0, 0);
    }
    no_voter_runs(&cluster, late_id, &late);

    // The notes are still the wallet's: a new statement from them runs once.
    let (fresh, _) = proven_send(&cluster.proposer, &sender, &receiver, TRANSFERRED, 20);
    cluster.proposer.admit_private_transfer(&fresh).unwrap();
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.statements().len(), 1);
    for node in cluster.nodes() {
        assert_eq!(state(node).confidential_atoms(), FUNDING - 2 * fee);
        assert_eq!(scanned(node, &[&receiver]).balance_atoms(0), TRANSFERRED);
    }
    cluster.close();
}

#[test]
#[ignore = "needs the production prover binary; runs five real proofs"]
fn several_validators_verify_and_run_the_same_private_cuts_across_a_restart() {
    let (mut fixture, members) =
        committee_manifest(Network::Development, 2, FUNDING, VALIDATORS, BOND);
    crate::chain::private_tests::start_private(&mut fixture.manifest);
    let funded = genesis_outpoints(&fixture);
    let (outpoint, other_outpoint) = (funded[0].1, funded[1].1);
    assert_eq!((funded[0].2, funded[1].2), (FUNDING, FUNDING));
    let depositor = MlDsa65KeygenSeed::from_bytes(*fixture.spenders[funded[0].0].seed.as_bytes());
    let other_depositor =
        MlDsa65KeygenSeed::from_bytes(*fixture.spenders[funded[1].0].seed.as_bytes());
    let mut cluster = Cluster::start("private-validators", fixture, members);

    for _ in 1..=ACTIVATION {
        assert!(cluster.cut().payload.private.is_empty());
    }
    let chain_id = cluster
        .proposer
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let profile = Tsp2Profile::release();
    let (suite, schedule, fee) = (
        profile.suite(),
        profile.schedule_bytes(),
        profile.transfer_fee_atoms(),
    );

    // Registrations: signed, named by the proposal, and verified by every node on its own.
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let bystander = account([0x43; 32], chain_id);
    let rules_hash = cluster
        .proposer
        .chain()
        .finalized_head()
        .unwrap()
        .params_hash();
    for (index, wallet) in [&sender, &receiver, &bystander].into_iter().enumerate() {
        let signed = wallet
            .registration(rules_hash, [0x30 + index as u8; RANDOMNESS])
            .unwrap();
        cluster
            .proposer
            .admit_private_registration(
                &fund_registration(&cluster.proposer, signed, index as u8).canonical_bytes(),
            )
            .unwrap();
    }
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.registrations().len(), 3);
    assert_eq!(state(&cluster.proposer).record_count(), 3);
    let mut burned = balanced(&cluster.proposer);

    // Two ENTERs in one cut, each spending a transparent output, which become notes on every node.
    // Nodes receive them in opposite orders; their digests decide which runs first.
    let anchor_cut = anchor(&cluster.proposer);
    let recipient_paths = paths(&cluster.proposer, &anchor_cut, &[&sender, &bystander]);
    let (frame, id) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (outpoint, FUNDING),
        &[
            (&recipient_paths[0], FIRST_NOTE),
            (&recipient_paths[0], FUNDING - fee - FIRST_NOTE),
        ],
        &depositor,
    );
    let (other_frame, _) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (other_outpoint, FUNDING),
        &[(&recipient_paths[1], FUNDING - fee)],
        &other_depositor,
    );
    tampered_proof_is_invalid(&cluster.voters[0], id, &frame);
    cluster.proposer.admit_private_enter(&frame).unwrap();
    cluster.proposer.admit_private_enter(&other_frame).unwrap();
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.statements().len(), 2);
    let held = FUNDING - fee;
    for node in cluster.nodes() {
        assert!(
            unspent(node, outpoint).is_none(),
            "the ENTER spent its input on every node"
        );
        assert!(
            unspent(node, other_outpoint).is_none(),
            "the ENTER spent its input on every node"
        );
        assert_eq!(state(node).confidential_atoms(), FUNDING - fee + held);
        assert_eq!(
            node.private_pool_counts().0,
            0,
            "the statements left every pool"
        );
    }
    burned = paid_fee(&cluster.proposer, burned, 2 * fee);

    // TRANSFER: private value moves on every node. In the same cut the bystander's note leaves by
    // an EXIT, whose nullifier goes in on top of the transfer's.
    let anchor_cut = anchor(&cluster.proposer);
    let recipient_paths = paths(&cluster.proposer, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let sender_notes = scanned(&cluster.proposer, &[&sender]);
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
    let id = statement_item(Tsp2StatementClass::Transfer, transfer.statement_digest());
    tampered_proof_is_invalid(&cluster.voters[1], id, &artifact);
    cluster.proposer.admit_private_transfer(&artifact).unwrap();
    let bystander_paths = paths(&cluster.proposer, &anchor_cut, &[&bystander]);
    let bystander_notes = scanned(&cluster.proposer, &[&bystander]);
    let note = bystander_notes
        .notes()
        .next()
        .expect("the bystander holds one note")
        .leaf_index();
    let leaving = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6e; 32])
            .public_key()
            .as_bytes(),
    );
    let exit = bystander_notes
        .prepare_exit(
            &bystander,
            &anchor_cut,
            suite,
            &schedule,
            &Tsp2ExitPlan {
                sources: &[note],
                sender: &bystander_paths[0],
                destination: leaving,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    cluster
        .proposer
        .admit_private_exit(&exit.frame(prove(exit.prover_input())).unwrap())
        .unwrap();
    let outcome = cluster.cut();
    assert_eq!(outcome.payload.private.statements().len(), 2);
    let left = OutPoint {
        transaction_id: exit.statement_digest(),
        output_index: 0,
    };
    for node in cluster.nodes() {
        assert_eq!(state(node).confidential_atoms(), FUNDING - 2 * fee);
        assert_eq!(scanned(node, &[&receiver]).balance_atoms(0), TRANSFERRED);
        assert_eq!(
            unspent(node, left)
                .expect("the bystander was paid out")
                .amount(),
            held - fee
        );
    }
    burned = paid_fee(&cluster.proposer, burned, 2 * fee);

    // EXIT: a note becomes a transparent output on every node.
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    let anchor_cut = anchor(&cluster.proposer);
    let recipient_paths = paths(&cluster.proposer, &anchor_cut, &[&receiver]);
    let height = anchor_cut.height();
    let receiver_notes = scanned(&cluster.proposer, &[&receiver]);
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
    let id = statement_item(Tsp2StatementClass::Exit, exit.statement_digest());
    tampered_proof_is_invalid(&cluster.voters[2], id, &frame);
    cluster.proposer.admit_private_exit(&frame).unwrap();
    cluster.cut();
    let exit_output = OutPoint {
        transaction_id: exit.statement_digest(),
        output_index: 0,
    };
    let change = FUNDING - 2 * fee - TRANSFERRED;
    for node in cluster.nodes() {
        let paid = unspent(node, exit_output).expect("the EXIT created its output on every node");
        assert_eq!(paid.amount(), TRANSFERRED - fee);
        assert_eq!(paid.lock(), destination);
        assert_eq!(paid.source(), UtxoSource::PrivateExit);
        assert_eq!(state(node).confidential_atoms(), change);
    }
    burned = paid_fee(&cluster.proposer, burned, fee);

    // Every node restarts with the same state and goes on; the executed items stay servable.
    let head = cluster.proposer.chain().finalized_head().unwrap();
    let mut cluster = cluster.restart();
    assert_eq!(cluster.proposer.chain().finalized_head().unwrap(), head);
    cluster.agree();
    assert_eq!(balanced(&cluster.follower), burned);
    let served = cluster
        .follower
        .private_item(id)
        .unwrap()
        .expect("a follower serves what it ran");
    assert_eq!(served, frame);
    cluster.cut();
    assert_eq!(state(&cluster.follower).confidential_atoms(), change);
    cluster.close();
}
