use super::*;
use crate::chain::mempool::MempoolError;
use crate::chain::transaction_status_events::TransactionStatusSubscription;
use std::collections::BTreeSet;
use tenrai_client_api::{TransactionFailure, TransactionLifecycle};
use tenrai_traidag::transaction::OPERATION_CONTEXT;
use tenrai_traidag::{
    NativeOperation, ParentSet, TransactionBody, TransactionType, TxOutput, WorkBody, WorkHeader,
};

const COIN_ATOMS: u128 = 200_000_000_000;

type Coin = (OutPoint, MlDsa65KeygenSeed);

fn registered_cluster(label: &str) -> (Cluster, [Coin; 2], Tsp2WalletAccount) {
    let (mut fixture, members) =
        committee_manifest(Network::Development, 2, COIN_ATOMS, VALIDATORS, BOND);
    start_private(&mut fixture.manifest);
    let funded = genesis_outpoints(&fixture);
    let spender = |index: usize| {
        MlDsa65KeygenSeed::from_bytes(*fixture.spenders[funded[index].0].seed.as_bytes())
    };
    let coins = [(funded[0].1, spender(0)), (funded[1].1, spender(1))];
    let mut cluster = Cluster::start(label, fixture, members);
    for _ in 1..=ACTIVATION {
        cluster.cut();
    }
    let (account, signed) = registration(&cluster.proposer, SENDER_ENTROPY);
    cluster
        .proposer
        .admit_private_registration(&signed)
        .unwrap();
    cluster.cut();
    (cluster, coins, account)
}

/// A valid PAYMENT or Bond under the next cut's actual execution rules.
fn spend(node: &CutEngine, coin: &Coin, operation: Option<NativeOperation>) -> WireTransaction {
    let height = node.chain().finalized_head().unwrap().height() + 1;
    let rules = node.chain().rules().at(height).execution_rules();
    let limits = rules.ledger().transaction_limits();
    let owner = &coin.1;
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let bonded = match &operation {
        Some(NativeOperation::Bond { amount, .. }) => *amount,
        None => 0,
        _ => unreachable!("this fixture only signs PAYMENT and Bond"),
    };
    let build = |output_amount| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            operation
                .as_ref()
                .map_or(TransactionType::Payment, NativeOperation::transaction_type),
            height,
            height + 20,
            vec![coin.0],
            vec![TxOutput {
                amount: output_amount,
                lock,
            }],
            operation.clone(),
            limits,
        )
        .unwrap();
        let input = body.spend_message(0, COIN_ATOMS, lock).unwrap();
        let signature = owner
            .sign(input.as_bytes(), SPEND_CONTEXT, [0x71; RANDOMNESS])
            .unwrap();
        let mut witnesses = vec![Witness::inline(
            owner.public_key().to_bytes(),
            signature.to_bytes(),
        )];
        if operation.is_some() {
            let signature = owner
                .sign(
                    body.operation_authorization_message(1).as_bytes(),
                    OPERATION_CONTEXT,
                    [0x72; RANDOMNESS],
                )
                .unwrap();
            witnesses.push(Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            ));
        }
        WireTransaction::new(body, witnesses, limits).unwrap()
    };
    let probe = build(COIN_ATOMS - bonded - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    assert!(bonded + fee < COIN_ATOMS);
    let transaction = build(COIN_ATOMS - bonded - fee);
    assert_eq!(
        rules.ledger().mass_rules().mass(&transaction).unwrap(),
        rules.ledger().mass_rules().mass(&probe).unwrap()
    );
    transaction
}

fn template_ids(node: &CutEngine) -> Vec<Hash384> {
    let template = node
        .work_template(SpendLock::key_mldsa65([0x75; 40]).unwrap(), 10)
        .unwrap();
    let rules = node
        .chain()
        .rules()
        .at(template.registration_height)
        .execution_rules();
    WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
        .unwrap()
        .transactions()
        .iter()
        .map(WireTransaction::transaction_id)
        .collect()
}

fn admit_and_lease_conflict(
    node: &mut CutEngine,
    conflict: &WireTransaction,
    alternative: &WireTransaction,
) -> TransactionStatusSubscription {
    let id = conflict.transaction_id();
    node.admit_transaction_bytes(&conflict.canonical_bytes())
        .unwrap();
    assert_eq!(
        node.local_transaction_status(id).unwrap().lifecycle,
        TransactionLifecycle::Processing
    );
    assert_eq!(
        template_ids(node),
        vec![id],
        "only the conflict is pooled while its lease is issued"
    );
    node.admit_transaction_bytes(&alternative.canonical_bytes())
        .unwrap();
    assert!(matches!(
        node.mempool().preflight(
            conflict,
            conflict.canonical_bytes().len(),
            node.mempool()
                .by_priority()
                .find(|row| row.transaction_id == id)
                .unwrap()
                .mass,
        ),
        Err(MempoolError::Duplicate)
    ));
    // Keep a subscriber so the terminal advisory is delivered and retained for the status check.
    let subscription = node.subscribe_transaction_status(id, None).unwrap();
    assert_eq!(
        subscription.snapshot.lifecycle,
        TransactionLifecycle::Processing
    );
    subscription
}

#[test]
#[ignore = "needs the production prover binary; runs one real proof"]
fn a_finalized_enter_evicts_normal_payments_and_bonds_and_releases_their_leases() {
    let (mut cluster, [coin, other_coin], sender) =
        registered_cluster("private-enter-normal-eviction");
    let anchor_cut = anchor(&cluster.proposer);
    let recipient = paths(&cluster.proposer, &anchor_cut, &[&sender]);
    let fee = Tsp2Profile::release().transfer_fee_atoms();
    // Proving finishes before any normal reservation or five-second template lease exists.
    let (frame, enter_id) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (coin.0, COIN_ATOMS),
        &[(&recipient[0], COIN_ATOMS - fee)],
        &coin.1,
    );
    let payment = spend(&cluster.proposer, &coin, None);
    let minimum = cluster
        .proposer
        .chain()
        .rules()
        .at(anchor_cut.height() + 1)
        .stake_admission_policy()
        .minimum_delegation_atoms();
    let lock = SpendLock::for_mldsa65(coin.1.public_key().as_bytes());
    let bond = spend(
        &cluster.proposer,
        &coin,
        Some(NativeOperation::Bond {
            validator_id: cluster.members[0].validator_id,
            owner_lock: lock,
            reward_lock: lock,
            amount: minimum,
        }),
    );
    let alternative = spend(&cluster.proposer, &other_coin, None);
    let expected_inputs = BTreeSet::from([coin.0]);
    let burned = balanced(&cluster.proposer);

    // The proposer receives ENTER first. The other nodes see it after
    // a competing payment. Both arrival orders must yield the same cut.
    cluster.proposer.admit_private_enter(&frame).unwrap();
    let mut watches = vec![admit_and_lease_conflict(
        &mut cluster.proposer,
        &payment,
        &alternative,
    )];
    for (index, voter) in cluster.voters.iter_mut().enumerate() {
        watches.push(admit_and_lease_conflict(
            voter,
            if index == 0 { &bond } else { &payment },
            &alternative,
        ));
    }
    watches.push(admit_and_lease_conflict(
        &mut cluster.follower,
        &payment,
        &alternative,
    ));
    for (index, node) in cluster.nodes().into_iter().enumerate() {
        let conflict = if index == 1 { &bond } else { &payment };
        assert_eq!(
            node.mempool()
                .reservation_state_for_test(conflict.transaction_id()),
            (expected_inputs.clone(), true, true),
            "the exact input, assignment and raw lease membership exist before finalization"
        );
    }

    let outcome = cluster.cut();
    assert_eq!(
        outcome.payload.private.ids().collect::<Vec<_>>(),
        vec![enter_id]
    );
    for (index, node) in cluster.nodes().into_iter().enumerate() {
        let conflict = if index == 1 { &bond } else { &payment };
        let id = conflict.transaction_id();
        assert!(
            node.mempool().get(id).is_none(),
            "the finalized ENTER displaces normal pending spends"
        );
        assert_eq!(
            node.mempool().reservation_state_for_test(id),
            (BTreeSet::new(), false, false),
            "cleanup removes the reservation and raw lease membership without running expiry"
        );
        let status = node.local_transaction_status(id).unwrap();
        assert_eq!(watches[index].updates.try_recv().unwrap(), status);
        assert_eq!(status.lifecycle, TransactionLifecycle::Failed);
        assert_eq!(status.failure, Some(TransactionFailure::Conflict));
        assert_eq!(status.finalized_cut.unwrap().height, outcome.head.height());
        assert_eq!(node.mempool().len(), 1);
        let remaining = node.mempool().by_priority().collect::<Vec<_>>();
        assert_eq!(remaining[0].transaction_id, alternative.transaction_id());
        assert_eq!(
            node.mempool().wire_bytes(),
            alternative.canonical_bytes().len()
        );
        assert_eq!(node.mempool().mass(), remaining[0].mass);
        assert_eq!(template_ids(node), vec![alternative.transaction_id()]);
        assert!(unspent(node, coin.0).is_none());
        assert_eq!(unspent(node, other_coin.0).unwrap().amount(), COIN_ATOMS);
        assert!(
            unspent(
                node,
                OutPoint {
                    transaction_id: id,
                    output_index: 0
                }
            )
            .is_none()
        );
        assert_eq!(state(node).confidential_atoms(), COIN_ATOMS - fee);
        assert_eq!(scanned(node, &[&sender]).balance_atoms(0), COIN_ATOMS - fee);
        assert_eq!(node.private_pool_counts().0, 0);
        assert_eq!(balanced(node), burned + fee / 2);
    }
    drop(watches);
    let head = outcome.head;
    let mut cluster = cluster.restart();
    assert_eq!(cluster.proposer.chain().finalized_head().unwrap(), head);
    cluster.agree();
    cluster.cut();
    assert_eq!(
        state(&cluster.follower).confidential_atoms(),
        COIN_ATOMS - fee
    );
    cluster.close();
}

/// Sends the same valid, locally mined PAYMENT work through every node's live authorization.
fn mine_payment(cluster: &mut Cluster, payment: &WireTransaction) -> Hash384 {
    let height = cluster.proposer.chain().finalized_head().unwrap().height() + 1;
    let rules = cluster
        .proposer
        .chain()
        .rules()
        .at(height)
        .execution_rules();
    let anchor = cluster.proposer.work_anchor().unwrap();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![payment.clone()],
        rules.work_body(),
    )
    .unwrap();
    let header = (0_u32..4_096)
        .find_map(|nonce| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&nonce.to_be_bytes());
            let header = WorkHeader::new(
                rules.chain_id(),
                anchor.work_ref(),
                body.parents_root(),
                body.payload_root(),
                u32::try_from(body.encode().len()).unwrap(),
                rules.work_mass().payload_mass(&body).unwrap(),
                tenrai_traidag::RewardLock::key_mldsa65([0x76; 40]).unwrap(),
                bytes,
                [0; 32],
            )
            .unwrap();
            match cluster
                .proposer
                .admit_live_work(header.clone(), body.clone())
            {
                Ok(()) => Some(header),
                Err(CutEngineError::Pool(
                    crate::chain::work_pool::WorkPoolError::Registration(_),
                )) => None,
                Err(error) => panic!("unexpected PAYMENT work refusal: {error}"),
            }
        })
        .expect("a nonce meets the development target");
    for node in cluster
        .voters
        .iter_mut()
        .chain(std::iter::once(&mut cluster.follower))
    {
        node.admit_live_work(header.clone(), body.clone()).unwrap();
    }
    header.block_id()
}

#[test]
#[ignore = "needs the production prover binary; runs one real proof"]
fn executed_normal_work_filters_and_evicts_a_conflicting_enter_on_every_node() {
    let (mut cluster, [coin, _], sender) = registered_cluster("normal-prefix-private-enter");
    let anchor_cut = anchor(&cluster.proposer);
    let recipient = paths(&cluster.proposer, &anchor_cut, &[&sender]);
    let fee = Tsp2Profile::release().transfer_fee_atoms();
    let (frame, _) = enter_frame(
        &cluster.proposer,
        &anchor_cut,
        (coin.0, COIN_ATOMS),
        &[(&recipient[0], COIN_ATOMS - fee)],
        &coin.1,
    );
    let payment = spend(&cluster.proposer, &coin, None);
    let payment_id = payment.transaction_id();
    let work_id = mine_payment(&mut cluster, &payment);
    let registered = cluster.cut();
    assert!(registered.payload.private.is_empty());
    assert!(
        registered
            .payload
            .registrations
            .iter()
            .any(|row| row.header.block_id() == work_id)
    );
    for node in std::iter::once(&mut cluster.proposer)
        .chain(cluster.voters.iter_mut())
        .chain(std::iter::once(&mut cluster.follower))
    {
        assert!(
            unspent(node, coin.0).is_some(),
            "registered work has not executed yet"
        );
        node.admit_private_enter(&frame).unwrap();
        assert_eq!(node.private_pool_counts().0, 1);
    }
    // The mandatory transparent prefix spends the input before private selection. The proposer
    // must omit ENTER instead of constructing an invalid cut again on every retry.
    let executed = cluster.cut();
    assert!(executed.payload.private.is_empty());
    for node in cluster.nodes() {
        assert_eq!(
            node.private_pool_counts().0,
            0,
            "finalized normal inputs also evict private pending ENTERs"
        );
        assert!(unspent(node, coin.0).is_none());
        assert_eq!(
            unspent(
                node,
                OutPoint {
                    transaction_id: payment_id,
                    output_index: 0
                }
            )
            .unwrap()
            .amount(),
            payment.body().outputs()[0].amount
        );
        let status =
            crate::chain::transaction_status::finalized_status_from_store(node.chain(), payment_id)
                .unwrap()
                .unwrap();
        assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
        assert_eq!(state(node).confidential_atoms(), 0);
        assert_eq!(scanned(node, &[&sender]).balance_atoms(0), 0);
        assert!(node.admit_private_enter(&frame).is_err());
        balanced(node);
    }
    let head = executed.head;
    let mut cluster = cluster.restart();
    assert_eq!(cluster.follower.chain().finalized_head().unwrap(), head);
    cluster.agree();
    assert!(cluster.cut().payload.private.is_empty());
    cluster.close();
}
