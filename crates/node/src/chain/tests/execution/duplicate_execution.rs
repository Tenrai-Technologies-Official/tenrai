use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{advance_with_receipt, directory, prepare_signer};
use crate::chain::fees::assert_value_conserved;
use crate::chain::restart_tests::{
    FundedManifest, funded_manifest, reopen_with_manifest, signed_payment, signed_payment_at,
};
use crate::chain::transaction_status::finalized_status_from_store;
use crate::chain::work_pool::WorkPoolError;
use tenrai_client_api::TransactionLifecycle;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    OutPoint, ParentSet, RewardLock, UtxoMap, WireTransaction, WorkBody, WorkHeader,
};
use tenrai_traidag_storage::FinalizedTransactionOutcome;

/// Mines `body` for `registration_height`; the reward lock tells apart blocks with the same body.
fn mine_with_reward(
    node: &mut CutEngine,
    registration_height: u64,
    body: &WorkBody,
    reward: u8,
) -> Hash384 {
    let rules = node
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let anchor = node.work_anchor().expect("a cut must be installed first");
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(body).unwrap();
    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([reward; 40]).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap();
        let block_id = header.block_id();
        match node
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return block_id,
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

fn body_of(node: &CutEngine, transaction: &WireTransaction) -> WorkBody {
    WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        vec![transaction.clone()],
        node.chain().rules().genesis().execution_rules().work_body(),
    )
    .unwrap()
}

fn fee_of(fixture: &FundedManifest, transaction: &WireTransaction) -> u128 {
    fixture.amount - transaction.body().outputs()[0].amount
}

fn coin(node: &CutEngine, outpoint: OutPoint) -> Option<u128> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
        .map(|record| record.amount())
}

fn output(transaction: &WireTransaction) -> OutPoint {
    OutPoint {
        transaction_id: transaction.transaction_id(),
        output_index: 0,
    }
}

fn conserves_value(node: &CutEngine) {
    let chain = node.chain();
    assert_value_conserved(
        &chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap(),
    );
}

fn lifecycle(node: &CutEngine, transaction: &WireTransaction) -> TransactionLifecycle {
    finalized_status_from_store(node.chain(), transaction.transaction_id())
        .unwrap()
        .expect("the executed transaction has a durable status")
        .lifecycle
}

fn durable_outcome(
    node: &CutEngine,
    transaction: &WireTransaction,
) -> (u64, FinalizedTransactionOutcome) {
    let record = node
        .chain()
        .store()
        .finalized_transaction_location(transaction.transaction_id())
        .unwrap()
        .expect("the executed transaction has a durable record");
    (record.location().finalized_height(), record.outcome())
}

/// The state this test checks after every cut: the coin spent once, the winner's output
/// once, nothing of the loser, and every atom accounted for.
fn assert_spent_once(
    node: &CutEngine,
    fixture: &FundedManifest,
    winner: &WireTransaction,
    loser: &WireTransaction,
) {
    assert_eq!(coin(node, fixture.outpoint), None, "the coin is spent");
    assert_eq!(
        coin(node, output(winner)),
        Some(winner.body().outputs()[0].amount),
        "the winner's output exists once with its amount"
    );
    assert_eq!(
        coin(node, output(loser)),
        None,
        "the competing spend created nothing"
    );
    assert_eq!(lifecycle(node, winner), TransactionLifecycle::Finalized);
    assert_eq!(lifecycle(node, loser), TransactionLifecycle::Failed);
    assert_eq!(
        durable_outcome(node, winner),
        (3, FinalizedTransactionOutcome::Applied),
        "a later copy does not replace the applied record"
    );
    assert_eq!(
        durable_outcome(node, loser),
        (3, FinalizedTransactionOutcome::Conflict)
    );
    conserves_value(node);
}

fn assert_same_state(left: &CutEngine, right: &CutEngine) {
    let heads = [left, right].map(|node| node.chain().finalized_head().unwrap());
    assert_eq!(heads[0].height(), heads[1].height());
    assert_eq!(heads[0].cut_id(), heads[1].cut_id());
    assert_eq!(heads[0].state_root(), heads[1].state_root());
    let records = [left, right].map(|node| {
        let chain = node.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        (
            view.state(),
            view.emission_accounting_record().unwrap().commitment(),
        )
    });
    assert_eq!(records[0], records[1], "every committed root agrees");
}

/// One payment in two parallel blocks of a cut and in a block of the next cut, and a competing
/// spend of its coin in a third parallel block: exactly one of the two payments changes the
/// UTXO set, once, and charges its fee once. A restart and a replay from genesis on another
/// node, itself restarted halfway, end in the same state.
#[test]
fn a_transaction_in_parallel_blocks_changes_the_state_once() {
    let paths = [
        directory("duplicate-execution-producer"),
        directory("duplicate-execution-replay"),
    ];
    let fixture = funded_manifest();
    let mut producer = reopen_with_manifest(&paths[0], &fixture.manifest).unwrap();
    prepare_signer(&producer);
    let mut payloads = vec![advance_with_receipt(&mut producer).payload];

    let payment = signed_payment(&producer, fixture.outpoint, fixture.amount, &fixture.owner);
    let competing = signed_payment_at(
        &producer,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        2,
    );
    assert_ne!(payment.transaction_id(), competing.transaction_id());
    assert_eq!(payment.body().inputs(), competing.body().inputs());
    let paying = body_of(&producer, &payment);
    let rivalling = body_of(&producer, &competing);
    let first = mine_with_reward(&mut producer, 2, &paying, 0x61);
    let copy = mine_with_reward(&mut producer, 2, &paying, 0x62);
    let rival = mine_with_reward(&mut producer, 2, &rivalling, 0x63);
    assert_eq!(
        [first, copy, rival]
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3,
        "three distinct parallel blocks"
    );

    let registered = advance_with_receipt(&mut producer);
    assert_eq!(registered.payload.registrations.len(), 3);
    assert_eq!(coin(&producer, fixture.outpoint), Some(fixture.amount));
    conserves_value(&producer);
    payloads.push(registered.payload);
    let late = mine_with_reward(&mut producer, 3, &paying, 0x64);

    let executed = advance_with_receipt(&mut producer);
    let (winner, loser) = if lifecycle(&producer, &payment) == TransactionLifecycle::Finalized {
        (&payment, &competing)
    } else {
        (&competing, &payment)
    };
    assert_spent_once(&producer, &fixture, winner, loser);
    assert_eq!(
        executed.fees.total_atoms,
        fee_of(&fixture, winner),
        "one execution, one fee"
    );
    let claims = [first, copy, rival].map(|block| executed.fees.work_claim(block));
    assert_eq!(
        claims.iter().filter(|claim| **claim > 0).count(),
        1,
        "only the block that ran the winner claims a fee: {claims:?}"
    );
    assert_eq!(
        claims.iter().sum::<u128>() + executed.fees.stake_atoms,
        fee_of(&fixture, winner),
        "the one fee splits between that block and the stake"
    );
    payloads.push(executed.payload);

    let repeated = advance_with_receipt(&mut producer);
    assert_eq!(
        repeated.fees.total_atoms, 0,
        "the copy in the later cut finds its coin spent and charges nothing"
    );
    assert_eq!(repeated.fees.work_claim(late), 0);
    assert_spent_once(&producer, &fixture, winner, loser);
    payloads.push(repeated.payload);
    payloads.push(advance_with_receipt(&mut producer).payload);
    let head = producer.chain().finalized_head().unwrap();

    drop(producer);
    let producer = reopen_with_manifest(&paths[0], &fixture.manifest).unwrap();
    assert_eq!(
        producer.chain().finalized_head().unwrap(),
        head,
        "the restart keeps the head"
    );
    assert_spent_once(&producer, &fixture, winner, loser);

    let mut replay = reopen_with_manifest(&paths[1], &fixture.manifest).unwrap();
    prepare_signer(&replay);
    for (index, payload) in payloads.into_iter().enumerate() {
        replay.apply_certified_cut(payload).unwrap();
        if index == 2 {
            assert_spent_once(&replay, &fixture, winner, loser);
            drop(replay);
            replay = reopen_with_manifest(&paths[1], &fixture.manifest).unwrap();
        }
    }
    assert_same_state(&producer, &replay);
    assert_spent_once(&replay, &fixture, winner, loser);

    drop(producer);
    drop(replay);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}
