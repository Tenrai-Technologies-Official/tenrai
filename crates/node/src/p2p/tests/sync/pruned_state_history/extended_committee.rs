use super::*;
use tenrai_primitives::Hash384;
use tenrai_traidag::{NativeOperation, VALIDATOR_HEARTBEAT_CONTEXT};

/// The genesis validator of the development manifest.
const VALIDATOR_ID: Hash384 = Hash384([0xa1; 48]);

/// A heartbeat of the genesis validator paid from `coin`, and what is left of the coin.
fn heartbeat(node: &CutEngine, coin: &Coin, owner: &MlDsa65KeygenSeed) -> (WireTransaction, Coin) {
    let seats = seats();
    let validator = &seats[0].seed;
    let chain = node.chain();
    let snapshot = chain
        .validator_heartbeat_snapshot(VALIDATOR_ID, &validator.public_key().to_bytes(), &[])
        .unwrap();
    let rules = chain.rules().genesis().execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let from = chain.finalized_head().unwrap().height();
    let build = |fee: u128| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Heartbeat,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![coin.outpoint],
            vec![TxOutput {
                amount: coin.amount - fee,
                lock,
            }],
            Some(NativeOperation::Heartbeat {
                validator_id: VALIDATOR_ID,
                expected_consensus_key_version: snapshot.validator().consensus_key_version(),
                expected_heartbeat_epoch: snapshot.validator().last_heartbeat_epoch(),
            }),
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let spend = owner
            .sign(
                body.spend_message(0, coin.amount, lock).unwrap().as_bytes(),
                SPEND_CONTEXT,
                [0x3c; 32],
            )
            .unwrap();
        let alive = validator
            .sign(
                body.validator_heartbeat_message().as_bytes(),
                VALIDATOR_HEARTBEAT_CONTEXT,
                [0x3d; 32],
            )
            .unwrap();
        WireTransaction::new(
            body,
            vec![
                Witness::inline(owner.public_key().to_bytes(), spend.to_bytes()),
                Witness::inline(validator.public_key().to_bytes(), alive.to_bytes()),
            ],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };
    let fee = u128::from(rules.ledger().mass_rules().mass(&build(0)).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let transaction = build(fee);
    let change = Coin {
        outpoint: OutPoint {
            transaction_id: transaction.transaction_id(),
            output_index: 0,
        },
        amount: coin.amount - fee,
        spendable: true,
    };
    (transaction, change)
}

fn grow_to(node: &mut CutEngine, height: u64) {
    while node.chain().finalized_head().unwrap().height() < height {
        node.advance().unwrap();
    }
}

/// The start of the epoch after `height`.
fn next_epoch_start(height: u64) -> u64 {
    (height / DAY_CUTS + 1) * DAY_CUTS
}

/// While no successor covers enough stake the committee stays with its origin: old cuts retire past
/// it, that one cut stays by itself, and a restart keeps it. A heartbeat brings a successor, and
/// once the head no longer names the origin it goes as well.
#[test]
#[ignore = "acceptance: seven short days; minutes in a release build"]
fn a_cut_an_extended_committee_names_stays_alone_and_goes_after_it() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-history-extended-committee");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    node.advance().unwrap();
    grow_to(&mut node, 5 * DAY_CUTS + 3);
    drop(node);

    let chain = open(&path, &fixture);
    passes_under(&chain, short_day_policy(), limits);
    let store = chain.store();
    let cursor = store.history_retirement_cursor().unwrap();
    let held = store.history_retirement_held().unwrap();
    let origin = 2 * DAY_CUTS - 2;
    assert_eq!(held, vec![origin], "the origin of the extended committee");
    assert!(
        cursor > 3 * DAY_CUTS,
        "the retirement stands at {cursor}: {}",
        store
            .history_retirement_gates(chain.genesis(), chain.rules())
            .unwrap()
    );
    for at in 1..cursor {
        assert_eq!(
            store.cut_id_at_height(at).unwrap().is_some(),
            at == origin,
            "at {at}"
        );
    }
    drop(chain);

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    let coin = Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    };
    let (transaction, change) = heartbeat(&node, &coin, &fixture.owner);
    mine(&mut node, vec![transaction]);
    while !holds(&node, change.outpoint) {
        node.advance().unwrap();
    }
    let head = node.chain().finalized_head().unwrap().height();
    grow_to(&mut node, next_epoch_start(next_epoch_start(head)) + 3);
    drop(node);

    let chain = open(&path, &fixture);
    passes_under(&chain, short_day_policy(), limits);
    let store = chain.store();
    let held = store.history_retirement_held().unwrap();
    assert!(!held.contains(&origin), "the origin stays: {held:?}");
    assert_eq!(store.cut_id_at_height(origin).unwrap(), None);
    assert!(
        store.history_retirement_cursor().unwrap() > cursor,
        "the retirement went on"
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&path);
}
