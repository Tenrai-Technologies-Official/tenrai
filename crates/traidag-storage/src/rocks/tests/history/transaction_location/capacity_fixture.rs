use super::*;
use crate::{LockIndexHead, LockIndexUpdate};
use tenrai_primitives::{
    SpendLock,
    params::{consensus, rule_set::RuleSetParameters},
};
use tenrai_traidag::{OutPoint, UtxoRecord, UtxoSource, tsp2::profile};

pub(super) const WORKS: usize = consensus::MAINNET.execution_block_cap as usize;
pub(super) const TRANSACTIONS: usize =
    WORKS * consensus::MAINNET.transactions_per_work_block as usize;
const OUTPUTS: usize = consensus::MAX_OUTPUTS as usize;
const INPUTS: usize = consensus::MAX_INPUTS as usize;
const ENTER_INPUTS: usize = profile::TSP2_MAX_TRANSFERS_PER_CUT as usize * INPUTS;
const REGISTER_INPUTS: usize = profile::TSP2_MAX_REGISTRATIONS_PER_CUT as usize * INPUTS;
const STAKE_REWARDS: usize = RuleSetParameters::v1().max_stake_payout_records() as usize;
pub(super) const SPENT: usize = TRANSACTIONS + ENTER_INPUTS + REGISTER_INPUTS;
pub(super) const CREATED: usize = TRANSACTIONS * OUTPUTS + WORKS + STAKE_REWARDS + REGISTER_INPUTS;
pub(super) const EVENTS: usize = SPENT + CREATED;
pub(super) const UNITS: usize = TRANSACTIONS + EVENTS;

// Distinct namespaces make every generated transaction, work and lock unique.
fn id(kind: u8, height: u64, ordinal: usize) -> Hash384 {
    let mut bytes = [0; 48];
    bytes[0] = kind;
    bytes[1..9].copy_from_slice(&height.to_be_bytes());
    bytes[9..17].copy_from_slice(&u64::try_from(ordinal).unwrap().to_be_bytes());
    Hash384(bytes)
}

pub(super) fn input(height: u64, ordinal: usize) -> UtxoRecord {
    utxo(id(1, height, ordinal), 0, 1_000, 0, UtxoSource::Genesis)
}

fn utxo(tx: Hash384, output: u32, amount: u128, height: u64, source: UtxoSource) -> UtxoRecord {
    let mut owner = [0; 40];
    owner[..36].copy_from_slice(&tx.as_bytes()[..36]);
    owner[36..].copy_from_slice(&output.to_be_bytes());
    UtxoRecord::new(
        OutPoint {
            transaction_id: tx,
            output_index: output,
        },
        amount,
        SpendLock::key_mldsa65(owner).unwrap(),
        height,
        source,
    )
    .unwrap()
}

pub(super) fn index_head(identity: StoreIdentity, height: u64) -> LockIndexHead {
    let finalized = finalized(identity, height);
    LockIndexHead {
        height,
        cut_id: finalized.cut_id(),
        state_root: finalized.state_root(),
    }
}

fn finalized(identity: StoreIdentity, height: u64) -> DecodedFinalizedHeadRecord {
    let mut bytes = head(identity, height, 1).encode();
    bytes[66..114].copy_from_slice(id(7, height, 0).as_bytes());
    bytes[114..162].copy_from_slice(id(8, height, 0).as_bytes());
    bytes[162..210].copy_from_slice(id(9, height, 0).as_bytes());
    FinalizedHead::decode_record(&bytes).unwrap()
}

pub(super) fn seed(store: &TraiDagStore, identity: StoreIdentity, cuts: u64) {
    for height in 1..=cuts {
        let rows = (0..SPENT)
            .map(|ordinal| input(height, ordinal))
            .collect::<Vec<_>>();
        store
            .seed_lock_index(index_head(identity, 0), &rows, height == cuts)
            .unwrap();
    }
    let mut seed_events = 0;
    loop {
        let retired = store.retire_lock_history_below(1, BATCH).unwrap();
        seed_events += retired;
        if retired < BATCH {
            break;
        }
    }
    assert_eq!(seed_events, usize::try_from(cuts).unwrap() * SPENT);
}

pub(super) fn install(store: &TraiDagStore, identity: StoreIdentity, height: u64) {
    let finalized = finalized(identity, height);
    let works = (0..WORKS)
        .map(|ordinal| id(2, height, ordinal))
        .collect::<Vec<_>>();
    let records = (0..TRANSACTIONS)
        .map(|ordinal| {
            record(
                finalized,
                id(3, height, ordinal),
                works[ordinal / 10],
                crate::FinalizedTransactionOutcome::Applied,
            )
        })
        .collect::<Vec<_>>();
    let prepared = prepare_new_install_records(
        store,
        &records,
        finalized,
        &works,
        u32::try_from(TRANSACTIONS).unwrap(),
    )
    .unwrap();
    let mut batch = WriteBatch::default();
    append_install_records(store, &mut batch, &prepared).unwrap();
    batch.put_cf(
        &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
        height.to_be_bytes(),
        finalized.cut_id().as_bytes(),
    );
    batch.put_cf(
        &store.cf(schema::CF_VERIFIED_FINALITY).unwrap(),
        finalized.cut_id().as_bytes(),
        finalized.encode(),
    );
    batch.put_cf(
        &store.cf(schema::CF_CUT_EXECUTION).unwrap(),
        finalized.cut_id().as_bytes(),
        execution_bytes(finalized, &works),
    );
    store.write_sync(batch).unwrap();

    let mut update = LockIndexUpdate::default();
    for ordinal in 0..SPENT {
        update
            .spent
            .push((input(height, ordinal), Some(id(3, height, ordinal))));
    }
    for ordinal in 0..TRANSACTIONS {
        for output in 0..OUTPUTS {
            update.created.push(utxo(
                id(3, height, ordinal),
                u32::try_from(output).unwrap(),
                100,
                height,
                UtxoSource::Regular,
            ));
        }
    }
    for ordinal in 0..WORKS {
        update.created.push(utxo(
            id(4, height, ordinal),
            0,
            100,
            height,
            UtxoSource::WorkReward,
        ));
    }
    for ordinal in 0..STAKE_REWARDS {
        update.created.push(utxo(
            id(5, height, ordinal),
            0,
            100,
            height,
            UtxoSource::StakeReward,
        ));
    }
    for ordinal in 0..profile::TSP2_MAX_REGISTRATIONS_PER_CUT as usize {
        for output in 0..OUTPUTS {
            update.created.push(utxo(
                id(6, height, ordinal),
                u32::try_from(output).unwrap(),
                100,
                height,
                UtxoSource::Regular,
            ));
        }
    }
    assert_eq!(update.spent.len(), SPENT);
    assert_eq!(update.created.len(), CREATED);
    store
        .apply_lock_index(index_head(identity, height), &update)
        .unwrap();
}

pub(super) fn verify_retained(store: &TraiDagStore, identity: StoreIdentity, cuts: u64) {
    assert_eq!(
        store.lock_index_head().unwrap(),
        Some(index_head(identity, cuts))
    );
    assert_eq!(store.read_compact_history_floor().unwrap(), cuts);
    assert_eq!(store.lock_changes_from().unwrap(), Some(cuts));
    assert_eq!(store.lock_changes_at(cuts).unwrap().unwrap().len(), EVENTS);
    assert_eq!(store.lock_changes_at(cuts - 1).unwrap(), None);
    assert_eq!(
        store
            .finalized_transaction_location(id(3, cuts - 1, 0))
            .unwrap(),
        None
    );
    let last = store
        .finalized_transaction_location(id(3, cuts, TRANSACTIONS - 1))
        .unwrap()
        .unwrap();
    assert_eq!(last.location().finalized_height(), cuts);
    for height in [1, cuts] {
        let live = utxo(id(3, height, 0), 0, 100, height, UtxoSource::Regular);
        assert_eq!(
            store.lock_utxos(live.lock(), None, 2).unwrap().items,
            vec![live]
        );
        assert_eq!(store.lock_balance(live.lock()).unwrap().1.atoms, 100);
        assert_eq!(
            store.lock_balance(input(height, 0).lock()).unwrap().1.atoms,
            0
        );
    }
    assert_eq!(
        count(store, schema::CF_UTXO_BY_LOCK),
        usize::try_from(cuts).unwrap() * CREATED
    );
    assert_eq!(count(store, schema::CF_TX_LOCATION), TRANSACTIONS);
    assert_eq!(count(store, schema::CF_TX_LOCATION_HEIGHT), TRANSACTIONS);
    assert_eq!(count(store, schema::CF_LOCK_HISTORY), EVENTS * 2);
}

fn count(store: &TraiDagStore, column: &'static str) -> usize {
    store
        .db
        .iterator_cf(&store.cf(column).unwrap(), rocksdb::IteratorMode::Start)
        .inspect(|row| assert!(row.is_ok(), "every row of {column} reads"))
        .count()
}
