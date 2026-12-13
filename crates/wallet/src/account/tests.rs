use super::*;
use tenrai_client_api::{AddressChange, AtomAmount, Hash384Hex, OutPointDto, UtxoRecord};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

#[test]
fn staking_only_counts_the_owner_batch() {
    let owner = String::from("owner");
    let reward = String::from("reward");
    assert!(!owns_stake(std::slice::from_ref(&reward), &owner, &reward).unwrap());
    assert!(owns_stake(std::slice::from_ref(&owner), &owner, &reward).unwrap());
    assert!(owns_stake(std::slice::from_ref(&owner), &owner, &owner).unwrap());
    assert!(owns_stake(&[String::from("other")], &owner, &reward).is_err());
}

fn event(
    kind: AddressEventKind,
    height: u64,
    output: (u8, u32),
    amount: u128,
    spender: Option<u8>,
) -> (String, AddressEvent) {
    (
        "dtrai1wallet".to_owned(),
        AddressEvent {
            finalized_height: height,
            kind,
            outpoint: OutPointDto {
                transaction_id: Hash384Hex::new(hash(output.0)),
                output_index: output.1,
            },
            amount: AtomAmount::new(amount),
            source: UtxoSource::Regular,
            transaction_id: spender.map(|marker| Hash384Hex::new(hash(marker))),
        },
    )
}

#[test]
fn a_payment_nets_its_inputs_against_its_change() {
    let events = [
        event(AddressEventKind::Received, 3, (1, 0), 1_000, None),
        event(AddressEventKind::Spent, 8, (1, 0), 1_000, Some(2)),
        event(AddressEventKind::Received, 8, (2, 1), 700, None),
    ];
    let rows = activity(&events);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].transaction_id, Some(hash(2)));
    assert_eq!(rows[0].height, 8);
    assert_eq!(rows[0].net(), -300);
    assert_eq!(rows[1].transaction_id, Some(hash(1)));
    assert_eq!(rows[1].net(), 1_000);
}

#[test]
fn a_repeated_event_is_counted_once() {
    let events = [
        event(AddressEventKind::Received, 3, (1, 0), 1_000, None),
        event(AddressEventKind::Received, 3, (1, 0), 1_000, None),
    ];
    let rows = activity(&events);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].received, 1_000);
}

#[test]
fn a_spend_without_a_known_spender_stands_alone() {
    let events = [
        event(AddressEventKind::Spent, 5, (1, 0), 400, None),
        event(AddressEventKind::Spent, 5, (1, 1), 600, None),
    ];
    let rows = activity(&events);
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row.transaction_id.is_none() && row.net() < 0)
    );
}

#[test]
fn a_history_limit_counts_whole_transactions() {
    let events = [
        event(AddressEventKind::Spent, 10, (1, 0), 500, Some(9)),
        event(AddressEventKind::Spent, 9, (2, 0), 800, Some(8)),
        event(AddressEventKind::Received, 9, (8, 1), 300, None),
        event(AddressEventKind::Received, 8, (3, 0), 100, None),
        event(AddressEventKind::Received, 7, (4, 0), 100, None),
    ];
    let mut newest = Newest::new(2);
    let kept = events
        .iter()
        .take_while(|(_, event)| newest.take(event))
        .cloned()
        .collect::<Vec<_>>();
    let rows = activity(&kept);
    assert_eq!(kept.len(), 3);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].transaction_id, Some(hash(9)));
    assert_eq!(rows[1].transaction_id, Some(hash(8)));
    assert_eq!(rows[1].net(), -500);

    let mut three = Newest::new(3);
    assert_eq!(
        events
            .iter()
            .take_while(|(_, event)| three.take(event))
            .count(),
        4
    );
}

#[test]
fn rows_run_from_newest_to_oldest() {
    let events = [
        event(AddressEventKind::Received, 2, (1, 0), 1, None),
        event(AddressEventKind::Received, 9, (3, 0), 1, None),
        event(AddressEventKind::Received, 5, (2, 0), 1, None),
    ];
    let heights = activity(&events)
        .iter()
        .map(|row| row.height)
        .collect::<Vec<_>>();
    assert_eq!(heights, [9, 5, 2]);
}

fn blank(label: &str) -> (Wallet, Account) {
    let file = std::env::temp_dir().join(format!("tenrai-account-{label}-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let wallet = Wallet::create(
        &file,
        b"correct horse battery staple",
        crate::MnemonicWords::TwentyFour,
        "",
    )
    .unwrap()
    .into_wallet();
    let _ = std::fs::remove_file(&file);
    let account = Account {
        account: 0,
        network: AddressNetwork::Development,
        owned: BTreeMap::new(),
        active: BTreeSet::new(),
        last_receive: None,
        last_change: None,
        holdings: inventory::Inventory::temporary().unwrap(),
        checkpoint: None,
        ready: true,
        totals: checked_totals::CheckedTotals::default(),
        crowded: Vec::new(),
        synced: BTreeMap::new(),
        names: BTreeMap::new(),
        indexed_height: 0,
        spent: Vec::new(),
        room: Default::default(),
    };
    (wallet, account)
}

#[test]
fn an_address_read_in_part_is_never_the_readable_one() {
    let (wallet, mut account) = blank("readable");
    for branch in [AddressBranch::Receive, AddressBranch::Change] {
        for index in 0..3 {
            account.derive(&wallet, branch, index).unwrap();
        }
    }
    let path = |owned: Option<&Owned>| owned.map(|owned| (owned.path.branch(), owned.path.index()));
    assert_eq!(path(account.readable()), Some((AddressBranch::Change, 0)));
    let change = account
        .at(&wallet, AddressBranch::Change, 0)
        .unwrap()
        .address;
    account.crowded.push(change);
    assert_eq!(path(account.readable()), Some((AddressBranch::Change, 1)));
    account.crowded = account.addresses();
    assert_eq!(account.readable().map(|owned| owned.address.clone()), None);
}

fn record(marker: u8, amount: u128, height: u64) -> UtxoRecord {
    UtxoRecord {
        outpoint: OutPointDto {
            transaction_id: Hash384Hex::new(hash(marker)),
            output_index: 0,
        },
        amount: AtomAmount::new(amount),
        created_finalized_height: height,
        source: UtxoSource::WorkReward,
    }
}

fn change(
    address: &str,
    height: u64,
    received: Vec<UtxoRecord>,
    spent: &[u8],
    balance: u128,
    utxos: u64,
) -> AddressChange {
    AddressChange {
        address: address.to_owned(),
        finalized_height: height,
        received,
        spent: spent
            .iter()
            .map(|&marker| record(marker, 0, 0).outpoint)
            .collect(),
        balance: AtomAmount::new(balance),
        utxos,
    }
}

#[test]
fn a_change_moves_the_outputs_and_has_to_end_at_the_index_balance() {
    let (wallet, mut account) = blank("apply");
    let address = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    account.synced.insert(address.clone(), 10);
    for marker in 1..=3 {
        account.hold(&address, &record(marker, 100, 9)).unwrap();
    }
    assert_eq!(account.address_total(&address), (300, 3));

    let received = vec![record(4, 50, 11), record(5, 7, 11)];
    assert!(
        account
            .apply(&change(&address, 11, received, &[1, 2, 5], 150, 2))
            .unwrap()
    );
    assert_eq!(account.address_total(&address), (150, 2));
    assert_eq!(account.synced[&address], 11);
    let mut held = account
        .holding_page(None, 256, None)
        .unwrap()
        .rows
        .into_iter()
        .map(|holding| holding.coin.amount)
        .collect::<Vec<_>>();
    held.sort_unstable();
    assert_eq!(held, [50, 100]);

    assert!(
        account
            .apply(&change(&address, 11, vec![record(9, 1, 11)], &[], 1, 1))
            .unwrap()
    );
    assert_eq!(account.address_total(&address), (150, 2));

    assert!(
        !account
            .apply(&change(&address, 12, vec![record(6, 10, 12)], &[], 999, 3))
            .unwrap()
    );
}

#[test]
fn consolidation_takes_the_smallest_free_outputs_only_when_asked_and_skips_quiet_addresses() {
    let (wallet, mut account) = blank("consolidate");
    let crowded = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let quiet = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    account.synced.insert(crowded.clone(), 10);
    account.synced.insert(quiet.clone(), 10);
    for marker in 1..=12 {
        account
            .hold(&crowded, &record(marker, u128::from(marker) * 10, 9))
            .unwrap();
    }
    account.hold(&quiet, &record(40, 1, 9)).unwrap();
    account.hold(&quiet, &record(41, 2, 9)).unwrap();
    let reserved = BTreeSet::from([OutPoint {
        transaction_id: hash(1),
        output_index: 0,
    }]);
    let amounts = |coins: Vec<Coin>| coins.iter().map(|coin| coin.amount).collect::<Vec<_>>();
    let smallest = account.consolidation_coins(4, &reserved, true).unwrap();
    assert_eq!(
        amounts(smallest),
        [20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120],
        "the reserved and the quiet address's outputs stay out"
    );
    let largest = account.consolidation_coins(4, &reserved, false).unwrap();
    assert_eq!(
        amounts(largest),
        [120, 110, 100, 90, 80, 70, 60, 50, 40, 30, 20]
    );
}

#[test]
fn outputs_that_leave_the_account_are_reported_once() {
    let (wallet, mut account) = blank("spent");
    let address = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    account.synced.insert(address.clone(), 10);
    for marker in 1..=2 {
        account.hold(&address, &record(marker, 100, 9)).unwrap();
    }
    assert!(
        account
            .apply(&change(&address, 11, Vec::new(), &[1, 7], 100, 1))
            .unwrap()
    );
    let spent = OutPoint {
        transaction_id: hash(1),
        output_index: 0,
    };
    assert_eq!(
        account.take_spent(),
        vec![spent],
        "an output it never held is not reported"
    );
    assert!(account.take_spent().is_empty());
}

#[test]
fn a_change_for_an_address_never_read_is_left_to_the_full_read() {
    let (wallet, mut account) = blank("unread");
    let address = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    assert!(
        account
            .apply(&change(&address, 11, vec![record(4, 50, 11)], &[], 50, 1))
            .unwrap()
    );
    assert_eq!(account.holding_page(None, 256, None).unwrap().rows.len(), 0);
    assert!(!account.synced.contains_key(&address));
}

#[test]
fn poison_amounts_duplicate_outpoints_and_cross_address_rows_do_not_credit_twice() {
    let (wallet, mut account) = blank("poison-values");
    let first = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let second = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    let row = record(10, u128::MAX, 9);
    assert!(account.hold(&first, &row).is_ok());
    assert!(account.hold(&first, &row).is_ok());
    assert!(account.hold(&second, &row).is_err());
    assert!(account.hold(&second, &record(11, 1, 9)).is_err());
    assert_eq!(account.total().unwrap(), u128::MAX);
    assert_eq!(account.outputs().unwrap(), 1);
    assert_eq!(account.holding_page(None, 256, None).unwrap().rows.len(), 1);
    assert_eq!(account.address_total(&second), (0, 0));
    let changed = record(10, 1, 9);
    assert!(account.hold(&first, &changed).is_err());
    assert_eq!(account.total().unwrap(), u128::MAX);
}

#[test]
fn a_foreign_address_spend_cannot_remove_another_owned_coin_or_pass_that_address_balance_check() {
    let (wallet, mut account) = blank("foreign-spent");
    let first = account
        .derive(&wallet, AddressBranch::Receive, 0)
        .unwrap()
        .address;
    let second = account
        .derive(&wallet, AddressBranch::Receive, 1)
        .unwrap()
        .address;
    account.synced.insert(first.clone(), 10);
    account.synced.insert(second.clone(), 10);
    account.hold(&second, &record(1, 100, 9)).unwrap();
    // The forged first-address balance remains zero: checking only that balance missed the attack.
    assert!(
        !account
            .apply(&change(&first, 11, vec![], &[1], 0, 0))
            .unwrap()
    );
    assert_eq!(account.address_total(&first), (0, 0));
    assert_eq!(account.address_total(&second), (100, 1));
    assert_eq!(account.total().unwrap(), 100);
    assert_eq!(account.outputs().unwrap(), 1);
    assert_eq!(account.synced[&first], 10);
    assert!(account.take_spent().is_empty());
    assert!(
        account
            .apply(&change(&second, 11, vec![], &[1], 0, 0))
            .unwrap()
    );
    assert_eq!(account.total().unwrap(), 0);
    assert_eq!(account.take_spent().len(), 1);
}

#[path = "cohort_tests.rs"]
mod cohort;

#[test]
fn a_cache_out_of_room_waits_longer_after_each_failure_up_to_fifteen_minutes() {
    let mut wait = RoomWait::default();
    assert!(!wait.waiting());
    wait.failed();
    assert!(wait.waiting());
    assert_eq!(wait.delay, ROOM_WAIT_FIRST);
    wait.failed();
    assert_eq!(wait.delay, ROOM_WAIT_FIRST * 2);
    for _ in 0..10 {
        wait.failed();
    }
    assert_eq!(wait.delay, ROOM_WAIT_LONGEST);
}

#[test]
fn only_budget_and_disk_full_errors_count_as_out_of_room() {
    let full =
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL), None);
    let busy =
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None);
    assert!(AccountError::InventoryDisk.out_of_room());
    assert!(AccountError::Inventory(full).out_of_room());
    assert!(
        AccountError::AddressOutputs(AddressOutputsError::CacheFull("full".into())).out_of_room()
    );
    assert!(!AccountError::Inventory(busy).out_of_room());
    assert!(!AccountError::InventoryIncomplete.out_of_room());
    assert!(!AccountError::AddressOutputs(AddressOutputsError::Cache("row".into())).out_of_room());
}
