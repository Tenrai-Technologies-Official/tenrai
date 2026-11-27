use super::*;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn pending(marker: u8, valid_until: u64, wire: Vec<u8>) -> Sent {
    Sent {
        transaction_id: Hash384([marker; 48]),
        chain_id: Hash384([0; 48]),
        account: 0,
        kind: "payment".to_owned(),
        spends: vec![OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        }],
        sent: 1,
        fee: 1,
        change: Vec::new(),
        valid_until,
        created_at_millis: 0,
        wire,
    }
}

#[test]
fn only_valid_sends_the_node_does_not_know_go_out_again_and_not_too_often() {
    let now = Instant::now();
    let waiting = [
        pending(1, 100, vec![1]),
        pending(2, 100, vec![2]),
        pending(3, 50, vec![3]),
        pending(4, 100, Vec::new()),
        pending(5, 100, vec![5]),
        pending(6, 100, vec![6]),
    ];
    let unknown = [1, 3, 4, 5, 6]
        .map(|marker| Hash384([marker; 48]))
        .into_iter()
        .collect();
    let resent = BTreeMap::from([
        (Hash384([5; 48]), now - Duration::from_secs(5)),
        (Hash384([6; 48]), now - RESEND_UNKNOWN),
    ]);
    let due = due_resends(waiting.iter(), &unknown, 50, &resent, now)
        .into_iter()
        .map(|sent| sent.transaction_id.0[0])
        .collect::<Vec<_>>();
    assert_eq!(due, vec![1, 6]);
}

#[test]
fn operation_lock_is_exclusive_and_releases_on_drop() {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "tenrai-wallet-operation-lock-{}-{serial}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).unwrap();
    let vault = directory.join("wallet.vault");

    let first = OperationLock::acquire(&vault).unwrap();
    let second = match OperationLock::acquire(&vault) {
        Ok(_) => panic!("a second operation lock was acquired"),
        Err(error) => error,
    };
    assert!(
        second
            .to_string()
            .contains("another wallet operation is already in progress")
    );
    drop(first);
    drop(OperationLock::acquire(&vault).unwrap());

    fs::remove_file(operation_lock_path(&vault)).unwrap();
    fs::remove_dir(directory).unwrap();
}
