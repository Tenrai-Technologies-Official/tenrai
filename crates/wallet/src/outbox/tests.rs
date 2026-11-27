use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(super) fn temp(label: &str) -> PathBuf {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-outbox-{label}-{}-{serial}.pending.json",
        std::process::id()
    ))
}

pub(super) fn remove(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir_all(Outbox::folder(path));
}

fn point(marker: u8, index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: index,
    }
}

fn sent(marker: u8, chain: u8, spends: Vec<OutPoint>, valid_until: u64) -> Sent {
    Sent {
        transaction_id: Hash384([marker; 48]),
        chain_id: Hash384([chain; 48]),
        account: 0,
        kind: "payment".to_owned(),
        spends,
        sent: 1_000,
        fee: 25,
        change: vec![
            ChangeOutput {
                address: "dtrai1change".to_owned(),
                amount: 75,
                change_index: Some(4),
            },
            ChangeOutput {
                address: "dtrai1receive".to_owned(),
                amount: 5,
                change_index: None,
            },
        ],
        valid_until,
        created_at_millis: 7,
        wire: vec![marker, 0xab, 0xcd],
    }
}

#[test]
fn an_entry_saved_without_its_transaction_still_loads() {
    let path = temp("without-wire");
    let mut outbox = Outbox::default();
    let mut entry = sent(1, 9, vec![point(2, 0)], 100);
    entry.wire.clear();
    outbox.add(entry).unwrap();
    outbox.save(&path).unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("wire"));
    let reloaded = Outbox::load(&path).unwrap();
    let entries = reloaded.entries(Hash384([9; 48]), 0).collect::<Vec<_>>();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].wire.is_empty());
    remove(&path);
}

#[test]
fn a_saved_outbox_reads_back_the_same() {
    let path = temp("roundtrip");
    let mut outbox = Outbox::default();
    outbox
        .add(sent(1, 9, vec![point(2, 0), point(3, 1)], 100))
        .unwrap();
    outbox.save(&path).unwrap();
    let reloaded = Outbox::load(&path).unwrap();
    assert_eq!(
        reloaded.entries(Hash384([9; 48]), 0).collect::<Vec<_>>(),
        outbox.entries(Hash384([9; 48]), 0).collect::<Vec<_>>()
    );
    remove(&path);
}

#[test]
fn each_signed_transaction_is_written_once_beside_the_list_and_leaves_with_its_entry() {
    let path = temp("files");
    let folder = Outbox::folder(&path);
    let chain = Hash384([9; 48]);
    let mut outbox = Outbox::default();
    outbox.add(sent(1, 9, vec![point(2, 0)], 100)).unwrap();
    outbox.add(sent(3, 9, vec![point(4, 0)], 100)).unwrap();
    outbox.save(&path).unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("abcd"));
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
    let first = folder.join(format!("{}.tx", Hash384([1; 48]).to_hex()));
    assert_eq!(fs::read(&first).unwrap(), vec![1, 0xab, 0xcd]);

    outbox.forget(Hash384([3; 48]));
    outbox.save(&path).unwrap();
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);

    fs::remove_file(&first).unwrap();
    outbox.reload(&path).unwrap();
    assert_eq!(
        outbox.entries(chain, 0).next().unwrap().wire,
        vec![1, 0xab, 0xcd],
        "a reload keeps what memory holds"
    );
    assert!(
        Outbox::load(&path)
            .unwrap()
            .entries(chain, 0)
            .next()
            .unwrap()
            .wire
            .is_empty()
    );
    remove(&path);
}

#[test]
fn a_failed_reload_keeps_the_list_in_memory() {
    let path = temp("failed-reload");
    let chain = Hash384([9; 48]);
    let mut outbox = Outbox::default();
    outbox.add(sent(1, 9, vec![point(2, 0)], 100)).unwrap();
    outbox.save(&path).unwrap();
    let mut other = Outbox::load(&path).unwrap();
    other.add(sent(3, 9, vec![point(4, 0)], 100)).unwrap();
    other.save(&path).unwrap();
    let wire = Outbox::folder(&path).join(format!("{}.tx", Hash384([3; 48]).to_hex()));
    fs::remove_file(&wire).unwrap();
    fs::create_dir(&wire).unwrap();

    assert!(matches!(outbox.reload(&path), Err(OutboxError::Format(_))));
    assert_eq!(outbox.ids(), BTreeSet::from([Hash384([1; 48])]));
    assert_eq!(outbox.reserved(chain, 0), BTreeSet::from([point(2, 0)]));
    assert_eq!(
        outbox.entries(chain, 0).next().unwrap().wire,
        vec![1, 0xab, 0xcd]
    );
    let _ = fs::remove_dir(&wire);
    remove(&path);
}

#[test]
fn a_missing_file_is_an_empty_outbox_and_a_damaged_one_is_refused() {
    let path = temp("missing");
    assert_eq!(
        Outbox::load(&path)
            .unwrap()
            .entries(Hash384([9; 48]), 0)
            .count(),
        0
    );
    fs::write(&path, b"{\"format\":2,\"pending\":[]}").unwrap();
    assert!(matches!(Outbox::load(&path), Err(OutboxError::Format(_))));
    fs::write(
        &path,
        b"{\"format\":1,\"pending\":[{\"transaction_id\":\"zz\"}]}",
    )
    .unwrap();
    assert!(matches!(Outbox::load(&path), Err(OutboxError::Format(_))));
    remove(&path);
}

#[test]
fn pending_inputs_remain_reserved_without_a_typed_verifier_capability() {
    let chain = Hash384([9; 48]);
    let mut outbox = Outbox::default();
    outbox.add(sent(1, 9, vec![point(2, 0)], 100)).unwrap();
    outbox.add(sent(1, 9, vec![point(2, 0)], 100)).unwrap();
    assert_eq!(outbox.reserved(chain, 0), BTreeSet::from([point(2, 0)]));
    assert_eq!(outbox.highest_change_index(chain, 0), Some(4));
    assert_eq!(outbox.entries(chain, 0).count(), 1);
    assert!(outbox.reserved(Hash384([8; 48]), 0).is_empty());
    assert!(outbox.reserved(chain, 1).is_empty());
    // See service::public_settlement::tests for finalized and expiry proofs,
    // including unknown transactions and reservation removal.
}

#[test]
fn only_explicit_manual_owner_removal_clears_an_unverified_reservation() {
    let mut outbox = Outbox::default();
    outbox.add(sent(1, 9, vec![point(2, 0)], 100)).unwrap();
    outbox.forget(Hash384([1; 48]));
    assert!(outbox.reserved(Hash384([9; 48]), 0).is_empty());
}

#[test]
fn native_input_reservations_cover_other_accounts_without_crossing_chain_boundaries() {
    let mut outbox = Outbox::default();
    let shared = point(0x31, 2);
    let other = point(0x32, 0);
    let local = sent(1, 9, vec![shared], 100);
    let mut another_account = sent(2, 9, vec![shared, other], 100);
    another_account.account = 17;
    let mut another_chain = sent(3, 8, vec![shared], 100);
    another_chain.account = 17;
    outbox.add(local).unwrap();
    outbox.add(another_account).unwrap();
    outbox.add(another_chain).unwrap();
    let chain = Hash384([9; 48]);

    assert_eq!(outbox.reserved(chain, 0), BTreeSet::from([shared]));
    assert_eq!(
        outbox.reserved_on_chain(chain),
        BTreeSet::from([shared, other])
    );
    assert_eq!(
        outbox.pending_spenders(chain, shared),
        BTreeSet::from([Hash384([1; 48]), Hash384([2; 48])])
    );
    assert_eq!(
        outbox.pending_spenders(Hash384([8; 48]), shared),
        BTreeSet::from([Hash384([3; 48])])
    );
    outbox.forget(Hash384([1; 48]));
    assert_eq!(
        outbox.pending_spenders(chain, shared),
        BTreeSet::from([Hash384([2; 48])])
    );
    assert!(outbox.reserved_on_chain(chain).contains(&shared));
    outbox.forget(Hash384([2; 48]));
    assert!(outbox.pending_spenders(chain, shared).is_empty());
    assert!(!outbox.reserved_on_chain(chain).contains(&shared));
    assert!(outbox.reserved_on_chain(Hash384([8; 48])).contains(&shared));
}
