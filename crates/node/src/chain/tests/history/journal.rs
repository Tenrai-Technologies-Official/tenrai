use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[test]
fn the_journal_round_trips_and_refuses_a_tampered_record() {
    let genesis = genesis();
    let journal = HistoryJournal::replaying(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 4, 9),
    )
    .unwrap();
    let mut bytes = journal.encode();
    assert_eq!(HistoryJournal::decode(&bytes).unwrap(), journal);
    assert_eq!(journal.anchor().unwrap().height(), 4);

    bytes[ANCHOR_HEAD_OFFSET] ^= 1;
    assert!(matches!(
        HistoryJournal::decode(&bytes),
        Err(HistoryJournalError::Checksum)
    ));

    let mut bytes = journal.encode();
    bytes[PHASE_OFFSET + 1] = 1;
    refresh_checksum(&mut bytes);
    assert!(matches!(
        HistoryJournal::decode(&bytes),
        Err(HistoryJournalError::Malformed)
    ));

    let mut bytes = journal.encode();
    bytes[PHASE_OFFSET] = 9;
    refresh_checksum(&mut bytes);
    assert!(matches!(
        HistoryJournal::decode(&bytes),
        Err(HistoryJournalError::Malformed)
    ));
}

#[test]
fn only_a_replay_that_reached_its_anchor_can_be_activated() {
    let genesis = genesis();
    let replaying = HistoryJournal::replaying(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 4, 9),
    )
    .unwrap();
    assert!(matches!(
        replaying.activating(),
        Err(HistoryJournalError::Transition { .. })
    ));

    let verified = replaying.verified().unwrap();
    assert_eq!(verified.phase(), HistoryCheckPhase::Verified);
    assert!(matches!(
        verified.failed(),
        Err(HistoryJournalError::Transition { .. })
    ));
    assert_eq!(
        verified.activating().unwrap().phase(),
        HistoryCheckPhase::Activating
    );

    let failed = replaying.failed().unwrap();
    assert!(matches!(
        failed.verified(),
        Err(HistoryJournalError::Transition { .. })
    ));
    assert!(matches!(
        failed.activating(),
        Err(HistoryJournalError::Transition { .. })
    ));
}

#[test]
fn a_written_journal_never_moves_back_or_changes_its_anchor() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let genesis = genesis();
    let replaying = HistoryJournal::replaying(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 4, 9),
    )
    .unwrap();
    write(&data_dir, replaying).unwrap();
    let verified = replaying.verified().unwrap();
    write(&data_dir, verified).unwrap();
    assert_eq!(read(&data_dir).unwrap(), Some(verified));

    assert!(matches!(
        write(&data_dir, replaying),
        Err(HistoryJournalError::Transition { .. })
    ));
    let other_anchor = HistoryJournal::replaying(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 5, 9),
    )
    .unwrap();
    assert!(matches!(
        write(&data_dir, other_anchor),
        Err(HistoryJournalError::Malformed)
    ));
    assert_eq!(read(&data_dir).unwrap(), Some(verified));

    clear(&data_dir).unwrap();
    assert_eq!(read(&data_dir).unwrap(), None);
    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_journal_of_another_chain_or_a_genesis_anchor_is_refused() {
    let genesis = genesis();
    assert!(matches!(
        HistoryJournal::replaying(
            [7; SLOT_ID_BYTES],
            genesis,
            rules(),
            head_record(genesis, 0, 9)
        ),
        Err(HistoryJournalError::Malformed)
    ));
    assert!(matches!(
        HistoryJournal::replaying(
            [0; SLOT_ID_BYTES],
            genesis,
            rules(),
            head_record(genesis, 4, 9)
        ),
        Err(HistoryJournalError::Malformed)
    ));

    let journal = HistoryJournal::replaying(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 4, 9),
    )
    .unwrap();
    let mut bytes = journal.encode();
    bytes[GENESIS_ID_OFFSET] ^= 1;
    refresh_checksum(&mut bytes);
    let foreign = HistoryJournal::decode(&bytes).unwrap();
    assert!(matches!(
        foreign.validate_against(genesis, rules()),
        Err(HistoryJournalError::Genesis)
    ));
}

fn genesis() -> GenesisDescriptor {
    let (_, genesis) = crate::chain::engine::tests::manifest().build().unwrap();
    genesis.descriptor()
}

fn rules() -> RuleSchedule {
    crate::chain::engine::tests::manifest().build().unwrap().0
}

fn head_record(
    genesis: GenesisDescriptor,
    height: u64,
    marker: u8,
) -> [u8; FINALIZED_HEAD_RECORD_BYTES] {
    let mut record = genesis.finalized_head().encode();
    record[50..58].copy_from_slice(&height.to_be_bytes());
    record[58..66].copy_from_slice(&height.to_be_bytes());
    record[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    record
}

fn directory() -> PathBuf {
    let suffix = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-history-journal-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn refresh_checksum(bytes: &mut [u8; HISTORY_JOURNAL_RECORD_BYTES]) {
    let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
    bytes[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
}
