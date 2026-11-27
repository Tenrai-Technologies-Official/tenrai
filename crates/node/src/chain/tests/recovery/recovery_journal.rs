use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[test]
fn journal_round_trips_and_rejects_a_tampered_checksum() {
    let genesis = genesis();
    let journal = RecoveryJournal::restoring(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    let mut bytes = journal.encode();
    assert!(!journal.preserves_active_store());
    assert_eq!(bytes[PRESERVE_ACTIVE_STORE_OFFSET], 0);
    assert_eq!(RecoveryJournal::decode(&bytes).unwrap(), journal);

    bytes[ANCHOR_HEAD_OFFSET] ^= 1;
    assert!(matches!(
        RecoveryJournal::decode(&bytes),
        Err(RecoveryJournalError::Checksum)
    ));
}

#[test]
fn preserved_active_store_flag_survives_journal_transitions() {
    let genesis = genesis();
    let journal = RecoveryJournal::restoring_preserving_active_store(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    assert!(journal.preserves_active_store());
    assert_eq!(journal.encode()[PRESERVE_ACTIVE_STORE_OFFSET], 1);

    let journal = journal
        .catching_up(RecoveryTarget::new(2, Hash384([8; 48])))
        .unwrap()
        .ready()
        .unwrap()
        .authorize_preserved_activation()
        .unwrap()
        .activating()
        .unwrap();
    assert!(journal.preserves_active_store());
    assert!(journal.preserved_activation_authorized());
    assert_eq!(RecoveryJournal::decode(&journal.encode()).unwrap(), journal);
}

#[test]
fn preserved_activation_requires_a_ready_journal_and_is_durable() {
    let genesis = genesis();
    let journal = RecoveryJournal::restoring_preserving_active_store(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    assert!(matches!(
        journal.authorize_preserved_activation(),
        Err(RecoveryJournalError::Malformed)
    ));

    let ready = journal
        .catching_up(RecoveryTarget::new(2, Hash384([8; 48])))
        .unwrap()
        .ready()
        .unwrap();
    assert!(matches!(
        ready.activating(),
        Err(RecoveryJournalError::Malformed)
    ));

    let authorized = ready.authorize_preserved_activation().unwrap();
    assert!(authorized.preserved_activation_authorized());
    assert_eq!(
        RecoveryJournal::decode(&authorized.encode()).unwrap(),
        authorized
    );
    assert!(matches!(
        authorized.authorize_preserved_activation(),
        Err(RecoveryJournalError::Malformed)
    ));
    assert_eq!(
        authorized.activating().unwrap().phase(),
        RecoveryPhase::Activating
    );
}

#[test]
fn journal_rejects_invalid_reserved_flag_values() {
    let genesis = genesis();
    let journal = RecoveryJournal::restoring(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    let mut bytes = journal.encode();

    bytes[PRESERVE_ACTIVE_STORE_OFFSET] = 2;
    refresh_checksum(&mut bytes);
    assert!(matches!(
        RecoveryJournal::decode(&bytes),
        Err(RecoveryJournalError::Malformed)
    ));

    bytes = journal.encode();
    bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET] = 1;
    refresh_checksum(&mut bytes);
    assert!(matches!(
        RecoveryJournal::decode(&bytes),
        Err(RecoveryJournalError::Malformed)
    ));

    bytes = journal.encode();
    bytes[PRESERVED_ACTIVATION_AUTHORIZED_OFFSET + 1] = 1;
    refresh_checksum(&mut bytes);
    assert!(matches!(
        RecoveryJournal::decode(&bytes),
        Err(RecoveryJournalError::Malformed)
    ));
}

#[test]
fn target_must_be_a_nonregressing_descendant_of_the_anchor() {
    let genesis = genesis();
    let anchor = head_record(genesis, 3, 9);
    let journal = RecoveryJournal::restoring(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        anchor,
        Hash384([3; 48]),
    )
    .unwrap();

    assert!(matches!(
        journal.catching_up(RecoveryTarget::new(3, Hash384([8; 48]))),
        Err(RecoveryJournalError::Malformed)
    ));
    assert!(matches!(
        journal.catching_up(RecoveryTarget::new(2, Hash384([8; 48]))),
        Err(RecoveryJournalError::Malformed)
    ));

    let journal = journal
        .catching_up(RecoveryTarget::new(4, Hash384([8; 48])))
        .unwrap();
    assert_eq!(journal.phase(), RecoveryPhase::CatchingUp);
    assert!(journal.target().is_some());
    assert_eq!(journal.ready().unwrap().phase(), RecoveryPhase::Ready);
}

#[test]
fn write_rejects_a_phase_regression() {
    let data_dir = directory();
    fs::create_dir_all(&data_dir).unwrap();
    let genesis = genesis();
    let restoring = RecoveryJournal::restoring(
        [7; SLOT_ID_BYTES],
        genesis,
        rules(),
        head_record(genesis, 1, 9),
        Hash384([3; 48]),
    )
    .unwrap();
    let catching_up = restoring
        .catching_up(RecoveryTarget::new(2, Hash384([8; 48])))
        .unwrap();

    write(&data_dir, restoring).unwrap();
    write(&data_dir, catching_up).unwrap();
    assert_eq!(read(&data_dir).unwrap(), Some(catching_up));
    assert!(matches!(
        write(&data_dir, restoring),
        Err(RecoveryJournalError::Malformed)
    ));
    let _ = fs::remove_dir_all(data_dir);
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
        "tenrai-recovery-journal-{}-{suffix}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn refresh_checksum(bytes: &mut [u8; RECOVERY_JOURNAL_RECORD_BYTES]) {
    let checksum = sha384_domain_hash(CHECKSUM_DOMAIN, &[&bytes[..CHECKSUM_OFFSET]]);
    bytes[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
}
