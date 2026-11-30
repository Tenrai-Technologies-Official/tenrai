use super::*;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    key: tenrai_auth::WalletOperationsKey,
}
impl Fixture {
    fn new() -> Self {
        Self::with_genesis([9; 48])
    }
    fn with_genesis(genesis: [u8; 48]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tenrai-private-journal-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let root_key = tenrai_auth::WalletRoot::new(&[0x71; 32], "").unwrap();
        let key = tenrai_auth::derive_wallet_operations_key(&root_key, &[7; 48], &genesis).unwrap();
        Self { root, key }
    }
    fn journal(&self) -> Journal<'_> {
        self.journal_scope(0)
    }
    fn journal_scope(&self, account: u32) -> Journal<'_> {
        self.journal_with(&self.key, account)
    }
    fn journal_with<'a>(
        &self,
        key: &'a tenrai_auth::WalletOperationsKey,
        account: u32,
    ) -> Journal<'a> {
        Journal {
            key,
            account,
            path: self.root.join("submissions.sqlite3"),
            mark: self.root.join("separate-restore.mark"),
            poison: Arc::new(AtomicBool::new(false)),
            marker_failure: AtomicBool::new(false),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Limit cleanup to the test directory created above.
        let Ok(root) = fs::canonicalize(&self.root) else {
            return;
        };
        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        assert!(
            root.starts_with(&temp)
                && root != temp
                && root
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("tenrai-private-journal-test-")
        );
        fs::remove_dir_all(root).unwrap();
    }
}
fn request(n: u64) -> Request {
    Request {
        kind: Kind::Transfer,
        destination: format!("fixture-recipient-{n}"),
        amount: 100,
        leaves: Vec::new(),
    }
}
fn intent(n: u64) -> Entry {
    Entry::intent(
        format!("request-{n}"),
        &request(n),
        hash(&digest(b"test-statement", &n.to_be_bytes())).unwrap(),
        10,
        100,
        Vec::new(),
        vec![2 * n, 2 * n + 1],
        100,
        2,
    )
    .unwrap()
}
#[test]
fn restart_retains_exact_owner_intent_and_closed_ids_do_not_become_fresh() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let original = journal.prepare(intent(1)).unwrap();
    assert_eq!(journal.reserved_leaves().unwrap(), [2, 3]);
    drop(journal);
    let journal = fixture.journal();
    assert_eq!(
        journal
            .find("request-1", &request(1))
            .unwrap()
            .unwrap()
            .digest,
        original.digest
    );
    journal.abort_preparing("request-1").unwrap();
    assert!(journal.reserved_leaves().unwrap().is_empty());
    assert_eq!(
        journal
            .find("request-1", &request(1))
            .unwrap()
            .unwrap()
            .phase,
        Phase::Aborted
    );
    assert!(journal.prepare(intent(1)).is_err());
    assert!(
        journal.active().is_err(),
        "a failed journal operation latches this handle/session closed"
    );
    assert_eq!(
        fixture
            .journal()
            .lookup("request-1")
            .unwrap()
            .unwrap()
            .phase,
        Phase::Aborted
    );
}
#[test]
fn active_cap_and_private_sources_are_not_silently_evicted() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    for n in 0..64 {
        journal.prepare(intent(n)).unwrap();
    }
    assert_eq!(journal.active().unwrap().len(), 64);
    assert!(journal.prepare(intent(64)).is_err());
    let journal = fixture.journal();
    assert_eq!(journal.active().unwrap().len(), 64);
    journal.abort_preparing("request-0").unwrap();
    journal.prepare(intent(64)).unwrap();
    let mut conflict = intent(65);
    conflict.leaves = vec![2, 3];
    assert!(journal.prepare(conflict).is_err());
    assert_eq!(fixture.journal().active().unwrap().len(), 64);
}
#[test]
fn closed_receipts_are_indexed_beyond_active_window_without_reloading_all_frames() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    for n in 0..160 {
        journal.prepare(intent(n)).unwrap();
        journal.abort_preparing(&format!("request-{n}")).unwrap();
    }
    assert!(journal.active().unwrap().is_empty());
    assert_eq!(
        journal.lookup("request-0").unwrap().unwrap().phase,
        Phase::Aborted
    );
    assert_eq!(
        journal.lookup("request-159").unwrap().unwrap().phase,
        Phase::Aborted
    );
    assert!(journal.lookup("never-used").unwrap().is_none());
}
#[test]
fn deleted_closed_receipt_is_corruption_never_an_unknown_request() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.prepare(intent(1)).unwrap();
    journal.abort_preparing("request-1").unwrap();
    let key = request_key(0, "request-1").unwrap();
    journal
        .with_db(|db, _| {
            db.execute("DELETE FROM private_requests WHERE key=?1", [key])?;
            Ok(())
        })
        .unwrap();
    assert!(journal.lookup("request-1").is_err());
    assert!(journal.prepare(intent(1)).is_err());
}
#[test]
fn substituted_account_chain_and_old_database_are_refused() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.prepare(intent(1)).unwrap();
    journal.abort_preparing("request-1").unwrap();
    let (db_path, marker_path) = journal.fixture_paths();
    assert!(marker_path.exists());
    let before = fs::read(&db_path).unwrap();
    journal.prepare(intent(2)).unwrap();
    journal.abort_preparing("request-2").unwrap();
    assert!(
        fixture
            .journal_scope(1)
            .lookup("request-1")
            .unwrap()
            .is_none(),
        "same RID on another HD account is a distinct authenticated scope"
    );
    let root = tenrai_auth::WalletRoot::new(&[0x71; 32], "").unwrap();
    let other_root = tenrai_auth::WalletRoot::new(&[0x72; 32], "").unwrap();
    let chain = tenrai_auth::derive_wallet_operations_key(&root, &[8; 48], &[9; 48]).unwrap();
    let owner = tenrai_auth::derive_wallet_operations_key(&other_root, &[7; 48], &[9; 48]).unwrap();
    for key in [&chain, &owner] {
        assert!(fixture.journal_with(key, 0).active().is_err());
    }
    files::atomic(&journal.path, &before).unwrap();
    drop(journal);
    assert!(fixture.journal().lookup("request-1").is_err());
}
#[test]
fn db_commit_before_marker_failure_preserves_intent_and_latches_until_reopen() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.active().unwrap();
    journal.marker_failure.store(true, Ordering::Release);
    assert!(journal.prepare(intent(1)).is_err());
    assert!(journal.poison.load(Ordering::Acquire));
    assert!(journal.active().is_err());
    let recovered = fixture.journal();
    let actual = recovered.lookup("request-1").unwrap().unwrap();
    assert_eq!(actual.phase, Phase::Preparing);
    assert_eq!(recovered.reserved_leaves().unwrap(), [2, 3]);
}
#[test]
fn database_rollback_keeps_root_generation_and_original_intent_atomic() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.prepare(intent(1)).unwrap();
    journal.with_db(|db,_|{journal.prepare_journal()?;db.execute_batch("CREATE TRIGGER refuse_private BEFORE INSERT ON private_requests BEGIN SELECT RAISE(ABORT,'injected failure'); END;")?;Ok(())}).unwrap();
    assert!(journal.prepare(intent(2)).is_err());
    let recovered = fixture.journal();
    assert!(recovered.lookup("request-2").unwrap().is_none());
    assert_eq!(recovered.active().unwrap().len(), 1);
}
#[test]
fn no_arbitrary_frame_can_replace_or_release_a_preparing_intent() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.prepare(intent(1)).unwrap();
    let trust = tenrai_traidag::TrustedGenesisFinalityBundle::from_test_network_manifest(
        include_bytes!("../../../../config/development.traidag.json"),
    )
    .unwrap();
    assert!(journal.persist_frame("request-1", &[0; 16], trust).is_err());
    assert_eq!(
        journal.lookup("request-1").unwrap().unwrap().phase,
        Phase::Preparing
    );
    assert_eq!(journal.reserved_leaves().unwrap(), [2, 3]);
}
#[test]
fn public_request_fingerprint_and_absence_are_authenticated_by_same_index() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let fingerprint = digest(b"test-public-request", b"one");
    journal
        .bind_public_request("public-1", &fingerprint, &[])
        .unwrap();
    assert!(
        journal
            .public_request("public-1", &fingerprint)
            .unwrap()
            .is_some()
    );
    let key = request_key(0, "public-1").unwrap();
    journal
        .with_db(|db, _| {
            db.execute("DELETE FROM private_requests WHERE key=?1", [key])?;
            Ok(())
        })
        .unwrap();
    assert!(journal.public_request("public-1", &fingerprint).is_err());
}

#[test]
fn public_request_inspection_distinguishes_missing_from_empty_without_writing() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let id = "pool-payout";
    let fingerprint = digest(b"test-public-request", b"ordered payout");
    let chain = tenrai_primitives::Hash384(*fixture.key.chain_id()).to_hex();
    let scope = |archive_id| {
        crate::journal::RequestScope::from_fields(
            Some(id),
            Some(archive_id),
            Some(0),
            Some(chain.clone()),
            Some(true),
        )
        .unwrap()
        .unwrap()
    };
    assert!(
        journal
            .inspect_public_request(id, &fingerprint, &scope("ab".repeat(32)))
            .is_err()
    );
    assert!(fs::read_dir(&fixture.root).unwrap().next().is_none());

    let scope = scope(journal.public_identity().unwrap());
    assert_eq!(
        journal
            .inspect_public_request(id, &fingerprint, &scope)
            .unwrap(),
        ("missing", 0)
    );
    journal.bind_public_request(id, &fingerprint, &[]).unwrap();
    let database = fs::read(&journal.path).unwrap();
    let marker = fs::read(&journal.mark).unwrap();
    assert!(
        journal
            .inspect_public_request(
                id,
                &digest(b"test-public-request", b"changed payout"),
                &scope
            )
            .unwrap_err()
            .is::<crate::journal::RequestIntentMismatch>()
    );
    assert_eq!(
        journal
            .inspect_public_request(id, &fingerprint, &scope)
            .unwrap(),
        ("empty", 0)
    );
    assert_eq!(fs::read(&journal.path).unwrap(), database);
    assert_eq!(fs::read(&journal.mark).unwrap(), marker);
}

#[test]
fn closed_receipt_paging_crosses_public_rows_and_preserves_every_private_request() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    for n in 0..40 {
        journal.prepare(intent(n)).unwrap();
        journal.abort_preparing(&format!("request-{n}")).unwrap();
    }
    let fp = digest(b"test-public-page", b"one");
    for n in 0..35 {
        journal
            .bind_public_request(&format!("public-{n}"), &fp, &[])
            .unwrap();
    }
    let mut after = None;
    let mut ids = BTreeSet::new();
    loop {
        let page = journal.receipts(after.as_deref(), 7).unwrap();
        assert!(page.entries.len() <= 7);
        for e in page.entries {
            assert_eq!(e.phase, Phase::Aborted);
            assert!(ids.insert(e.request_id));
        }
        let Some(next) = page.next_after else { break };
        assert!(after.as_ref().is_none_or(|old| next > *old));
        after = Some(next);
    }
    assert_eq!(ids.len(), 40);
}

#[test]
fn durable_halt_cannot_disappear_on_wallet_reopen() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal
        .with_db_mode(true, |db, mut meta| {
            // Inject the fault at the storage codec boundary.
            // The production setter takes a capability authenticated by two certificates.
            meta.halt = Some(PublicHalt {
                chain_id: tenrai_primitives::Hash384([7; 48]).to_hex(),
                genesis_id: tenrai_primitives::Hash384([9; 48]).to_hex(),
                accepted: vec![1; 258],
                conflicting: vec![2; 258],
            });
            meta.generation += 1;
            journal.prepare_journal()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE private_journal_meta SET sealed=?1 WHERE id=1",
                [journal.seal(&meta, MAX_GLOBAL)?],
            )?;
            tx.commit()?;
            journal.acknowledge(&meta)
        })
        .unwrap();
    assert!(fixture.journal().active().is_err());
    assert!(fixture.journal().public_pending().is_err());
    assert!(fixture.journal().prepare(intent(1)).is_err());
}

impl Journal<'_> {
    pub(crate) fn fill_unknown_public_index_for_test(&self) -> Result<()> {
        self.with_db(|db, mut meta| {
            assert!(meta.unknown_public.is_empty());
            meta.unknown_public = (0..MAX_UNKNOWN_PUBLIC)
                .map(|index| format!("{index:096x}"))
                .collect();
            meta.generation += 1;
            meta.validate()?;
            self.prepare_journal()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE private_journal_meta SET sealed=?1 WHERE id=1",
                [self.seal(&meta, MAX_GLOBAL)?],
            )?;
            tx.commit()?;
            self.acknowledge(&meta)
        })
    }
}

#[test]
fn transaction_rechecks_the_complete_authenticated_metadata_beforeimage() {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    journal.prepare(intent(1)).unwrap();
    journal.with_db(|db,meta|{
        let mut other=meta.clone();other.generation+=1;journal.prepare_journal()?;
        db.execute("UPDATE private_journal_meta SET sealed=?1 WHERE id=1",[journal.seal(&other,MAX_GLOBAL)?])?;
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        assert!(journal.expect_metadata(&tx,&meta).is_err(),"a replaced advisory lock must not permit a stale writer to erase another committed root");tx.rollback()?;
        journal.acknowledge(&other)
    }).unwrap();
    assert_eq!(fixture.journal().active().unwrap().len(), 1);
}

mod frames;
mod public;

#[path = "tests/scope.rs"]
mod scope;

mod budget;
