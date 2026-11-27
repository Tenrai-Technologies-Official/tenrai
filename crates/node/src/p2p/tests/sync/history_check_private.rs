//! The history check of a node that started from a snapshot of a chain with private transfers: the
//! cuts below and above the snapshot that run private items get them from where the cut came, checked
//! as a sync checks them, and the checked store then holds every private row.

use super::*;
use crate::chain::engine::tests::{prepare_signer, seats};
use crate::chain::private_tests::{ACTIVATION, private_manifest, registration};

impl Fixture {
    /// A node started from a snapshot at `anchor` of a chain whose first cut after the activation
    /// registers a record.
    fn private(label: &str, anchor: u64) -> Self {
        let root = directory(label);
        let target = root.join("target");
        let manifest = private_manifest();
        let (_, genesis) = manifest.build().unwrap();
        tenrai_auth::remember_verified_signatures(
            tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
        )
        .unwrap();
        let chain = ChainStore::open(root.join("source"), &manifest).unwrap();
        let mut source = CutEngine::new(chain, seats()).unwrap();
        prepare_signer(&source);
        for _ in 1..=ACTIVATION {
            source.advance().unwrap();
        }
        source
            .admit_private_registration(&registration(&source, [0x51; 32]).1)
            .unwrap();
        while source.chain().finalized_head().unwrap().height() < anchor {
            source.advance().unwrap();
        }
        let chain = restore_snapshot(
            &source,
            genesis.clone(),
            &target,
            &root.join("package"),
            super::archive(),
        );
        Self {
            root,
            target,
            genesis,
            manifest,
            source: host(source),
            live: host(CutEngine::new(chain, Vec::new()).unwrap()),
        }
    }

    /// A registration the source runs in its next cut.
    fn register(&self, entropy: [u8; 32]) {
        let engine = self.source.shared_engine();
        let engine = engine.read().unwrap();
        engine
            .admit_private_registration(&registration(&engine, entropy).1)
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_cuts_below_and_above_the_snapshot_replay_with_the_items_they_ran() {
    let fixture = Fixture::private("history-check-private", 6);
    let live = fixture.live.shared_engine();
    // Compact recovery rows travel with the snapshot, independently of old proof items.
    let source_records = fixture
        .source
        .shared_engine()
        .read()
        .unwrap()
        .private_records_from(0, 8)
        .unwrap();
    assert_eq!(
        live.read().unwrap().private_records_from(0, 8).unwrap(),
        source_records
    );
    assert!(live.read().unwrap().private_nullifiers_from(6, 8).is_ok());
    fixture.register([0x52; 32]);
    fixture.grow(2);

    // Cut 4 below the snapshot and cut 7 above it run a registration each.
    let mut check = fixture.check(fixture.history(6));
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified && replayed(check) == 8
    })
    .await;
    assert_eq!(check.history.head().unwrap(), fixture.live.head().unwrap());
    drop((check, live));

    let (reopened, root) = fixture.restart();
    assert!(reopened.recovery_snapshot_anchor().is_none());
    let reopened = CutEngine::new(reopened, Vec::new()).unwrap();
    assert_eq!(
        reopened.private_records_from(0, 8).unwrap().len(),
        2,
        "the checked store holds the rows from before the snapshot"
    );
    assert!(reopened.private_nullifiers_from(0, 8).unwrap().is_empty());
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}
