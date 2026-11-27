use super::*;
use crate::StorageConfig;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, manifest, seats};
use crate::chain::snapshot_packages::restored_from_new_package;
use crate::genesis::manifest::GenesisManifest;
use tenrai_auth::MlDsa65KeygenSeed;

const CUTS: u64 = 40;

/// A store at some height, a validator key with a journal on it, and a store restored from a
/// package of the same chain further on.
struct Replaced {
    old_dir: PathBuf,
    data_dir: PathBuf,
    packages: PathBuf,
    restored: ChainStore,
    key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
}

fn replaced(label: &str, cuts_after_the_note: u64) -> Replaced {
    replaced_with_manifest(label, cuts_after_the_note, &manifest())
}

fn replaced_with_manifest(
    label: &str,
    cuts_after_the_note: u64,
    manifest: &GenesisManifest,
) -> Replaced {
    let (old_dir, data_dir, packages) = (
        directory(&format!("handover-{label}-old")),
        directory(&format!("handover-{label}-new")),
        directory(&format!("handover-{label}-packages")),
    );
    std::fs::create_dir_all(&data_dir).unwrap();
    let chain = ChainStore::open(&old_dir, manifest).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    while engine.chain().finalized_head().unwrap().height() < CUTS {
        engine.advance().unwrap();
    }
    let seed = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let key = *seed.public_key().as_bytes();
    engine
        .chain()
        .store()
        .require_validator_signer_continuity(&key, true)
        .unwrap();
    note_signing_handover(engine.chain(), &data_dir, &key).unwrap();
    for _ in 0..cuts_after_the_note {
        engine.advance().unwrap();
    }
    let restored = restored_from_new_package(
        engine.chain(),
        manifest,
        StorageConfig::default(),
        &packages,
        &directory(&format!("handover-{label}-restored")),
    );
    Replaced {
        old_dir,
        data_dir,
        packages,
        restored,
        key,
    }
}

impl Replaced {
    fn cleanup(self) {
        let store = self.restored.database_path().to_path_buf();
        drop(self.restored);
        for path in [self.old_dir, self.data_dir, self.packages, store] {
            let _ = std::fs::remove_dir_all(path);
        }
    }

    fn holds_journal(&self) -> bool {
        self.restored
            .store()
            .has_validator_signer_continuity(&self.key)
            .unwrap()
    }
}

#[test]
fn a_key_goes_on_signing_on_the_store_that_replaced_the_one_it_fell_behind_on() {
    let run = replaced("past", SIGNED_AHEAD_CUTS + 1);
    assert!(!run.holds_journal(), "a restored store starts without it");
    finish_signing_handover(&run.restored, &run.data_dir, &run.key).unwrap();
    assert!(run.holds_journal());
    assert!(!path(&run.data_dir).exists(), "the file has done its work");
    finish_signing_handover(&run.restored, &run.data_dir, &run.key).unwrap();
    run.cleanup();
}

#[test]
fn a_key_stays_refused_until_the_head_is_past_all_it_may_have_signed() {
    let run = replaced("near", SIGNED_AHEAD_CUTS);
    finish_signing_handover(&run.restored, &run.data_dir, &run.key).unwrap();
    assert!(!run.holds_journal(), "the key may have signed up to here");
    assert!(path(&run.data_dir).exists(), "the next start asks again");
    run.cleanup();
}

#[test]
fn a_note_of_another_key_or_a_damaged_note_gives_this_key_nothing() {
    let run = replaced("other", SIGNED_AHEAD_CUTS + 1);
    let other = *MlDsa65KeygenSeed::from_bytes([0x42; 32])
        .public_key()
        .as_bytes();
    finish_signing_handover(&run.restored, &run.data_dir, &other).unwrap();
    assert!(
        !run.restored
            .store()
            .has_validator_signer_continuity(&other)
            .unwrap()
    );
    assert!(
        !path(&run.data_dir).exists(),
        "it names no key of this node any more"
    );

    std::fs::write(path(&run.data_dir), "not a note").unwrap();
    finish_signing_handover(&run.restored, &run.data_dir, &run.key).unwrap();
    assert!(!run.holds_journal());
    assert!(!path(&run.data_dir).exists());
    run.cleanup();
}

#[test]
fn a_store_without_the_journal_of_the_key_notes_nothing() {
    let (dir, data_dir) = (directory("handover-none"), directory("handover-none-data"));
    std::fs::create_dir_all(&data_dir).unwrap();
    let chain = ChainStore::open(&dir, &manifest()).unwrap();
    let key = *MlDsa65KeygenSeed::from_bytes([0x43; 32])
        .public_key()
        .as_bytes();
    note_signing_handover(&chain, &data_dir, &key).unwrap();
    assert!(!path(&data_dir).exists());
    drop(chain);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[test]
fn a_store_that_was_not_replaced_keeps_its_journal_and_drops_the_note() {
    let (dir, data_dir) = (directory("handover-kept"), directory("handover-kept-data"));
    std::fs::create_dir_all(&data_dir).unwrap();
    let chain = ChainStore::open(&dir, &manifest()).unwrap();
    let key = *MlDsa65KeygenSeed::from_bytes([0x44; 32])
        .public_key()
        .as_bytes();
    chain
        .store()
        .require_validator_signer_continuity(&key, true)
        .unwrap();
    note_signing_handover(&chain, &data_dir, &key).unwrap();
    assert!(path(&data_dir).exists());
    finish_signing_handover(&chain, &data_dir, &key).unwrap();
    assert!(chain.store().has_validator_signer_continuity(&key).unwrap());
    assert!(!path(&data_dir).exists());
    drop(chain);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[test]
fn a_note_from_another_chain_cannot_authorize_signing_after_snapshot_recovery() {
    let first = replaced("context-first", SIGNED_AHEAD_CUTS + 1);
    let mut foreign_manifest = manifest();
    foreign_manifest.chain_id = "cd".repeat(48);
    let second = replaced_with_manifest(
        "context-other-chain",
        SIGNED_AHEAD_CUTS + 1,
        &foreign_manifest,
    );
    assert_eq!(first.key, second.key);
    assert_ne!(
        first.restored.genesis().chain_id(),
        second.restored.genesis().chain_id()
    );
    std::fs::copy(path(&first.data_dir), path(&second.data_dir)).unwrap();
    finish_signing_handover(&second.restored, &second.data_dir, &second.key).unwrap();
    assert!(!second.holds_journal());
    assert!(!path(&second.data_dir).exists());

    finish_signing_handover(&first.restored, &first.data_dir, &first.key).unwrap();
    assert!(first.holds_journal(), "the matching note still works");
    second.cleanup();
    first.cleanup();
}

#[test]
fn a_note_from_another_genesis_cannot_authorize_the_same_chain_id() {
    let first = replaced("genesis-first", SIGNED_AHEAD_CUTS + 1);
    let mut foreign_manifest = manifest();
    let commission = foreign_manifest.validators[0].commission_bps;
    foreign_manifest.validators[0].commission_bps = if commission == 0 { 10 } else { 0 };
    let second = replaced_with_manifest(
        "context-other-genesis",
        SIGNED_AHEAD_CUTS + 1,
        &foreign_manifest,
    );
    assert_eq!(
        first.restored.genesis().chain_id(),
        second.restored.genesis().chain_id()
    );
    assert_ne!(
        first.restored.genesis().genesis_id(),
        second.restored.genesis().genesis_id()
    );
    std::fs::copy(path(&first.data_dir), path(&second.data_dir)).unwrap();
    finish_signing_handover(&second.restored, &second.data_dir, &second.key).unwrap();
    assert!(!second.holds_journal());
    second.cleanup();
    first.cleanup();
}

#[test]
fn legacy_or_noncanonical_notes_do_not_initialize_signer_continuity() {
    let run = replaced("legacy-note", SIGNED_AHEAD_CUTS + 1);
    let prefix = note_prefix(&run.restored, &run.key);
    for text in [
        format!("{} {CUTS}\n", key_digest(&run.key)),
        format!("{prefix}+{CUTS}\n"),
        format!("{prefix}0{CUTS}\n"),
        format!("{prefix}{CUTS}\r\n"),
        format!("{prefix}{CUTS} \n"),
    ] {
        std::fs::write(path(&run.data_dir), text).unwrap();
        finish_signing_handover(&run.restored, &run.data_dir, &run.key).unwrap();
        assert!(!run.holds_journal());
        assert!(!path(&run.data_dir).exists());
    }
    run.cleanup();
}
