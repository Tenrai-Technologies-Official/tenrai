use super::*;
use crate::chain::engine::tests::directory as test_directory;
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_traidag::{TenQCache, TenQProfile};

fn key(epoch: u32) -> TenQCacheKey {
    TenQCacheKey::for_epoch(Hash384([7; 48]), TenQProfile::Test, epoch)
}

fn built(key: TenQCacheKey) -> Arc<Vec<u32>> {
    TenQCache::prepare_for_epoch(key.chain_id(), key.profile(), key.epoch())
        .unwrap()
        .build_dataset_parallel(2)
        .unwrap()
}

#[test]
fn a_saved_dataset_loads_back_word_for_word_and_attaches() {
    let directory = test_directory("tenq-saved-round");
    let dataset = built(key(3));
    save(&directory, key(3), &dataset, &BTreeSet::from([key(3)])).unwrap();
    let loaded = load(&directory, key(3), dataset.len()).unwrap();
    assert_eq!(loaded, *dataset);
    let mut cache = TenQCache::prepare_for_epoch(key(3).chain_id(), TenQProfile::Test, 3).unwrap();
    cache.attach_dataset(loaded).unwrap();
    assert!(cache.has_dataset());
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_changed_short_or_longer_file_or_another_key_is_not_loaded() {
    let directory = test_directory("tenq-saved-changed");
    let dataset = built(key(3));
    save(&directory, key(3), &dataset, &BTreeSet::from([key(3)])).unwrap();
    let path = file(&directory, key(3));
    let whole = fs::read(&path).unwrap();
    assert!(load(&directory, key(4), dataset.len()).is_none());
    assert!(load(&directory, key(3), dataset.len() - 1).is_none());
    let other_chain = TenQCacheKey::for_epoch(Hash384([8; 48]), TenQProfile::Test, 3);
    assert!(load(&directory, other_chain, dataset.len()).is_none());

    let mut changed = whole.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    fs::write(&path, &changed).unwrap();
    assert!(load(&directory, key(3), dataset.len()).is_none());

    fs::write(&path, &whole[..whole.len() - 4]).unwrap();
    assert!(load(&directory, key(3), dataset.len()).is_none());

    let mut longer = whole.clone();
    longer.push(0);
    fs::write(&path, &longer).unwrap();
    assert!(load(&directory, key(3), dataset.len()).is_none());

    fs::write(&path, &whole).unwrap();
    assert_eq!(load(&directory, key(3), dataset.len()).unwrap(), *dataset);
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn saving_keeps_the_datasets_still_in_use_and_removes_the_rest() {
    let directory = test_directory("tenq-saved-kept");
    let (third, fourth) = (built(key(3)), built(key(4)));
    save(&directory, key(3), &third, &BTreeSet::from([key(3)])).unwrap();
    fs::write(
        directory.join("epoch-9-profile-1.partial"),
        b"left by a crash",
    )
    .unwrap();
    fs::write(directory.join("notes.txt"), b"not ours").unwrap();
    save(
        &directory,
        key(4),
        &fourth,
        &BTreeSet::from([key(3), key(4)]),
    )
    .unwrap();
    assert!(file(&directory, key(3)).exists());
    assert!(!directory.join("epoch-9-profile-1.partial").exists());
    save(&directory, key(3), &third, &BTreeSet::from([key(3)])).unwrap();
    assert_eq!(load(&directory, key(4), fourth.len()).unwrap(), *fourth);
    save(&directory, key(4), &fourth, &BTreeSet::from([key(4)])).unwrap();
    assert!(!file(&directory, key(3)).exists());
    assert!(file(&directory, key(4)).exists());
    assert!(directory.join("notes.txt").exists());
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn datasets_are_kept_in_the_data_directory_of_either_store_layout() {
    let data = Path::new("node-data");
    assert_eq!(
        directory(&data.join(crate::chain::bootstrap::CHAIN_DATABASE_DIRECTORY)),
        Some(data.join(DIRECTORY))
    );
    assert_eq!(
        directory(
            &data
                .join(crate::chain::snapshot_slot::SLOT_DIRECTORY)
                .join("snapshot-cc3dc11e26058c6714b489ec38184761")
        ),
        Some(data.join(DIRECTORY)),
        "a node started from a snapshot keeps its datasets like any other"
    );
    assert_eq!(directory(&data.join("replay-engine")), None);
    assert_eq!(directory(&data.join("elsewhere").join("snapshot-1")), None);
}

#[test]
fn failed_publication_releases_scratch_space_and_keeps_the_last_dataset() {
    let directory = test_directory("tenq-publish-failed");
    let kept = BTreeSet::from([key(4)]);
    save(&directory, key(3), &[17], &kept).unwrap();
    let stale = file(&directory, key(2)).with_extension(PARTIAL);
    fs::write(&stale, [0]).unwrap();
    fs::write(directory.join("notes.partial"), [1]).unwrap();
    let blocked = file(&directory, key(4));
    fs::create_dir(&blocked).unwrap();

    assert!(save(&directory, key(4), &[23], &kept).is_err());
    assert!(!stale.exists());
    assert!(!blocked.with_extension(PARTIAL).exists());
    assert_eq!(fs::read(directory.join("notes.partial")).unwrap(), [1]);
    assert_eq!(load(&directory, key(3), 1).unwrap(), [17]);
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn restart_loads_a_complete_dataset_and_falls_back_on_a_short_file() {
    let directory = test_directory("tenq-restart");
    let key = key(3);
    let dataset = built(key);
    save(&directory, key, &dataset, &BTreeSet::from([key])).unwrap();
    let cache = super::super::load_saved(directory.clone(), key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cache.dataset().unwrap(), dataset);
    fs::write(file(&directory, key), [0]).unwrap();
    assert!(
        super::super::load_saved(directory.clone(), key)
            .await
            .unwrap()
            .is_none()
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_save_waits_its_share_after_every_write_and_never_makes_up_for_a_stall() {
    let rate = 32 << 20;
    let share = Duration::from_millis(125);
    let start = Instant::now();
    assert_eq!(next_turn(start, start, 4 << 20, rate), start + share);
    let stalled = start + Duration::from_secs(2);
    assert_eq!(
        next_turn(start, stalled, 4 << 20, rate),
        stalled + share,
        "after a stall the next write still waits its whole share, from the end of the stall"
    );
    let early = start + Duration::from_millis(10);
    assert_eq!(next_turn(stalled, early, 4 << 20, rate), stalled + share);
}

#[test]
fn a_paced_write_takes_its_time_and_writes_every_byte() {
    let directory = test_directory("tenq-saved-paced");
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("paced");
    let bytes: Vec<u8> = (0..6 << 20).map(|index: u32| index as u8).collect();
    let started = Instant::now();
    let mut writer = PacedWriter::new(File::create_new(&path).unwrap(), 24 << 20);
    for part in bytes.chunks(1 << 20) {
        writer.write(part).unwrap();
    }
    writer.finish().unwrap();
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let _ = fs::remove_dir_all(directory);
}
