use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc,
};

/// The low byte comes first, so consecutive serials spread over the shards.
fn id(serial: u64) -> Hash384 {
    let mut bytes = [0x5a; 48];
    bytes[..8].copy_from_slice(&serial.to_le_bytes());
    Hash384(bytes)
}

/// A value that names its own key, so a reader can tell a whole entry from a torn one.
type Named = Arc<(Hash384, Vec<u8>)>;

fn named(serial: u64) -> Named {
    Arc::new((id(serial), vec![u8::try_from(serial % 256).unwrap(); 4_096]))
}

#[test]
fn readers_see_each_entry_whole_or_not_at_all_while_writers_change_the_index() {
    let shards = Arc::new(Shards::<Named>::default());
    for serial in 0..512 {
        shards.insert(id(serial), named(serial));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (started, ready) = mpsc::channel();
    let readers = (0..4)
        .map(|reader| {
            let (shards, stop) = (Arc::clone(&shards), Arc::clone(&stop));
            let started = started.clone();
            std::thread::spawn(move || {
                let initial = shards.get(&id(reader));
                started.send(()).expect("the writer awaits each reader");
                let initial = initial.expect("the initial entry was seeded");
                assert_eq!(initial.0, id(reader), "an entry belongs to its key");
                assert!(initial.1.iter().all(|byte| *byte == initial.1[0]));
                let mut seen = 1_u64;
                let mut serial = reader;
                while !stop.load(Ordering::Relaxed) {
                    serial = (serial + 7) % 512;
                    if let Some(entry) = shards.get(&id(serial)) {
                        assert_eq!(entry.0, id(serial), "an entry belongs to its key");
                        assert!(entry.1.iter().all(|byte| *byte == entry.1[0]));
                        seen += 1;
                    }
                }
                seen
            })
        })
        .collect::<Vec<_>>();
    drop(started);
    // Establish reader coverage before mutation; scheduling may otherwise let
    // the writer finish before any newly spawned thread gets to read.
    for _ in 0..4 {
        ready.recv().expect("each reader fetched an initial entry");
    }
    for round in 0..20_u64 {
        for serial in 0..512 {
            if (serial + round) % 3 == 0 {
                shards.remove(&id(serial));
            } else {
                shards.insert(id(serial), named(serial));
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let seen = readers
        .into_iter()
        .map(|reader| reader.join().expect("no reader panics"))
        .sum::<u64>();
    assert!(
        seen > 0,
        "the readers found entries while the writer worked"
    );
    let held = shards.len();
    assert_eq!(
        held,
        (0..512).filter(|serial| (serial + 19) % 3 != 0).count(),
        "the index holds what the last round left"
    );
}

#[test]
fn a_removed_entry_is_freed_once_its_last_reader_lets_go() {
    let shards = Shards::<Named>::default();
    let entry = named(1);
    shards.insert(id(1), Arc::clone(&entry));
    let reading = shards.get(&id(1)).expect("the entry is held");
    shards.remove(&id(1));
    assert!(shards.get(&id(1)).is_none());
    assert_eq!(
        Arc::strong_count(&entry),
        2,
        "only the test and one reader hold it"
    );
    drop(reading);
    assert_eq!(Arc::strong_count(&entry), 1, "the index kept nothing");
}
