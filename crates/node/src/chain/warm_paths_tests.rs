use super::*;

fn outpoint(seed: u8, output_index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([seed; 48]),
        output_index,
    }
}

#[test]
fn each_output_is_warmed_once_in_the_order_of_its_trie_key() {
    let outputs = vec![
        outpoint(3, 0),
        outpoint(1, 1),
        outpoint(3, 0),
        outpoint(2, 0),
        outpoint(1, 1),
        outpoint(1, 0),
    ];
    let unique = unique_in_trie_order(outputs);
    assert_eq!(unique.len(), 4);
    let keys: Vec<_> = unique
        .iter()
        .map(|outpoint| utxo_map_key(*outpoint))
        .collect();
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    for expected in [
        outpoint(1, 0),
        outpoint(1, 1),
        outpoint(2, 0),
        outpoint(3, 0),
    ] {
        assert!(unique.contains(&expected));
    }
}

#[test]
fn repeated_paths_across_chunks_match_the_original_order() {
    let outputs = (0..1_200).rev().map(|n| outpoint(7, n)).collect::<Vec<_>>();
    let mut repeated = outputs.repeat(2);
    let actual = unique_in_trie_order(repeated.clone());
    repeated.sort_unstable_by_key(|outpoint| (utxo_map_key(*outpoint), *outpoint));
    repeated.dedup();
    assert_eq!(actual, repeated);

    let blocks = [Hash384([2; 48]), Hash384([1; 48])];
    assert_eq!(
        unique_blocks(blocks.repeat(1_200)),
        vec![blocks[1], blocks[0]]
    );
}

/// Only one test at a time may reserve the entire reader pool.
fn all_speculative_places() -> (Vec<AheadReader>, std::sync::MutexGuard<'static, ()>) {
    static RESERVE: Mutex<()> = Mutex::new(());
    let held = RESERVE.lock().unwrap_or_else(PoisonError::into_inner);
    let readers = (0..SPECULATIVE_READERS)
        .map(|_| AheadReader::take())
        .collect();
    (readers, held)
}

#[test]
fn a_load_a_cut_waits_for_reads_while_loads_ahead_hold_every_reader() {
    let held = all_speculative_places();
    let read = AtomicUsize::new(0);
    in_groups(&[1_u8; 300], THREADS, Load::Awaited, |group| {
        read.fetch_add(group.len(), Ordering::Relaxed);
    });
    assert_eq!(read.load(Ordering::Relaxed), 300);
    drop(held);
}

#[test]
fn a_large_cut_load_reads_on_every_reader_at_once() {
    let running = std::sync::Mutex::new(0_usize);
    let changed = std::sync::Condvar::new();
    let most = AtomicUsize::new(0);
    in_groups(&[1_u8; 1_024], THREADS, Load::Awaited, |_| {
        let mut now = running.lock().unwrap();
        *now += 1;
        most.fetch_max(*now, Ordering::Relaxed);
        changed.notify_all();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while most.load(Ordering::Relaxed) < THREADS && std::time::Instant::now() < until {
            now = changed
                .wait_timeout(now, std::time::Duration::from_millis(50))
                .unwrap()
                .0;
        }
        *now -= 1;
    });
    assert_eq!(most.load(Ordering::Relaxed), THREADS);
}

#[test]
fn a_load_ahead_waits_for_a_free_speculative_reader() {
    let held = all_speculative_places();
    let read = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let loading = scope.spawn(|| {
            in_groups(&[1_u8; 3], THREADS, Load::Ahead, |group| {
                read.fetch_add(group.len(), Ordering::Relaxed);
            });
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(read.load(Ordering::Relaxed), 0, "every reader is taken");
        drop(held);
        loading.join().unwrap();
    });
    assert_eq!(read.load(Ordering::Relaxed), 3);
}
