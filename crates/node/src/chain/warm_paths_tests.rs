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

/// Holds every place among the speculative readers.
fn all_speculative_places() -> Vec<AheadReader> {
    (0..SPECULATIVE_READERS)
        .map(|_| AheadReader::take())
        .collect()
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
