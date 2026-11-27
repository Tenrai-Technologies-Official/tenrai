use crate::ordered_index::*;

const DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_LOWER_BOUND_TEST_V1";

fn index_with(keys: &[Vec<u8>]) -> (OrderedIndex, OrderedIndexMemoryNodeStore) {
    let mut store = OrderedIndexMemoryNodeStore::default();
    let mut index = OrderedIndex::new(OrderedIndexConfig::new(DOMAIN, 8, 0)).unwrap();
    for key in keys {
        let update = index.insert(&store, key.clone(), Vec::new()).unwrap();
        index = index.apply_to_memory_store(&mut store, &update).unwrap();
    }
    (index, store)
}

fn key(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

#[test]
fn a_lower_bound_never_returns_an_entry_below_its_start() {
    let stored: Vec<Vec<u8>> = [1_u64, 2, 3, 16, 17, 256, 257, 1_024]
        .into_iter()
        .map(key)
        .collect();
    let (index, store) = index_with(&stored);

    for probe in 0..2_048_u64 {
        let found = index.page_from(&store, &key(probe), 1).unwrap();
        let Some(entry) = found.entries().first() else {
            assert!(
                stored
                    .iter()
                    .all(|stored| stored.as_slice() < key(probe).as_slice()),
                "probe {probe} returned nothing while a larger key exists"
            );
            continue;
        };
        assert!(
            entry.key() >= key(probe).as_slice(),
            "probe {probe} returned {:?}, which is below the start",
            entry.key()
        );
        let expected = stored
            .iter()
            .filter(|stored| stored.as_slice() >= key(probe).as_slice())
            .min()
            .unwrap();
        assert_eq!(entry.key(), expected.as_slice(), "probe {probe}");
    }
}

#[test]
fn paging_from_a_key_that_is_not_stored_stays_in_order() {
    let stored: Vec<Vec<u8>> = (0..64_u64).map(|value| key(value * 3)).collect();
    let (index, store) = index_with(&stored);

    let mut seen = Vec::new();
    let mut cursor = Vec::new();
    loop {
        let page = index.page_from(&store, &cursor, 7).unwrap();
        let entries = page.into_entries();
        if entries.is_empty() {
            break;
        }
        let last = entries.last().unwrap().key().to_vec();
        for entry in entries {
            seen.push(entry.key().to_vec());
        }
        let mut next = last;
        let mut carried = true;
        for byte in next.iter_mut().rev() {
            if *byte == u8::MAX {
                *byte = 0;
            } else {
                *byte += 1;
                carried = false;
                break;
            }
        }
        if carried {
            break;
        }
        cursor = next;
    }

    assert_eq!(
        seen, stored,
        "paging by an incremented cursor must not skip or repeat"
    );
}
