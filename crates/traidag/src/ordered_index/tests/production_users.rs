use crate::ordered_index::*;
use crate::pos::{PENDING_EXIT_INDEX_DOMAIN, PENDING_EXIT_KEY_BYTES, PendingExit};
use crate::settlement::{READY_PAYMENT_KEY_BYTES, ready_payment_key};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;

/// The three production indexes, so a navigation change is caught in each shape.
fn configs() -> Vec<(&'static str, OrderedIndexConfig)> {
    vec![
        (
            "pending exits",
            OrderedIndexConfig::new(PENDING_EXIT_INDEX_DOMAIN, PENDING_EXIT_KEY_BYTES as u8, 0),
        ),
        (
            "settlement ready queue",
            OrderedIndexConfig::new(
                b"TRAI_SETTLEMENT_READY_V1",
                READY_PAYMENT_KEY_BYTES as u8,
                0,
            ),
        ),
        (
            "settlement members",
            OrderedIndexConfig::new(b"TRAI_SETTLEMENT_MEMBERS_V1", 48, 0),
        ),
    ]
}

fn keys_for(label: &str, count: u32) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| match label {
            "pending exits" => {
                let mut bytes = [0_u8; 48];
                bytes[44..].copy_from_slice(&index.to_be_bytes());
                PendingExit::new(u64::from(index) / 16, Hash384(bytes))
                    .key()
                    .to_vec()
            }
            "settlement ready queue" => {
                let mut bytes = [0_u8; 48];
                bytes[44..].copy_from_slice(&index.to_be_bytes());
                ready_payment_key(u64::from(index) / 16, Hash384(bytes)).to_vec()
            }
            _ => {
                let mut bytes = [0_u8; 48];
                bytes[44..].copy_from_slice(&index.to_be_bytes());
                bytes.to_vec()
            }
        })
        .collect()
}

#[test]
fn every_production_index_answers_lower_bound_like_a_sorted_reference() {
    for (label, config) in configs() {
        let mut store = OrderedIndexMemoryNodeStore::default();
        let mut index = OrderedIndex::new(config).unwrap();
        let keys = keys_for(label, 200);

        for key in &keys {
            let update = index.insert(&store, key.clone(), Vec::new()).unwrap();
            index = index.apply_to_memory_store(&mut store, &update).unwrap();
        }
        let reference: BTreeSet<Vec<u8>> = keys.iter().cloned().collect();

        for key in &keys {
            for probe in probes_for(key) {
                let found = index
                    .page_from(&store, &probe, 1)
                    .unwrap()
                    .into_entries()
                    .into_iter()
                    .next()
                    .map(|entry| entry.key().to_vec());
                let expected = reference
                    .iter()
                    .find(|stored| stored.as_slice() >= probe.as_slice())
                    .cloned();
                assert_eq!(found, expected, "{label}: probe {probe:?}");
            }
        }

        let page = index.prefix_page(&store, &[], 200).unwrap();
        let ordered: Vec<Vec<u8>> = page
            .into_entries()
            .into_iter()
            .map(|entry| entry.key().to_vec())
            .collect();
        assert_eq!(
            ordered,
            reference.iter().cloned().collect::<Vec<_>>(),
            "{label}: full iteration is not in key order"
        );
    }
}

fn probes_for(key: &[u8]) -> Vec<Vec<u8>> {
    let mut probes = vec![key.to_vec()];

    let mut below = key.to_vec();
    for byte in below.iter_mut().rev() {
        if *byte == 0 {
            *byte = u8::MAX;
        } else {
            *byte -= 1;
            break;
        }
    }
    probes.push(below);

    let mut above = key.to_vec();
    for byte in above.iter_mut().rev() {
        if *byte == u8::MAX {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
    probes.push(above);
    probes
}

#[test]
fn deleting_from_the_front_of_every_production_index_keeps_the_order() {
    for (label, config) in configs() {
        let mut store = OrderedIndexMemoryNodeStore::default();
        let mut index = OrderedIndex::new(config).unwrap();
        let keys = keys_for(label, 64);
        for key in &keys {
            let update = index.insert(&store, key.clone(), Vec::new()).unwrap();
            index = index.apply_to_memory_store(&mut store, &update).unwrap();
        }

        let mut remaining: Vec<Vec<u8>> = keys.clone();
        remaining.sort();
        while remaining.len() > 1 {
            let head = index
                .page_from(&store, &[], 1)
                .unwrap()
                .into_entries()
                .into_iter()
                .next()
                .unwrap();
            assert_eq!(
                head.key(),
                remaining[0].as_slice(),
                "{label}: the head is not the smallest remaining key"
            );
            let update = index.remove(&store, head.key()).unwrap();
            index = index.apply_to_memory_store(&mut store, &update).unwrap();
            remaining.remove(0);
        }
    }
}
