use crate::ordered_index::*;
use std::collections::BTreeSet;

const DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_DIFFERENTIAL_V1";
const MAX_KEY_BYTES: u8 = 12;

/// A sorted reference every query is checked against.
#[derive(Default)]
struct Reference {
    keys: BTreeSet<Vec<u8>>,
}

impl Reference {
    fn lower_bound(&self, key: &[u8], strict: bool) -> Option<&Vec<u8>> {
        self.keys.iter().find(|stored| {
            if strict {
                stored.as_slice() > key
            } else {
                stored.as_slice() >= key
            }
        })
    }

    fn page_from(&self, key: &[u8], limit: usize) -> Vec<Vec<u8>> {
        self.keys
            .iter()
            .filter(|stored| stored.as_slice() >= key)
            .take(limit)
            .cloned()
            .collect()
    }

    fn with_prefix(&self, prefix: &[u8], limit: usize) -> Vec<Vec<u8>> {
        self.keys
            .iter()
            .filter(|stored| stored.starts_with(prefix))
            .take(limit)
            .cloned()
            .collect()
    }
}

struct Subject {
    index: OrderedIndex,
    store: OrderedIndexMemoryNodeStore,
}

impl Subject {
    fn new() -> Self {
        Self {
            index: OrderedIndex::new(OrderedIndexConfig::new(DOMAIN, MAX_KEY_BYTES, 0)).unwrap(),
            store: OrderedIndexMemoryNodeStore::default(),
        }
    }

    fn insert(&mut self, key: &[u8]) {
        let update = self
            .index
            .insert(&self.store, key.to_vec(), Vec::new())
            .unwrap();
        self.index = self
            .index
            .apply_to_memory_store(&mut self.store, &update)
            .unwrap();
    }

    fn remove(&mut self, key: &[u8]) {
        let update = self.index.remove(&self.store, key).unwrap();
        self.index = self
            .index
            .apply_to_memory_store(&mut self.store, &update)
            .unwrap();
    }

    fn lower_bound(&self, key: &[u8], strict: bool) -> Option<Vec<u8>> {
        let page = self
            .index
            .page_from(&self.store, key, 1)
            .unwrap()
            .into_entries();
        let first = page.into_iter().next().map(|entry| entry.key().to_vec());
        match (strict, first) {
            (false, first) => first,
            (true, Some(found)) if found.as_slice() == key => self
                .index
                .page_from(&self.store, key, 2)
                .unwrap()
                .into_entries()
                .into_iter()
                .nth(1)
                .map(|entry| entry.key().to_vec()),
            (true, first) => first,
        }
    }

    fn page_from(&self, key: &[u8], limit: usize) -> Vec<Vec<u8>> {
        self.index
            .page_from(&self.store, key, limit)
            .unwrap()
            .into_entries()
            .into_iter()
            .map(|entry| entry.key().to_vec())
            .collect()
    }

    fn with_prefix(&self, prefix: &[u8], limit: usize) -> Vec<Vec<u8>> {
        self.index
            .prefix_page(&self.store, prefix, limit)
            .unwrap()
            .into_entries()
            .into_iter()
            .map(|entry| entry.key().to_vec())
            .collect()
    }
}

fn check_every_query(subject: &Subject, reference: &Reference, probes: &[Vec<u8>], label: &str) {
    for probe in probes {
        assert_eq!(
            subject.lower_bound(probe, false).as_ref(),
            reference.lower_bound(probe, false),
            "{label}: lower_bound({probe:?}) must be the smallest stored key at or after it"
        );
        assert_eq!(
            subject.lower_bound(probe, true).as_ref(),
            reference.lower_bound(probe, true),
            "{label}: strict lower_bound({probe:?}) must be the smallest stored key after it"
        );
    }
    for probe in probes.iter().take(PAGE_PROBES) {
        for limit in [1_usize, 5] {
            assert_eq!(
                subject.page_from(probe, limit),
                reference.page_from(probe, limit),
                "{label}: page_from({probe:?}, {limit}) diverged"
            );
        }
    }
}

/// Checks `lower_bound` for every probe and paging on a sample.
const PAGE_PROBES: usize = 12;
const MAX_PROBES: usize = 96;

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn probes_around(keys: &BTreeSet<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut probes = vec![Vec::new(), vec![0], vec![0xff; MAX_KEY_BYTES as usize]];
    let stride = (keys.len() / MAX_PROBES).max(1);
    for key in keys.iter().step_by(stride) {
        probes.push(key.clone());

        let mut below = key.clone();
        for byte in below.iter_mut().rev() {
            if *byte == 0 {
                *byte = u8::MAX;
            } else {
                *byte -= 1;
                break;
            }
        }
        probes.push(below);

        let mut above = key.clone();
        let mut carried = true;
        for byte in above.iter_mut().rev() {
            if *byte == u8::MAX {
                *byte = 0;
            } else {
                *byte += 1;
                carried = false;
                break;
            }
        }
        if !carried {
            probes.push(above);
        }

        if key.len() > 1 {
            probes.push(key[..key.len() - 1].to_vec());
        }
        if key.len() < MAX_KEY_BYTES as usize {
            let mut longer = key.clone();
            longer.push(0);
            probes.push(longer);
        }
    }
    probes
}

fn run_sequence(keys: &[Vec<u8>], label: &str) {
    let mut subject = Subject::new();
    let mut reference = Reference::default();

    for key in keys {
        if reference.keys.insert(key.clone()) {
            subject.insert(key);
        }
        check_every_query(&subject, &reference, &probes_around(&reference.keys), label);
    }

    for key in keys {
        if reference.keys.remove(key) {
            subject.remove(key);
        }
        check_every_query(&subject, &reference, &probes_around(&reference.keys), label);
    }

    assert!(reference.keys.is_empty());
    assert_eq!(
        subject.index.root(),
        OrderedIndex::new(OrderedIndexConfig::new(DOMAIN, MAX_KEY_BYTES, 0))
            .unwrap()
            .root()
    );
}

#[test]
fn a_gapped_key_set_matches_the_reference_for_every_probe() {
    let keys: Vec<Vec<u8>> = [1_u64, 2, 3, 16, 17, 256, 257, 1_024, 65_535, 65_536]
        .into_iter()
        .map(|value| value.to_be_bytes().to_vec())
        .collect();
    run_sequence(&keys, "gapped");
}

#[test]
fn keys_sharing_long_prefixes_match_the_reference() {
    let mut keys = Vec::new();
    for tail in 0..24_u8 {
        let mut key = vec![0xaa; MAX_KEY_BYTES as usize];
        key[MAX_KEY_BYTES as usize - 1] = tail;
        keys.push(key);
    }
    for tail in 0..8_u8 {
        let mut key = vec![0xaa; MAX_KEY_BYTES as usize];
        key[MAX_KEY_BYTES as usize - 2] = tail;
        keys.push(key);
    }
    run_sequence(&keys, "long common prefix");
}

#[test]
fn byte_carry_boundaries_match_the_reference() {
    let keys: Vec<Vec<u8>> = [
        0_u64,
        1,
        254,
        255,
        256,
        257,
        65_534,
        65_535,
        65_536,
        16_777_215,
        16_777_216,
        4_294_967_295,
        4_294_967_296,
    ]
    .into_iter()
    .map(|value| value.to_be_bytes().to_vec())
    .collect();
    run_sequence(&keys, "byte carry");
}

#[test]
fn variable_length_keys_match_the_reference() {
    let keys: Vec<Vec<u8>> = vec![
        vec![1],
        vec![1, 0],
        vec![1, 0, 0],
        vec![1, 1],
        vec![1, 255],
        vec![2],
        vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        Vec::new(),
    ];
    run_sequence(&keys, "variable length");
}

#[test]
fn insertion_order_never_changes_the_answers() {
    let base: Vec<Vec<u8>> = (0..48_u64)
        .map(|value| (value * 7 + 3).to_be_bytes().to_vec())
        .collect();

    let mut forward = base.clone();
    let mut reverse = base.clone();
    reverse.reverse();
    let mut shuffled = base.clone();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    for index in (1..shuffled.len()).rev() {
        let swap = (xorshift(&mut seed) as usize) % (index + 1);
        shuffled.swap(index, swap);
    }
    forward.dedup();

    let roots: Vec<Hash384> = [forward, reverse, shuffled]
        .into_iter()
        .map(|order| {
            let mut subject = Subject::new();
            for key in &order {
                subject.insert(key);
            }
            let reference = Reference {
                keys: order.iter().cloned().collect(),
            };
            check_every_query(
                &subject,
                &reference,
                &probes_around(&reference.keys),
                "insertion order",
            );
            subject.index.root()
        })
        .collect();

    assert_eq!(roots[0], roots[1]);
    assert_eq!(roots[1], roots[2]);
}

#[test]
fn random_mutation_histories_track_the_reference() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    for round in 0..4 {
        let mut subject = Subject::new();
        let mut reference = Reference::default();

        for step in 0_u32..120 {
            let draw = xorshift(&mut seed);
            let width = 1 + (draw % u64::from(MAX_KEY_BYTES)) as usize;
            let key: Vec<u8> = draw.to_be_bytes().iter().copied().take(width).collect();

            let removing = reference.keys.contains(&key) && draw.is_multiple_of(3);
            if removing {
                reference.keys.remove(&key);
                subject.remove(&key);
            } else if reference.keys.insert(key.clone()) {
                subject.insert(&key);
            }

            if step.is_multiple_of(12) || reference.keys.len() < 8 {
                check_every_query(
                    &subject,
                    &reference,
                    &probes_around(&reference.keys),
                    &format!("round {round} step {step}"),
                );
            }
        }

        check_every_query(
            &subject,
            &reference,
            &probes_around(&reference.keys),
            &format!("round {round} final"),
        );
    }
}

#[test]
fn deleting_down_to_one_key_keeps_every_answer_correct() {
    let keys: Vec<Vec<u8>> = (0..32_u64)
        .map(|value| (value * 1_031).to_be_bytes().to_vec())
        .collect();

    let mut subject = Subject::new();
    let mut reference = Reference::default();
    for key in &keys {
        reference.keys.insert(key.clone());
        subject.insert(key);
    }

    for key in keys.iter().take(31) {
        reference.keys.remove(key);
        subject.remove(key);
        check_every_query(
            &subject,
            &reference,
            &probes_around(&reference.keys),
            "collapse",
        );
    }
    assert_eq!(reference.keys.len(), 1);
}

#[test]
fn prefix_iteration_matches_the_reference() {
    let mut subject = Subject::new();
    let mut reference = Reference::default();
    for high in 0..6_u8 {
        for low in 0..6_u8 {
            let key = vec![high, low, 0x5a];
            reference.keys.insert(key.clone());
            subject.insert(&key);
        }
    }

    for prefix in [
        Vec::new(),
        vec![0],
        vec![3],
        vec![3, 2],
        vec![3, 2, 0x5a],
        vec![9],
    ] {
        for limit in [1_usize, 3, 6, 64] {
            assert_eq!(
                subject.with_prefix(&prefix, limit),
                reference.with_prefix(&prefix, limit),
                "prefix {prefix:?} limit {limit}"
            );
        }
    }
}

#[test]
fn a_search_below_the_minimum_and_above_the_maximum_behave() {
    let mut subject = Subject::new();
    let mut reference = Reference::default();
    for value in [10_u64, 20, 30] {
        let key = value.to_be_bytes().to_vec();
        reference.keys.insert(key.clone());
        subject.insert(&key);
    }

    let below = 0_u64.to_be_bytes().to_vec();
    assert_eq!(
        subject.lower_bound(&below, false),
        Some(10_u64.to_be_bytes().to_vec())
    );

    let above = u64::MAX.to_be_bytes().to_vec();
    assert_eq!(subject.lower_bound(&above, false), None);
    assert_eq!(subject.page_from(&above, 8), Vec::<Vec<u8>>::new());

    let exact = 20_u64.to_be_bytes().to_vec();
    assert_eq!(subject.lower_bound(&exact, false), Some(exact.clone()));
    assert_eq!(
        subject.lower_bound(&exact, true),
        Some(30_u64.to_be_bytes().to_vec())
    );
}
