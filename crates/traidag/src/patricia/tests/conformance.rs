use crate::patricia::maps::CONSENSUS_MAPS;
use crate::patricia::{
    KEY_BITS, KEY_BYTES, Key, MapValue, MemoryNodeStore, PATRICIA_SCHEMA_VERSION, PatriciaConfig,
    StateMap, key_bit,
};
use tenrai_primitives::Hash384;

fn reference_hash(domain: &[u8], tag: &[u8], parts: &[&[u8]]) -> Hash384 {
    use sha2::{Digest, Sha384};
    let version = PATRICIA_SCHEMA_VERSION.to_be_bytes();
    let mut framed: Vec<&[u8]> = vec![&version, tag];
    framed.extend_from_slice(parts);

    let mut digest = Sha384::new();
    digest.update((domain.len() as u16).to_be_bytes());
    digest.update(domain);
    digest.update((framed.len() as u64).to_be_bytes());
    for part in &framed {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    Hash384(digest.finalize().into())
}

fn reference_empty(domain: &[u8]) -> Hash384 {
    reference_hash(domain, b"_EMPTY", &[])
}

fn reference_leaf(domain: &[u8], key: &Key, value: &[u8], subtotal: u128) -> Hash384 {
    reference_hash(
        domain,
        b"_LEAF",
        &[
            key,
            &(value.len() as u64).to_be_bytes(),
            value,
            &subtotal.to_be_bytes(),
        ],
    )
}

fn reference_branch(
    domain: &[u8],
    depth: u16,
    left: (Hash384, u128),
    right: (Hash384, u128),
) -> Hash384 {
    reference_hash(
        domain,
        b"_BRANCH",
        &[
            &depth.to_be_bytes(),
            left.0.as_bytes(),
            &left.1.to_be_bytes(),
            right.0.as_bytes(),
            &right.1.to_be_bytes(),
        ],
    )
}

fn reference_extension(
    domain: &[u8],
    start: u16,
    length: u16,
    path: &Key,
    child: (Hash384, u128),
) -> Hash384 {
    let mut masked = [0_u8; KEY_BYTES];
    for bit in start..start + length {
        if key_bit(path, bit) {
            masked[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
        }
    }
    reference_hash(
        domain,
        b"_EXT",
        &[
            &start.to_be_bytes(),
            &length.to_be_bytes(),
            &masked,
            child.0.as_bytes(),
            &child.1.to_be_bytes(),
        ],
    )
}

fn bit_key(bits: &[u16]) -> Key {
    let mut bytes = [0_u8; KEY_BYTES];
    for bit in bits {
        bytes[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
    }
    bytes
}

fn built(config: PatriciaConfig, records: &[(Key, Vec<u8>, u128)]) -> (StateMap, MemoryNodeStore) {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(config);
    let mut overlay = map.overlay(&store);
    for (key, value, subtotal) in records {
        overlay
            .insert(*key, MapValue::new(value.clone(), *subtotal))
            .unwrap();
    }
    let update = overlay.finish().unwrap();
    map = map.apply(&update).unwrap();
    store.apply(&map, update).unwrap();
    (map, store)
}

#[test]
fn every_production_map_has_the_reference_empty_root() {
    for config in CONSENSUS_MAPS {
        assert_eq!(
            StateMap::new(config).root(),
            reference_empty(config.domain()),
            "{}",
            String::from_utf8_lossy(config.domain())
        );
    }
}

#[test]
fn a_single_record_matches_the_reference_in_every_production_map() {
    let only = bit_key(&[3, 100, 383]);
    for config in CONSENSUS_MAPS {
        let value = vec![0xab; config.max_value_bytes() as usize];
        let (map, store) = built(config, &[(only, value.clone(), 7)]);
        let expected = reference_extension(
            config.domain(),
            0,
            KEY_BITS,
            &only,
            (reference_leaf(config.domain(), &only, &value, 7), 7),
        );
        assert_eq!(
            map.root(),
            expected,
            "{}",
            String::from_utf8_lossy(config.domain())
        );
        assert_eq!(map.total(&store).unwrap(), 7);
    }
}

#[test]
fn a_first_bit_split_matches_the_reference_in_every_production_map() {
    let low = bit_key(&[]);
    let high = bit_key(&[0]);
    for config in CONSENSUS_MAPS {
        let (map, store) = built(config, &[(low, vec![1], 4), (high, vec![2], 6)]);
        let left = reference_extension(
            config.domain(),
            1,
            KEY_BITS - 1,
            &low,
            (reference_leaf(config.domain(), &low, &[1], 4), 4),
        );
        let right = reference_extension(
            config.domain(),
            1,
            KEY_BITS - 1,
            &high,
            (reference_leaf(config.domain(), &high, &[2], 6), 6),
        );
        assert_eq!(
            map.root(),
            reference_branch(config.domain(), 0, (left, 4), (right, 6)),
            "{}",
            String::from_utf8_lossy(config.domain())
        );
        assert_eq!(map.total(&store).unwrap(), 10);
    }
}

#[test]
fn the_same_records_never_share_a_root_across_two_maps() {
    let key = bit_key(&[1, 2, 3]);
    let roots: Vec<Hash384> = CONSENSUS_MAPS
        .iter()
        .map(|config| built(*config, &[(key, vec![9], 1)]).0.root())
        .collect();
    for (index, left) in roots.iter().enumerate() {
        for right in roots.iter().skip(index + 1) {
            assert_ne!(left, right);
        }
    }
}

#[test]
fn a_committed_map_survives_a_reopen_of_its_node_store() {
    for config in CONSENSUS_MAPS {
        let records: Vec<_> = (0..64_u64)
            .map(|index| {
                (
                    bit_key(&[(index % 380) as u16, 381, 382]),
                    vec![index as u8; 16],
                    u128::from(index),
                )
            })
            .collect();
        let mut unique: Vec<(Key, Vec<u8>, u128)> = Vec::new();
        for record in records {
            if !unique.iter().any(|existing| existing.0 == record.0) {
                unique.push(record);
            }
        }

        let (map, store) = built(config, &unique);
        let reopened = StateMap::from_root(config, map.root());
        assert_eq!(reopened.root(), map.root());
        assert_eq!(reopened.total(&store).unwrap(), map.total(&store).unwrap());
        for (key, value, subtotal) in &unique {
            assert_eq!(
                reopened.get(&store, *key).unwrap(),
                Some(MapValue::new(value.clone(), *subtotal))
            );
        }
    }
}
