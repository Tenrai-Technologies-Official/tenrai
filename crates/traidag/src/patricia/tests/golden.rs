use crate::patricia::*;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_TEST";
const VALUE_BYTES: usize = 4_096;
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, VALUE_BYTES as u32);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn value(index: u64) -> Vec<u8> {
    vec![index as u8; 230]
}

fn reference_root(entries: &std::collections::BTreeMap<Key, Vec<u8>>) -> Hash384 {
    let mut map = PatriciaMap::new(CONFIG);
    for (key, value) in entries {
        map.put(*key, value.clone(), 1).unwrap();
    }
    map.root()
}

fn reference_hash(tag: &[u8], parts: &[&[u8]]) -> Hash384 {
    use sha2::{Digest, Sha384};
    let version = PATRICIA_SCHEMA_VERSION.to_be_bytes();
    let mut framed: Vec<&[u8]> = vec![&version, tag];
    framed.extend_from_slice(parts);

    let mut digest = Sha384::new();
    digest.update((DOMAIN.len() as u16).to_be_bytes());
    digest.update(DOMAIN);
    digest.update((framed.len() as u64).to_be_bytes());
    for part in &framed {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    Hash384(digest.finalize().into())
}

fn reference_empty() -> Hash384 {
    reference_hash(b"_EMPTY", &[])
}

fn reference_leaf(key: &Key, value: &[u8]) -> Hash384 {
    reference_hash(
        b"_LEAF",
        &[
            key,
            &(value.len() as u64).to_be_bytes(),
            value,
            &1_u128.to_be_bytes(),
        ],
    )
}

fn reference_branch(depth: u16, left: Hash384, right: Hash384) -> Hash384 {
    reference_branch_totals(depth, (left, 1), (right, 1))
}

fn reference_branch_totals(depth: u16, left: (Hash384, u128), right: (Hash384, u128)) -> Hash384 {
    reference_hash(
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

fn reference_extension(start: u16, length: u16, path: &Key, child: Hash384) -> Hash384 {
    reference_extension_total(start, length, path, child, 1)
}

fn reference_extension_total(
    start: u16,
    length: u16,
    path: &Key,
    child: Hash384,
    subtotal: u128,
) -> Hash384 {
    let mut masked = [0_u8; KEY_BYTES];
    for bit in start..start + length {
        let byte = usize::from(bit / 8);
        if path[byte] & (0x80 >> (bit % 8)) != 0 {
            masked[byte] |= 0x80 >> (bit % 8);
        }
    }
    reference_hash(
        b"_EXT",
        &[
            &start.to_be_bytes(),
            &length.to_be_bytes(),
            &masked,
            child.as_bytes(),
            &subtotal.to_be_bytes(),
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

#[test]
fn golden_vectors_match_an_independent_reference() {
    assert_eq!(empty_root(DOMAIN), reference_empty());
    assert_eq!(PatriciaMap::new(CONFIG).root(), reference_empty());

    let only = bit_key(&[3, 100, 383]);
    let payload = vec![0xab_u8, 0xcd, 0xef];
    let mut single = PatriciaMap::new(CONFIG);
    single.put(only, payload.clone(), 1).unwrap();
    let expected_single = reference_extension(0, KEY_BITS, &only, reference_leaf(&only, &payload));
    assert_eq!(single.root(), expected_single);

    let low = bit_key(&[]);
    let high = bit_key(&[0]);
    let mut first_bit = PatriciaMap::new(CONFIG);
    first_bit.put(low, vec![1], 1).unwrap();
    first_bit.put(high, vec![2], 1).unwrap();
    let expected_first = reference_branch(
        0,
        reference_extension(1, KEY_BITS - 1, &low, reference_leaf(&low, &[1])),
        reference_extension(1, KEY_BITS - 1, &high, reference_leaf(&high, &[2])),
    );
    assert_eq!(first_bit.root(), expected_first);

    let even = bit_key(&[7]);
    let odd = bit_key(&[7, KEY_BITS - 1]);
    let mut last_bit = PatriciaMap::new(CONFIG);
    last_bit.put(even, vec![3], 1).unwrap();
    last_bit.put(odd, vec![4], 1).unwrap();
    let expected_last = reference_extension_total(
        0,
        KEY_BITS - 1,
        &even,
        reference_branch(
            KEY_BITS - 1,
            reference_leaf(&even, &[3]),
            reference_leaf(&odd, &[4]),
        ),
        2,
    );
    assert_eq!(last_bit.root(), expected_last);

    let mut collapsed = last_bit;
    assert!(collapsed.remove(odd).unwrap());
    assert_eq!(
        collapsed.root(),
        reference_extension(0, KEY_BITS, &even, reference_leaf(&even, &[3])),
        "a delete must collapse the branch back into one extension"
    );
    assert!(collapsed.remove(even).unwrap());
    assert_eq!(collapsed.root(), reference_empty());
}

#[test]
fn a_deterministic_fixture_pins_the_encoding() {
    let mut map = PatriciaMap::new(CONFIG);
    for index in 0..100_u64 {
        map.put(key(index), value(index), 1).unwrap();
    }
    for index in 0..50_u64 {
        assert!(map.remove(key(index)).unwrap());
    }
    for index in 50..70_u64 {
        map.put(key(index), value(index + 500), 1).unwrap();
    }
    for index in 100..130_u64 {
        map.put(key(index), value(index), 1).unwrap();
    }

    let mut expected = std::collections::BTreeMap::<Key, Vec<u8>>::new();
    for index in 50..70_u64 {
        expected.insert(key(index), value(index + 500));
    }
    for index in 70..100_u64 {
        expected.insert(key(index), value(index));
    }
    for index in 100..130_u64 {
        expected.insert(key(index), value(index));
    }

    assert_eq!(map.leaves().unwrap().len(), expected.len());
    assert_eq!(map.root(), reference_root(&expected));
    assert_eq!(map.chained_extension_count(), 0);

    let sample = key(75);
    let proof = map.prove(sample);
    let bytes = proof.encode();
    assert_eq!(Proof::decode(&bytes, CONFIG).unwrap(), proof);
    assert!(verify_proof(
        CONFIG,
        map.root(),
        sample,
        Some(&value(75)),
        &proof
    ));
    assert!(bytes.len() <= max_proof_bytes(VALUE_BYTES));
}

#[test]
fn the_schema_version_is_bound_into_every_node() {
    let path = key(1);
    let child = Child::new(Hash384([7; 48]), 1);
    let other_version = PATRICIA_SCHEMA_VERSION.wrapping_add(1).to_be_bytes();

    let rehash = |tag: &[u8], parts: &[&[u8]]| {
        use sha2::{Digest, Sha384};
        let mut framed: Vec<&[u8]> = vec![&other_version, tag];
        framed.extend_from_slice(parts);
        let mut digest = Sha384::new();
        digest.update((DOMAIN.len() as u16).to_be_bytes());
        digest.update(DOMAIN);
        digest.update((framed.len() as u64).to_be_bytes());
        for part in &framed {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        Hash384(digest.finalize().into())
    };

    assert_ne!(empty_root(DOMAIN), rehash(b"_EMPTY", &[]));
    assert_ne!(
        leaf_hash(DOMAIN, &path, &[9; 4], 1),
        rehash(
            b"_LEAF",
            &[&path, &4_u64.to_be_bytes(), &[9; 4], &1_u128.to_be_bytes()]
        )
    );
    assert_ne!(
        branch_hash(DOMAIN, 3, child, child),
        rehash(
            b"_BRANCH",
            &[
                &3_u16.to_be_bytes(),
                child.hash.as_bytes(),
                &child.subtotal.to_be_bytes(),
                child.hash.as_bytes(),
                &child.subtotal.to_be_bytes()
            ]
        )
    );
}

#[test]
fn the_map_domain_separates_commitments() {
    const OTHER: &[u8] = b"TRAI_PATRICIA_OTHER";
    let mut here = PatriciaMap::new(CONFIG);
    let mut there = PatriciaMap::new(PatriciaConfig::new(OTHER, VALUE_BYTES as u32));
    for index in 0..8_u64 {
        here.put(key(index), value(index), 1).unwrap();
        there.put(key(index), value(index), 1).unwrap();
    }
    assert_ne!(here.root(), there.root());
    assert_ne!(empty_root(DOMAIN), empty_root(OTHER));
}
