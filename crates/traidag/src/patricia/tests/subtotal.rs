use crate::patricia::*;
use tenrai_primitives::sha384_domain_hash;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_SUBTOTAL_TEST";
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, 64);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn populated(count: u64, subtotal: impl Fn(u64) -> u128) -> PatriciaMap {
    let mut map = PatriciaMap::new(CONFIG);
    for index in 0..count {
        map.put(key(index), vec![index as u8; 8], subtotal(index))
            .unwrap();
    }
    map
}

#[test]
fn the_root_total_is_the_sum_of_every_leaf() {
    let map = populated(64, |index| u128::from(index) * 7);
    assert_eq!(
        map.total(),
        (0..64_u128).map(|index| index * 7).sum::<u128>()
    );
}

#[test]
fn a_subtotal_is_bound_into_the_root() {
    let quiet = populated(8, |_| 1);
    let loud = populated(8, |index| if index == 3 { 2 } else { 1 });
    assert_ne!(quiet.root(), loud.root());
    assert_eq!(quiet.total() + 1, loud.total());
}

#[test]
fn replacing_a_record_replaces_its_contribution() {
    let mut map = populated(16, |_| 10);
    assert_eq!(map.total(), 160);
    map.put(key(4), vec![4; 8], 1).unwrap();
    assert_eq!(map.total(), 151);
    map.put(key(4), vec![4; 8], 10).unwrap();
    assert_eq!(map.total(), 160);
    assert_eq!(map.root(), populated(16, |_| 10).root());
}

#[test]
fn removing_a_record_removes_its_contribution() {
    let mut map = populated(16, u128::from);
    let before = map.total();
    assert!(map.remove(key(9)).unwrap());
    assert_eq!(map.total(), before - 9);
    assert!(!map.remove(key(9)).unwrap());
    assert_eq!(map.total(), before - 9);
}

#[test]
fn an_empty_map_totals_zero_and_stays_canonical() {
    let mut map = populated(4, |_| 5);
    for index in 0..4 {
        assert!(map.remove(key(index)).unwrap());
    }
    assert_eq!(map.total(), 0);
    assert_eq!(map.root(), CONFIG.empty_root());
}

#[test]
fn one_proof_carries_the_total_the_root_commits() {
    let map = populated(32, |index| u128::from(index) + 1);
    let proven = proven_root(CONFIG, key(7), Some(&[7_u8; 8]), &map.prove(key(7))).unwrap();
    assert_eq!(proven.hash, map.root());
    assert_eq!(proven.subtotal, map.total());
}

#[test]
fn an_absence_proof_also_carries_the_total() {
    let map = populated(32, |_| 3);
    let missing = key(1_000);
    let proof = map.prove(missing);
    let proven = proven_root(CONFIG, missing, None, &proof).unwrap();
    assert_eq!(proven.hash, map.root());
    assert_eq!(proven.subtotal, map.total());
}

#[test]
fn a_forged_subtotal_does_not_verify() {
    let map = populated(32, |_| 1);
    let value = [7_u8; 8];

    let mut inflated_leaf = map.prove(key(7));
    for node in inflated_leaf.path_for_test().iter_mut() {
        if let Node::Leaf { subtotal, .. } = node {
            *subtotal += 1_000;
        }
    }
    assert!(!verify_proof(
        CONFIG,
        map.root(),
        key(7),
        Some(&value),
        &inflated_leaf
    ));

    let mut inflated_sibling = map.prove(key(7));
    for node in inflated_sibling.path_for_test().iter_mut() {
        if let Node::Branch { left, right, .. } = node {
            left.subtotal += 1;
            right.subtotal += 1;
        }
    }
    assert!(!verify_proof(
        CONFIG,
        map.root(),
        key(7),
        Some(&value),
        &inflated_sibling
    ));
}

#[test]
fn a_subtotal_survives_proof_encoding() {
    let map = populated(48, |index| u128::from(index) * 1_000_000_000_000);
    let proof = map.prove(key(11));
    let bytes = proof.encode();
    assert_eq!(Proof::decode(&bytes, CONFIG).unwrap(), proof);
    assert_eq!(
        proven_root(CONFIG, key(11), Some(&[11_u8; 8]), &proof)
            .unwrap()
            .subtotal,
        map.total()
    );
}

#[test]
fn a_total_that_would_overflow_is_refused_rather_than_wrapped() {
    let mut map = PatriciaMap::new(CONFIG);
    map.put(key(1), vec![1; 8], u128::MAX).unwrap();
    assert_eq!(map.total(), u128::MAX);
    assert_eq!(
        map.put(key(2), vec![2; 8], 1),
        Err(MapError::SubtotalOverflow)
    );
}

#[test]
fn counting_maps_and_value_maps_use_the_same_machinery() {
    let counts = populated(100, |_| 1);
    assert_eq!(counts.total(), 100);

    let values = populated(100, |index| u128::from(index) * 21_000_000);
    assert_eq!(
        values.total(),
        (0..100_u128).map(|index| index * 21_000_000).sum()
    );
}
