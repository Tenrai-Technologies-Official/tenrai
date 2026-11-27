use crate::patricia::*;
use std::time::Instant;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_TEST";
const VALUE_BYTES: usize = 4_096;
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, VALUE_BYTES as u32);

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn value(index: u64) -> Vec<u8> {
    vec![index as u8; 230]
}

fn built(indices: &[u64]) -> PatriciaMap {
    let mut map = PatriciaMap::new(CONFIG);
    for index in indices {
        map.put(key(*index), value(*index), 1).unwrap();
    }
    map
}

fn caterpillar_key(bit: u16) -> Key {
    let mut bytes = [0_u8; KEY_BYTES];
    set_key_bit(&mut bytes, bit, true);
    bytes
}

#[test]
fn membership_and_absence_proofs_verify() {
    let map = built(&(0..128_u64).collect::<Vec<_>>());
    let root = map.root();

    for index in [0_u64, 1, 42, 127] {
        let proof = map.prove(key(index));
        assert!(
            verify_proof(CONFIG, root, key(index), Some(&value(index)), &proof),
            "membership proof for {index} failed"
        );
        assert!(
            !verify_proof(CONFIG, root, key(index), Some(&value(index + 1)), &proof),
            "a wrong value must not verify for {index}"
        );
        assert!(
            !verify_proof(CONFIG, root, key(index), None, &proof),
            "a present key must not verify as absent"
        );
    }

    for index in [500_u64, 501, 9_999] {
        let proof = map.prove(key(index));
        assert!(
            verify_proof(CONFIG, root, key(index), None, &proof),
            "absence proof for {index} failed"
        );
        assert!(
            !verify_proof(CONFIG, root, key(index), Some(&value(index)), &proof),
            "an absent key must not verify as present"
        );
    }
}

#[test]
fn a_proof_from_another_root_is_rejected() {
    let map = built(&(0..64_u64).collect::<Vec<_>>());
    let other = built(&(0..65_u64).collect::<Vec<_>>());
    let proof = map.prove(key(7));
    assert!(verify_proof(
        CONFIG,
        map.root(),
        key(7),
        Some(&value(7)),
        &proof
    ));
    assert!(!verify_proof(
        CONFIG,
        other.root(),
        key(7),
        Some(&value(7)),
        &proof
    ));
}

#[test]
fn the_empty_map_proves_absence() {
    let map = PatriciaMap::new(CONFIG);
    let proof = map.prove(key(1));
    assert_eq!(proof.len(), 0);
    assert!(verify_proof(CONFIG, map.root(), key(1), None, &proof));
    assert!(!verify_proof(
        CONFIG,
        map.root(),
        key(1),
        Some(&value(1)),
        &proof
    ));
}

#[test]
#[ignore = "local proof size and verification cost"]
fn proof_cost_benchmark() {
    for size in [1_000_u64, 10_000, 65_536] {
        let map = built(&(0..size).collect::<Vec<_>>());
        let root = map.root();
        let samples: Vec<u64> = (0..size).step_by((size / 64).max(1) as usize).collect();

        let mut bytes = 0_usize;
        let mut depth = 0_usize;
        let started = Instant::now();
        for index in &samples {
            let proof = map.prove(key(*index));
            bytes += proof.encoded_len();
            depth += proof.len();
            assert!(verify_proof(
                CONFIG,
                root,
                key(*index),
                Some(&value(*index)),
                &proof
            ));
        }
        let elapsed = started.elapsed();
        eprintln!(
            "{size:6} keys | proof {:>5} bytes avg, {:.1} nodes avg | prove+verify {:>6.0} us",
            bytes / samples.len(),
            depth as f64 / samples.len() as f64,
            elapsed.as_secs_f64() * 1e6 / samples.len() as f64
        );
    }
}

#[test]
fn leaves_come_out_in_canonical_key_order() {
    let map = built(&(0..200_u64).collect::<Vec<_>>());
    let leaves = map.leaves().unwrap();
    assert_eq!(leaves.len(), 200);

    let mut expected: Vec<(Key, Vec<u8>)> = (0..200_u64)
        .map(|index| (key(index), value(index)))
        .collect();
    expected.sort_by_key(|entry| entry.0);
    assert_eq!(leaves, expected);

    let mut sorted = leaves.clone();
    sorted.sort_by_key(|entry| entry.0);
    assert_eq!(leaves, sorted, "iteration must already be key-ordered");

    assert_eq!(PatriciaMap::new(CONFIG).leaves().unwrap(), Vec::new());
}

#[test]
#[ignore = "local leaf iteration cost"]
fn leaf_iteration_benchmark() {
    for size in [1_000_u64, 10_000, 65_536] {
        let map = built(&(0..size).collect::<Vec<_>>());
        let started = Instant::now();
        let leaves = map.leaves().unwrap();
        let elapsed = started.elapsed();
        assert_eq!(leaves.len() as u64, size);
        eprintln!(
            "{size:6} leaves | {elapsed:?} total, {:.2} us/leaf",
            elapsed.as_secs_f64() * 1e6 / size as f64
        );
    }
}

#[test]
fn adversarial_keys_bound_the_proof_at_the_key_width() {
    let mut map = PatriciaMap::new(CONFIG);
    for bit in 0..KEY_BITS {
        map.put(caterpillar_key(bit), value(u64::from(bit)), 1)
            .unwrap();
    }
    let root = map.root();

    let probe = [0_u8; KEY_BYTES];
    let absence = map.prove(probe);
    assert!(verify_proof(CONFIG, root, probe, None, &absence));

    let deepest = caterpillar_key(KEY_BITS - 1);
    let membership = map.prove(deepest);
    assert!(verify_proof(
        CONFIG,
        root,
        deepest,
        Some(&value(u64::from(KEY_BITS - 1))),
        &membership
    ));

    for proof in [&absence, &membership] {
        assert!(
            proof.len() <= usize::from(KEY_BITS) + 1,
            "a proof cannot exceed one node per key bit plus a terminal: {}",
            proof.len()
        );
    }
}

#[test]
#[ignore = "local adversarial proof worst case"]
fn adversarial_proof_benchmark() {
    let mut map = PatriciaMap::new(CONFIG);
    for bit in 0..KEY_BITS {
        map.put(caterpillar_key(bit), value(u64::from(bit)), 1)
            .unwrap();
    }
    let root = map.root();

    let mut worst_nodes = 0_usize;
    let mut worst_bytes = 0_usize;
    let mut worst_time = std::time::Duration::ZERO;

    for bit in 0..KEY_BITS {
        let target = caterpillar_key(bit);
        let proof = map.prove(target);
        let started = Instant::now();
        assert!(verify_proof(
            CONFIG,
            root,
            target,
            Some(&value(u64::from(bit))),
            &proof
        ));
        let elapsed = started.elapsed();
        worst_nodes = worst_nodes.max(proof.len());
        worst_bytes = worst_bytes.max(proof.encoded_len());
        worst_time = worst_time.max(elapsed);
    }

    let probe = [0_u8; KEY_BYTES];
    let absence = map.prove(probe);
    let started = Instant::now();
    assert!(verify_proof(CONFIG, root, probe, None, &absence));
    let absence_time = started.elapsed();

    eprintln!("caterpillar map of {KEY_BITS} keys, every key branches at its own depth");
    eprintln!("worst membership: {worst_nodes} nodes, {worst_bytes} bytes, {worst_time:?}");
    eprintln!(
        "worst absence:    {} nodes, {} bytes, {absence_time:?}",
        absence.len(),
        absence.encoded_len()
    );
}

#[test]
fn malformed_proofs_are_rejected() {
    let map = built(&(0..64_u64).collect::<Vec<_>>());
    let root = map.root();
    let good = map.prove(key(9));
    assert!(verify_proof(CONFIG, root, key(9), Some(&value(9)), &good));

    let mut truncated = good.clone();
    truncated.path_for_test().pop();
    assert!(
        !verify_proof(CONFIG, root, key(9), Some(&value(9)), &truncated),
        "a truncated path must not verify"
    );

    let mut extended = good.clone();
    let tail = extended.path_for_test().last().cloned().unwrap();
    extended.path_for_test().push(tail);
    assert!(
        !verify_proof(CONFIG, root, key(9), Some(&value(9)), &extended),
        "an extra node must not verify"
    );

    let mut zero_extension = good.clone();
    if let Some(Node::Extension { length, .. }) = zero_extension
        .path_for_test()
        .iter_mut()
        .find(|node| matches!(node, Node::Extension { .. }))
    {
        *length = 0;
    }
    assert!(
        !verify_proof(CONFIG, root, key(9), Some(&value(9)), &zero_extension),
        "a zero-length extension must not verify"
    );

    let mut wrong_depth = good.clone();
    if let Some(Node::Branch { depth, .. }) = wrong_depth
        .path_for_test()
        .iter_mut()
        .find(|node| matches!(node, Node::Branch { .. }))
    {
        *depth = depth.wrapping_add(1);
    }
    assert!(
        !verify_proof(CONFIG, root, key(9), Some(&value(9)), &wrong_depth),
        "a wrong declared depth must not verify"
    );

    let chained = Proof::from_path_for_test(vec![
        Node::Extension {
            start: 0,
            length: 4,
            path: key(9),
            child: Child::new(Hash384([1; 48]), 1),
        },
        Node::Extension {
            start: 4,
            length: 4,
            path: key(9),
            child: Child::new(Hash384([2; 48]), 1),
        },
    ]);
    assert!(
        !verify_proof(CONFIG, root, key(9), Some(&value(9)), &chained),
        "an extension chain must not verify"
    );
}
