use crate::patricia::*;

const DOMAIN: &[u8] = b"TRAI_PATRICIA_TEST";
const VALUE_BYTES: usize = 4_096;
const CONFIG: PatriciaConfig = PatriciaConfig::new(DOMAIN, VALUE_BYTES as u32);

#[test]
fn branch_depth_must_identify_a_key_bit() {
    let child = Child::new(Hash384([5; 48]), 1);
    for depth in [KEY_BITS - 1, KEY_BITS, u16::MAX] {
        let branch = Node::Branch {
            depth,
            left: child,
            right: child,
        };
        let node = Node::decode(CONFIG, branch.id(CONFIG).unwrap(), &branch.encode());
        let proof = Proof::from_path_for_test(vec![branch.clone()]);
        let decoded = Proof::decode(&proof.encode(), CONFIG);
        if depth < KEY_BITS {
            assert_eq!(node.unwrap(), branch);
            assert_eq!(decoded.unwrap(), proof);
        } else {
            assert_eq!(node, Err(MapError::DepthOutOfRange));
            assert_eq!(decoded, Err(MapError::DepthOutOfRange));
        }
    }
}

#[test]
fn the_last_key_bit_can_select_a_leaf() {
    let mut map = PatriciaMap::new(CONFIG);
    let last = caterpillar_key(KEY_BITS - 1);
    map.put([0; KEY_BYTES], value(1), 1).unwrap();
    map.put(last, value(2), 1).unwrap();
    let proof = Proof::decode(&map.prove(last).encode(), CONFIG).unwrap();
    assert!(verify_proof(
        CONFIG,
        map.root(),
        last,
        Some(&value(2)),
        &proof
    ));
}

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn adversarial_key(index: u64) -> Key {
    let mut bytes = [0xaa_u8; KEY_BYTES];
    bytes[KEY_BYTES - 8..].copy_from_slice(&index.to_be_bytes());
    bytes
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

fn reference_root(entries: &std::collections::BTreeMap<Key, Vec<u8>>) -> Hash384 {
    let mut map = PatriciaMap::new(CONFIG);
    for (key, value) in entries {
        map.put(*key, value.clone(), 1).unwrap();
    }
    map.root()
}

#[test]
fn random_histories_track_a_reference_map() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for round in 0..24_u64 {
        let mut map = PatriciaMap::new(CONFIG);
        let mut reference = std::collections::BTreeMap::<Key, Vec<u8>>::new();
        let space = 24_u64;

        for step in 0..300_u64 {
            let draw = next();
            let index = draw % space;
            let adversarial = draw % 3 == 0;
            let target = if adversarial {
                adversarial_key(index)
            } else {
                key(index)
            };

            match draw % 5 {
                0 | 1 => {
                    let payload = value(step);
                    map.put(target, payload.clone(), 1).unwrap();
                    reference.insert(target, payload);
                }
                2 => {
                    let payload = value(step + 1_000);
                    map.put(target, payload.clone(), 1).unwrap();
                    reference.insert(target, payload);
                }
                _ => {
                    let removed = map.remove(target).unwrap();
                    assert_eq!(
                        removed,
                        reference.remove(&target).is_some(),
                        "round {round} step {step}: delete disagreed with the reference"
                    );
                }
            }

            let leaves = map.leaves().unwrap();
            assert_eq!(
                leaves.len(),
                reference.len(),
                "round {round} step {step}: leaf count drifted"
            );
            for (key, value) in &leaves {
                assert_eq!(
                    reference.get(key),
                    Some(value),
                    "round {round} step {step}: leaf value drifted"
                );
            }
        }

        assert_eq!(
            map.root(),
            reference_root(&reference),
            "round {round}: a random history did not reach the canonical root"
        );
        assert_eq!(map.chained_extension_count(), 0);
        assert_eq!(map.zero_length_extension_count(), 0);

        for (key, value) in &reference {
            let proof = map.prove(*key);
            assert!(verify_proof(CONFIG, map.root(), *key, Some(value), &proof));
        }
        for index in space..space + 8 {
            let absent = key(index);
            if reference.contains_key(&absent) {
                continue;
            }
            let proof = map.prove(absent);
            assert!(verify_proof(CONFIG, map.root(), absent, None, &proof));
        }
    }
}

#[test]
fn proofs_round_trip_through_the_canonical_encoding() {
    let map = built(&(0..200_u64).collect::<Vec<_>>());
    let root = map.root();
    for index in [0_u64, 7, 199, 9_999] {
        let proof = map.prove(key(index));
        let bytes = proof.encode();
        let decoded = Proof::decode(&bytes, CONFIG).unwrap();
        assert_eq!(decoded.encode(), bytes, "encoding must be canonical");
        let expected = (index < 200).then(|| value(index));
        assert!(verify_proof(
            CONFIG,
            root,
            key(index),
            expected.as_deref(),
            &decoded
        ));
    }
}

#[test]
fn the_proof_decoder_bounds_work_before_allocating() {
    let map = built(&(0..64_u64).collect::<Vec<_>>());
    let good = map.prove(key(3)).encode();

    let mut oversized = good.clone();
    oversized[..4].copy_from_slice(&(MAX_PROOF_NODES as u32 + 1).to_be_bytes());
    assert_eq!(
        Proof::decode(&oversized, CONFIG),
        Err(MapError::ProofTooLarge)
    );

    let mut huge = good.clone();
    huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Proof::decode(&huge, CONFIG), Err(MapError::ProofTooLarge));

    assert_eq!(
        Proof::decode(&vec![0_u8; max_proof_bytes(VALUE_BYTES) + 1], CONFIG),
        Err(MapError::ProofTooLarge)
    );
    assert_eq!(
        Proof::decode(&good[..2], CONFIG),
        Err(MapError::ProofTruncated)
    );
    assert_eq!(
        Proof::decode(&good[..good.len() - 1], CONFIG),
        Err(MapError::ProofTruncated)
    );

    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        Proof::decode(&trailing, CONFIG),
        Err(MapError::TrailingProofBytes)
    );

    let mut unknown_tag = good.clone();
    unknown_tag[4] = 99;
    assert_eq!(
        Proof::decode(&unknown_tag, CONFIG),
        Err(MapError::UnknownNodeTag)
    );
}

#[test]
fn the_proof_decoder_rejects_noncanonical_extensions() {
    const EXT_START: usize = 4 + 1;
    const EXT_LENGTH: usize = EXT_START + 2;
    const EXT_PATH: usize = EXT_LENGTH + 2;

    let encoded = |start: u16, length: u16, path: Key| {
        Proof::from_path_for_test(vec![Node::Extension {
            start,
            length,
            path,
            child: Child::new(Hash384([5; 48]), 1),
        }])
        .encode()
    };

    let good = encoded(0, 16, key(1));
    assert!(Proof::decode(&good, CONFIG).is_ok());

    let mut zero_length = good.clone();
    zero_length[EXT_LENGTH..EXT_LENGTH + 2].copy_from_slice(&0_u16.to_be_bytes());
    assert_eq!(
        Proof::decode(&zero_length, CONFIG),
        Err(MapError::ZeroLengthExtension)
    );

    let mut too_deep = good.clone();
    too_deep[EXT_START..EXT_START + 2].copy_from_slice(&(KEY_BITS - 1).to_be_bytes());
    too_deep[EXT_LENGTH..EXT_LENGTH + 2].copy_from_slice(&64_u16.to_be_bytes());
    assert_eq!(
        Proof::decode(&too_deep, CONFIG),
        Err(MapError::DepthOutOfRange)
    );

    let mut padded = good.clone();
    let mut path: Key = padded[EXT_PATH..EXT_PATH + KEY_BYTES].try_into().unwrap();
    set_key_bit(&mut path, 300, true);
    padded[EXT_PATH..EXT_PATH + KEY_BYTES].copy_from_slice(&path);
    assert_eq!(
        Proof::decode(&padded, CONFIG),
        Err(MapError::NonCanonicalPadding),
        "bits outside the declared span must be rejected"
    );

    assert_eq!(
        Proof::decode(&encoded(0, 16, key(1)), CONFIG).unwrap(),
        Proof::decode(&good, CONFIG).unwrap(),
        "the encoder must already mask the path"
    );
}

#[test]
fn the_adversarial_worst_case_stays_inside_the_declared_limits() {
    let mut map = PatriciaMap::new(CONFIG);
    for bit in 0..KEY_BITS {
        map.put(caterpillar_key(bit), value(u64::from(bit)), 1)
            .unwrap();
    }
    let deepest = caterpillar_key(KEY_BITS - 1);
    let proof = map.prove(deepest);
    let bytes = proof.encode();

    assert!(proof.len() <= MAX_PROOF_NODES, "{} nodes", proof.len());
    assert!(
        bytes.len() <= max_proof_bytes(VALUE_BYTES),
        "{} bytes",
        bytes.len()
    );
    assert_eq!(Proof::decode(&bytes, CONFIG).unwrap(), proof);
    assert!(verify_proof(
        CONFIG,
        map.root(),
        deepest,
        Some(&value(u64::from(KEY_BITS - 1))),
        &proof
    ));
}
