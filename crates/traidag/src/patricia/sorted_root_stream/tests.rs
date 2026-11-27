use super::*;
use crate::patricia::root_of_sorted_keys;

const CONFIG: PatriciaConfig = PatriciaConfig::new(b"streaming-root-test", 1);
const MARKER: [u8; 1] = [1];

fn keys() -> Vec<Key> {
    let mut state = 0x7196_3042_18af_9021u64;
    let mut keys = vec![[0; 48], [255; 48]];
    for _ in 0..2_000 {
        let mut key = [0; 48];
        for chunk in key.as_chunks_mut::<8>().0 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            chunk.copy_from_slice(&state.to_be_bytes());
        }
        keys.push(key);
    }
    for last in 0..=255 {
        let mut key = [0; 48];
        key[47] = last;
        keys.push(key);
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

#[test]
fn every_prefix_and_checkpoint_matches_the_existing_canonical_root() {
    let keys = keys();
    let mut stream = SortedKeyRoot::new(CONFIG, &MARKER);
    assert_eq!(stream.root().unwrap(), CONFIG.empty_root());
    for (index, key) in keys.iter().copied().enumerate() {
        stream.insert(key).unwrap();
        assert!(stream.held_branches() <= usize::from(KEY_BITS));
        if index < 10 || index.is_multiple_of(127) || index + 1 == keys.len() {
            let expected = root_of_sorted_keys(CONFIG, &keys[..=index], &MARKER).unwrap();
            assert_eq!(stream.root().unwrap(), expected);
            let checkpoint = stream.checkpoint();
            assert!(checkpoint.len() <= 13 + 48 + usize::from(KEY_BITS) * 50);
            stream = SortedKeyRoot::from_checkpoint(CONFIG, &MARKER, &checkpoint).unwrap();
            assert_eq!(stream.root().unwrap(), expected);
        }
    }
}

#[test]
fn duplicates_out_of_order_truncation_and_oversized_checkpoints_are_refused() {
    let keys = keys();
    let mut stream = SortedKeyRoot::new(CONFIG, &MARKER);
    stream.insert(keys[0]).unwrap();
    stream.insert(keys[1]).unwrap();
    let before = stream.checkpoint();
    assert!(stream.insert(keys[1]).is_err());
    assert!(stream.insert(keys[0]).is_err());
    assert_eq!(stream.checkpoint(), before);
    assert!(SortedKeyRoot::from_checkpoint(CONFIG, &MARKER, &before[..before.len() - 1]).is_err());
    assert!(SortedKeyRoot::from_checkpoint(CONFIG, &MARKER, &vec![0; 64 * 1024]).is_err());
}

#[test]
fn omitted_inserted_or_reordered_keys_cannot_match_a_certified_root() {
    let keys = keys();
    let expected = root_of_sorted_keys(CONFIG, &keys, &MARKER).unwrap();
    let mut hidden = SortedKeyRoot::new(CONFIG, &MARKER);
    for key in keys.iter().copied().skip(1) {
        hidden.insert(key).unwrap();
    }
    assert_ne!(hidden.root().unwrap(), expected);
    let mut extra = keys.clone();
    extra.push([0x72; 48]);
    extra.sort_unstable();
    extra.dedup();
    let mut injected = SortedKeyRoot::new(CONFIG, &MARKER);
    for key in extra {
        injected.insert(key).unwrap();
    }
    assert_ne!(injected.root().unwrap(), expected);
}
