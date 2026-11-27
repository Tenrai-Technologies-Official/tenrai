use crate::patricia::maps::*;
use crate::patricia::{MapError, PatriciaMap, Proof, verify_proof};

fn key(marker: u8) -> [u8; 48] {
    [marker; 48]
}

#[test]
fn every_consensus_map_has_its_own_domain() {
    for (index, left) in CONSENSUS_MAPS.iter().enumerate() {
        for right in CONSENSUS_MAPS.iter().skip(index + 1) {
            assert_ne!(left.domain(), right.domain());
            assert_ne!(left.empty_root(), right.empty_root());
        }
    }
}

#[test]
fn a_map_refuses_a_record_wider_than_its_own_contract() {
    for config in CONSENSUS_MAPS {
        let width = config.max_value_bytes() as usize;
        let mut map = PatriciaMap::new(config);
        assert_eq!(map.put(key(1), vec![7; width], 1), Ok(()));
        assert_eq!(
            map.put(key(2), vec![7; width + 1], 1),
            Err(MapError::ValueTooLarge)
        );
    }
}

#[test]
fn a_proof_decoder_takes_its_bound_from_the_map_not_the_sender() {
    let narrow = UTXO_MAP;
    let wide = VALIDATOR_REGISTRY_MAP;
    assert!(wide.max_proof_bytes() > narrow.max_proof_bytes());

    let mut map = PatriciaMap::new(wide);
    map.put(key(3), vec![9; wide.max_value_bytes() as usize], 1)
        .unwrap();
    let bytes = map.prove(key(3)).encode();

    assert!(Proof::decode(&bytes, wide).is_ok());
    assert_eq!(Proof::decode(&bytes, narrow), Err(MapError::ProofTooLarge));
}

#[test]
fn verification_rejects_a_value_wider_than_the_map_allows() {
    let config = UTXO_MAP;
    let width = config.max_value_bytes() as usize;
    let mut map = PatriciaMap::new(config);
    map.put(key(4), vec![1; width], 1).unwrap();
    let proof = map.prove(key(4));

    assert!(verify_proof(
        config,
        map.root(),
        key(4),
        Some(&vec![1; width]),
        &proof
    ));
    assert!(!verify_proof(
        config,
        map.root(),
        key(4),
        Some(&vec![1; width + 1]),
        &proof
    ));
}

#[test]
fn the_widest_consensus_proof_stays_inside_one_gossip_frame() {
    let widest = CONSENSUS_MAPS
        .iter()
        .map(|config| config.max_proof_bytes())
        .max()
        .unwrap();
    assert_eq!(widest, VALIDATOR_REGISTRY_MAP.max_proof_bytes());
    assert!(widest < 64 * 1024);
}
