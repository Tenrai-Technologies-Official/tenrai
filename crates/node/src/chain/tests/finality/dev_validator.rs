use super::*;
use crate::chain::engine::{
    CutEngine,
    tests::{directory, manifest, seats},
};

#[test]
fn the_development_key_holds_the_committee_seat_the_engine_tests_use() {
    let path = directory("dev-validator");
    let chain = ChainStore::open(&path, &manifest()).unwrap();
    let found = development_seats(&chain).unwrap();
    let expected = seats();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].signer_index, expected[0].signer_index);
    assert_eq!(found[0].seed.as_bytes(), expected[0].seed.as_bytes());

    let mut engine = CutEngine::new(chain, found).unwrap();
    assert_eq!(engine.advance().unwrap().height(), 1);
    drop(engine);
    let _ = std::fs::remove_dir_all(&path);
}
