use super::{TraiDagStore, ValidatorSignerSafetyStoreError};
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::Hash384;

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

#[test]
fn signer_continuity_survives_restart_and_is_key_specific() {
    let path = test_directory("validator-signer-continuity");
    let first = [7; ML_DSA65_PUBLIC_KEY_BYTES];
    let second = [8; ML_DSA65_PUBLIC_KEY_BYTES];

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(matches!(
        store.require_validator_signer_continuity(&first, false),
        Err(ValidatorSignerSafetyStoreError::MissingContinuity)
    ));
    store
        .require_validator_signer_continuity(&first, true)
        .unwrap();
    assert!(store.has_validator_signer_continuity(&first).unwrap());
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .require_validator_signer_continuity(&first, false)
        .unwrap();
    assert!(matches!(
        store.require_validator_signer_continuity(&second, false),
        Err(ValidatorSignerSafetyStoreError::MissingContinuity)
    ));
    drop(store);
    remove_test_directory(path);
}
