use super::*;
use crate::{Network, compiled_trusted_genesis_finality_bundle};
use rand_core::OsRng;
fn bundle() -> TrustedGenesisFinalityBundle {
    compiled_trusted_genesis_finality_bundle(Network::Development).unwrap()
}
fn account(index: u32) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[9; 32], "").unwrap();
    Tsp2WalletAccount::new(
        tenrai_auth::derive_tsp2_account_keys(&root, bundle().rules().chain_id().as_bytes(), index)
            .unwrap(),
    )
    .unwrap()
}
#[test]
fn bounded_metadata_requires_account_binding_and_preserves_rollback_floor() {
    let owner = account(0);
    let other = account(1);
    let mut state = Tsp2PagedWalletState::new(bundle(), &mut OsRng).unwrap();
    let first = state.seal(&owner, &mut OsRng).unwrap();
    assert!(first.len() < 16_384);
    state.retain_verified_floor(900);
    let later = state.seal(&owner, &mut OsRng).unwrap();
    let mark = state.mark(&owner);
    let mut restored = Tsp2PagedWalletState::unseal(bundle(), &owner, &first).unwrap();
    assert_eq!(
        restored.freshness(&owner, &mark),
        Tsp2ScanFreshness::RolledBack { height: 900 }
    );
    restored.retain_verified_floor(900);
    restored.restart().unwrap();
    let saved = restored.seal(&owner, &mut OsRng).unwrap();
    assert_eq!(
        Tsp2PagedWalletState::unseal(bundle(), &owner, &saved)
            .unwrap()
            .highest_verified_height(),
        900
    );
    assert!(Tsp2PagedWalletState::unseal(bundle(), &other, &later).is_err());
    let mut corrupt = later;
    corrupt[50] ^= 1;
    assert!(Tsp2PagedWalletState::unseal(bundle(), &owner, &corrupt).is_err());
    assert!(
        restored
            .set_checkpoint(vec![0; TSP2_PAGED_REFRESH_MAX_CHECKPOINT + 1])
            .is_err()
    );
    assert!(
        Tsp2PagedWalletState::unseal(bundle(), &owner, &vec![0; TSP2_PAGED_WALLET_MAX_STATE + 1])
            .is_err()
    );
}
