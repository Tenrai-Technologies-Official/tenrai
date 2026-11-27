use super::*;

#[test]
fn identity_rejects_unbound_network_values() {
    let value = Hash384([1; 48]);
    assert_eq!(
        StoreIdentity::new(Hash384::ZERO, value, value),
        Err(IdentityError::ZeroChainId)
    );
    assert_eq!(
        StoreIdentity::new(value, Hash384::ZERO, value),
        Err(IdentityError::ZeroGenesisHash)
    );
    assert_eq!(
        StoreIdentity::new(value, value, Hash384::ZERO),
        Err(IdentityError::ZeroParametersHash)
    );
}
