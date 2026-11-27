use super::*;
use tenrai_auth::WalletRoot;

const DEVELOPMENT: &str = include_str!("../../../../config/development.traidag.json");

#[test]
fn a_private_scan_refuses_manifest_overrides_of_the_requested_mainnet() {
    let root = WalletRoot::new(&[43; 32], "").unwrap();
    for manifest in [DEVELOPMENT, "not a genesis manifest"] {
        assert!(matches!(
            PrivateScan::open(&root, "mainnet", Some(manifest), 0, None, None),
            Err(ApiError::PrivateScan(_))
        ));
    }
}

#[test]
fn a_private_scan_requires_the_manifest_and_requested_network_to_agree() {
    let root = WalletRoot::new(&[44; 32], "").unwrap();
    for network in ["testnet", "testnet100"] {
        assert!(matches!(
            PrivateScan::open(&root, network, Some(DEVELOPMENT), 0, None, None),
            Err(ApiError::PrivateScan(_))
        ));
    }
    assert!(matches!(
        PrivateScan::open(&root, "unknown-network", Some(DEVELOPMENT), 0, None, None),
        Err(ApiError::Network)
    ));
    let scan = PrivateScan::open(&root, "development", Some(DEVELOPMENT), 0, None, None).unwrap();
    assert_eq!(
        scan.state.finality().rules().network(),
        Network::Development
    );
    assert_eq!(scan.network, tenrai_primitives::AddressNetwork::Development);
    assert!(scan.private_address().starts_with("dtrai1"));
}
