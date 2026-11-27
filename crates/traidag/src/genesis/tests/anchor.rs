use super::*;

#[test]
fn an_unset_anchor_refuses_mainnet_startup() {
    assert_eq!(
        require_anchor(
            Network::Mainnet,
            Hash384::ZERO,
            "UNSET\n",
            MainnetAnchorKind::Genesis,
        ),
        Err(MainnetAnchorError::Unset {
            kind: MainnetAnchorKind::Genesis,
        })
    );
}

#[test]
fn an_anchor_must_match_a_hash384() {
    assert_eq!(
        require_anchor(
            Network::Mainnet,
            Hash384::ZERO,
            "ab",
            MainnetAnchorKind::ChainId,
        ),
        Err(MainnetAnchorError::Malformed {
            kind: MainnetAnchorKind::ChainId,
        })
    );
    assert_eq!(
        require_anchor(
            Network::Mainnet,
            Hash384([0x22; 48]),
            &"11".repeat(48),
            MainnetAnchorKind::ChainId,
        ),
        Err(MainnetAnchorError::Mismatch {
            kind: MainnetAnchorKind::ChainId,
        })
    );
    assert_eq!(
        require_anchor(
            Network::Mainnet,
            Hash384([0x11; 48]),
            &"11".repeat(48),
            MainnetAnchorKind::ChainId,
        ),
        Ok(())
    );
}

#[test]
fn compiled_anchors_use_canonical_lowercase_hex() {
    assert_eq!(
        require_anchor(
            Network::Mainnet,
            Hash384([0xab; 48]),
            &"AB".repeat(48),
            MainnetAnchorKind::Genesis,
        ),
        Err(MainnetAnchorError::Malformed {
            kind: MainnetAnchorKind::Genesis,
        })
    );
}

#[test]
fn non_mainnet_networks_do_not_require_a_compiled_anchor() {
    assert!(require_mainnet_chain_anchor(Network::Development, Hash384::ZERO).is_ok());
    assert!(require_mainnet_chain_anchor(Network::Testnet, Hash384::ZERO).is_ok());
    assert!(require_mainnet_chain_anchor(Network::Testnet100, Hash384::ZERO).is_ok());
}

#[test]
fn the_compiled_chain_anchor_matches_the_published_constant() {
    assert_eq!(
        MAINNET_CHAIN_ID.trim(),
        tenrai_primitives::params::network::MAINNET_CHAIN_ID
    );
}
