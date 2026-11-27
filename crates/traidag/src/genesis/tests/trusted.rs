use super::*;
use crate::MainnetAnchorKind;

#[test]
fn compiled_mainnet_bundle_rebuilds_the_pinned_genesis_anchor() {
    let bundle = compiled_mainnet_trusted_genesis_finality_bundle().unwrap();
    assert_eq!(bundle.rules().network(), Network::Mainnet);
    assert_eq!(
        bundle.descriptor().genesis_id().to_hex(),
        MAINNET_GENESIS_ID.trim()
    );
    let anchor = bundle.verified_anchor().unwrap();
    assert_eq!(anchor.head(), bundle.descriptor().finalized_head());
    assert_eq!(anchor.state(), bundle.state());
    assert_eq!(
        bundle
            .verified_local_opening(
                bundle.rules(),
                bundle.descriptor(),
                bundle.descriptor().finalized_head(),
                bundle.state(),
            )
            .unwrap(),
        anchor
    );
}

#[test]
fn exact_compiled_encoding_round_trips_but_tampering_is_refused() {
    let bundle = compiled_mainnet_trusted_genesis_finality_bundle().unwrap();
    let encoded = bundle.encode();
    assert!(matches!(
        TrustedGenesisFinalityBundle::parse_compiled(&encoded),
        Ok(decoded) if decoded == bundle
    ));

    let mut altered = encoded;
    altered[50 + FINALIZED_HEAD_RECORD_BYTES] ^= 1;
    assert!(matches!(
        TrustedGenesisFinalityBundle::parse_compiled(&altered),
        Err(TrustedGenesisFinalityBundleError::Mismatch)
    ));
    assert!(matches!(
        TrustedGenesisFinalityBundle::parse_compiled(&encoded[..encoded.len() - 1]),
        Err(TrustedGenesisFinalityBundleError::Length)
    ));
}

#[test]
fn local_opening_requires_the_exact_compiled_height_zero_head() {
    let bundle = compiled_mainnet_trusted_genesis_finality_bundle().unwrap();
    let mut altered = bundle.descriptor().finalized_head().encode();
    altered[50..58].copy_from_slice(&1_u64.to_be_bytes());
    altered[58..66].copy_from_slice(&1_u64.to_be_bytes());
    let altered = FinalizedHead::decode_record(&altered).unwrap().into_head();

    assert!(matches!(
        bundle
            .verified_local_opening(bundle.rules(), bundle.descriptor(), altered, bundle.state(),),
        Err(TrustedGenesisFinalityBundleError::LocalOpeningMismatch)
    ));
}

#[test]
fn placeholder_chain_or_genesis_pins_fail_closed() {
    assert!(matches!(
        compiled_from_sources(MAINNET_MANIFEST, "UNSET\n", MAINNET_GENESIS_ID),
        Err(TrustedGenesisFinalityBundleError::Anchor(
            MainnetAnchorError::Unset {
                kind: MainnetAnchorKind::ChainId
            }
        ))
    ));
    assert!(matches!(
        compiled_from_sources(MAINNET_MANIFEST, MAINNET_CHAIN_ID, "UNSET\n"),
        Err(TrustedGenesisFinalityBundleError::Anchor(
            MainnetAnchorError::Unset {
                kind: MainnetAnchorKind::Genesis
            }
        ))
    ));
}
