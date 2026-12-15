use super::*;

const DEVELOPMENT_MANIFEST: &[u8] =
    include_bytes!("../../../../../config/development.traidag.json");
const MAINNET_MANIFEST: &[u8] = include_bytes!("../../../../../config/mainnet.traidag.json");
const MAINNET_GENESIS_ID: &str = include_str!("../../../../../config/mainnet.genesis-id");

#[test]
fn mainnet_v1_rules_reproduce_the_compiled_genesis_anchor() {
    let manifest = GenesisManifest::from_json(MAINNET_MANIFEST).unwrap();
    let (rules, state) = manifest.build().unwrap();
    let profile = rules.genesis();

    assert_eq!(
        profile.rule_set_parameters(),
        RuleSetParameters::v1().for_committee(256)
    );
    assert_eq!(profile.committee_limits().max_active_validators, 256);
    assert_eq!(rules.private_transfers_from(), Some(0));
    assert_eq!(
        state.descriptor().chain_id().to_hex(),
        include_str!("../../../../../config/mainnet.chain-id").trim()
    );
    assert_eq!(state.descriptor().params_hash(), profile.params_hash());
    assert_eq!(
        state.descriptor().genesis_id().to_hex(),
        MAINNET_GENESIS_ID.trim()
    );
}

#[test]
fn public_genesis_manifests_cannot_select_development_or_other_network_parameters() {
    for (network, params) in [
        ("mainnet", "development-private"),
        ("mainnet", "development"),
        ("testnet", "mainnet"),
    ] {
        let mut document: serde_json::Value = serde_json::from_slice(MAINNET_MANIFEST).unwrap();
        document["network"] = serde_json::Value::String(network.into());
        document["params"] = serde_json::Value::String(params.into());
        let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(
            matches!(
                manifest.build(),
                Err(GenesisManifestError::Schedule(
                    crate::RuleScheduleError::ManifestUpgrades
                ))
            ),
            "{network} accepted the {params} genesis parameter override"
        );
    }
}

#[test]
fn calibration_is_required_and_matches_the_pinned_target() {
    let manifest = GenesisManifest::from_json(DEVELOPMENT_MANIFEST).unwrap();
    assert!(manifest.build().is_ok());

    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document
        .as_object_mut()
        .unwrap()
        .remove("difficulty_calibration");
    assert!(GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).is_err());

    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    let target = document["initial_target"].as_str().unwrap();
    document["initial_target"] = serde_json::Value::String(format!("0e{}", &target[2..]));
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::InitialTargetCalibration)
    ));
}

#[test]
fn validators_require_a_canonical_overlay_endpoint() {
    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["validators"][0]["overlay_endpoint_hex"] = serde_json::Value::String("00".into());
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::OverlayEndpoint)
    ));
}

#[test]
fn validators_require_a_bounded_commission() {
    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["validators"][0]["commission_bps"] = serde_json::Value::from(99);
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::CommissionBps)
    ));
}

#[test]
fn calibration_rejects_invalid_measurement_inputs_and_pow_limit() {
    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["difficulty_calibration"]["starting_bps"] = serde_json::Value::from(0);
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::DifficultyCalibration(
            DifficultyCalibrationError::StartingRate
        ))
    ));

    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["difficulty_calibration"]["starting_bps"] = serde_json::Value::from(51);
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::DifficultyCalibration(
            DifficultyCalibrationError::StartingRate
        ))
    ));

    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["difficulty_calibration"]["aggregate_hashes_per_second"] = serde_json::Value::from(50);
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::DifficultyCalibration(
            DifficultyCalibrationError::InsufficientHashrate
        ))
    ));

    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    let pow_limit = document["pow_limit"].as_str().unwrap();
    document["pow_limit"] = serde_json::Value::String(format!("0e{}", &pow_limit[2..]));
    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        manifest.build(),
        Err(GenesisManifestError::DifficultyCalibration(
            DifficultyCalibrationError::PowLimit
        ))
    ));
}
