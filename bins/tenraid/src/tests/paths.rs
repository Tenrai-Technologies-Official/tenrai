use super::*;
use tenrai_node::CHAIN_DATABASE_DIRECTORY;

fn scratch(label: &str) -> PathBuf {
    let stamp = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    std::env::temp_dir().join(format!("tenraid-{label}-{stamp}"))
}

fn args(network: Option<TraiDagNetwork>, manifest: Option<PathBuf>) -> ChainArgs {
    ChainArgs {
        network,
        manifest,
        data_dir: Some(PathBuf::from("data")),
    }
}

#[test]
fn development_runs_on_the_built_in_manifest() {
    let chain = Chain::locate(&args(Some(TraiDagNetwork::Development), None)).unwrap();
    assert_eq!(chain.network, TraiDagNetwork::Development);
    assert_eq!(
        chain.files(Reset::Database),
        [
            Path::new("data").join(".traidag-bridge-path"),
            Path::new("data").join(CHAIN_DATABASE_DIRECTORY),
            Path::new("data").join("snapshots"),
            Path::new("data").join("traidag.active"),
            Path::new("data").join("traidag.snapshot-recovery"),
            Path::new("data").join(".traidag.snapshot-recovery.tmp"),
            Path::new("data").join("traidag.store-retirement"),
            Path::new("data").join(".traidag.store-retirement.tmp"),
            Path::new("data").join("traidag.slots"),
            Path::new("data").join("traidag.history"),
            Path::new("data").join("traidag.history-check"),
            Path::new("data").join(".traidag.history-check.tmp"),
            Path::new("data").join("traidag.package-return"),
            Path::new("data").join(".traidag.package-return.tmp"),
        ]
    );
}

#[test]
fn testnets_need_a_manifest_and_mainnet_is_built_in() {
    for network in [TraiDagNetwork::Testnet, TraiDagNetwork::Testnet100] {
        let error = Chain::locate(&args(Some(network), None)).err().unwrap();
        assert!(error.to_string().contains("--manifest"), "{error}");
    }
    for network in [None, Some(TraiDagNetwork::Mainnet)] {
        assert_eq!(
            Chain::locate(&args(network, None)).unwrap().network,
            TraiDagNetwork::Mainnet
        );
    }
}

#[test]
fn the_built_in_mainnet_manifest_matches_the_compiled_anchors() {
    let chain = Chain::locate(&args(Some(TraiDagNetwork::Mainnet), None)).unwrap();
    let (_, genesis) = chain.manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    assert_eq!(
        descriptor.genesis_id().to_hex(),
        include_str!("../../../../config/mainnet.genesis-id").trim(),
        "config/mainnet.genesis-id has to follow every change of the mainnet genesis"
    );
    assert_eq!(
        descriptor.chain_id().to_hex(),
        include_str!("../../../../config/mainnet.chain-id").trim()
    );
}

#[test]
fn the_manifest_decides_the_network_and_the_flag_must_agree() {
    let path = scratch("manifest").with_extension("json");
    std::fs::write(&path, DEVELOPMENT_MANIFEST).unwrap();
    assert_eq!(
        Chain::locate(&args(None, Some(path.clone())))
            .unwrap()
            .network,
        TraiDagNetwork::Development
    );
    let error = Chain::locate(&args(Some(TraiDagNetwork::Testnet), Some(path.clone())))
        .err()
        .unwrap();
    assert!(error.to_string().contains("does not match"), "{error}");
    let _ = std::fs::remove_file(path);
}

#[test]
fn each_network_gets_its_own_default_data_directory() {
    let development = default_data_dir(TraiDagNetwork::Development).unwrap();
    let testnet = default_data_dir(TraiDagNetwork::Testnet).unwrap();
    assert!(development.ends_with("development"));
    assert!(testnet.ends_with("testnet"));
    assert_eq!(development.parent(), testnet.parent());
}

fn foreign_mainnet_manifest() -> PathBuf {
    let mut manifest: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    manifest["network"] = serde_json::Value::String("mainnet".into());
    for allocation in manifest["allocations"].as_array_mut().unwrap() {
        let address = allocation["address"].as_str().unwrap().to_owned();
        allocation["address"] = serde_json::Value::String(mainnet_address(&address));
    }
    for validator in manifest["validators"].as_array_mut().unwrap() {
        for field in ["owner_address", "reward_address", "self_bond_address"] {
            let address = validator[field].as_str().unwrap().to_owned();
            validator[field] = serde_json::Value::String(mainnet_address(&address));
        }
    }
    let path = scratch("mainnet").with_extension("json");
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    path
}

fn mainnet_address(value: &str) -> String {
    tenrai_primitives::Address::parse(value)
        .unwrap()
        .address
        .to_text(tenrai_primitives::AddressNetwork::Mainnet)
}

#[test]
fn a_foreign_mainnet_manifest_is_refused_before_storage_opens() {
    let path = foreign_mainnet_manifest();
    let data_dir = scratch("mainnet-store");
    let chain = Chain::locate(&ChainArgs {
        network: Some(TraiDagNetwork::Mainnet),
        manifest: Some(path.clone()),
        data_dir: Some(data_dir.clone()),
    })
    .unwrap();
    let error = chain
        .open(StorageConfig::default())
        .err()
        .expect("a foreign mainnet manifest is refused");
    assert!(
        error
            .to_string()
            .contains("does not match this build's compiled anchor"),
        "unexpected mainnet startup failure: {error}"
    );
    assert!(
        !data_dir.exists(),
        "an untrusted mainnet manifest must not open storage"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&data_dir);
}

/// Every file a reset may delete, plus a validator overlay key that must survive.
fn populated(label: &str) -> (Chain, PathBuf) {
    let data_dir = scratch(label);
    let chain = Chain::locate(&ChainArgs {
        network: Some(TraiDagNetwork::Development),
        manifest: None,
        data_dir: Some(data_dir.clone()),
    })
    .unwrap();
    let database = data_dir.join(CHAIN_DATABASE_DIRECTORY);
    std::fs::create_dir_all(&database).unwrap();
    std::fs::write(database.join("CURRENT"), b"MANIFEST-000001").unwrap();
    std::fs::write(data_dir.join(".traidag-bridge-path"), b"old bridge path").unwrap();
    std::fs::create_dir_all(
        data_dir
            .join("snapshots")
            .join("height-00000000000000000511"),
    )
    .unwrap();
    std::fs::write(data_dir.join("traidag.active"), b"old selector").unwrap();
    std::fs::write(data_dir.join("traidag.snapshot-recovery"), b"old recovery").unwrap();
    std::fs::write(
        data_dir.join(".traidag.snapshot-recovery.tmp"),
        b"old recovery temporary",
    )
    .unwrap();
    std::fs::write(data_dir.join("traidag.store-retirement"), b"old retirement").unwrap();
    std::fs::write(
        data_dir.join(".traidag.store-retirement.tmp"),
        b"old retirement temporary",
    )
    .unwrap();
    let slot = data_dir
        .join("traidag.slots")
        .join("snapshot-01010101010101010101010101010101");
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::write(slot.join("CURRENT"), b"MANIFEST-000001").unwrap();
    let history = data_dir.join("traidag.history").join("history-07");
    std::fs::create_dir_all(&history).unwrap();
    std::fs::write(history.join("CURRENT"), b"MANIFEST-000001").unwrap();
    std::fs::write(data_dir.join("traidag.history-check"), b"old history check").unwrap();
    std::fs::write(
        data_dir.join(".traidag.history-check.tmp"),
        b"old history check temporary",
    )
    .unwrap();
    std::fs::write(data_dir.join("traidag.package-return"), b"old return").unwrap();
    std::fs::write(
        data_dir.join(".traidag.package-return.tmp"),
        b"old return temporary",
    )
    .unwrap();
    let overlay = data_dir.join("network").join("validator-overlay");
    std::fs::create_dir_all(&overlay).unwrap();
    std::fs::write(overlay.join("host.key"), b"overlay").unwrap();
    for path in chain
        .files(Reset::PeerBook)
        .into_iter()
        .chain(chain.files(Reset::Identity))
    {
        std::fs::write(path, b"x").unwrap();
    }
    (chain, data_dir)
}

fn exists(chain: &Chain, reset: Reset) -> bool {
    chain.files(reset).iter().all(|path| path.exists())
}

#[test]
fn each_reset_deletes_only_its_own_files() {
    for reset in [Reset::Database, Reset::PeerBook, Reset::Identity] {
        let (chain, data_dir) = populated("reset");
        let deleted = chain.reset(reset).unwrap();
        let listed = chain.files(reset);
        assert_eq!(deleted.len(), listed.len());
        for path in &listed {
            assert!(
                deleted
                    .iter()
                    .any(|deleted| deleted.file_name() == path.file_name()),
                "{reset:?} did not delete {}",
                path.display()
            );
        }
        for other in [Reset::Database, Reset::PeerBook, Reset::Identity] {
            assert_eq!(
                exists(&chain, other),
                other != reset,
                "{reset:?} touched {other:?}"
            );
        }
        assert!(
            data_dir
                .join("network")
                .join("validator-overlay")
                .join("host.key")
                .exists()
        );
        assert!(chain.reset(reset).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}

#[test]
fn database_reset_refuses_a_running_node() {
    let data_dir = scratch("reset-lock");
    let chain = Chain::locate(&ChainArgs {
        network: Some(TraiDagNetwork::Development),
        manifest: None,
        data_dir: Some(data_dir.clone()),
    })
    .unwrap();
    let running = chain.open(StorageConfig::default()).unwrap();

    let error = chain.reset(Reset::Database).unwrap_err();
    assert!(error.to_string().contains("already used"), "{error}");

    drop(running);
    assert!(
        chain.reset(Reset::Database).unwrap().iter().any(|path| {
            path.file_name() == Some(std::ffi::OsStr::new(CHAIN_DATABASE_DIRECTORY))
        })
    );
    let _ = std::fs::remove_dir_all(data_dir);
}

#[test]
fn inspection_never_initializes_a_missing_store() {
    let dir = scratch("inspect");
    let chain = Chain::locate(&ChainArgs {
        network: Some(TraiDagNetwork::Development),
        manifest: None,
        data_dir: Some(dir.clone()),
    })
    .unwrap();
    let inspect = || TraiDagChainStore::inspect_head(&dir, &chain.manifest);
    assert!(inspect().is_err());
    assert!(!dir.exists());
    std::fs::create_dir(&dir).unwrap();
    assert!(inspect().is_err());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let running = chain.open(StorageConfig::default()).unwrap();
    let head = running.finalized_head().unwrap();
    assert!(inspect().is_err());
    drop(running);
    assert_eq!(inspect().unwrap(), head);
    let database = dir.join(CHAIN_DATABASE_DIRECTORY);
    std::fs::rename(&database, dir.join("held")).unwrap();
    assert!(inspect().is_err());
    assert!(!database.exists());
    std::fs::remove_dir_all(dir).unwrap();
}
