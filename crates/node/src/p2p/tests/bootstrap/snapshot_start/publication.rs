use super::*;
use crate::chain::snapshot_limits::bootstrap_package_limits;
use tenrai_traidag_storage::BootstrapBundlePackage;

fn sync_files(root: &Path) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sync_files(&path);
        } else {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .sync_all()
                .unwrap();
        }
    }
}

/// Republishes a copy of the already checked local export; directory visibility alone is not enough.
pub(super) fn restore_written(provider: &Path, manifest: &GenesisManifest, height: u64) {
    let chain = ChainStore::open(provider, manifest).unwrap();
    let source = provider.join(WRITTEN).join(package(height));
    let limits = bootstrap_package_limits().unwrap();
    let checked =
        BootstrapBundlePackage::open(&source, chain.genesis(), chain.rules(), limits).unwrap();
    let commitment = checked.manifest_commitment();
    drop(checked);
    let staging = provider.join("republished-package");
    copy_tree(&source, &staging);
    sync_files(&staging);
    let destination = provider.join(PACKAGES).join(package(height));
    let _publication = chain.store().retention_package_lifecycle().unwrap();
    tenrai_platform::install_directory_durably(&staging, &destination).unwrap();
    let restored =
        BootstrapBundlePackage::open(&destination, chain.genesis(), chain.rules(), limits).unwrap();
    assert_eq!(restored.manifest_commitment(), commitment);
    chain
        .store()
        .record_retention_package_install(height, commitment)
        .unwrap();
}

/// The ordinary authenticated Hello releases the package before a fixture removes its directory.
/// Waiting for client height alone can leave the previous two package leases active.
pub(super) async fn await_transfer_release(source: &NodeHost) {
    let chain = source.chain_store().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let held = chain.store().retained_transfer_packages().unwrap();
        if held.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the caught-up client did not acknowledge package leases {held:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
