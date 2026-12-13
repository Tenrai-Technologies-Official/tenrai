use super::*;
use crate::p2p::bootstrap_server::{PackageCheck, PackageTrust, check_waiting_package};

/// Removes the directory a failed check moved packages to, beside the registry.
struct SetAside(PathBuf);

impl Drop for SetAside {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_aside_root(registry: &PackageRegistry) -> SetAside {
    let mut name = registry.path.file_name().unwrap().to_owned();
    name.push(".rejected");
    SetAside(registry.path.with_file_name(name))
}

fn trust(fixture: &Fixture) -> PackageTrust<'_> {
    PackageTrust {
        heads: std::slice::from_ref(&fixture.checkpoint),
        committees: &[],
    }
}

fn load(registry: &PackageRegistry, fixture: &Fixture) -> BootstrapPackageResponder {
    BootstrapPackageResponder::load_with_verified_snapshot_bridges(
        &registry.path,
        fixture.rules,
        fixture.genesis.descriptor(),
        trust(fixture),
        fixture.package_limits,
        std::iter::empty(),
        &[],
    )
    .unwrap()
}

fn check(registry: &PackageRegistry, fixture: &Fixture, path: &std::path::Path) -> PackageCheck {
    check_stopping(registry, fixture, path, &std::sync::Arc::default())
}

fn check_stopping(
    registry: &PackageRegistry,
    fixture: &Fixture,
    path: &std::path::Path,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> PackageCheck {
    check_waiting_package(
        &registry.path,
        path,
        fixture.rules,
        fixture.genesis.descriptor(),
        trust(fixture),
        crate::p2p::bootstrap_server::CheckLimits {
            package: fixture.package_limits,
            semantic: fixture.semantic_limits,
        },
        stop,
    )
    .unwrap()
}

#[test]
fn a_package_from_elsewhere_is_served_only_after_its_check() {
    let fixture = fixture("waiting-checked");
    let registry = package_registry("waiting-checked");
    place_in_registry(&registry, &fixture, "checkpoint-1");

    let waiting = load(&registry, &fixture);
    assert!(
        waiting.targets().next().is_none(),
        "loading serves no package this node has not checked"
    );
    let [path] = waiting.waiting_packages() else {
        panic!("the package waits: {:?}", waiting.waiting_packages());
    };
    let checked = check(&registry, &fixture, path);
    assert!(
        matches!(checked, PackageCheck::Checked { height, .. } if height == fixture.checkpoint.head().height()),
        "{checked:?}"
    );

    let served = load(&registry, &fixture);
    assert_eq!(
        served.targets().collect::<Vec<_>>(),
        vec![fixture.checkpoint.head()]
    );
    assert!(served.waiting_packages().is_empty());
}

#[test]
fn a_checked_directory_without_an_installation_waits_for_full_verification() {
    let fixture = fixture("waiting-install");
    let registry = package_registry("waiting-install");
    place_in_registry(&registry, &fixture, "checkpoint-1");
    let path = registry.path.join("checkpoint-1").canonicalize().unwrap();
    let chain = TraiDagChainStore::open(&fixture.source_path, &manifest()).unwrap();
    let store = chain.store();
    let reload = || {
        load(&registry, &fixture)
            .require_installations(store)
            .unwrap()
    };
    let PackageCheck::Checked {
        height, manifest, ..
    } = check(&registry, &fixture, &path)
    else {
        panic!("fixture did not verify");
    };

    let waiting = reload();
    assert!(waiting.retention_package().is_none());
    assert_eq!(waiting.waiting_packages(), std::slice::from_ref(&path));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    assert!(matches!(
        check_stopping(&registry, &fixture, &path, &stop),
        PackageCheck::Later
    ));
    assert!(matches!(
        check(&registry, &fixture, &path),
        PackageCheck::Checked { .. }
    ));
    store
        .record_retention_package_install(height, manifest)
        .unwrap();
    assert_eq!(
        reload().retention_package(),
        Some((fixture.checkpoint.head(), manifest))
    );

    store
        .record_retention_package_install(height, Hash384([19; 48]))
        .unwrap();
    let conflict = reload();
    assert!(conflict.retention_package().is_none());
    assert!(conflict.waiting_packages().is_empty());
    store.reject_retention_provider(height, manifest).unwrap();
    store
        .record_retention_package_install(height, manifest)
        .unwrap();
    let rejected = reload();
    assert!(rejected.retention_package().is_none());
    assert!(rejected.waiting_packages().is_empty());
}

#[test]
fn a_package_that_is_not_the_state_it_names_is_set_aside_and_never_served() {
    let fixture = fixture("waiting-damaged");
    let registry = package_registry("waiting-damaged");
    let rejected = set_aside_root(&registry);
    place_in_registry(&registry, &fixture, "checkpoint-1");
    let placed = registry.path.join("checkpoint-1");
    let segment = std::fs::read_dir(placed.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = std::fs::read(&segment).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&segment, bytes).unwrap();

    let waiting = load(&registry, &fixture);
    let [path] = waiting.waiting_packages() else {
        panic!(
            "the damaged package loads and waits: {:?}",
            waiting.waiting_packages()
        );
    };
    let checked = check(&registry, &fixture, path);
    let PackageCheck::Rejected { set_aside, .. } = checked else {
        panic!("a damaged package passed its check: {checked:?}");
    };
    assert!(set_aside.is_dir() && set_aside.starts_with(rejected.0.canonicalize().unwrap()));
    assert!(!placed.exists(), "the damaged package left the registry");

    let after = load(&registry, &fixture);
    assert!(after.targets().next().is_none());
    assert!(after.waiting_packages().is_empty());
}

#[test]
fn a_check_the_node_stops_ends_at_once_and_leaves_the_package_waiting_in_place() {
    let fixture = fixture("waiting-stopped");
    let registry = package_registry("waiting-stopped");
    let rejected = set_aside_root(&registry);
    place_in_registry(&registry, &fixture, "checkpoint-1");
    let waiting = load(&registry, &fixture);
    let [path] = waiting.waiting_packages() else {
        panic!("the package waits: {:?}", waiting.waiting_packages());
    };

    let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let asked = std::time::Instant::now();
    let checked = check_stopping(&registry, &fixture, path, &stopped);
    assert!(matches!(checked, PackageCheck::Later), "{checked:?}");
    assert!(asked.elapsed() < std::time::Duration::from_secs(10));
    assert!(
        path.exists() && !rejected.0.exists(),
        "a stop sets nothing aside"
    );

    let again = load(&registry, &fixture);
    assert_eq!(
        again.waiting_packages().len(),
        1,
        "it waits for the next check"
    );
    assert!(again.targets().next().is_none());
}
