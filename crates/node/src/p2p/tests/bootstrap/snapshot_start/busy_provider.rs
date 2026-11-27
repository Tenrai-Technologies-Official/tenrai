//! Bootstrap from the newest verified package while the only provider is busy or
//! still starting. Catch up to its exact head and state.

use super::*;
use tenrai_traidag::FinalizedHead;

/// Longer than a node waits for a connection to be set up.
const STALL: Duration = Duration::from_secs(20);
/// Long enough that the first requests of the node find nobody listening.
const LATE: Duration = Duration::from_secs(8);

/// The newest epoch end the provider serves a package for.
fn newest_end(provider: &Path) -> FinalizedHead {
    let chain = ChainStore::open(provider, &funded().manifest).unwrap();
    let served = load_served_snapshot_bridges(&chain, genesis_anchor(&chain)).unwrap();
    served
        .targets()
        .iter()
        .map(|target| target.head())
        .max_by_key(|head| head.height())
        .expect("the provider serves packages")
}

fn starts_from_the_newest_package(label: &str, run: Run) {
    trace();
    let provider = provider();
    let (_, genesis) = funded().manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let newest = newest_end(&provider);
    let (client, ran) = start_from(&provider, label, run);
    assert_eq!(
        ran.chain.recovery_snapshot_anchor(),
        Some(newest),
        "the node started from the newest package"
    );
    ran.matches_the_provider();
    drop(ran);
    let _ = std::fs::remove_dir_all(client);
    let _ = std::fs::remove_dir_all(provider);
}

#[test]
fn a_fresh_node_starts_from_a_provider_whose_store_is_busy_with_a_long_install() {
    starts_from_the_newest_package(
        "snapshot-start-stalled",
        Run {
            stalled: Some(STALL),
            ..Run::to_head(StorageConfig::pruned(1).unwrap())
        },
    );
}

#[test]
fn a_fresh_node_starts_from_a_provider_that_comes_up_after_it() {
    starts_from_the_newest_package(
        "snapshot-start-late",
        Run {
            provider_after: Some(LATE),
            ..Run::to_head(StorageConfig::default())
        },
    );
}
