//! A snapshot must retain the DAA state of each earlier anchor still eligible
//! for work registration.

use super::*;

#[test]
fn a_node_started_from_a_package_resolves_the_anchors_just_below_it() {
    trace();
    let provider = provider();
    let manifest = funded().manifest;
    let (rules, genesis) = manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-anchors",
        Run::to_head(StorageConfig::pruned(1).unwrap()),
    );
    let snapshot = ran
        .chain
        .recovery_snapshot_anchor()
        .expect("the node started from a package")
        .height();
    let window = rules
        .at(snapshot)
        .operating_work()
        .registration_window_heights();
    let served = ChainStore::open(&provider, &manifest).unwrap();
    for height in snapshot + 1 - window..snapshot {
        let cut_id = served
            .store()
            .finalized_locator_at(served.genesis(), served.rules(), height)
            .unwrap()
            .expect("the provider finalized that height")
            .cut_id();
        let anchor = ran
            .chain
            .store()
            .finalized_anchor_by_work_ref(genesis.descriptor(), rules, cut_id)
            .unwrap_or_else(|error| panic!("the anchor at {height} does not resolve: {error}"));
        assert!(anchor.is_some(), "the node holds no anchor at {height}");
    }
    drop((ran, served));
    let _ = std::fs::remove_dir_all(client);
}
