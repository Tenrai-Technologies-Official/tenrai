//! Bootstrap with a peer out of reach among the known ones, long after most packages are gone.

use super::*;

/// A download asks for a package this long before it gives up on peers it cannot reach. The walk
/// to the newest package may not spend it at every epoch end on the way.
const RETRY_ROUNDS: Duration = Duration::from_secs(61);

#[test]
fn a_peer_out_of_reach_does_not_hold_up_a_fresh_node() {
    trace();
    let provider = provider();
    let manifest = funded().manifest;
    let (_, genesis) = manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let ends = {
        let chain = ChainStore::open(&provider, &manifest).unwrap();
        epoch_ends(&chain, HEIGHT)
    };
    let (newest, gone) = ends.split_last().unwrap();
    for height in gone {
        let _ = std::fs::remove_dir_all(provider.join(PACKAGES).join(package(*height)));
    }

    let started = Instant::now();
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-unreachable",
        Run {
            unreachable_peer: true,
            ..Run::to_head(StorageConfig::default())
        },
    );
    let took = started.elapsed();
    assert_eq!(
        ran.chain
            .recovery_snapshot_anchor()
            .map(|head| head.height()),
        Some(*newest)
    );
    assert!(
        took < RETRY_ROUNDS,
        "the start took {took:?} past {} epoch ends without a package",
        gone.len()
    );
    ran.matches_the_provider();
    drop(ran);
    let _ = std::fs::remove_dir_all(client);
    let _ = std::fs::remove_dir_all(provider);
}
