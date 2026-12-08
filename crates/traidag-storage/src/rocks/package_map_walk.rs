//! Reuse unchanged subtrees from an earlier package. Read missing or invalid
//! subtrees from RocksDB.

use super::earlier_nodes::EarlierNodes;
use super::finalized_state::StateNodeScanReader;
use super::read_ahead::with_readers_ahead;
use super::snapshot_export::{SnapshotExportError, walk_map_frames, walk_map_frames_beside};
use crate::BootstrapBundlePackage;
use std::sync::OnceLock;
use std::time::Instant;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    SnapshotFrame, SnapshotNamespace, SnapshotStateNodeLimits, patricia::StateMap,
};

/// Readers of a map walk. Between cuts all of them read, while a cut reads two of them (see
/// `walk_turn`). Beside an earlier package they read only what that package lacks: they idle when
/// it is recent and are all needed when it is old: beside a package 100,000 cuts old, an export
/// on a slow disk read with two readers for more than seven hours while the disk was 59 % busy.
const READERS: usize = 6;

pub(super) struct PackageMapWalk<'a> {
    pub(super) map: &'a StateMap,
    pub(super) namespace: SnapshotNamespace,
    pub(super) limits: SnapshotStateNodeLimits,
    pub(super) earlier: Option<&'a BootstrapBundlePackage>,
}

impl PackageMapWalk<'_> {
    /// Hands out the map's nodes in the order of its walk.
    pub(super) fn run(
        self,
        reader: &StateNodeScanReader<'_>,
        height: u64,
        push: &mut dyn FnMut(SnapshotFrame) -> Result<(), SnapshotExportError>,
    ) -> Result<tenrai_traidag::patricia::WalkStats, SnapshotExportError> {
        let Self {
            map,
            namespace,
            limits,
            earlier,
        } = self;
        let started = Instant::now();
        let (config, root) = (map.config(), map.root());
        let held = earlier.and_then(|package| match EarlierNodes::of(package, namespace) {
            Ok(held) => Some((package, held)),
            Err(error) => {
                tracing::warn!(
                    height,
                    ?namespace,
                    %error,
                    "snapshot package: the earlier package fails its checks; this map comes from the store alone"
                );
                None
            }
        });
        let filter_millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let failed = OnceLock::new();
        let (walked, reused) = match &held {
            Some((package, held)) => {
                // Once the earlier package ends early, the readers read what it was to supply too.
                let elsewhere = |id: Hash384| failed.get().is_none() && held.may_hold(id);
                let elsewhere = Some(&elsewhere as &(dyn Fn(Hash384) -> bool + Sync));
                with_readers_ahead(config, root, reader, READERS, elsewhere, |ahead| {
                    let earlier = package.namespace_nodes(namespace, &failed);
                    walk_map_frames_beside(map, ahead, limits, earlier, push)
                })?
            }
            None => {
                let walked = with_readers_ahead(config, root, reader, READERS, None, |ahead| {
                    walk_map_frames(map, ahead, limits, push)
                })?;
                (walked, 0)
            }
        };
        if let Some(error) = failed.get() {
            tracing::warn!(
                height,
                ?namespace,
                %error,
                from_the_earlier_package = reused,
                "snapshot package: the earlier package ended early; the rest of this map came from the store"
            );
        }
        tracing::info!(
            height,
            ?namespace,
            nodes = walked.node_count(),
            from_the_earlier_package = reused,
            filter_bytes = held.as_ref().map_or(0, |(_, held)| held.bytes()),
            filter_millis,
            leaves = walked.leaf_count(),
            seconds = started.elapsed().as_secs(),
            "snapshot package: map walked"
        );
        Ok(walked)
    }
}
