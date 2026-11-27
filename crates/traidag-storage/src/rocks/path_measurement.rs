//! A short, repeatable measurement of what a cut reads and writes of the outputs map, on a store as
//! it stands: the same outputs spent and created each run, read the way the cut path reads them,
//! with nothing written. It shows within minutes what a change to the cut path's storage does.

use super::{FinalizedStateStoreError, StateWrite, StoreError, TraiDagStore, schema};
use std::time::{Duration, Instant};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    GenesisDescriptor, RuleSchedule,
    patricia::{
        Key, MapError, MapValue, Node, NodeReader, OverlayLimits, StateMap, diff_leaves, key_bit,
        maps::UTXO_MAP, released_nodes,
    },
};

const KEY_DOMAIN: &[u8] = b"TRAI_PATH_MEASUREMENT_KEY";

/// The outputs one measured cut spends and creates.
#[derive(Clone, Debug)]
pub struct MeasuredCut {
    pub spends: Vec<Key>,
    pub creates: Vec<Key>,
}

/// What one step of a measured cut took.
#[derive(Clone, Copy, Debug, Default)]
pub struct MeasuredStep {
    pub elapsed: Duration,
    /// Nodes the step produced or found: new nodes, released nodes or changed leaves.
    pub count: usize,
}

/// The steps of a cut, as the cut path takes them.
#[derive(Clone, Debug, Default)]
pub struct MeasuredCutSteps {
    pub paths: MeasuredStep,
    pub batch: MeasuredStep,
    pub released: MeasuredStep,
    pub changes: MeasuredStep,
    /// The check of the new nodes against the store on one thread, and as an install runs it.
    pub check: MeasuredStep,
    pub check_parallel: MeasuredStep,
}

/// Cold and warm reads for release expiry, measured in one batch and across workers.
#[derive(Clone, Copy, Debug, Default)]
pub struct MeasuredExpiry {
    pub height: u64,
    pub nodes: usize,
    pub taken_back: usize,
    pub one_batch: Duration,
    pub in_parts: Duration,
    pub one_batch_again: Duration,
    pub in_parts_again: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum PathMeasurementError {
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Map(#[from] MapError),
    #[error("the store holds another value under the key of a new state node")]
    Clash,
    #[error(
        "the lookups in parts and in one batch disagree on which released nodes were taken back"
    )]
    TakeBacks,
}

impl TraiDagStore {
    /// Outputs of the head's map to spend and new keys to create, the same for the same `seed`:
    /// a spend is the leaf a random key leads to, so spends fall across the map as a cut's do.
    /// Two keys that lead to one leaf spend it once, so there may be fewer spends than asked.
    pub fn measured_cut_for_measurement(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        spends: usize,
        creates: usize,
        seed: u64,
    ) -> Result<MeasuredCut, PathMeasurementError> {
        let view = self.finalized_state(genesis, rules)?;
        let reader = view.state_nodes();
        let root = view.state().utxo().root();
        let mut seen = std::collections::HashSet::new();
        let spends = (0..spends as u64)
            .map(|index| leaf_toward(&reader, root, random_key(seed, index)))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .filter(|key| seen.insert(*key))
            .collect();
        let creates = (0..creates as u64)
            .map(|index| random_key(seed ^ u64::MAX, index))
            .collect();
        Ok(MeasuredCut { spends, creates })
    }

    /// Takes the measured cut through the steps of the cut path against the head's outputs: its
    /// paths read ahead on `threads` threads as far as each change reads them, the batch that
    /// spends and creates, the walk for what it releases, the walk for the anchor changes and the
    /// check of its new nodes against the store. Nothing is written.
    pub fn measure_cut_for_measurement(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        cut: &MeasuredCut,
        threads: usize,
    ) -> Result<MeasuredCutSteps, PathMeasurementError> {
        let view = self.finalized_state(genesis, rules)?;
        let reader = view.state_nodes();
        let map = StateMap::from_root(UTXO_MAP, view.state().utxo().root());
        let mut steps = MeasuredCutSteps::default();

        let started = Instant::now();
        let keys: Vec<Key> = cut.spends.iter().chain(&cut.creates).copied().collect();
        let chunk = keys.len().div_ceil(threads.max(1)).max(1);
        std::thread::scope(|scope| {
            let workers: Vec<_> = keys
                .chunks(chunk)
                .map(|keys| {
                    let reader = view.state_nodes();
                    scope.spawn(move || {
                        keys.iter()
                            .try_for_each(|key| map.read_change_path(&reader, *key))
                    })
                })
                .collect();
            workers
                .into_iter()
                .try_for_each(|worker| worker.join().expect("a path reader panicked"))
        })?;
        steps.paths = MeasuredStep {
            elapsed: started.elapsed(),
            count: keys.len(),
        };

        let started = Instant::now();
        let changes = cut.spends.len() + cut.creates.len();
        let mut batch = map.batch_with_limits(
            &reader,
            OverlayLimits {
                max_nodes: changes.saturating_mul(64).max(1),
                max_changes: changes.saturating_mul(2).max(1),
            },
        )?;
        for key in &cut.spends {
            batch.remove(*key)?;
        }
        for (index, key) in cut.creates.iter().enumerate() {
            if batch.get(*key)?.is_none() {
                batch.insert(*key, created_value(index))?;
            }
        }
        let update = batch.finish()?;
        let mut written: Vec<StateWrite> = update
            .nodes()
            .map(|(id, bytes)| StateWrite::new(id, bytes.to_vec()))
            .collect();
        written.sort_by_key(StateWrite::key);
        steps.batch = MeasuredStep {
            elapsed: started.elapsed(),
            count: written.len(),
        };

        let install = WrittenReader {
            stored: &reader,
            written: &written,
        };
        let budget = written.len().saturating_mul(8).saturating_add(65_536);
        let started = Instant::now();
        let released = released_nodes(UTXO_MAP, &install, map.root(), update.root(), budget)?;
        steps.released = MeasuredStep {
            elapsed: started.elapsed(),
            count: released.len(),
        };

        let started = Instant::now();
        let leaves = diff_leaves(UTXO_MAP, &install, map.root(), update.root(), budget)?;
        steps.changes = MeasuredStep {
            elapsed: started.elapsed(),
            count: leaves.len(),
        };

        for (threads, step) in [(1, &mut steps.check), (8, &mut steps.check_parallel)] {
            let started = Instant::now();
            if self.state_records_clash(schema::CF_STATE_NODE, &written, threads)? {
                return Err(PathMeasurementError::Clash);
            }
            *step = MeasuredStep {
                elapsed: started.elapsed(),
                count: written.len(),
            };
        }
        Ok(steps)
    }

    /// Reads the head's outputs map down to the depth the node cache keeps apart, level by level
    /// on `threads` threads, so a measurement starts with what a node that has run for a while
    /// holds there; the number of nodes read.
    pub fn warm_shallow_nodes_for_measurement(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        threads: usize,
    ) -> Result<usize, PathMeasurementError> {
        let view = self.finalized_state(genesis, rules)?;
        let shallow = self.nodes().shallow_depth();
        let empty = UTXO_MAP.empty_root();
        let mut level = vec![view.state().utxo().root()];
        level.retain(|id| *id != empty);
        let mut read = 0;
        while !level.is_empty() {
            read += level.len();
            let chunk = level.len().div_ceil(threads.max(1)).max(1);
            let next = std::thread::scope(|scope| {
                let workers: Vec<_> = level
                    .chunks(chunk)
                    .map(|ids| {
                        let reader = view.state_nodes();
                        scope.spawn(move || -> Result<Vec<Hash384>, MapError> {
                            let mut children = Vec::new();
                            for id in ids {
                                let bytes = NodeReader::read_node(&reader, *id)?
                                    .ok_or(MapError::MissingNode)?;
                                if let Node::Branch { depth, left, right } =
                                    Node::decode(UTXO_MAP, *id, &bytes)?
                                    && depth < shallow
                                {
                                    children.extend(
                                        [left.hash, right.hash]
                                            .into_iter()
                                            .filter(|id| *id != empty),
                                    );
                                }
                            }
                            Ok(children)
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .map(|worker| worker.join().expect("a warming reader panicked"))
                    .collect::<Result<Vec<_>, _>>()
            })?;
            level = next.into_iter().flatten().collect();
        }
        Ok(read)
    }

    /// Reads what the expiry of the next release reads to find its nodes a later state took
    /// back, each way twice; `None` when no release waits. The ways must agree.
    pub fn measure_expiry_for_measurement(
        &self,
    ) -> Result<Option<MeasuredExpiry>, PathMeasurementError> {
        let Some((height, released)) = self.next_release()? else {
            return Ok(None);
        };
        let started = Instant::now();
        let one_batch = self.looked_up_take_backs(&released)?;
        let batch = started.elapsed();
        let started = Instant::now();
        let in_parts = self.taken_back_heights(&released)?;
        let parts = started.elapsed();
        let started = Instant::now();
        let again = self.looked_up_take_backs(&released)?;
        let batch_again = started.elapsed();
        let started = Instant::now();
        let parts_again = self.taken_back_heights(&released)?;
        let in_parts_again = started.elapsed();
        if in_parts != one_batch || again != one_batch || parts_again != one_batch {
            return Err(PathMeasurementError::TakeBacks);
        }
        Ok(Some(MeasuredExpiry {
            height,
            nodes: released.len(),
            taken_back: one_batch.iter().flatten().count(),
            one_batch: batch,
            in_parts: parts,
            one_batch_again: batch_again,
            in_parts_again,
        }))
    }
}

fn random_key(seed: u64, index: u64) -> Key {
    *sha384_domain_hash(KEY_DOMAIN, &[&seed.to_be_bytes(), &index.to_be_bytes()]).as_bytes()
}

/// A created output's value: any bytes of a leaf's size do, as nothing checks them here.
fn created_value(index: usize) -> MapValue {
    MapValue::new(vec![(index % 251) as u8; 64], 1)
}

/// The key of the leaf `key` leads to from `root`, following its bits where the map branches.
fn leaf_toward<R: NodeReader>(
    reader: &R,
    root: Hash384,
    key: Key,
) -> Result<Option<Key>, MapError> {
    let mut current = root;
    if current == UTXO_MAP.empty_root() {
        return Ok(None);
    }
    loop {
        let bytes = reader.read_node(current)?.ok_or(MapError::MissingNode)?;
        match Node::decode(UTXO_MAP, current, &bytes)? {
            Node::Leaf { key, .. } => return Ok(Some(key)),
            Node::Branch { depth, left, right } => {
                current = if key_bit(&key, depth) {
                    right.hash
                } else {
                    left.hash
                };
            }
            Node::Extension { child, .. } => current = child.hash,
        }
    }
}

/// The cut's new nodes in front of the store, as an install reads its predecessor.
struct WrittenReader<'a, R> {
    stored: &'a R,
    written: &'a [StateWrite],
}

impl<R: NodeReader> NodeReader for WrittenReader<'_, R> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        if let Ok(index) = self.written.binary_search_by_key(&id, StateWrite::key) {
            return Ok(Some(self.written[index].value().to_vec()));
        }
        self.stored.read_node(id)
    }
}
