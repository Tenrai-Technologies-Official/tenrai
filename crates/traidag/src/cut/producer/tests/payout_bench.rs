use crate::patricia::NodeReader;
use crate::{OutPoint, UtxoMap, UtxoRecord, UtxoSource};
use std::collections::BTreeMap;
use std::time::Instant;
use tenrai_primitives::{Hash384, SpendLock};

#[derive(Default)]
struct Nodes {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, crate::patricia::MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

fn reward(index: u32) -> UtxoRecord {
    let mut transaction_id = [0_u8; 48];
    transaction_id[..4].copy_from_slice(&index.to_be_bytes());
    transaction_id[47] = 0x5a;
    let mut lock = [0_u8; 40];
    lock[..4].copy_from_slice(&index.to_be_bytes());
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384(transaction_id),
            output_index: 0,
        },
        1_000 + u128::from(index),
        SpendLock::key_mldsa65(lock).unwrap(),
        1,
        UtxoSource::StakeReward,
    )
    .unwrap()
}

/// Fills a map with `count` unrelated outputs so payouts land in a realistic tree.
fn populated(count: u32) -> (UtxoMap, Nodes) {
    let mut nodes = Nodes::default();
    let mut map = UtxoMap::empty();
    let mut batch = Vec::with_capacity(count as usize);
    for index in 0..count {
        let mut transaction_id = [0_u8; 48];
        transaction_id[..4].copy_from_slice(&index.to_be_bytes());
        transaction_id[46] = 0xc3;
        let mut lock = [0_u8; 40];
        lock[..4].copy_from_slice(&index.to_be_bytes());
        lock[39] = 0xc3;
        batch.push(
            UtxoRecord::new(
                OutPoint {
                    transaction_id: Hash384(transaction_id),
                    output_index: 0,
                },
                7,
                SpendLock::key_mldsa65(lock).unwrap(),
                0,
                UtxoSource::Genesis,
            )
            .unwrap(),
        );
    }
    for chunk in batch.chunks(1_024) {
        let update = {
            let mut overlay = map.overlay(&nodes);
            for record in chunk {
                overlay.insert(*record).unwrap();
            }
            overlay.finish().unwrap()
        };
        for (id, bytes) in update.nodes() {
            nodes.nodes.insert(id, bytes.to_vec());
        }
        map = map.apply(&update).unwrap();
    }
    (map, nodes)
}

fn one_by_one(map: &UtxoMap, nodes: &Nodes, rewards: &[UtxoRecord]) -> (usize, u128) {
    let started = Instant::now();
    let mut staged: BTreeMap<Hash384, Vec<u8>> = BTreeMap::new();
    let mut map = map.clone();
    for record in rewards {
        let reader = Staged {
            base: nodes,
            staged: &staged,
        };
        let update = map.insert(&reader, *record).unwrap();
        for (id, bytes) in update.nodes() {
            staged.insert(id, bytes.to_vec());
        }
        map = map.apply(&update).unwrap();
    }
    (staged.len(), started.elapsed().as_micros())
}

fn batched(map: &UtxoMap, nodes: &Nodes, rewards: &[UtxoRecord]) -> (usize, u128) {
    let started = Instant::now();
    let mut overlay = map.overlay(nodes);
    for record in rewards {
        overlay.insert(*record).unwrap();
    }
    let update = overlay.finish().unwrap();
    (update.node_count(), started.elapsed().as_micros())
}

struct Staged<'a> {
    base: &'a Nodes,
    staged: &'a BTreeMap<Hash384, Vec<u8>>,
}

impl NodeReader for Staged<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, crate::patricia::MapError> {
        if let Some(bytes) = self.staged.get(&id) {
            return Ok(Some(bytes.clone()));
        }
        self.base.read_node(id)
    }
}

#[test]
#[ignore = "measurement"]
fn stake_payout_batch_cost() {
    let (map, nodes) = populated(65_536);
    println!("seeded outputs: 65,536");
    println!("payouts  one-by-one nodes/us      batched nodes/us");
    for count in [256_u32, 512, 1_024, 2_048] {
        let rewards: Vec<_> = (0..count).map(reward).collect();
        let (single_nodes, single_us) = one_by_one(&map, &nodes, &rewards);
        let (batch_nodes, batch_us) = batched(&map, &nodes, &rewards);
        println!(
            "{count:>7}  {single_nodes:>10} / {single_us:>6}  {batch_nodes:>10} / {batch_us:>6}"
        );
    }
}
