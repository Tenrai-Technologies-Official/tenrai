use super::*;
use crate::rocks::install::{
    CertifiedCutInstallLimits, CertifiedCutRecordLimits, ExpectedFinalizedHead, StateWrite,
};
use crate::rocks::install_tests::{genesis, head_for, record_with_state, request, state};
use crate::{CommitBudgetLimits, CommitFootprint, LockIndexHead, LockIndexUpdate};
use std::convert::Infallible;
use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, UTXO_MAP};
use tenrai_traidag::patricia::{StateMap, ValidationLimits, WalkLimits};
use tenrai_traidag::{
    FinalizedHead, OutPoint, StateCommitment, UtxoMap, UtxoRecord, UtxoSource, ValueRoot,
};

const BATCH: usize = 2_048;
const KEEP_CUTS: u64 = 8;

fn limits() -> CertifiedCutInstallLimits {
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(200_000, 256 * 1024 * 1024),
        CommitFootprint::new(8, 8_192),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(200_000, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    CertifiedCutInstallLimits::new(budget, records, 8).unwrap()
}

fn with_utxo(template: StateCommitment, map: &UtxoMap, outputs: usize) -> StateCommitment {
    StateCommitment::new(
        template.protocol_version(),
        template.height(),
        ValueRoot::new(map.root(), outputs as u128 * 1_000),
        template.queue_root(),
        template.availability_queue_root(),
        BLOCK_STATUS_MAP.empty_root(),
        template.validator_registry_root(),
        template.key_registry_root(),
        template.stake_state_root(),
        template.pending_exit_root(),
        template.proposer_priority_root(),
        template.epoch_state_root(),
        template.emission_root(),
        template.emission_accounting_root(),
        template.daa_root(),
        template.settlement_root(),
        template.compute_root(),
        template.params_hash(),
    )
    .with_attendance_root(template.attendance_root())
}

fn coin(index: usize, generation: u32, height: u64) -> UtxoRecord {
    let transaction = sha384_domain_hash(
        DOMAIN,
        &[
            b"utxo",
            &(index as u64).to_be_bytes(),
            &generation.to_be_bytes(),
        ],
    );
    UtxoRecord::new(
        OutPoint {
            transaction_id: transaction,
            output_index: 0,
        },
        1_000,
        output_lock(index as u64),
        height,
        UtxoSource::Regular,
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn install(
    store: &TraiDagStore,
    head: &mut ExpectedFinalizedHead,
    map: &mut UtxoMap,
    generations: &mut [(u32, u64)],
    first: usize,
    length: usize,
    generation: u32,
    outputs: &mut usize,
) -> usize {
    let previous = FinalizedHead::decode_record(head.as_bytes()).unwrap();
    let height = previous.height() + 1;
    let reader = store.state_node_reader();
    // Match production UtxoStage with one batch per cut and limits per atomic spend.
    // A serial overlay would charge every intermediate path to one step.
    let mut overlay = map.batch(&reader);
    let mut index_update = LockIndexUpdate::default();
    for (index, slot) in generations.iter_mut().enumerate().skip(first).take(length) {
        overlay.begin();
        if generation > 0 {
            let old = coin(index, slot.0, slot.1);
            assert_eq!(overlay.remove(old.outpoint()).unwrap(), Some(old));
            index_update.spent.push((old, None));
        } else {
            *outputs += 1;
        }
        let created = coin(index, generation, height);
        overlay.insert(created).unwrap();
        index_update.created.push(created);
        *slot = (generation, height);
    }
    let update = overlay.finish().unwrap();
    let next = map.apply(&update).unwrap();
    let nodes = update
        .nodes()
        .map(|(id, bytes)| StateWrite::new(id, bytes.to_vec()))
        .collect::<Vec<_>>();
    let written = nodes.len();
    let next_state = with_utxo(
        state(height, identity().chain_id(), identity().params_hash(), 20),
        &next,
        *outputs,
    );
    let record = record_with_state(identity(), previous.cut_id(), height, 20, next_state);
    let install = request(record.clone(), head.clone(), nodes, Vec::new(), Vec::new());
    store.retain_state_history_from(height.saturating_sub(KEEP_CUTS), 0);
    store.install_certified_cut(&install, limits()).unwrap();
    store
        .apply_lock_index(
            LockIndexHead {
                height,
                cut_id: record.cut_id(),
                state_root: record.candidate().state().root(),
            },
            &index_update,
        )
        .unwrap();
    loop {
        if store
            .retire_lock_history_below(height.saturating_sub(KEEP_CUTS), 4_096)
            .unwrap()
            < 4_096
        {
            break;
        }
    }
    *head = head_for(&record);
    *map = next;
    written
}

fn live_tree(store: &TraiDagStore, map: &UtxoMap, path: &Path, phase: &str, population: usize) {
    let reader = store.state_node_reader();
    map.validate_structure(
        &reader,
        ValidationLimits {
            max_nodes: population * 4 + 1_024,
        },
    )
    .unwrap();
    let (mut nodes, mut bytes) = (0_u64, 0_u64);
    StateMap::from_root(UTXO_MAP, map.root())
        .visit_reachable_nodes(
            &reader,
            WalkLimits::new(population * 4 + 1_024, population * 4 + 1_024),
            |_, value| {
                nodes += 1;
                bytes += 48 + value.len() as u64;
                Ok::<_, Infallible>(())
            },
        )
        .unwrap();
    metadata(path, &format!("{phase}.active-trie-node-count"), nodes);
    metadata(
        path,
        &format!("{phase}.active-trie-logical-key-value-bytes"),
        bytes,
    );
    metadata(
        path,
        &format!("{phase}.state-history-floor"),
        store.state_history_floor(),
    );
    report::logical_column(store, path, schema::CF_STATE_NODE, phase);
    report::logical_column(store, path, schema::CF_STATE_RELEASE, phase);
    for column in [
        schema::CF_UTXO_BY_LOCK,
        schema::CF_INDEX_META,
        schema::CF_LOCK_HISTORY,
    ] {
        report::logical_column(store, path, column, phase);
    }
}

#[test]
#[ignore = "finite real-trie release/physical Rocks measurement; explicit owned root and serial release hardware run"]
fn bounded_state_churn_reports_active_history_and_blob_garbage_separately() {
    let population = count("TENRAI_STORAGE_PHYSICAL_UTXOS", 262_144, 16_384, 1_048_576);
    let rounds = count("TENRAI_STORAGE_PHYSICAL_STATE_ROUNDS", 8, 4, 16);
    assert!(population.is_multiple_of(BATCH * 4));
    let changed = population / 4;
    let path = directory("physical-state-churn");
    metadata(&path, "active-utxos", population);
    metadata(&path, "rounds", rounds);
    metadata(&path, "replaced-utxos-per-round", changed);
    metadata(&path, "maximum-mutated-outputs-per-install", BATCH * 2);
    metadata(&path, "retained-cuts", KEEP_CUTS);
    metadata(
        &path,
        "state-update-builder",
        "production UtxoBatch; default per-spend limits",
    );
    metadata(
        &path,
        "auxiliary-index",
        "live UTXO/lock balances plus accelerated eight-cut address history",
    );
    metadata(
        &path,
        "state-value-codec-bytes",
        coin(0, 0, 0).encode().len(),
    );
    metadata(&path, "consensus-signatures-validated", false);
    metadata(
        &path,
        "state-reader",
        "production disk reader; no all-history MemoryNodeStore",
    );
    metadata(
        &path,
        "flush-policy",
        "flush-only per round; production automatic compaction and GC",
    );
    let store = open(&path);
    let mut head = genesis(identity());
    store
        .initialize_genesis_head_for_test(head.clone())
        .unwrap();
    let anchor = FinalizedHead::decode_record(head.as_bytes()).unwrap();
    store
        .seed_lock_index(
            LockIndexHead {
                height: 0,
                cut_id: anchor.cut_id(),
                state_root: anchor.state_root(),
            },
            &[],
            true,
        )
        .unwrap();
    store.keep_recent_state_history_for_test();
    let mut map = UtxoMap::empty();
    let mut generations = vec![(0_u32, 0_u64); population];
    let (mut outputs, mut written) = (0, 0_u64);
    report::sample(&store, &path, "empty");
    for first in (0..population).step_by(BATCH) {
        written += install(
            &store,
            &mut head,
            &mut map,
            &mut generations,
            first,
            BATCH,
            0,
            &mut outputs,
        ) as u64;
    }
    let old_root = map.root();
    settle(&store, &path, "populated");
    live_tree(&store, &map, &path, "populated", population);
    for round in 1..=rounds {
        let first = ((round - 1) % 4) * changed;
        for offset in (0..changed).step_by(BATCH) {
            written += install(
                &store,
                &mut head,
                &mut map,
                &mut generations,
                first + offset,
                BATCH,
                round as u32,
                &mut outputs,
            ) as u64;
        }
        settle(&store, &path, &format!("round-{round}"));
    }
    // Advance the normal release planner beyond its retained window; no direct node deletions.
    for _ in 0..KEEP_CUTS + 2 {
        install(
            &store,
            &mut head,
            &mut map,
            &mut generations,
            0,
            0,
            0,
            &mut outputs,
        );
    }
    assert!(
        !store.state_node_on_disk_for_measurement(old_root).unwrap(),
        "an old root below the released window must not remain logically live"
    );
    assert_eq!(outputs, population);
    assert_eq!(
        map.total(&store.state_node_reader()).unwrap(),
        population as u128 * 1_000
    );
    for index in [0, population / 2, population - 1] {
        let expected = coin(index, generations[index].0, generations[index].1);
        assert_eq!(
            map.get(&store.state_node_reader(), expected.outpoint())
                .unwrap(),
            Some(expected)
        );
    }
    metadata(&path, "state-nodes-written", written);
    settle(&store, &path, "released");
    live_tree(&store, &map, &path, "released", population);
    let root = map.root();
    drop(store);
    let reopened = open(&path);
    let map = UtxoMap::from_root(root);
    live_tree(&reopened, &map, &path, "cold-reopen", population);
    settle(&reopened, &path, "cold-reopen");
    metadata(&path, "measurement-finished", true);
}

#[test]
fn full_measurement_batch_replaces_coins_under_default_per_spend_limits() {
    let population = BATCH * 8;
    let mut memory = tenrai_traidag::UtxoMemoryNodeStore::default();
    let mut map = UtxoMap::empty();
    let mut populate = map.batch(&memory);
    for index in 0..population {
        populate.begin();
        populate.insert(coin(index, 0, 1)).unwrap();
    }
    let update = populate.finish().unwrap();
    map = map.apply_to_memory_store(&mut memory, &update).unwrap();
    let old_root = map.root();
    let mut replace = map.batch(&memory);
    for index in 0..BATCH {
        replace.begin();
        let original = coin(index, 0, 1);
        assert_eq!(replace.remove(original.outpoint()).unwrap(), Some(original));
        replace.insert(coin(index, 1, 2)).unwrap();
    }
    let update = replace.finish().unwrap();
    map = map.apply_to_memory_store(&mut memory, &update).unwrap();
    assert_ne!(map.root(), old_root);
    assert_eq!(map.total(&memory).unwrap(), population as u128 * 1_000);
    let reopened = UtxoMap::from_root(map.root());
    reopened
        .validate_structure(
            &memory,
            ValidationLimits {
                max_nodes: population * 4,
            },
        )
        .unwrap();
    for index in 0..population {
        let expected = if index < BATCH {
            coin(index, 1, 2)
        } else {
            coin(index, 0, 1)
        };
        assert_eq!(
            reopened.get(&memory, expected.outpoint()).unwrap(),
            Some(expected)
        );
        if index < BATCH {
            assert_eq!(
                reopened.get(&memory, coin(index, 0, 1).outpoint()).unwrap(),
                None
            );
        }
    }
}
