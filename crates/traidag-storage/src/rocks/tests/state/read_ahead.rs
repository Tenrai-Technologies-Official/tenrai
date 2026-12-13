use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tenrai_traidag::patricia::maps::UTXO_MAP;
use tenrai_traidag::patricia::walk::{WalkError, WalkLimits, WalkStats};
use tenrai_traidag::patricia::{Key, MapValue, MemoryNodeStore, StateMap};

/// A map of many keys in memory, how often each way it was read, and what it may refuse.
struct Grown {
    store: MemoryNodeStore,
    map: StateMap,
    reads: AtomicU64,
    missing: Option<Hash384>,
    failing: Option<Hash384>,
    panicking: Option<Hash384>,
    damaged: Option<(Hash384, Vec<u8>)>,
}

impl NodeReader for Grown {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.missing == Some(id) {
            return Ok(None);
        }
        if self.failing == Some(id) {
            return Err(MapError::Reader("the disk failed".to_owned()));
        }
        assert!(self.panicking != Some(id), "this reader dies here");
        if let Some((damaged, bytes)) = &self.damaged
            && *damaged == id
        {
            return Ok(Some(bytes.clone()));
        }
        self.store.read_node(id)
    }
}

fn key_of(number: u32) -> Key {
    tenrai_primitives::sha384_domain_hash(b"read ahead test", &[&number.to_be_bytes()]).0
}

fn grown(keys: u32) -> Grown {
    let mut store = MemoryNodeStore::default();
    let mut map = StateMap::new(UTXO_MAP);
    for number in 0..keys {
        let value = MapValue::new(number.to_be_bytes().to_vec(), u128::from(number));
        let update = map.insert(&store, key_of(number), value).unwrap();
        store.apply(&map, update.clone()).unwrap();
        map = map.apply(&update).unwrap();
    }
    Grown {
        store,
        map,
        reads: AtomicU64::new(0),
        missing: None,
        failing: None,
        panicking: None,
        damaged: None,
    }
}

const LIMITS: WalkLimits = WalkLimits::new(1 << 24, 1 << 24);

type Walked = (Result<WalkStats, MapError>, Vec<(Hash384, Vec<u8>)>);

fn walked<R: NodeReader>(map: &StateMap, reader: &R) -> Walked {
    let mut nodes = Vec::new();
    let stats = map
        .visit_reachable_nodes(reader, LIMITS, |id, bytes| {
            nodes.push((id, bytes));
            Ok::<(), ()>(())
        })
        .map_err(|error| match error {
            WalkError::Map(error) => error,
            WalkError::Visitor(()) => unreachable!("the visitor cannot fail"),
        });
    (stats, nodes)
}

fn walked_ahead(grown: &Grown) -> Walked {
    with_read_ahead(UTXO_MAP, grown.map.root(), grown, |ahead| {
        walked(&grown.map, ahead)
    })
}

#[test]
fn a_walk_without_background_readers_keeps_the_same_nodes_and_errors() {
    let mut grown = grown(128);
    for missing in [None, Some(grown.map.root())] {
        grown.missing = missing;
        let plain = walked(&grown.map, &grown);
        let fallback = with_readers_ahead(UTXO_MAP, grown.map.root(), &grown, 0, None, |ahead| {
            assert!(ahead.lock().stopped);
            walked(&grown.map, ahead)
        });
        assert_eq!(fallback, plain);
    }
}

#[test]
fn a_walk_with_readers_ahead_sees_the_same_nodes_in_the_same_order_and_reads_each_once() {
    let grown = grown(4_096);
    let (plain_stats, plain) = walked(&grown.map, &grown);
    let plain_reads = grown.reads.swap(0, Ordering::Relaxed);
    assert_eq!(plain_stats.as_ref().unwrap().node_count(), plain.len());
    for _ in 0..4 {
        let (stats, nodes) = walked_ahead(&grown);
        assert_eq!(stats, plain_stats);
        assert_eq!(nodes, plain, "the same nodes in the same order");
        assert_eq!(
            grown.reads.swap(0, Ordering::Relaxed),
            plain_reads,
            "each read once"
        );
    }
}

#[test]
fn an_empty_map_needs_no_read() {
    let grown = grown(0);
    let (stats, nodes) = walked_ahead(&grown);
    assert_eq!(stats.unwrap().node_count(), 0);
    assert!(nodes.is_empty());
    assert_eq!(grown.reads.load(Ordering::Relaxed), 0);
}

#[test]
fn a_node_that_is_missing_or_fails_ends_the_walk_with_the_error_of_a_plain_walk() {
    let mut grown = grown(512);
    let (_, plain) = walked(&grown.map, &grown);
    for at in [0, 1, plain.len() / 2, plain.len() - 1] {
        let id = plain[at].0;

        grown.missing = Some(id);
        let (expected, reached) = walked(&grown.map, &grown);
        let (stats, nodes) = walked_ahead(&grown);
        assert_eq!(nodes, reached);
        assert_eq!(stats, expected);
        assert_eq!(stats, Err(MapError::MissingNode));
        grown.missing = None;

        grown.failing = Some(id);
        let (expected, reached) = walked(&grown.map, &grown);
        let (stats, nodes) = walked_ahead(&grown);
        assert_eq!(nodes, reached);
        assert_eq!(stats, expected);
        assert!(matches!(stats, Err(MapError::Reader(_))));
        grown.failing = None;
    }
}

#[test]
fn damaged_bytes_reach_the_checks_of_the_walk() {
    let mut grown = grown(512);
    let (_, plain) = walked(&grown.map, &grown);
    let (id, bytes) = &plain[plain.len() / 2];
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    grown.damaged = Some((*id, damaged));
    let (expected, reached) = walked(&grown.map, &grown);
    let (stats, nodes) = walked_ahead(&grown);
    assert!(stats.is_err());
    assert_eq!(stats, expected);
    assert_eq!(nodes, reached);
}

#[test]
fn asking_for_nodes_in_another_order_or_ones_of_no_walk_still_answers() {
    let grown = grown(512);
    let (_, plain) = walked(&grown.map, &grown);
    with_read_ahead(UTXO_MAP, grown.map.root(), &grown, |ahead| {
        for (id, bytes) in plain.iter().rev() {
            assert_eq!(ahead.read_node(*id).unwrap().as_ref(), Some(bytes));
        }
        assert_eq!(ahead.read_node(Hash384([9; 48])).unwrap(), None);
    });
}

#[test]
fn a_walk_that_stops_early_or_panics_lets_the_readers_go() {
    let grown = grown(2_048);
    let mut seen = 0;
    let stopped = with_read_ahead(UTXO_MAP, grown.map.root(), &grown, |ahead| {
        grown.map.visit_reachable_nodes(ahead, LIMITS, |_, _| {
            seen += 1;
            if seen == 16 { Err("enough") } else { Ok(()) }
        })
    });
    assert!(matches!(stopped, Err(WalkError::Visitor("enough"))));

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_read_ahead(UTXO_MAP, grown.map.root(), &grown, |_| {
            panic!("the walk dies")
        });
    }));
    assert!(panicked.is_err());
}

#[test]
fn a_reader_that_panics_does_not_leave_the_walk_waiting() {
    let mut grown = grown(512);
    let (_, plain) = walked(&grown.map, &grown);
    grown.panicking = Some(plain[plain.len() / 2].0);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = walked_ahead(&grown);
    }));
    assert!(panicked.is_err(), "the panic surfaces when the readers end");
}

#[test]
fn what_waits_for_the_walk_stays_within_its_limit() {
    let grown = grown(4_096);
    let mut ready_at_most = 0;
    with_read_ahead(UTXO_MAP, grown.map.root(), &grown, |ahead| {
        let mut count = 0;
        grown
            .map
            .visit_reachable_nodes(ahead, LIMITS, |_, bytes: Vec<u8>| {
                ready_at_most = ready_at_most.max(ahead.lock().ready_bytes);
                count += bytes.len();
                Ok::<(), ()>(())
            })
            .unwrap();
        assert!(count > 0);
    });
    assert!(ready_at_most <= MAX_READY_BYTES + MAX_READERS * (64 << 10));
}

/// What a walk beside the map's state before `changes` saw: the nodes in order, the walk's
/// result, how many came from before, and how many the store gave.
type WalkedBeside = (
    Result<(WalkStats, u64), MapError>,
    Vec<(Hash384, Vec<u8>)>,
    u64,
);

/// The map of `grown` once some outputs went and others came, as outputs do, with the nodes of a
/// walk of it before, as an earlier package holds them.
fn changed(grown: &mut Grown) -> Vec<(Hash384, Vec<u8>)> {
    let (_, before) = walked(&grown.map, &*grown);
    for number in (0..4_096).step_by(37) {
        let update = grown.map.remove(&grown.store, key_of(number)).unwrap();
        grown.store.apply(&grown.map, update.clone()).unwrap();
        grown.map = grown.map.apply(&update).unwrap();
    }
    for number in 10_000_u32..10_200 {
        let value = MapValue::new(number.to_be_bytes().to_vec(), u128::from(number));
        let update = grown
            .map
            .insert(&grown.store, key_of(number), value)
            .unwrap();
        grown.store.apply(&grown.map, update.clone()).unwrap();
        grown.map = grown.map.apply(&update).unwrap();
    }
    grown.reads.store(0, Ordering::Relaxed);
    before
}

fn walked_beside<R: NodeReader>(
    grown: &Grown,
    reader: &R,
    before: &[(Hash384, Vec<u8>)],
) -> WalkedBeside {
    let mut earlier = before.iter().cloned();
    let mut nodes = Vec::new();
    let result = grown
        .map
        .visit_reachable_nodes_beside(
            reader,
            LIMITS,
            || earlier.next(),
            |id, bytes| {
                nodes.push((id, bytes));
                Ok::<(), ()>(())
            },
        )
        .map_err(|error| match error {
            WalkError::Map(error) => error,
            WalkError::Visitor(()) => unreachable!("the visitor cannot fail"),
        });
    (result, nodes, grown.reads.swap(0, Ordering::Relaxed))
}

fn walked_beside_ahead(
    grown: &Grown,
    before: &[(Hash384, Vec<u8>)],
    elsewhere: &(dyn Fn(Hash384) -> bool + Sync),
) -> WalkedBeside {
    let root = grown.map.root();
    with_readers_ahead(UTXO_MAP, root, grown, 3, Some(elsewhere), |ahead| {
        walked_beside(grown, ahead, before)
    })
}

#[test]
fn readers_ahead_of_a_walk_beside_an_earlier_one_read_only_what_changed_and_each_once() {
    let mut grown = grown(4_096);
    let before = changed(&mut grown);
    let held: HashSet<Hash384> = before.iter().map(|(id, _)| *id).collect();
    let (plain, plain_nodes, plain_reads) = walked_beside(&grown, &grown, &before);
    let (stats, reused) = plain.clone().unwrap();
    assert!(reused > 0 && reused < u64::try_from(stats.node_count()).unwrap());
    for _ in 0..4 {
        let (result, nodes, reads) = walked_beside_ahead(&grown, &before, &|id| held.contains(&id));
        assert_eq!(result, plain);
        assert_eq!(nodes, plain_nodes, "the same nodes in the same order");
        assert_eq!(reads, plain_reads, "only what changed, each once");
    }
}

#[test]
fn nodes_named_wrongly_as_earlier_ones_are_read_by_the_walk_and_change_nothing() {
    let mut grown = grown(4_096);
    let before = changed(&mut grown);
    let held: HashSet<Hash384> = before.iter().map(|(id, _)| *id).collect();
    let (plain, plain_nodes, plain_reads) = walked_beside(&grown, &grown, &before);
    // Every third new node named as an earlier one: each is still read once, by the walk.
    let wrongly = |id: Hash384| held.contains(&id) || id.0[0].is_multiple_of(3);
    let (result, nodes, reads) = walked_beside_ahead(&grown, &before, &wrongly);
    assert_eq!(
        (result, nodes, reads),
        (plain.clone(), plain_nodes.clone(), plain_reads)
    );
    // A filter that knows nothing has the readers read earlier nodes for nothing.
    let (result, nodes, reads) = walked_beside_ahead(&grown, &before, &|_| false);
    assert_eq!((result, nodes), (plain, plain_nodes));
    assert!(reads >= plain_reads);
}

#[test]
fn a_changed_node_that_is_missing_or_fails_ends_a_walk_beside_with_the_error_of_a_plain_one() {
    let mut grown = grown(4_096);
    let before = changed(&mut grown);
    let held: HashSet<Hash384> = before.iter().map(|(id, _)| *id).collect();
    let (_, plain_nodes, _) = walked_beside(&grown, &grown, &before);
    let new: Vec<Hash384> = plain_nodes
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !held.contains(id))
        .collect();
    let elsewhere = |id: Hash384| held.contains(&id);
    for at in [0, 1, new.len() / 2, new.len() - 1] {
        grown.missing = Some(new[at]);
        let (expected, reached, _) = walked_beside(&grown, &grown, &before);
        let (result, nodes, _) = walked_beside_ahead(&grown, &before, &elsewhere);
        assert_eq!((&result, &nodes), (&expected, &reached));
        assert_eq!(result, Err(MapError::MissingNode));
        grown.missing = None;

        grown.failing = Some(new[at]);
        let (expected, reached, _) = walked_beside(&grown, &grown, &before);
        let (result, nodes, _) = walked_beside_ahead(&grown, &before, &elsewhere);
        assert_eq!((&result, &nodes), (&expected, &reached));
        assert!(matches!(result, Err(MapError::Reader(_))));
        grown.failing = None;
    }
}

#[test]
fn a_reader_that_panics_beside_an_earlier_walk_does_not_leave_the_walk_waiting() {
    let mut grown = grown(4_096);
    let before = changed(&mut grown);
    let held: HashSet<Hash384> = before.iter().map(|(id, _)| *id).collect();
    let (_, plain_nodes, _) = walked_beside(&grown, &grown, &before);
    let new: Vec<Hash384> = plain_nodes
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !held.contains(id))
        .collect();
    grown.panicking = Some(new[new.len() / 2]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = walked_beside_ahead(&grown, &before, &|id| held.contains(&id));
    }));
    assert!(panicked.is_err(), "the panic surfaces when the readers end");
}
