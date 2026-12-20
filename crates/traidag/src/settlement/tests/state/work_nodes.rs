use super::*;

#[test]
fn returning_ready_claim_can_be_installed_after_the_old_copy_expires() {
    let empty = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let id = Hash384([19; 48]);
    let first = empty.enqueue_ready_payment(&store, 1, id).unwrap();
    let ready = apply(empty.clone(), &mut store, &first);
    let paid = ready.dequeue_ready_payments(&store, 1).unwrap();
    let after = apply(ready.clone(), &mut store, paid.update().unwrap());
    assert!(after.work_index_nodes(&store, 8).unwrap().is_empty());

    let again = after.enqueue_ready_payment(&store, 1, id).unwrap();
    assert_eq!(again.nodes(), first.nodes());
    let mut fresh = SettlementMemoryNodeStore::default();
    let restored = apply(after, &mut fresh, &again);
    assert_eq!(restored.record(), ready.record());
    assert_eq!(
        restored.work_index_nodes(&fresh, 8).unwrap(),
        ready.work_index_nodes(&store, 8).unwrap()
    );
}

#[test]
fn work_inventory_follows_member_roots_and_excludes_stake_pools() {
    let mut state = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let candidate = anchor(0);
    let schedule = state.schedule_anchor(&store, candidate, 10).unwrap();
    state = apply(state, &mut store, &schedule);
    for marker in 1..=3 {
        let registration = state
            .register_work(&store, registered(candidate, marker))
            .unwrap();
        state = apply(state, &mut store, &registration);
        let live = state.work_index_nodes(&store, 128).unwrap();
        for (id, bytes) in registration.nodes() {
            assert!(live.contains(&id));
            assert!(SettlementState::is_work_index_node(id, &bytes));
            assert!(!SettlementState::is_work_index_node(Hash384::ZERO, &bytes));
        }
    }
    let slash = state
        .record_slash_forfeiture(&store, pool::slash_forfeiture(1, 12))
        .unwrap();
    state = apply(state, &mut store, &slash);
    let work = state.work_index_nodes(&store, 128).unwrap();
    for (id, bytes) in slash.nodes() {
        assert!(work.contains(&id));
        assert!(SettlementState::is_work_index_node(id, &bytes));
    }
    assert!(state.work_index_nodes(&store, work.len() - 1).is_err());
    assert!(
        state
            .work_index_nodes(&SettlementMemoryNodeStore::default(), 128)
            .is_err()
    );

    let stake = state
        .credit_stake_income(&store, 0, Hash384([9; 48]), 8, 40)
        .unwrap();
    for (id, bytes) in stake.nodes() {
        assert!(!SettlementState::is_work_index_node(id, &bytes));
    }
    state = apply(state, &mut store, &stake);
    assert_eq!(state.work_index_nodes(&store, 128).unwrap(), work);
}

#[test]
fn classification_requires_the_work_domain_even_for_identical_payloads() {
    use crate::patricia::{Node, maps::*};
    use crate::tsp2::{
        nullifier_set::TSP2_NULLIFIER_SET_MAP_CONFIG,
        recipient_registry::TSP2_RECIPIENT_REGISTRY_MAP_CONFIG,
    };

    let leaf = Node::Leaf {
        key: [1; 48],
        value: vec![1],
        subtotal: 1,
    };
    let bytes = leaf.encode();
    for config in CONSENSUS_MAPS.into_iter().chain([
        TSP2_NULLIFIER_SET_MAP_CONFIG,
        TSP2_RECIPIENT_REGISTRY_MAP_CONFIG,
    ]) {
        let eligible = config == SETTLEMENT_ANCHOR_MAP || config == SETTLEMENT_SLASH_FORFEITURE_MAP;
        assert_eq!(
            SettlementState::is_work_index_node(leaf.id(config).unwrap(), &bytes),
            eligible
        );
    }
}

#[test]
fn ready_queue_reinstalls_a_partially_retired_branch_in_either_order() {
    use crate::ordered_index::{OrderedIndexError, OrderedIndexNodeReader};
    use crate::patricia::{MapError, NodeReader};

    struct Partial<'a>(&'a SettlementMemoryNodeStore, Hash384);
    impl NodeReader for Partial<'_> {
        fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
            self.0.read_node(id)
        }
    }
    impl OrderedIndexNodeReader for Partial<'_> {
        fn read_ordered_index_node(
            &self,
            id: Hash384,
        ) -> Result<Option<Vec<u8>>, OrderedIndexError> {
            if id == self.1 {
                return Ok(None);
            }
            self.0.read_ordered_index_node(id)
        }
    }

    let empty = SettlementState::empty(limits(), 0).unwrap();
    let mut store = SettlementMemoryNodeStore::default();
    let first = empty
        .enqueue_ready_payment(&store, 1, Hash384([19; 48]))
        .unwrap();
    let one = apply(empty, &mut store, &first);
    let second = Hash384([20; 48]);
    let update = one.enqueue_ready_payment(&store, 1, second).unwrap();
    let both = apply(one.clone(), &mut store, &update);
    let nodes: std::collections::BTreeMap<_, _> = update.nodes().into_iter().collect();
    assert_eq!(nodes.len(), 2);
    assert!(nodes.contains_key(&both.ready_queue_root()));
    for &missing in nodes.keys() {
        let rebuilt = one
            .enqueue_ready_payment(&Partial(&store, missing), 1, second)
            .unwrap();
        assert_eq!(one.apply(&rebuilt).unwrap().record(), both.record());
        assert_eq!(
            rebuilt
                .nodes()
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
            nodes
        );
    }
}
