use super::layout::{
    ANCHOR_MAP_CONFIG, FORFEITURE_EXPIRY_INDEX_CONFIG, FORFEITURE_MAP_CONFIG, MEMBER_INDEX_CONFIG,
    READY_INDEX_CONFIG, decode_anchor_record_at_key,
};
use super::{SettlementError, SettlementNodeReader, SettlementState};
use crate::ordered_index::{
    OrderedIndex, OrderedIndexConfig, OrderedIndexValidationLimits, OrderedIndexWalkError,
    node::Node as IndexNode,
};
use crate::patricia::{MapError, MapValue, Node, WalkError, WalkLimits, node_matches};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use tenrai_primitives::Hash384;

const INDEXES: [OrderedIndexConfig; 3] = [
    MEMBER_INDEX_CONFIG,
    READY_INDEX_CONFIG,
    FORFEITURE_EXPIRY_INDEX_CONFIG,
];

pub(crate) fn work_index(config: OrderedIndexConfig) -> bool {
    INDEXES.contains(&config)
}

#[derive(Default)]
pub struct WorkIndexCache {
    trees: BTreeMap<Hash384, Vec<Hash384>>,
}

impl SettlementState {
    pub fn is_work_index_node(id: Hash384, bytes: &[u8]) -> bool {
        static CONFIGS: OnceLock<[OrderedIndex; 3]> = OnceLock::new();
        let indexes = CONFIGS.get_or_init(|| {
            INDEXES.map(|config| OrderedIndex::new(config).expect("fixed settlement index"))
        });
        indexes
            .iter()
            .any(|index| IndexNode::decode(index, id, bytes).is_ok())
            || node_matches(ANCHOR_MAP_CONFIG, id, bytes)
            || node_matches(FORFEITURE_MAP_CONFIG, id, bytes)
    }

    pub fn work_index_nodes<R: SettlementNodeReader>(
        &self,
        reader: &R,
        budget: usize,
    ) -> Result<BTreeSet<Hash384>, SettlementError> {
        self.work_index_nodes_cached(reader, budget, &mut WorkIndexCache::default())
    }

    pub fn work_index_nodes_cached<R: SettlementNodeReader>(
        &self,
        reader: &R,
        budget: usize,
        cache: &mut WorkIndexCache,
    ) -> Result<BTreeSet<Hash384>, SettlementError> {
        let mut ids = BTreeSet::new();
        let mut indexes = vec![
            self.ready_queue().clone(),
            self.slash_forfeiture_expiry().clone(),
        ];
        for (map, config) in [
            (self.anchors(), ANCHOR_MAP_CONFIG),
            (self.slash_forfeitures(), FORFEITURE_MAP_CONFIG),
        ] {
            map.visit_reachable_nodes(reader, WalkLimits::new(budget, budget), |id, bytes| {
                if ids.len() >= budget {
                    return Err(SettlementError::from(MapError::ValidationLimit));
                }
                ids.insert(id);
                if config == ANCHOR_MAP_CONFIG
                    && let Node::Leaf {
                        key,
                        value,
                        subtotal,
                    } = Node::decode(config, id, &bytes)?
                {
                    let anchor = decode_anchor_record_at_key(key, &MapValue::new(value, subtotal))?;
                    indexes.push(OrderedIndex::from_root(
                        MEMBER_INDEX_CONFIG,
                        anchor.member_root(),
                    )?);
                }
                Ok(())
            })
            .map_err(|error| match error {
                WalkError::Map(error) => SettlementError::from(error),
                WalkError::Visitor(error) => error,
            })?;
        }
        let limits = OrderedIndexValidationLimits { max_nodes: budget };
        let mut trees = BTreeMap::new();
        for index in indexes {
            let root = index.root();
            if root == index.empty_root() || trees.contains_key(&root) {
                continue;
            }
            if let Some(nodes) = cache.trees.remove(&root) {
                if nodes.len() > budget - ids.len() {
                    return Err(SettlementError::from(MapError::ValidationLimit));
                }
                ids.extend(nodes.iter().copied());
                trees.insert(root, nodes);
                continue;
            }
            let mut nodes = Vec::new();
            index
                .visit_reachable_nodes(reader, limits, |id, _| {
                    if ids.len() >= budget {
                        return Err(SettlementError::from(MapError::ValidationLimit));
                    }
                    ids.insert(id);
                    nodes.push(id);
                    Ok(())
                })
                .map_err(|error| match error {
                    OrderedIndexWalkError::Index(error) => SettlementError::from(error),
                    OrderedIndexWalkError::Visitor(error) => error,
                })?;
            trees.insert(root, nodes);
        }
        cache.trees = trees;
        Ok(ids)
    }
}
