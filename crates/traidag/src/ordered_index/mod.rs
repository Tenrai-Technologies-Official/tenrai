//! Persistent authenticated index for lexicographically ordered queue keys.

mod memory;
pub(crate) mod node;
mod overlay;

pub use memory::OrderedIndexMemoryNodeStore;
pub use overlay::{OrderedIndexOverlay, OrderedIndexOverlayLimits, OrderedIndexUpdate};

use node::{Node, load_node};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const ORDERED_INDEX_CONFIG_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_CONFIG_V1";
pub const ORDERED_INDEX_EMPTY_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_EMPTY_V1";
pub const ORDERED_INDEX_KEY_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_KEY_V1";
pub const ORDERED_INDEX_LEAF_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_LEAF_V1";
pub const ORDERED_INDEX_BRANCH_DOMAIN: &[u8] = b"TRAI_ORDERED_INDEX_BRANCH_V1";

/// The largest raw key accepted by the generic queue index.
pub const ORDERED_INDEX_MAX_KEY_BYTES: usize = 64;
/// The largest opaque value accepted by the generic queue index.
pub const ORDERED_INDEX_MAX_VALUE_BYTES: usize = 4_096;
/// A byte is encoded as a marker bit followed by its eight data bits.
pub const ORDERED_INDEX_MAX_ENCODED_KEY_BITS: u16 = (ORDERED_INDEX_MAX_KEY_BYTES as u16 * 9) + 1;
/// A compressed radix path has at most one branch per encoded key bit.
pub const ORDERED_INDEX_MAX_TREE_DEPTH: usize = ORDERED_INDEX_MAX_ENCODED_KEY_BITS as usize + 1;
/// Immutable binary nodes have exactly two child references.
pub const ORDERED_INDEX_NODE_FANOUT: usize = 2;
/// A transition may not stage an unbounded amount of content-addressed state.
pub const ORDERED_INDEX_MAX_UPDATE_NODES: usize = 8_192;
/// A single overlay may not make an unbounded number of logical changes.
pub const ORDERED_INDEX_MAX_UPDATE_OPERATIONS: usize = 1_024;
/// Prefix reads are bounded even when a matching prefix covers the whole index.
pub const ORDERED_INDEX_MAX_PREFIX_ITEMS: usize = 512;
/// Full structural verification has a fixed protocol ceiling.
pub const ORDERED_INDEX_MAX_VALIDATION_NODES: usize = 1_000_000;

const ORDERED_INDEX_LAYOUT_VERSION: u8 = 1;

/// Domain and storage bounds for one ordered-index namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderedIndexConfig {
    domain: &'static [u8],
    max_key_bytes: u8,
    max_value_bytes: u16,
}

impl OrderedIndexConfig {
    pub const fn new(domain: &'static [u8], max_key_bytes: u8, max_value_bytes: u16) -> Self {
        Self {
            domain,
            max_key_bytes,
            max_value_bytes,
        }
    }

    pub const fn domain(self) -> &'static [u8] {
        self.domain
    }

    pub const fn max_key_bytes(self) -> u8 {
        self.max_key_bytes
    }

    pub const fn max_value_bytes(self) -> u16 {
        self.max_value_bytes
    }
}

/// Bounded work for a complete structural walk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderedIndexValidationLimits {
    pub max_nodes: usize,
}

impl Default for OrderedIndexValidationLimits {
    fn default() -> Self {
        Self {
            max_nodes: ORDERED_INDEX_MAX_VALIDATION_NODES,
        }
    }
}

impl OrderedIndexValidationLimits {
    fn validate(self) -> Result<(), OrderedIndexError> {
        if self.max_nodes == 0 || self.max_nodes > ORDERED_INDEX_MAX_VALIDATION_NODES {
            return Err(OrderedIndexError::ValidationLimit);
        }
        Ok(())
    }
}

/// One immutable ordered key/value entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedIndexEntry {
    key: Vec<u8>,
    value: Vec<u8>,
}

impl OrderedIndexEntry {
    pub fn new(key: Vec<u8>, value: Vec<u8>) -> Self {
        Self { key, value }
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) {
        (self.key, self.value)
    }
}

/// A bounded lexicographic prefix page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedIndexPrefixPage {
    entries: Vec<OrderedIndexEntry>,
    has_more: bool,
}

impl OrderedIndexPrefixPage {
    pub fn entries(&self) -> &[OrderedIndexEntry] {
        &self.entries
    }

    pub const fn has_more(&self) -> bool {
        self.has_more
    }

    pub fn into_entries(self) -> Vec<OrderedIndexEntry> {
        self.entries
    }
}

/// Reads immutable index nodes by their content address.
pub trait OrderedIndexNodeReader {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError>;
}

/// A deterministic, copy-on-write Patricia index over raw lexical byte keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderedIndex {
    config: OrderedIndexConfig,
    config_id: Hash384,
    empty_root: Hash384,
    root: Hash384,
}

impl OrderedIndex {
    pub fn new(config: OrderedIndexConfig) -> Result<Self, OrderedIndexError> {
        validate_config(config)?;
        let max_key_bytes = config.max_key_bytes.to_be_bytes();
        let max_value_bytes = config.max_value_bytes.to_be_bytes();
        let config_id = sha384_domain_hash(
            ORDERED_INDEX_CONFIG_DOMAIN,
            &[
                config.domain,
                &[ORDERED_INDEX_LAYOUT_VERSION],
                &max_key_bytes,
                &max_value_bytes,
                &(ORDERED_INDEX_NODE_FANOUT as u8).to_be_bytes(),
            ],
        );
        let empty_root = sha384_domain_hash(
            config.domain,
            &[ORDERED_INDEX_EMPTY_DOMAIN, config_id.as_bytes()],
        );
        Ok(Self {
            config,
            config_id,
            empty_root,
            root: empty_root,
        })
    }

    pub fn from_root(config: OrderedIndexConfig, root: Hash384) -> Result<Self, OrderedIndexError> {
        let mut index = Self::new(config)?;
        index.root = root;
        Ok(index)
    }

    pub const fn config(&self) -> OrderedIndexConfig {
        self.config
    }

    pub const fn config_id(&self) -> Hash384 {
        self.config_id
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub const fn empty_root(&self) -> Hash384 {
        self.empty_root
    }

    pub fn is_empty(&self) -> bool {
        self.root == self.empty_root
    }

    /// Commits a raw lexical key without destroying its ordering semantics.
    pub fn key_commitment(&self, key: &[u8]) -> Result<Hash384, OrderedIndexError> {
        self.check_key(key)?;
        Ok(self.key_commitment_unchecked(key))
    }

    pub fn get<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        key: &[u8],
    ) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        self.check_key(key)?;
        let Some(entry) = self.find_leaf(reader, key)? else {
            return Ok(None);
        };
        Ok((entry.key() == key).then_some(entry))
    }

    pub fn insert<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<OrderedIndexUpdate, OrderedIndexError> {
        let mut overlay = self.overlay_with_limits(reader, OrderedIndexOverlayLimits::single())?;
        overlay.insert(key, value)?;
        overlay.finish()
    }

    pub fn remove<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        key: &[u8],
    ) -> Result<OrderedIndexUpdate, OrderedIndexError> {
        let mut overlay = self.overlay_with_limits(reader, OrderedIndexOverlayLimits::single())?;
        overlay.remove(key)?;
        overlay.finish()
    }

    pub fn overlay<'a, R: OrderedIndexNodeReader>(
        &'a self,
        reader: &'a R,
    ) -> OrderedIndexOverlay<'a, R> {
        OrderedIndexOverlay::new(self, reader, OrderedIndexOverlayLimits::default())
    }

    pub fn overlay_with_limits<'a, R: OrderedIndexNodeReader>(
        &'a self,
        reader: &'a R,
        limits: OrderedIndexOverlayLimits,
    ) -> Result<OrderedIndexOverlay<'a, R>, OrderedIndexError> {
        limits.validate()?;
        Ok(OrderedIndexOverlay::new(self, reader, limits))
    }

    pub fn apply(&self, update: &OrderedIndexUpdate) -> Result<Self, OrderedIndexError> {
        if update.config_id() != self.config_id {
            return Err(OrderedIndexError::ConfigMismatch);
        }
        if update.base_root() != self.root {
            return Err(OrderedIndexError::StaleUpdate);
        }
        Self::from_root(self.config, update.root())
    }

    /// Applies a checked update to an in-memory node store and returns its successor root.
    pub fn apply_to_memory_store(
        &self,
        store: &mut OrderedIndexMemoryNodeStore,
        update: &OrderedIndexUpdate,
    ) -> Result<Self, OrderedIndexError> {
        let next = self.apply(update)?;
        store.apply(self, update)?;
        Ok(next)
    }

    pub fn peek_min<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
    ) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        if self.is_empty() {
            return Ok(None);
        }
        self.minimum_from(reader, self.root, 0, None).map(Some)
    }

    /// Returns at most `limit` raw-key prefix matches without walking earlier keys.
    pub fn prefix_page<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        prefix: &[u8],
        limit: usize,
    ) -> Result<OrderedIndexPrefixPage, OrderedIndexError> {
        self.check_key(prefix)?;
        if limit == 0 || limit > ORDERED_INDEX_MAX_PREFIX_ITEMS {
            return Err(OrderedIndexError::IterationLimit);
        }

        let mut entries = Vec::new();
        let mut cursor = self.lower_bound(reader, prefix, false)?;
        while let Some(entry) = cursor {
            if !entry.key().starts_with(prefix) {
                break;
            }
            if entries.len() == limit {
                return Ok(OrderedIndexPrefixPage {
                    entries,
                    has_more: true,
                });
            }
            cursor = self.lower_bound(reader, entry.key(), true)?;
            entries.push(entry);
        }
        Ok(OrderedIndexPrefixPage {
            entries,
            has_more: false,
        })
    }

    /// Reads up to `limit` entries at or after `start`, in key order.
    pub fn page_from<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        start: &[u8],
        limit: usize,
    ) -> Result<OrderedIndexPrefixPage, OrderedIndexError> {
        self.check_key(start)?;
        if limit == 0 || limit > ORDERED_INDEX_MAX_PREFIX_ITEMS {
            return Err(OrderedIndexError::IterationLimit);
        }

        let mut entries = Vec::new();
        let mut cursor = self.lower_bound(reader, start, false)?;
        while let Some(entry) = cursor {
            if entries.len() == limit {
                return Ok(OrderedIndexPrefixPage {
                    entries,
                    has_more: true,
                });
            }
            cursor = self.lower_bound(reader, entry.key(), true)?;
            entries.push(entry);
        }
        Ok(OrderedIndexPrefixPage {
            entries,
            has_more: false,
        })
    }

    /// Verifies node addresses, canonical Patricia shape, ordering, and bounded reachability.
    pub fn validate_structure<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        limits: OrderedIndexValidationLimits,
    ) -> Result<(), OrderedIndexError> {
        limits.validate()?;
        if self.is_empty() {
            return Ok(());
        }
        let mut state = node::ValidationState::new(limits.max_nodes);
        node::validate_subtree(self, reader, self.root, None, 0, &mut state)?;
        Ok(())
    }

    /// Returns the validated node closure in content-address order.
    pub fn reachable_nodes<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        limits: OrderedIndexValidationLimits,
    ) -> Result<Vec<(Hash384, Vec<u8>)>, OrderedIndexError> {
        let mut nodes = BTreeMap::new();
        self.visit_reachable_nodes(reader, limits, |id, bytes| {
            nodes.insert(id, bytes);
            Ok::<(), Infallible>(())
        })
        .map_err(|error| match error {
            OrderedIndexWalkError::Index(error) => error,
            OrderedIndexWalkError::Visitor(never) => match never {},
        })?;
        Ok(nodes.into_iter().collect())
    }

    /// Streams the bounded, validated node closure.
    ///
    /// Discard emitted data if the walk returns an error.
    pub fn visit_reachable_nodes<R, E, F>(
        &self,
        reader: &R,
        limits: OrderedIndexValidationLimits,
        mut visit: F,
    ) -> Result<(), OrderedIndexWalkError<E>>
    where
        R: OrderedIndexNodeReader,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        limits.validate().map_err(OrderedIndexWalkError::Index)?;
        if self.is_empty() {
            return Ok(());
        }

        let mut state = node::ValidationState::new(limits.max_nodes);
        node::visit_subtree(self, reader, self.root, None, 0, &mut state, &mut visit).map_err(
            |error| match error {
                node::ValidationWalkError::Index(error) => OrderedIndexWalkError::Index(error),
                node::ValidationWalkError::Visitor(error) => OrderedIndexWalkError::Visitor(error),
            },
        )?;
        Ok(())
    }

    /// Finds nodes staged for this root; a child missing from `staged` is already durable.
    pub(crate) fn staged_node_closure(
        &self,
        staged: &BTreeMap<Hash384, Vec<u8>>,
    ) -> Result<BTreeSet<Hash384>, OrderedIndexError> {
        if self.is_empty() {
            return Ok(BTreeSet::new());
        }

        let mut nodes = BTreeSet::new();
        let mut pending = vec![(self.root, 0_usize, None)];
        while let Some((id, depth, previous_bit)) = pending.pop() {
            let Some(bytes) = staged.get(&id) else {
                continue;
            };
            if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
                return Err(OrderedIndexError::TreeDepthLimit);
            }
            if !nodes.insert(id) {
                return Err(OrderedIndexError::RepeatedNode);
            }

            match Node::decode(self, id, bytes)? {
                Node::Leaf(_) => {}
                Node::Branch(branch) => {
                    if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    pending.push((branch.right, depth + 1, Some(branch.bit)));
                    pending.push((branch.left, depth + 1, Some(branch.bit)));
                }
            }
        }
        Ok(nodes)
    }

    pub(crate) fn check_key(&self, key: &[u8]) -> Result<(), OrderedIndexError> {
        if key.len() > usize::from(self.config.max_key_bytes) {
            return Err(OrderedIndexError::KeyTooLarge);
        }
        Ok(())
    }

    pub(crate) fn check_value(&self, value: &[u8]) -> Result<(), OrderedIndexError> {
        if value.len() > usize::from(self.config.max_value_bytes) {
            return Err(OrderedIndexError::ValueTooLarge);
        }
        Ok(())
    }

    pub(crate) fn key_commitment_unchecked(&self, key: &[u8]) -> Hash384 {
        let length = u8::try_from(key.len()).expect("validated ordered-index key length");
        sha384_domain_hash(
            self.config.domain,
            &[
                ORDERED_INDEX_KEY_DOMAIN,
                self.config_id.as_bytes(),
                &length.to_be_bytes(),
                key,
            ],
        )
    }

    fn find_leaf<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        key: &[u8],
    ) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        if self.is_empty() {
            return Ok(None);
        }
        let mut id = self.root;
        let mut previous_bit = None;
        for depth in 0..ORDERED_INDEX_MAX_TREE_DEPTH {
            match load_node(self, reader, id)? {
                Node::Leaf(entry) => return Ok(Some(entry)),
                Node::Branch(branch) => {
                    if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    previous_bit = Some(branch.bit);
                    id = if node::encoded_key_bit(key, branch.bit) {
                        branch.right
                    } else {
                        branch.left
                    };
                }
            }
            if depth + 1 == ORDERED_INDEX_MAX_TREE_DEPTH {
                return Err(OrderedIndexError::TreeDepthLimit);
            }
        }
        Err(OrderedIndexError::TreeDepthLimit)
    }

    fn minimum_from<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        mut id: Hash384,
        start_depth: usize,
        mut previous_bit: Option<u16>,
    ) -> Result<OrderedIndexEntry, OrderedIndexError> {
        for depth in start_depth..ORDERED_INDEX_MAX_TREE_DEPTH {
            match load_node(self, reader, id)? {
                Node::Leaf(entry) => return Ok(entry),
                Node::Branch(branch) => {
                    if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    previous_bit = Some(branch.bit);
                    id = branch.left;
                }
            }
            if depth + 1 == ORDERED_INDEX_MAX_TREE_DEPTH {
                return Err(OrderedIndexError::TreeDepthLimit);
            }
        }
        Err(OrderedIndexError::TreeDepthLimit)
    }

    /// The smallest stored key at or after `key`, or after it when `strict`.
    fn lower_bound<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        key: &[u8],
        strict: bool,
    ) -> Result<Option<OrderedIndexEntry>, OrderedIndexError> {
        if self.is_empty() {
            return Ok(None);
        }

        let mut path: Vec<PathStep> = Vec::new();
        let mut id = self.root;
        let mut depth = 0_usize;
        let mut previous_bit = None;
        let neighbour = loop {
            if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
                return Err(OrderedIndexError::TreeDepthLimit);
            }
            match load_node(self, reader, id)? {
                Node::Leaf(entry) => break entry,
                Node::Branch(branch) => {
                    if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                        return Err(OrderedIndexError::NonCanonicalBranch);
                    }
                    previous_bit = Some(branch.bit);
                    let took_right = node::encoded_key_bit(key, branch.bit);
                    path.push(PathStep {
                        node: id,
                        bit: branch.bit,
                        right: branch.right,
                        took_right,
                        depth,
                    });
                    id = if took_right {
                        branch.right
                    } else {
                        branch.left
                    };
                    depth += 1;
                }
            }
        };

        let divergence = node::first_differing_bit(key, neighbour.key());
        let key_is_below = match divergence {
            Some(bit) => !node::encoded_key_bit(key, bit),
            None => {
                if !strict {
                    return Ok(Some(neighbour));
                }
                false
            }
        };

        if key_is_below {
            let bound = divergence.expect("a key below its neighbour differs from it");
            let step = path.iter().find(|step| step.bit >= bound);
            return match step {
                Some(step) => self
                    .minimum_from(reader, step.node, step.depth, None)
                    .map(Some),
                None => Ok(Some(neighbour)),
            };
        }

        let bound = divergence.unwrap_or(u16::MAX);
        let step = path
            .iter()
            .rev()
            .find(|step| step.bit < bound && !step.took_right);
        match step {
            Some(step) => self
                .minimum_from(reader, step.right, step.depth + 1, Some(step.bit))
                .map(Some),
            None => Ok(None),
        }
    }
}

struct PathStep {
    node: Hash384,
    bit: u16,
    right: Hash384,
    took_right: bool,
    depth: usize,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum OrderedIndexError {
    #[error("ordered-index domain is empty")]
    EmptyDomain,
    #[error("ordered-index key limit exceeds the protocol maximum")]
    KeyLimitTooLarge,
    #[error("ordered-index value limit exceeds the protocol maximum")]
    ValueLimitTooLarge,
    #[error("ordered-index key exceeds its configured limit")]
    KeyTooLarge,
    #[error("ordered-index value exceeds its configured limit")]
    ValueTooLarge,
    #[error("ordered-index node exceeds its encoding limit")]
    NodeTooLarge,
    #[error("ordered-index node encoding is malformed")]
    MalformedNode,
    #[error("ordered-index node kind is unknown")]
    UnknownNodeKind,
    #[error("ordered-index node hash does not match its content")]
    NodeHashMismatch,
    #[error("ordered-index node is missing")]
    MissingNode,
    #[error("ordered-index node content conflicts with its address")]
    NodeConflict,
    #[error("ordered-index branch is not canonical")]
    NonCanonicalBranch,
    #[error("ordered-index tree depth exceeds its protocol maximum")]
    TreeDepthLimit,
    #[error("ordered-index traversal exceeded its node budget")]
    ValidationLimit,
    #[error("ordered-index update exceeded its fixed staging budget")]
    UpdateLimit,
    #[error("ordered-index prefix iteration exceeds its fixed item budget")]
    IterationLimit,
    #[error("ordered-index repeats a content-addressed node")]
    RepeatedNode,
    #[error("ordered-index key already exists")]
    DuplicateKey,
    #[error("ordered-index update applies to a different root")]
    StaleUpdate,
    #[error("ordered-index update uses a different configuration")]
    ConfigMismatch,
    #[error("ordered-index node reader failed: {0}")]
    Reader(String),
}

/// An error produced while streaming a validated ordered-index closure.
#[derive(Debug)]
pub enum OrderedIndexWalkError<E> {
    Index(OrderedIndexError),
    Visitor(E),
}

fn validate_config(config: OrderedIndexConfig) -> Result<(), OrderedIndexError> {
    if config.domain.is_empty() {
        return Err(OrderedIndexError::EmptyDomain);
    }
    if usize::from(config.max_key_bytes) > ORDERED_INDEX_MAX_KEY_BYTES {
        return Err(OrderedIndexError::KeyLimitTooLarge);
    }
    if usize::from(config.max_value_bytes) > ORDERED_INDEX_MAX_VALUE_BYTES {
        return Err(OrderedIndexError::ValueLimitTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
