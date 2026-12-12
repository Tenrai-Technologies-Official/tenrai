use super::{
    Child, MapError, MapValue, Node, NodeReader, OverlayLimits, PatriciaBatch, PatriciaConfig,
    PatriciaOverlay, Proof, StateUpdate, proven_root, verify_proof,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};

const CONFIG_DOMAIN: &[u8] = b"TRAI_PATRICIA_MAP_CONFIG_V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationLimits {
    pub max_nodes: usize,
}

impl Default for ValidationLimits {
    fn default() -> Self {
        Self { max_nodes: 65_536 }
    }
}

#[derive(Debug, Default)]
pub(crate) struct StagedClosure {
    pub(crate) nodes: BTreeSet<Hash384>,
    pub(crate) leaves: Vec<(super::Key, MapValue)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateMap {
    config: PatriciaConfig,
    config_id: Hash384,
    root: Hash384,
}

impl StateMap {
    pub fn new(config: PatriciaConfig) -> Self {
        Self {
            config,
            config_id: config_id(config),
            root: config.empty_root(),
        }
    }

    pub fn from_root(config: PatriciaConfig, root: Hash384) -> Self {
        Self {
            config,
            config_id: config_id(config),
            root,
        }
    }

    pub const fn config(&self) -> PatriciaConfig {
        self.config
    }

    pub const fn config_id(&self) -> Hash384 {
        self.config_id
    }

    pub const fn root(&self) -> Hash384 {
        self.root
    }

    pub fn is_empty(&self) -> bool {
        self.root == self.config.empty_root()
    }

    pub fn total<R: NodeReader>(&self, reader: &R) -> Result<u128, MapError> {
        if self.is_empty() {
            return Ok(0);
        }
        self.node(reader, self.root)?.subtotal()
    }

    pub fn overlay<'a, R: NodeReader>(&self, reader: &'a R) -> PatriciaOverlay<'a, R> {
        PatriciaOverlay::new(
            self.config,
            self.config_id,
            self.root,
            reader,
            OverlayLimits::default(),
        )
    }

    pub fn overlay_with_limits<'a, R: NodeReader>(
        &self,
        reader: &'a R,
        limits: OverlayLimits,
    ) -> Result<PatriciaOverlay<'a, R>, MapError> {
        limits.validate()?;
        Ok(PatriciaOverlay::new(
            self.config,
            self.config_id,
            self.root,
            reader,
            limits,
        ))
    }

    /// For many changes in a row; see `PatriciaBatch`.
    pub fn batch<'a, R: NodeReader>(&self, reader: &'a R) -> PatriciaBatch<'a, R> {
        PatriciaBatch::new(
            self.config,
            self.config_id,
            self.root,
            reader,
            OverlayLimits::default(),
        )
    }

    pub fn batch_with_limits<'a, R: NodeReader>(
        &self,
        reader: &'a R,
        limits: OverlayLimits,
    ) -> Result<PatriciaBatch<'a, R>, MapError> {
        limits.validate()?;
        Ok(PatriciaBatch::new(
            self.config,
            self.config_id,
            self.root,
            reader,
            limits,
        ))
    }

    pub fn get<R: NodeReader>(
        &self,
        reader: &R,
        key: super::Key,
    ) -> Result<Option<MapValue>, MapError> {
        self.overlay(reader).get(key)
    }

    /// Reads the nodes a batch reads to remove `key`, or to insert it when the map lacks it, and
    /// changes nothing. That is more than `get` reads: a removal reads the subtree that takes the
    /// key's place, and an insertion that splits an extension reads the node below it. Read ahead
    /// of a cut, they are cached when the cut spends or creates `key`.
    pub fn read_change_path<R: NodeReader>(
        &self,
        reader: &R,
        key: super::Key,
    ) -> Result<(), MapError> {
        Self::load_change_path(&mut self.batch(reader), key)
    }

    pub(crate) fn prefetch_change_paths<R: NodeReader>(
        &self,
        reader: &R,
        keys: impl IntoIterator<Item = super::Key>,
    ) {
        if !self.is_empty() {
            super::prefetch::change_paths(self.config, self.root, reader, keys);
        }
    }

    fn load_change_path<R: NodeReader>(
        batch: &mut PatriciaBatch<'_, R>,
        key: super::Key,
    ) -> Result<(), MapError> {
        if batch.get(key)?.is_some() {
            batch.remove(key)?;
        } else {
            batch.insert(key, MapValue::new(Vec::new(), 0))?;
        }
        Ok(())
    }

    pub fn insert<R: NodeReader>(
        &self,
        reader: &R,
        key: super::Key,
        value: MapValue,
    ) -> Result<StateUpdate, MapError> {
        let mut overlay = self.overlay(reader);
        overlay.insert(key, value)?;
        overlay.finish()
    }

    pub fn remove<R: NodeReader>(
        &self,
        reader: &R,
        key: super::Key,
    ) -> Result<StateUpdate, MapError> {
        let mut overlay = self.overlay(reader);
        overlay.remove(key)?;
        overlay.finish()
    }

    pub fn apply(&self, update: &StateUpdate) -> Result<Self, MapError> {
        if update.config_id() != self.config_id {
            return Err(MapError::ConfigMismatch);
        }
        if update.base_root() != self.root {
            return Err(MapError::StaleUpdate);
        }
        Ok(Self::from_root(self.config, update.root()))
    }

    pub fn prove<R: NodeReader>(&self, reader: &R, key: super::Key) -> Result<Proof, MapError> {
        super::walk::prove(self.config, reader, self.root, key)
    }

    pub fn verify(
        &self,
        key: super::Key,
        expected: Option<&[u8]>,
        proof: &Proof,
    ) -> Result<u128, MapError> {
        if !verify_proof(self.config, self.root, key, expected, proof) {
            return Err(MapError::ProofMismatch);
        }
        proven_root(self.config, key, expected, proof)
            .map(|child| child.subtotal)
            .ok_or(MapError::ProofMismatch)
    }

    /// Authenticates a present leaf's bytes and subtotal, returning the root total.
    /// The total of a multi-leaf map is distinct from any one leaf's subtotal.
    pub fn verify_record(
        &self,
        key: super::Key,
        expected: &[u8],
        expected_subtotal: u128,
        proof: &Proof,
    ) -> Result<u128, MapError> {
        let total = self.verify(key, Some(expected), proof)?;
        match proof.path.last() {
            Some(Node::Leaf {
                key: leaf_key,
                value,
                subtotal,
            }) if *leaf_key == key && value.as_slice() == expected => {
                if *subtotal != expected_subtotal {
                    return Err(MapError::SubtotalMismatch);
                }
                Ok(total)
            }
            _ => Err(MapError::ProofMismatch),
        }
    }

    pub fn validate<R: NodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), MapError> {
        super::walk::visit_leaves(
            self.config,
            reader,
            Child::new(self.root, self.total(reader)?),
            super::walk::WalkLimits::new(limits.max_nodes, limits.max_nodes),
            |_, _| Ok::<(), ()>(()),
        )
        .map(|_| ())
        .map_err(|error| match error {
            super::walk::WalkError::Map(error) => error,
            super::walk::WalkError::Visitor(()) => {
                unreachable!("the validating visitor cannot fail")
            }
        })
    }

    /// Returns the validated node closure in content-address order.
    pub fn reachable_nodes<R: NodeReader>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
    ) -> Result<Vec<(Hash384, Vec<u8>)>, MapError> {
        let total = self.total(reader)?;
        super::walk::collect_reachable_nodes(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
        )
    }

    /// Streams the bounded, validated node closure.
    ///
    /// Discard emitted data if the walk returns an error.
    pub fn visit_reachable_nodes<R, E, F>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        visit: F,
    ) -> Result<super::WalkStats, super::WalkError<E>>
    where
        R: NodeReader,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        let total = self.total(reader).map_err(super::WalkError::Map)?;
        super::walk::visit_reachable_nodes(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
            visit,
        )
    }

    /// Streams the validated node closure, with all that stayed unchanged since an earlier walk
    /// of this map taken from `earlier`; see [`super::walk::visit_reachable_nodes_beside`].
    ///
    /// Discard emitted data if the walk returns an error.
    pub fn visit_reachable_nodes_beside<R, P, E, F>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        earlier: P,
        visit: F,
    ) -> Result<(super::WalkStats, u64), super::WalkError<E>>
    where
        R: NodeReader,
        P: FnMut() -> Option<(Hash384, Vec<u8>)>,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        let total = self.total(reader).map_err(super::WalkError::Map)?;
        super::walk::visit_reachable_nodes_beside(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
            earlier,
            visit,
        )
    }

    /// Restore the traversal at the marked node.
    pub fn resume_walk_after<R: NodeReader>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        mark: super::walk::WalkMark,
    ) -> Result<super::walk::ResumedWalk, MapError> {
        let total = self.total(reader)?;
        super::walk::ResumedWalk::find(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
            mark,
        )
    }

    /// Resume the traversal if supplied. Each visit includes a restart mark.
    /// Discard emitted data if traversal fails.
    pub fn visit_reachable_nodes_beside_from<R, P, E, F>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        from: Option<super::walk::ResumedWalk>,
        earlier: P,
        visit: F,
    ) -> Result<(super::WalkStats, u64), super::WalkError<E>>
    where
        R: NodeReader,
        P: FnMut() -> Option<(Hash384, Vec<u8>)>,
        F: FnMut(Hash384, Vec<u8>, &dyn Fn() -> super::walk::WalkMark) -> Result<(), E>,
    {
        let root = match &from {
            Some(from) if from.root().hash != self.root => {
                return Err(super::WalkError::Map(MapError::PathMismatch));
            }
            Some(from) => from.root(),
            None => Child::new(
                self.root,
                self.total(reader).map_err(super::WalkError::Map)?,
            ),
        };
        super::walk::visit_reachable_nodes_beside_from(
            self.config,
            reader,
            root,
            limits,
            from,
            earlier,
            visit,
        )
    }

    /// Finds nodes staged for this root; a missing staged child is durable and not read here.
    /// Walks this map's nodes that `known` does not name; see [`super::walk::visit_unknown_nodes`].
    pub(crate) fn visit_unknown_nodes<R, E, K, F>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        known: K,
        visit: F,
    ) -> Result<super::WalkStats, super::WalkError<E>>
    where
        R: NodeReader,
        K: FnMut(Hash384) -> Result<bool, E>,
        F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
    {
        let empty = self.config.empty_root();
        if self.root == empty {
            return Ok(super::WalkStats::default());
        }
        let total = self.total(reader).map_err(super::WalkError::Map)?;
        super::walk::visit_unknown_nodes(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
            known,
            visit,
        )
    }

    pub(crate) fn staged_node_closure(
        &self,
        staged: &BTreeMap<Hash384, Vec<u8>>,
    ) -> Result<StagedClosure, MapError> {
        if self.is_empty() {
            return Ok(StagedClosure::default());
        }

        let mut nodes = BTreeSet::new();
        let mut leaves = Vec::new();
        let mut pending = vec![(self.root, 0_u16, None)];
        let empty = self.config.empty_root();

        while let Some((id, depth, expected_subtotal)) = pending.pop() {
            let Some(bytes) = staged.get(&id) else {
                continue;
            };
            if !nodes.insert(id) {
                return Err(MapError::RepeatedNode);
            }

            let node = Node::decode(self.config, id, bytes)?;
            if let Some(expected) = expected_subtotal
                && node.subtotal()? != expected
            {
                return Err(MapError::SubtotalMismatch);
            }

            match node {
                Node::Leaf {
                    key,
                    value,
                    subtotal,
                } => {
                    if depth != super::KEY_BITS {
                        return Err(MapError::PathMismatch);
                    }
                    leaves.push((key, MapValue::new(value, subtotal)));
                }
                Node::Branch {
                    depth: node_depth,
                    left,
                    right,
                } => {
                    if node_depth != depth || depth >= super::KEY_BITS {
                        return Err(MapError::PathMismatch);
                    }
                    if left.hash == empty || right.hash == empty || left.hash == right.hash {
                        return Err(MapError::NonCanonicalBranch);
                    }
                    pending.push((right.hash, depth + 1, Some(right.subtotal)));
                    pending.push((left.hash, depth + 1, Some(left.subtotal)));
                }
                Node::Extension {
                    start,
                    length,
                    child,
                    ..
                } => {
                    if start != depth || child.hash == empty {
                        return Err(MapError::PathMismatch);
                    }
                    pending.push((
                        child.hash,
                        start.checked_add(length).ok_or(MapError::DepthOutOfRange)?,
                        Some(child.subtotal),
                    ));
                }
            }
        }

        Ok(StagedClosure { nodes, leaves })
    }

    pub fn visit_leaves<R, E, F>(
        &self,
        reader: &R,
        limits: super::WalkLimits,
        visit: F,
    ) -> Result<super::WalkStats, super::WalkError<E>>
    where
        R: NodeReader,
        F: FnMut(super::Key, &MapValue) -> Result<(), E>,
    {
        let total = self.total(reader).map_err(super::WalkError::Map)?;
        super::walk::visit_leaves(
            self.config,
            reader,
            Child::new(self.root, total),
            limits,
            visit,
        )
    }

    pub fn node<R: NodeReader>(&self, reader: &R, id: Hash384) -> Result<Node, MapError> {
        let bytes = reader.read_node(id)?.ok_or(MapError::MissingNode)?;
        Node::decode(self.config, id, &bytes)
    }
}

fn config_id(config: PatriciaConfig) -> Hash384 {
    sha384_domain_hash(
        CONFIG_DOMAIN,
        &[
            config.domain(),
            &config.max_value_bytes().to_be_bytes(),
            &super::PATRICIA_SCHEMA_VERSION.to_be_bytes(),
        ],
    )
}
