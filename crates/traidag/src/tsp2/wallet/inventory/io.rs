//! Storage-independent I/O actor for bounded encrypted B-tree operations.
use super::inventory_pages::{
    self, Link, MAX_CACHED_PAGES, MAX_VALUE, Node, Tsp2InventoryBinding, Tsp2InventoryCell,
    Tsp2InventoryTree,
};
use super::inventory_tree::{Fault, Plan};
use super::{Tsp2WalletAccount, Tsp2WalletError};
use rand_core::{CryptoRng, RngCore};
use std::collections::{BTreeMap, VecDeque};
use tenrai_primitives::Hash384;

pub const TSP2_INVENTORY_PAGE_ROWS: usize = 128;

pub enum Tsp2InventoryCommand {
    Get {
        key: Vec<u8>,
    },
    Put {
        cell: Tsp2InventoryCell,
    },
    Delete {
        key: Vec<u8>,
    },
    Range {
        after: Option<Vec<u8>>,
        reverse: bool,
        limit: usize,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tsp2InventoryRequest {
    Read { id: Hash384 },
    Write { id: Hash384 },
}

pub struct Tsp2InventoryResult {
    pub root: Option<Hash384>,
    pub cells: Vec<Tsp2InventoryCell>,
    pub changed: bool,
}

enum Phase {
    Planning,
    Writing,
    Complete,
    Failed,
}
pub struct Tsp2InventoryOperation {
    binding: Tsp2InventoryBinding,
    tree: Tsp2InventoryTree,
    root: Option<Hash384>,
    command: Tsp2InventoryCommand,
    cache: BTreeMap<Hash384, Node>,
    read: Option<Hash384>,
    writes: VecDeque<(Hash384, Vec<u8>)>,
    result: Option<Tsp2InventoryResult>,
    phase: Phase,
}

impl Tsp2InventoryOperation {
    pub fn new(
        binding: Tsp2InventoryBinding,
        tree: Tsp2InventoryTree,
        root: Option<Hash384>,
        command: Tsp2InventoryCommand,
    ) -> Result<Self, Tsp2WalletError> {
        let valid_key = |key: &[u8]| key.len() == tree.key_bytes();
        let valid = match &command {
            Tsp2InventoryCommand::Get { key } | Tsp2InventoryCommand::Delete { key } => {
                valid_key(key)
            }
            Tsp2InventoryCommand::Put { cell } => {
                valid_key(&cell.key) && cell.value.len() <= MAX_VALUE
            }
            Tsp2InventoryCommand::Range { after, limit, .. } => {
                *limit > 0
                    && *limit <= TSP2_INVENTORY_PAGE_ROWS
                    && after.as_ref().is_none_or(|k| valid_key(k))
            }
        };
        if !valid {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(Self {
            binding,
            tree,
            root,
            command,
            cache: BTreeMap::new(),
            read: None,
            writes: VecDeque::new(),
            result: None,
            phase: Phase::Planning,
        })
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        match self.phase {
            Phase::Failed => return Err(Tsp2WalletError::SealedState),
            Phase::Complete => return Ok(None),
            Phase::Writing => {
                return Ok(self
                    .writes
                    .front()
                    .map(|(id, _)| Tsp2InventoryRequest::Write { id: *id }));
            }
            Phase::Planning => {}
        }
        if let Some(id) = self.read {
            return Ok(Some(Tsp2InventoryRequest::Read { id }));
        }
        match self.plan(account, rng) {
            Ok(()) => {
                if let Some((id, _)) = self.writes.front() {
                    self.phase = Phase::Writing;
                    Ok(Some(Tsp2InventoryRequest::Write { id: *id }))
                } else {
                    self.phase = Phase::Complete;
                    Ok(None)
                }
            }
            Err(Fault::Read(id)) if self.cache.len() < MAX_CACHED_PAGES => {
                self.read = Some(id);
                Ok(Some(Tsp2InventoryRequest::Read { id }))
            }
            Err(_) => {
                self.phase = Phase::Failed;
                Err(Tsp2WalletError::SealedState)
            }
        }
    }
    fn plan(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> std::result::Result<(), Fault> {
        let mut plan = Plan::new(self.tree, &self.cache);
        let original = self.root.map(Link::Stored);
        let (root, cells) = match &self.command {
            Tsp2InventoryCommand::Get { key } => {
                (original, plan.get(original, key)?.into_iter().collect())
            }
            Tsp2InventoryCommand::Put { cell } => {
                if plan.get(original, &cell.key)?.as_ref() == Some(cell) {
                    (original, Vec::new())
                } else {
                    (Some(plan.put(original, cell.clone())?), Vec::new())
                }
            }
            Tsp2InventoryCommand::Delete { key } => (plan.delete(original, key)?, Vec::new()),
            Tsp2InventoryCommand::Range {
                after,
                reverse,
                limit,
            } => (
                original,
                plan.range(original, after.as_deref(), *reverse, *limit)?,
            ),
        };
        let mut reachable = vec![false; plan.nodes.len()];
        mark(root, &plan.nodes, &mut reachable)?;
        let mut ids: Vec<Option<Hash384>> = vec![None; plan.nodes.len()];
        let mut writes = VecDeque::new();
        for (index, mut node) in plan.nodes.into_iter().enumerate() {
            if !reachable[index] {
                continue;
            }
            for child in &mut node.children {
                if let Link::Planned(child_index) = *child {
                    if child_index >= index {
                        return Err(Fault::Invalid);
                    }
                    *child = Link::Stored(ids[child_index].ok_or(Fault::Invalid)?);
                }
            }
            let (id, sealed) = inventory_pages::seal(self.binding, account, self.tree, &node, rng)
                .map_err(|_| Fault::Invalid)?;
            ids[index] = Some(id);
            writes.push_back((id, sealed));
        }
        let root = match root {
            None => None,
            Some(Link::Stored(id)) => Some(id),
            Some(Link::Planned(index)) => Some(ids[index].ok_or(Fault::Invalid)?),
        };
        self.result = Some(Tsp2InventoryResult {
            root,
            cells,
            changed: root != self.root,
        });
        self.writes = writes;
        self.cache.clear();
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::Planning)
            || self.read != Some(id)
            || self.cache.len() >= MAX_CACHED_PAGES
            || self.cache.contains_key(&id)
        {
            return Err(Tsp2WalletError::MalformedState);
        }
        let node = match inventory_pages::open(self.binding, account, self.tree, id, sealed) {
            Ok(node) => node,
            Err(error) => {
                self.phase = Phase::Failed;
                return Err(error);
            }
        };
        self.cache.insert(id, node);
        self.read = None;
        Ok(())
    }
    pub fn write_bytes(&self, id: Hash384) -> Result<&[u8], Tsp2WalletError> {
        if !matches!(self.phase, Phase::Writing) {
            return Err(Tsp2WalletError::MalformedState);
        }
        let (expected, sealed) = self.writes.front().ok_or(Tsp2WalletError::MalformedState)?;
        if *expected != id {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(sealed)
    }
    /// The caller acknowledges only after its page transaction has durably committed.
    pub fn written(&mut self, id: Hash384) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::Writing)
            || self
                .writes
                .front()
                .is_none_or(|(expected, _)| *expected != id)
        {
            return Err(Tsp2WalletError::MalformedState);
        }
        self.writes.pop_front();
        if self.writes.is_empty() {
            self.phase = Phase::Complete;
        }
        Ok(())
    }
    pub fn finish(mut self) -> Result<Tsp2InventoryResult, Tsp2WalletError> {
        if !matches!(self.phase, Phase::Complete) || !self.writes.is_empty() {
            return Err(Tsp2WalletError::MalformedState);
        }
        self.result.take().ok_or(Tsp2WalletError::MalformedState)
    }
    #[cfg(test)]
    pub(super) fn cached_pages(&self) -> usize {
        self.cache.len()
    }
}

fn mark(root: Option<Link>, nodes: &[Node], marked: &mut [bool]) -> std::result::Result<(), Fault> {
    let Some(Link::Planned(index)) = root else {
        return Ok(());
    };
    if index >= nodes.len() {
        return Err(Fault::Invalid);
    }
    if marked[index] {
        return Ok(());
    }
    marked[index] = true;
    for child in &nodes[index].children {
        if let Link::Planned(child_index) = *child
            && child_index >= index
        {
            return Err(Fault::Invalid);
        }
        mark(Some(*child), nodes, marked)?;
    }
    Ok(())
}

/// Verify an object before using its edges during bounded local reachability collection.
pub fn tsp2_inventory_page_children(
    binding: Tsp2InventoryBinding,
    account: &Tsp2WalletAccount,
    tree: Tsp2InventoryTree,
    id: Hash384,
    sealed: &[u8],
) -> Result<Vec<Hash384>, Tsp2WalletError> {
    inventory_pages::open(binding, account, tree, id, sealed)?.children_ids()
}

#[cfg(test)]
#[path = "tests/io.rs"]
mod tests;
