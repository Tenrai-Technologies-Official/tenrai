//! Bounded copy-on-write B-tree planning. Mutations perform no I/O and use no randomness.
use super::inventory_pages::{
    Link, MAX_CACHED_PAGES, MAX_HEIGHT, Node, Tsp2InventoryCell, Tsp2InventoryTree,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

pub(super) enum Fault {
    Read(Hash384),
    Invalid,
}
pub(super) type Result<T> = std::result::Result<T, Fault>;
pub(super) struct Plan<'a> {
    tree: Tsp2InventoryTree,
    cache: &'a BTreeMap<Hash384, Node>,
    pub nodes: Vec<Node>,
}

impl<'a> Plan<'a> {
    pub fn new(tree: Tsp2InventoryTree, cache: &'a BTreeMap<Hash384, Node>) -> Self {
        Self {
            tree,
            cache,
            nodes: Vec::new(),
        }
    }
    pub fn load(&self, link: Link) -> Result<Node> {
        match link {
            Link::Stored(id) => self.cache.get(&id).cloned().ok_or(Fault::Read(id)),
            Link::Planned(index) => self.nodes.get(index).cloned().ok_or(Fault::Invalid),
        }
    }
    fn save(&mut self, node: Node) -> Result<Link> {
        node.validate(self.tree, true).map_err(|_| Fault::Invalid)?;
        if self.nodes.len() >= MAX_CACHED_PAGES {
            return Err(Fault::Invalid);
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        Ok(Link::Planned(id))
    }
    fn child(&self, parent: &Node, index: usize) -> Result<(Link, Node)> {
        let link = *parent.children.get(index).ok_or(Fault::Invalid)?;
        let node = self.load(link)?;
        if node.height.checked_add(1) != Some(parent.height)
            || node.cells.len() < self.tree.degree() - 1
            || (index > 0
                && node
                    .cells
                    .first()
                    .is_none_or(|cell| cell.key <= parent.cells[index - 1].key))
            || (index < parent.cells.len()
                && node
                    .cells
                    .last()
                    .is_none_or(|cell| cell.key >= parent.cells[index].key))
        {
            return Err(Fault::Invalid);
        }
        Ok((link, node))
    }
    pub fn get(&self, root: Option<Link>, key: &[u8]) -> Result<Option<Tsp2InventoryCell>> {
        let Some(mut link) = root else {
            return Ok(None);
        };
        for _ in 0..=MAX_HEIGHT {
            let node = self.load(link)?;
            match node
                .cells
                .binary_search_by(|cell| cell.key.as_slice().cmp(key))
            {
                Ok(index) => return Ok(Some(node.cells[index].clone())),
                Err(_) if node.height == 0 => return Ok(None),
                Err(index) => {
                    link = self.child(&node, index)?.0;
                }
            }
        }
        Err(Fault::Invalid)
    }
    pub fn put(&mut self, root: Option<Link>, cell: Tsp2InventoryCell) -> Result<Link> {
        let Some(root) = root else {
            return self.save(Node::leaf(vec![cell]));
        };
        let old = self.load(root)?;
        if old.cells.len() < self.tree.max_keys() {
            return self.insert(root, cell);
        }
        if old.height >= MAX_HEIGHT {
            return Err(Fault::Invalid);
        }
        let mut parent = Node {
            height: old.height + 1,
            cells: Vec::new(),
            children: vec![root],
        };
        self.split(&mut parent, 0)?;
        let parent = self.save(parent)?;
        self.insert(parent, cell)
    }
    fn split(&mut self, parent: &mut Node, index: usize) -> Result<()> {
        let mut left = self.load(parent.children[index])?;
        if left.cells.len() != self.tree.max_keys() {
            return Err(Fault::Invalid);
        }
        let right_cells = left.cells.split_off(self.tree.degree());
        let median = left.cells.pop().ok_or(Fault::Invalid)?;
        let right_children = if left.height == 0 {
            Vec::new()
        } else {
            left.children.split_off(self.tree.degree())
        };
        let right = Node {
            height: left.height,
            cells: right_cells,
            children: right_children,
        };
        parent.children[index] = self.save(left)?;
        parent.children.insert(index + 1, self.save(right)?);
        parent.cells.insert(index, median);
        Ok(())
    }
    fn insert(&mut self, link: Link, cell: Tsp2InventoryCell) -> Result<Link> {
        let mut node = self.load(link)?;
        let index = match node.cells.binary_search_by(|old| old.key.cmp(&cell.key)) {
            Ok(index) => {
                node.cells[index] = cell;
                return self.save(node);
            }
            Err(index) => index,
        };
        if node.height == 0 {
            node.cells.insert(index, cell);
            return self.save(node);
        }
        let (_, child) = self.child(&node, index)?;
        let mut index = index;
        if child.cells.len() == self.tree.max_keys() {
            self.split(&mut node, index)?;
            match cell.key.cmp(&node.cells[index].key) {
                std::cmp::Ordering::Equal => {
                    node.cells[index] = cell;
                    return self.save(node);
                }
                std::cmp::Ordering::Greater => index += 1,
                std::cmp::Ordering::Less => {}
            }
        }
        node.children[index] = self.insert(node.children[index], cell)?;
        self.save(node)
    }
    pub fn delete(&mut self, root: Option<Link>, key: &[u8]) -> Result<Option<Link>> {
        let Some(root) = root else {
            return Ok(None);
        };
        // Absent keys must not produce garbage pages or a durable write.
        if self.get(Some(root), key)?.is_none() {
            return Ok(Some(root));
        }
        let root = self.remove(root, key)?;
        let node = self.load(root)?;
        if node.cells.is_empty() {
            if node.height == 0 {
                Ok(None)
            } else if node.children.len() == 1 {
                Ok(Some(node.children[0]))
            } else {
                Err(Fault::Invalid)
            }
        } else {
            Ok(Some(root))
        }
    }
    fn extreme(&self, mut link: Link, last: bool) -> Result<Tsp2InventoryCell> {
        for _ in 0..=MAX_HEIGHT {
            let node = self.load(link)?;
            if node.height == 0 {
                return if last {
                    node.cells.last()
                } else {
                    node.cells.first()
                }
                .cloned()
                .ok_or(Fault::Invalid);
            }
            let index = if last { node.cells.len() } else { 0 };
            link = self.child(&node, index)?.0;
        }
        Err(Fault::Invalid)
    }
    fn merge(&mut self, parent: &mut Node, index: usize) -> Result<Link> {
        let (_, mut left) = self.child(parent, index)?;
        let (_, right) = self.child(parent, index + 1)?;
        if left.height != right.height {
            return Err(Fault::Invalid);
        }
        let median = parent.cells.remove(index);
        left.cells.push(median);
        left.cells.extend(right.cells);
        left.children.extend(right.children);
        let merged = self.save(left)?;
        parent.children[index] = merged;
        parent.children.remove(index + 1);
        Ok(merged)
    }
    fn make_room(&mut self, parent: &mut Node, index: usize) -> Result<usize> {
        let (_, mut child) = self.child(parent, index)?;
        if child.cells.len() >= self.tree.degree() {
            return Ok(index);
        }
        if index > 0 {
            let (_, mut left) = self.child(parent, index - 1)?;
            if left.cells.len() >= self.tree.degree() {
                let separator = left.cells.pop().ok_or(Fault::Invalid)?;
                child.cells.insert(
                    0,
                    std::mem::replace(&mut parent.cells[index - 1], separator),
                );
                if child.height > 0 {
                    child
                        .children
                        .insert(0, left.children.pop().ok_or(Fault::Invalid)?);
                }
                parent.children[index - 1] = self.save(left)?;
                parent.children[index] = self.save(child)?;
                return Ok(index);
            }
        }
        if index < parent.cells.len() {
            let (_, mut right) = self.child(parent, index + 1)?;
            if right.cells.len() >= self.tree.degree() {
                let separator = right.cells.remove(0);
                child
                    .cells
                    .push(std::mem::replace(&mut parent.cells[index], separator));
                if child.height > 0 {
                    child.children.push(right.children.remove(0));
                }
                parent.children[index] = self.save(child)?;
                parent.children[index + 1] = self.save(right)?;
                return Ok(index);
            }
            self.merge(parent, index)?;
            Ok(index)
        } else {
            self.merge(parent, index.checked_sub(1).ok_or(Fault::Invalid)?)?;
            Ok(index - 1)
        }
    }
    fn remove(&mut self, link: Link, key: &[u8]) -> Result<Link> {
        let mut node = self.load(link)?;
        match node
            .cells
            .binary_search_by(|cell| cell.key.as_slice().cmp(key))
        {
            Ok(index) if node.height == 0 => {
                node.cells.remove(index);
            }
            Ok(index) => {
                let (left_link, left) = self.child(&node, index)?;
                let (right_link, right) = self.child(&node, index + 1)?;
                if left.cells.len() >= self.tree.degree() {
                    let predecessor = self.extreme(left_link, true)?;
                    node.children[index] = self.remove(left_link, &predecessor.key)?;
                    node.cells[index] = predecessor;
                } else if right.cells.len() >= self.tree.degree() {
                    let successor = self.extreme(right_link, false)?;
                    node.children[index + 1] = self.remove(right_link, &successor.key)?;
                    node.cells[index] = successor;
                } else {
                    let merged = self.merge(&mut node, index)?;
                    node.children[index] = self.remove(merged, key)?;
                }
            }
            Err(_) if node.height == 0 => return Err(Fault::Invalid),
            Err(index) => {
                let index = self.make_room(&mut node, index)?;
                node.children[index] = self.remove(node.children[index], key)?;
            }
        }
        self.save(node)
    }
    pub fn range(
        &self,
        root: Option<Link>,
        after: Option<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Vec<Tsp2InventoryCell>> {
        let mut cells = Vec::new();
        if let Some(root) = root {
            self.walk(root, after, reverse, limit, &mut cells)?;
        }
        Ok(cells)
    }
    fn walk(
        &self,
        link: Link,
        after: Option<&[u8]>,
        reverse: bool,
        limit: usize,
        out: &mut Vec<Tsp2InventoryCell>,
    ) -> Result<()> {
        if out.len() >= limit {
            return Ok(());
        }
        let node = self.load(link)?;
        let start = match after {
            None if reverse => node.cells.len(),
            None => 0,
            Some(key) => node.cells.partition_point(|cell| {
                if reverse {
                    cell.key.as_slice() < key
                } else {
                    cell.key.as_slice() <= key
                }
            }),
        };
        if node.height != 0 {
            let child = self.child(&node, start)?.0;
            self.walk(child, after, reverse, limit, out)?;
        }
        if reverse {
            for index in (0..start).rev() {
                if out.len() >= limit {
                    break;
                }
                out.push(node.cells[index].clone());
                if node.height != 0 {
                    self.walk(self.child(&node, index)?.0, None, true, limit, out)?;
                }
            }
        } else {
            for index in start..node.cells.len() {
                if out.len() >= limit {
                    break;
                }
                out.push(node.cells[index].clone());
                if node.height != 0 {
                    self.walk(self.child(&node, index + 1)?.0, None, false, limit, out)?;
                }
            }
        }
        Ok(())
    }
}
