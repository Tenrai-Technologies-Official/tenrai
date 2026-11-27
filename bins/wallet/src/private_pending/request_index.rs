//! Authenticated, bounded-memory request lookup, including proof of absence.
//! SQLite is only a node provider: the account-sealed metadata commits the root.
use super::model::{digest, hash};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

const DOMAIN: &[u8] = b"TRAI/WALLET/PRIVATE-REQUEST-INDEX";
const MAX_DEPTH: usize = 96;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Pointer {
    key: String,
    hash: String,
    height: u8,
    pub(super) count: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Node {
    key: String,
    value: String,
    left: Option<Pointer>,
    right: Option<Pointer>,
}
fn height(p: &Option<Pointer>) -> u8 {
    p.as_ref().map_or(0, |p| p.height)
}
fn count(p: &Option<Pointer>) -> u64 {
    p.as_ref().map_or(0, |p| p.count)
}
impl Node {
    fn pointer(&self) -> Result<Pointer> {
        hash(&self.key)?;
        hash(&self.value)?;
        ensure!(
            self.left.as_ref().is_none_or(|p| p.key < self.key)
                && self.right.as_ref().is_none_or(|p| p.key > self.key),
            "request index key order is corrupt"
        );
        for pointer in self.left.iter().chain(self.right.iter()) {
            hash(&pointer.key)?;
            hash(&pointer.hash)?;
            ensure!(
                pointer.count > 0 && pointer.height > 0 && usize::from(pointer.height) <= MAX_DEPTH,
                "invalid child request index bounds"
            );
        }
        let height = height(&self.left)
            .max(height(&self.right))
            .checked_add(1)
            .ok_or_else(|| anyhow!("request index height overflow"))?;
        ensure!(
            usize::from(height) <= MAX_DEPTH,
            "request index is too deep"
        );
        let count = count(&self.left)
            .checked_add(count(&self.right))
            .and_then(|n| n.checked_add(1))
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| anyhow!("request index count overflow"))?;
        Ok(Pointer {
            key: self.key.clone(),
            hash: digest(DOMAIN, &serde_json::to_vec(self)?),
            height,
            count,
        })
    }
    fn balance(&self) -> i16 {
        i16::from(height(&self.left)) - i16::from(height(&self.right))
    }
}
fn read(db: &Connection, p: &Pointer) -> Result<Node> {
    hash(&p.key)?;
    hash(&p.hash)?;
    let bytes: Vec<u8> = db.query_row(
        "SELECT node FROM private_request_index WHERE key=?1",
        [&p.key],
        |row| row.get(0),
    )?;
    ensure!(bytes.len() <= 2048, "oversized private request index node");
    let node: Node = serde_json::from_slice(&bytes)?;
    ensure!(
        serde_json::to_vec(&node)? == bytes && node.pointer()? == *p && node.balance().abs() <= 1,
        "private request index authentication failed"
    );
    Ok(node)
}
fn write(db: &Connection, node: Node) -> Result<Pointer> {
    ensure!(
        node.balance().abs() <= 1,
        "unbalanced private request index write"
    );
    let p = node.pointer()?;
    db.execute("INSERT INTO private_request_index(key,node) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET node=excluded.node",params![node.key,serde_json::to_vec(&node)?])?;
    Ok(p)
}
fn rotate_left(db: &Connection, mut top: Node) -> Result<Pointer> {
    let mut right = read(
        db,
        top.right
            .as_ref()
            .ok_or_else(|| anyhow!("missing right request node"))?,
    )?;
    top.right = right.left.take();
    right.left = Some(write(db, top)?);
    write(db, right)
}
fn rotate_right(db: &Connection, mut top: Node) -> Result<Pointer> {
    let mut left = read(
        db,
        top.left
            .as_ref()
            .ok_or_else(|| anyhow!("missing left request node"))?,
    )?;
    top.left = left.right.take();
    left.right = Some(write(db, top)?);
    write(db, left)
}
// Authenticate the pivot before a double rotation.
// Persist only the three final balanced nodes.
fn rotate_left_right(db: &Connection, mut top: Node, mut left: Node) -> Result<Pointer> {
    let mut pivot = read(
        db,
        left.right
            .as_ref()
            .ok_or_else(|| anyhow!("missing left-right request pivot"))?,
    )?;
    left.right = pivot.left.take();
    top.left = pivot.right.take();
    pivot.left = Some(write(db, left)?);
    pivot.right = Some(write(db, top)?);
    write(db, pivot)
}
fn rotate_right_left(db: &Connection, mut top: Node, mut right: Node) -> Result<Pointer> {
    let mut pivot = read(
        db,
        right
            .left
            .as_ref()
            .ok_or_else(|| anyhow!("missing right-left request pivot"))?,
    )?;
    top.right = pivot.left.take();
    right.left = pivot.right.take();
    pivot.left = Some(write(db, top)?);
    pivot.right = Some(write(db, right)?);
    write(db, pivot)
}
fn rebalance(db: &Connection, node: Node) -> Result<Pointer> {
    match node.balance() {
        2 => {
            let left = read(
                db,
                node.left
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing left request node"))?,
            )?;
            if left.balance() < 0 {
                rotate_left_right(db, node, left)
            } else {
                rotate_right(db, node)
            }
        }
        -2 => {
            let right = read(
                db,
                node.right
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing right request node"))?,
            )?;
            if right.balance() > 0 {
                rotate_right_left(db, node, right)
            } else {
                rotate_left(db, node)
            }
        }
        -1..=1 => write(db, node),
        _ => Err(anyhow!("request index balance is corrupt")),
    }
}
pub(super) fn lookup(db: &Connection, root: &Option<Pointer>, key: &str) -> Result<Option<String>> {
    hash(key)?;
    let mut next = root.clone();
    let (mut low, mut high): (Option<String>, Option<String>) = (None, None);
    for _ in 0..MAX_DEPTH {
        let Some(p) = next else { return Ok(None) };
        let node = read(db, &p)?;
        ensure!(
            low.as_ref().is_none_or(|v| node.key > *v)
                && high.as_ref().is_none_or(|v| node.key < *v),
            "request index search bounds are corrupt"
        );
        match key.cmp(node.key.as_str()) {
            std::cmp::Ordering::Equal => return Ok(Some(node.value)),
            std::cmp::Ordering::Less => {
                high = Some(node.key);
                next = node.left;
            }
            std::cmp::Ordering::Greater => {
                low = Some(node.key);
                next = node.right;
            }
        }
    }
    Err(anyhow!("private request index exceeds its depth bound"))
}
pub(super) fn insert(
    db: &Connection,
    root: &Option<Pointer>,
    key: &str,
    value: &str,
) -> Result<Pointer> {
    hash(key)?;
    hash(value)?;
    fn step(
        db: &Connection,
        root: &Option<Pointer>,
        key: &str,
        value: &str,
        depth: usize,
    ) -> Result<Pointer> {
        ensure!(
            depth < MAX_DEPTH,
            "private request index exceeds its depth bound"
        );
        let Some(p) = root else {
            return write(
                db,
                Node {
                    key: key.to_owned(),
                    value: value.to_owned(),
                    left: None,
                    right: None,
                },
            );
        };
        let mut node = read(db, p)?;
        match key.cmp(node.key.as_str()) {
            std::cmp::Ordering::Equal => node.value = value.to_owned(),
            std::cmp::Ordering::Less => {
                node.left = Some(step(db, &node.left, key, value, depth + 1)?)
            }
            std::cmp::Ordering::Greater => {
                node.right = Some(step(db, &node.right, key, value, depth + 1)?)
            }
        }
        rebalance(db, node)
    }
    step(db, root, key, value, 0)
}
/// Authenticate an in-order page directly from the committed tree, not a fallible SQL offset.
pub(super) fn page(
    db: &Connection,
    root: &Option<Pointer>,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, String)>> {
    ensure!(
        (1..=65).contains(&limit),
        "invalid request receipt page limit"
    );
    if let Some(after) = after {
        hash(after)?;
    }
    fn walk(
        db: &Connection,
        p: &Option<Pointer>,
        after: Option<&str>,
        limit: usize,
        rows: &mut Vec<(String, String)>,
        depth: usize,
    ) -> Result<()> {
        if rows.len() == limit {
            return Ok(());
        }
        ensure!(
            depth < MAX_DEPTH,
            "private request page exceeds its depth bound"
        );
        let Some(p) = p else { return Ok(()) };
        let node = read(db, p)?;
        if after.is_none_or(|after| node.key.as_str() > after) {
            walk(db, &node.left, after, limit, rows, depth + 1)?;
            if rows.len() < limit {
                rows.push((node.key, node.value));
            }
        }
        if rows.len() < limit {
            walk(db, &node.right, after, limit, rows, depth + 1)?;
        }
        Ok(())
    }
    let mut rows = Vec::with_capacity(limit);
    walk(db, root, after, limit, &mut rows, 0)?;
    Ok(rows)
}
pub(super) fn row(db: &Connection, key: &str, expected: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT sealed FROM private_requests WHERE key=?1",
            [key],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| anyhow!("an authenticated private receipt is missing"))?;
    ensure!(
        bytes.len() <= super::model::MAX_META + 256
            && digest(b"TRAI/WALLET/PRIVATE-RECEIPT", &bytes) == expected,
        "private receipt authentication failed"
    );
    Ok(bytes)
}
#[cfg(test)]
mod tests;
