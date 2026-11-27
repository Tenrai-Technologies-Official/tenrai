use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const PARENTS_COLLECTION_DOMAIN: &[u8] = b"TRAI_PARENTS_V1";
pub const PAYLOAD_COLLECTION_DOMAIN: &[u8] = b"TRAI_PAYLOAD_V1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CollectionRootError {
    #[error("collection count exceeds u32")]
    CountOverflow,
    #[error("collection tree exceeds addressable memory")]
    TreeOverflow,
}

pub fn collection_root(domain: &[u8], items: &[&[u8]]) -> Result<Hash384, CollectionRootError> {
    let count = u32::try_from(items.len()).map_err(|_| CollectionRootError::CountOverflow)?;
    let tree = collection_tree(domain, items)?;
    Ok(sha384_domain_hash(
        domain,
        &[b"_ROOT", &count.to_be_bytes(), tree.as_bytes()],
    ))
}

fn collection_tree(domain: &[u8], items: &[&[u8]]) -> Result<Hash384, CollectionRootError> {
    if items.is_empty() {
        return Ok(sha384_domain_hash(domain, &[b"_EMPTY_TREE"]));
    }

    let leaf_count = items
        .len()
        .checked_next_power_of_two()
        .ok_or(CollectionRootError::TreeOverflow)?;
    let empty_leaf = sha384_domain_hash(domain, &[b"_EMPTY_LEAF"]);
    let mut level = Vec::with_capacity(leaf_count);
    for item in items {
        let length = u32::try_from(item.len()).map_err(|_| CollectionRootError::CountOverflow)?;
        level.push(sha384_domain_hash(
            domain,
            &[b"_LEAF", &length.to_be_bytes(), item],
        ));
    }
    level.resize(leaf_count, empty_leaf);

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        let (pairs, remainder) = level.as_chunks::<2>();
        debug_assert!(remainder.is_empty());
        for [left, right] in pairs {
            next.push(sha384_domain_hash(
                domain,
                &[b"_NODE", left.as_bytes(), right.as_bytes()],
            ));
        }
        level = next;
    }

    Ok(level[0])
}

#[cfg(test)]
#[path = "tests/collection.rs"]
mod tests;
