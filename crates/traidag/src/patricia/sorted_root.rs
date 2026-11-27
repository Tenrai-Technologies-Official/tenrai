use super::{
    Child, KEY_BITS, Key, MapError, PatriciaConfig, branch_hash, common_prefix_len, extension_hash,
    key_bit, leaf_hash,
};
use tenrai_primitives::Hash384;

/// The root a map holds with exactly these keys, which must be sorted and distinct, all with the
/// same value and no subtotal. It takes no nodes and keeps none, so it can rebuild a large map from
/// its keys alone.
pub fn root_of_sorted_keys(
    config: PatriciaConfig,
    keys: &[Key],
    value: &[u8],
) -> Result<Hash384, MapError> {
    if keys.is_empty() {
        return Ok(config.empty_root());
    }
    for pair in keys.windows(2) {
        if pair[0] == pair[1] {
            return Err(MapError::DuplicateKey);
        }
        if pair[0] > pair[1] {
            return Err(MapError::PathMismatch);
        }
    }
    Ok(subtree(config, keys, value, 0)?.hash)
}

/// A key width's worth of levels at most, so the recursion stays shallow.
fn subtree(
    config: PatriciaConfig,
    keys: &[Key],
    value: &[u8],
    depth: u16,
) -> Result<Child, MapError> {
    let first = keys.first().ok_or(MapError::PathMismatch)?;
    if depth > KEY_BITS {
        return Err(MapError::DepthOutOfRange);
    }
    if depth == KEY_BITS {
        if keys.len() != 1 {
            return Err(MapError::PathMismatch);
        }
        return Ok(Child::new(leaf_hash(config.domain(), first, value, 0), 0));
    }
    let shared = if keys.len() == 1 {
        KEY_BITS - depth
    } else {
        common_prefix_len(first, &keys[keys.len() - 1], depth)
    };
    if shared == 0 {
        return branch(config, keys, value, depth);
    }
    let below = depth + shared;
    let child = if below == KEY_BITS {
        Child::new(leaf_hash(config.domain(), first, value, 0), 0)
    } else {
        branch(config, keys, value, below)?
    };
    Ok(Child::new(
        extension_hash(config.domain(), depth, shared, first, child)?,
        child.subtotal,
    ))
}

fn branch(
    config: PatriciaConfig,
    keys: &[Key],
    value: &[u8],
    depth: u16,
) -> Result<Child, MapError> {
    if depth >= KEY_BITS {
        return Err(MapError::DepthOutOfRange);
    }
    let split = keys.partition_point(|key| !key_bit(key, depth));
    if split == 0 || split == keys.len() {
        return Err(MapError::PathMismatch);
    }
    let left = subtree(config, &keys[..split], value, depth + 1)?;
    let right = subtree(config, &keys[split..], value, depth + 1)?;
    Ok(Child::new(
        branch_hash(config.domain(), depth, left, right),
        0,
    ))
}

#[cfg(test)]
mod tests;
