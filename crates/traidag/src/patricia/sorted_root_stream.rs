//! A fixed-depth frontier for the existing Patricia root of sorted distinct keys.

use super::{
    Child, KEY_BITS, Key, MapError, PatriciaConfig, branch_hash, common_prefix_len, extension_hash,
    key_bit, leaf_hash,
};
use crate::{Decoder, Encoder};
use tenrai_primitives::Hash384;

const CHECKPOINT_VERSION: u16 = 1;

/// Rebuilds the exact existing map root, retaining at most one left sibling per key bit.
/// All keys share the same value and zero subtotal, as permanent nullifiers do.
#[derive(Clone, Debug)]
pub struct SortedKeyRoot {
    config: PatriciaConfig,
    value: Vec<u8>,
    previous: Option<Key>,
    count: u64,
    left: Vec<(u16, Child)>,
}

impl SortedKeyRoot {
    pub fn new(config: PatriciaConfig, value: &[u8]) -> Self {
        Self {
            config,
            value: value.to_vec(),
            previous: None,
            count: 0,
            left: Vec::new(),
        }
    }

    /// Inserts the next key. Duplicates and decreasing keys leave the frontier unchanged.
    pub fn insert(&mut self, key: Key) -> Result<(), MapError> {
        let next_count = self.count.checked_add(1).ok_or(MapError::ValidationLimit)?;
        if let Some(previous) = self.previous {
            if previous >= key {
                return Err(MapError::PathMismatch);
            }
            let split = common_prefix_len(&previous, &key, 0);
            let mut current = self.leaf(previous);
            let mut depth = KEY_BITS;
            while self.left.last().is_some_and(|(at, _)| *at > split) {
                let (at, left) = self.left.pop().expect("a left sibling exists");
                let right = self.extend(&previous, at + 1, depth, current)?;
                current = Child::new(branch_hash(self.config.domain(), at, left, right), 0);
                depth = at;
            }
            if self.left.last().is_some_and(|(at, _)| *at >= split) {
                return Err(MapError::PathMismatch);
            }
            let left = self.extend(&previous, split + 1, depth, current)?;
            if self.left.len() >= usize::from(KEY_BITS) {
                return Err(MapError::ValidationLimit);
            }
            self.left.push((split, left));
        }
        self.previous = Some(key);
        self.count = next_count;
        Ok(())
    }

    pub fn root(&self) -> Result<Hash384, MapError> {
        let Some(previous) = self.previous else {
            return Ok(self.config.empty_root());
        };
        let mut current = self.leaf(previous);
        let mut depth = KEY_BITS;
        for (at, left) in self.left.iter().rev().copied() {
            let right = self.extend(&previous, at + 1, depth, current)?;
            current = Child::new(branch_hash(self.config.domain(), at, left, right), 0);
            depth = at;
        }
        Ok(self.extend(&previous, 0, depth, current)?.hash)
    }

    pub const fn count(&self) -> u64 {
        self.count
    }

    pub fn previous(&self) -> Option<Key> {
        self.previous
    }

    /// The bound is the key width, independent of the number of streamed rows.
    pub fn held_branches(&self) -> usize {
        self.left.len()
    }

    fn leaf(&self, key: Key) -> Child {
        Child::new(leaf_hash(self.config.domain(), &key, &self.value, 0), 0)
    }

    fn extend(&self, key: &Key, from: u16, to: u16, child: Child) -> Result<Child, MapError> {
        if to < from || to > KEY_BITS {
            return Err(MapError::PathMismatch);
        }
        if from == to {
            return Ok(child);
        }
        Ok(Child::new(
            extension_hash(self.config.domain(), from, to - from, key, child)?,
            0,
        ))
    }

    /// A bounded local checkpoint, never a substitute for the final certified-root comparison.
    pub fn checkpoint(&self) -> Vec<u8> {
        let mut out = Encoder::default();
        out.u16(CHECKPOINT_VERSION);
        out.u64(self.count);
        out.u8(u8::from(self.previous.is_some()));
        if let Some(key) = self.previous {
            out.bytes(&key);
        }
        out.u16(u16::try_from(self.left.len()).expect("key-width frontier bound"));
        for (depth, child) in &self.left {
            out.u16(*depth);
            out.hash384(child.hash);
        }
        out.finish()
    }

    pub fn from_checkpoint(
        config: PatriciaConfig,
        value: &[u8],
        bytes: &[u8],
    ) -> Result<Self, MapError> {
        let malformed = |_| MapError::PathMismatch;
        if bytes.len() > 13 + 48 + usize::from(KEY_BITS) * 50 {
            return Err(MapError::ValidationLimit);
        }
        let mut input = Decoder::new(bytes);
        if input.u16().map_err(malformed)? != CHECKPOINT_VERSION {
            return Err(MapError::PathMismatch);
        }
        let count = input.u64().map_err(malformed)?;
        let previous = match input.u8().map_err(malformed)? {
            0 => None,
            1 => Some(input.fixed::<48>().map_err(malformed)?),
            _ => return Err(MapError::PathMismatch),
        };
        let length = input.u16().map_err(malformed)?;
        if length > KEY_BITS
            || previous.is_none() != (count == 0)
            || u64::from(length) >= count.max(1)
        {
            return Err(MapError::PathMismatch);
        }
        let mut left = Vec::with_capacity(usize::from(length));
        for _ in 0..length {
            let depth = input.u16().map_err(malformed)?;
            let hash = input.hash384().map_err(malformed)?;
            if depth >= KEY_BITS
                || hash == Hash384::ZERO
                || left.last().is_some_and(|(old, _)| *old >= depth)
                || previous.is_none_or(|key| !key_bit(&key, depth))
            {
                return Err(MapError::PathMismatch);
            }
            left.push((depth, Child::new(hash, 0)));
        }
        input.ensure_finished().map_err(malformed)?;
        Ok(Self {
            config,
            value: value.to_vec(),
            previous,
            count,
            left,
        })
    }
}

#[cfg(test)]
mod tests;
