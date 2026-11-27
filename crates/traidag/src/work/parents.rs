use crate::{CanonicalDecodeError, Decoder, Encoder, PARENTS_COLLECTION_DOMAIN, collection_root};
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const MAX_PARENTS: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParentSet(Vec<Hash384>);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParentSetError {
    #[error("work block has too many parents")]
    TooManyParents,
    #[error("work block parents are not lexicographically sorted")]
    NotSorted,
    #[error("work block has duplicate parents")]
    Duplicate,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl ParentSet {
    pub fn new(parents: Vec<Hash384>) -> Result<Self, ParentSetError> {
        if parents.len() > MAX_PARENTS {
            return Err(ParentSetError::TooManyParents);
        }
        for pair in parents.windows(2) {
            if pair[0] == pair[1] {
                return Err(ParentSetError::Duplicate);
            }
            if pair[0] > pair[1] {
                return Err(ParentSetError::NotSorted);
            }
        }
        Ok(Self(parents))
    }

    pub fn ids(&self) -> &[Hash384] {
        &self.0
    }

    pub fn canonicalized(mut parents: Vec<Hash384>) -> Result<Self, ParentSetError> {
        parents.sort_unstable();
        Self::new(parents)
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, ParentSetError> {
        let count = usize::from(decoder.u8()?);
        if count > MAX_PARENTS {
            return Err(ParentSetError::TooManyParents);
        }
        let mut parents = Vec::with_capacity(count);
        for _ in 0..count {
            parents.push(decoder.hash384()?);
        }
        Self::new(parents)
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(u8::try_from(self.0.len()).expect("parent count is bounded"));
        for parent in &self.0 {
            encoder.hash384(*parent);
        }
    }

    pub fn root(&self) -> Hash384 {
        let items: Vec<&[u8]> = self
            .0
            .iter()
            .map(|parent| parent.as_bytes().as_slice())
            .collect();
        collection_root(PARENTS_COLLECTION_DOMAIN, &items)
            .expect("bounded parent set fits the collection root encoding")
    }

    pub fn as_slice(&self) -> &[Hash384] {
        &self.0
    }
}

#[cfg(test)]
#[path = "tests/parents.rs"]
mod tests;
