//! Fixed-width, canonical equivocation evidence carried by a native transaction.

use crate::{Decoder, Encoder, TransactionError};

/// Vote body, signer index and ML-DSA-65 signature; only Prevote and Precommit are slashable.
pub const EQUIVOCATION_VOTE_BYTES: usize = 163 + 4 + 3_309;

const VOTE_TAG: u8 = 0;

/// The consensus-message kinds evidence can carry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EquivocationKind {
    Vote = VOTE_TAG,
}

/// Two conflicting signed consensus messages in strict byte order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EquivocationEvidence {
    Vote {
        first: Box<[u8; EQUIVOCATION_VOTE_BYTES]>,
        second: Box<[u8; EQUIVOCATION_VOTE_BYTES]>,
    },
}

impl EquivocationEvidence {
    pub fn vote(
        first: [u8; EQUIVOCATION_VOTE_BYTES],
        second: [u8; EQUIVOCATION_VOTE_BYTES],
    ) -> Self {
        Self::Vote {
            first: Box::new(first),
            second: Box::new(second),
        }
    }

    pub const fn kind(&self) -> EquivocationKind {
        match self {
            Self::Vote { .. } => EquivocationKind::Vote,
        }
    }

    pub fn first_message(&self) -> &[u8] {
        match self {
            Self::Vote { first, .. } => first.as_ref(),
        }
    }

    pub fn second_message(&self) -> &[u8] {
        match self {
            Self::Vote { second, .. } => second.as_ref(),
        }
    }

    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Vote { .. } => 1 + EQUIVOCATION_VOTE_BYTES * 2,
        }
    }

    /// One canonical order, so a proof cannot be replayed with its messages swapped.
    pub fn is_canonical(&self) -> bool {
        self.first_message() < self.second_message()
    }

    pub(crate) fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(self.kind() as u8);
        encoder.bytes(self.first_message());
        encoder.bytes(self.second_message());
    }

    pub(crate) fn decode(decoder: &mut Decoder<'_>) -> Result<Self, TransactionError> {
        match decoder.u8()? {
            VOTE_TAG => Ok(Self::vote(decoder.fixed()?, decoder.fixed()?)),
            _ => Err(TransactionError::InvalidOperation),
        }
    }
}

#[cfg(test)]
#[path = "tests/evidence.rs"]
mod tests;
