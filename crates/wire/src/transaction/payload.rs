//! Bounded opaque data for ordinary payment transactions.

use super::TransactionError;
use crate::{Decoder, Encoder};
use tenrai_primitives::params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OpaquePayload(Vec<u8>);

impl OpaquePayload {
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn new(bytes: Vec<u8>) -> Result<Self, TransactionError> {
        if bytes.len() > MAX_TRANSPARENT_PAYLOAD_BYTES {
            return Err(TransactionError::PayloadTooLarge);
        }
        Ok(Self(bytes))
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, TransactionError> {
        let length =
            usize::try_from(decoder.u32()?).map_err(|_| TransactionError::PayloadTooLarge)?;
        if length > MAX_TRANSPARENT_PAYLOAD_BYTES {
            return Err(TransactionError::PayloadTooLarge);
        }
        Self::new(decoder.bytes(length)?.to_vec())
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.length_prefixed(&self.0);
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub const fn len(&self) -> usize {
        self.0.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
#[path = "tests/payload.rs"]
mod tests;
