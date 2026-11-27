//! Fixed-width binary encoding for consensus data.

use tenrai_primitives::Hash384;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonicalDecodeError {
    #[error("unexpected end of canonical input")]
    UnexpectedEof,
    #[error("trailing bytes are not permitted")]
    TrailingBytes,
    #[error("collection exceeds its protocol bound")]
    LengthLimit,
    #[error("invalid protocol field: {0}")]
    InvalidField(&'static str),
}

#[derive(Default)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u128(&mut self, value: u128) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn i128(&mut self, value: i128) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn hash384(&mut self, value: Hash384) {
        self.bytes(value.as_bytes());
    }

    pub fn bytes(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    pub fn length_prefixed(&mut self, value: &[u8]) {
        self.u32(u32::try_from(value.len()).expect("protocol value length fits u32"));
        self.bytes(value);
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn u8(&mut self) -> Result<u8, CanonicalDecodeError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CanonicalDecodeError> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }

    pub fn u32(&mut self) -> Result<u32, CanonicalDecodeError> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    pub fn u64(&mut self) -> Result<u64, CanonicalDecodeError> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub fn u128(&mut self) -> Result<u128, CanonicalDecodeError> {
        Ok(u128::from_be_bytes(self.fixed()?))
    }

    pub fn i128(&mut self) -> Result<i128, CanonicalDecodeError> {
        Ok(i128::from_be_bytes(self.fixed()?))
    }

    pub fn hash384(&mut self) -> Result<Hash384, CanonicalDecodeError> {
        Ok(Hash384(self.fixed()?))
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], CanonicalDecodeError> {
        let mut value = [0; N];
        value.copy_from_slice(self.take(N)?);
        Ok(value)
    }

    pub fn bytes(&mut self, length: usize) -> Result<&'a [u8], CanonicalDecodeError> {
        self.take(length)
    }

    pub fn length_prefixed(&mut self, maximum: usize) -> Result<&'a [u8], CanonicalDecodeError> {
        let length = usize::try_from(self.u32()?).map_err(|_| CanonicalDecodeError::LengthLimit)?;
        if length > maximum {
            return Err(CanonicalDecodeError::LengthLimit);
        }
        self.take(length)
    }

    pub const fn position(&self) -> usize {
        self.offset
    }

    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    pub const fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }

    pub fn ensure_finished(&self) -> Result<(), CanonicalDecodeError> {
        if self.is_finished() {
            Ok(())
        } else {
            Err(CanonicalDecodeError::TrailingBytes)
        }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CanonicalDecodeError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(CanonicalDecodeError::UnexpectedEof)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(CanonicalDecodeError::UnexpectedEof)?;
        self.offset = end;
        Ok(value)
    }
}

#[cfg(test)]
#[path = "tests/codec.rs"]
mod tests;
