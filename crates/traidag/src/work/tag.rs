use tenrai_primitives::is_miner_tag;
use thiserror::Error;

pub use tenrai_primitives::MAX_MINER_TAG_BYTES;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum MinerTagError {
    #[error("a miner tag has at most {MAX_MINER_TAG_BYTES} characters")]
    TooLong,
    #[error(
        "a miner tag may only contain letters, digits, spaces and . _ - / : + @ # ( ) !, with no space at either end"
    )]
    Character,
}

/// Byte 0 of the extranonce holds the tag length and the tag follows; the remaining bytes are kept.
pub fn tag_extranonce(tag: &str, mut extranonce: [u8; 32]) -> Result<[u8; 32], MinerTagError> {
    let tag = tag.as_bytes();
    if tag.len() > MAX_MINER_TAG_BYTES {
        return Err(MinerTagError::TooLong);
    }
    if !tag.is_empty() && !is_miner_tag(tag) {
        return Err(MinerTagError::Character);
    }
    extranonce[0] = tag.len() as u8;
    extranonce[1..=tag.len()].copy_from_slice(tag);
    Ok(extranonce)
}

pub fn miner_tag(extranonce: &[u8; 32]) -> Option<&str> {
    let tag = extranonce.get(1..=usize::from(extranonce[0]))?;
    is_miner_tag(tag).then(|| std::str::from_utf8(tag).ok())?
}

#[cfg(test)]
#[path = "tests/tag.rs"]
mod tests;
