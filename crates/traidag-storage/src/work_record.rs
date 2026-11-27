use tenrai_primitives::Hash384;
use tenrai_traidag::{
    RuleSchedule, WORK_HEADER_BYTES, WorkBody, WorkBodyError, WorkHeader, WorkHeaderError,
};
use thiserror::Error;

/// The stored header is prefixed with the height the cut registered it at.
pub const RETAINED_HEADER_BYTES: usize = 8 + WORK_HEADER_BYTES;

/// One retained work block; its identity comes from the header bytes, not the storage key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedWork {
    block_id: Hash384,
    header: Vec<u8>,
    body: Vec<u8>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RetainedWorkError {
    #[error("retained work header has the wrong length")]
    HeaderLength,
    #[error("retained work body does not belong to its header")]
    BodyMismatch,
    #[error("retained work was stored under another block identifier")]
    IdentityMismatch,
    #[error("retained work no longer reads back as it was stored")]
    Unreadable,
    #[error(transparent)]
    Header(#[from] WorkHeaderError),
    #[error(transparent)]
    Body(#[from] WorkBodyError),
}

impl RetainedWork {
    pub fn new(
        header: &WorkHeader,
        body: &WorkBody,
        registration_height: u64,
        rules: RuleSchedule,
    ) -> Result<Self, RetainedWorkError> {
        let rules = rules.at(registration_height).execution_rules();
        body.validate(rules.work_body())?;
        body.validate_header(header, rules.work_mass())?;
        let mut encoded = Vec::with_capacity(RETAINED_HEADER_BYTES);
        encoded.extend_from_slice(&registration_height.to_be_bytes());
        encoded.extend_from_slice(&header.encode());
        Ok(Self {
            block_id: header.block_id(),
            header: encoded,
            body: body.encode(),
        })
    }

    /// Rebuilds one retained block and re-derives its identity from the bytes.
    pub fn decode(
        block_id: Hash384,
        header: &[u8],
        body: &[u8],
        rules: RuleSchedule,
    ) -> Result<(WorkHeader, WorkBody, u64), RetainedWorkError> {
        if header.len() != RETAINED_HEADER_BYTES {
            return Err(RetainedWorkError::HeaderLength);
        }
        let registration_height = u64::from_be_bytes(
            header[0..8]
                .try_into()
                .expect("fixed retained header field"),
        );
        // The block keeps the rules of the cut that registered it.
        let rules = rules.at(registration_height).execution_rules();
        let encoded: &[u8; WORK_HEADER_BYTES] = header[8..]
            .try_into()
            .map_err(|_| RetainedWorkError::HeaderLength)?;
        let header = WorkHeader::from_bytes(encoded)?;
        if header.block_id() != block_id {
            return Err(RetainedWorkError::IdentityMismatch);
        }
        let body = WorkBody::from_bytes(body, rules.work_body())?;
        body.validate_header(&header, rules.work_mass())
            .map_err(|_| RetainedWorkError::BodyMismatch)?;
        Ok((header, body, registration_height))
    }

    pub const fn block_id(&self) -> Hash384 {
        self.block_id
    }

    pub(crate) fn registration_height(&self) -> u64 {
        u64::from_be_bytes(
            self.header[..8]
                .try_into()
                .expect("retained work always has a height prefix"),
        )
    }

    pub fn header(&self) -> &[u8] {
        &self.header
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
#[path = "tests/work_record.rs"]
mod tests;
