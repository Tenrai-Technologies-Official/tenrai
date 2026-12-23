use crate::{CanonicalDecodeError, Decoder};
use std::{borrow::Cow, io, sync::Arc};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Backing store for certified cuts in a large snapshot.
pub trait ContinuationReader: std::fmt::Debug + Send + Sync {
    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>>;
}

#[derive(Clone, Debug)]
struct StoredValue {
    reader: Arc<dyn ContinuationReader>,
    offset: u64,
    len: usize,
    digest: Hash384,
}

mod stream;
pub use stream::{ContinuationStreamError, ContinuationSummary};

pub const BOOTSTRAP_CONTINUATION_FORMAT_V2: u16 = 2;
pub const BOOTSTRAP_CONTINUATION_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_CONTINUATION_V1";
pub const BOOTSTRAP_CONTINUATION_RECORD_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_CONTINUATION_RECORD_V1";
pub const BOOTSTRAP_CONTINUATION_ACCUMULATOR_DOMAIN: &[u8] =
    b"TRAI_BOOTSTRAP_CONTINUATION_ACCUMULATOR_V1";

const CONTINUATION_HEADER_BYTES: u64 = 2 + 4;
const CONTINUATION_RECORD_HEADER_BYTES: u64 = 1 + 4 + 4;
const MIN_CONTINUATION_RECORD_BYTES: usize = 1 + 4 + 4 + 1 + 1;

/// Names a record needed to resume a finalized state without replaying history.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum BootstrapContinuationRecordKind {
    CertifiedCut = 0,
    DaaState = 1,
    StateNode = 2,
    CommitteeMembers = 3,
    Registration = 4,
    RetainedWork = 5,
    AvailableWork = 6,
    /// The settlement record of a finalized state a stake payout reads after the snapshot.
    SettlementState = 7,
    /// A cut below the snapshot a later private statement may anchor to, without its certificate:
    /// the parent links from the snapshot's own cut authenticate it.
    PrivateAnchor = 8,
    /// A value such an anchor's compute root names, which the snapshot does not hold.
    PrivateValue = 9,
}

/// One typed, canonical continuation record.
#[derive(Clone, Debug)]
pub struct BootstrapContinuationRecord {
    kind: BootstrapContinuationRecordKind,
    key: Vec<u8>,
    value: Vec<u8>,
    stored: Option<Box<StoredValue>>,
}

impl PartialEq for BootstrapContinuationRecord {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.key == other.key
            && self.value_len() == other.value_len()
            && match (&self.stored, &other.stored) {
                (None, None) => self.value == other.value,
                _ => self.commitment() == other.commitment(),
            }
    }
}
impl Eq for BootstrapContinuationRecord {}

/// Bounds for a staged bootstrap continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapContinuationLimits {
    maximum_records: u32,
    maximum_key_bytes: usize,
    maximum_value_bytes: usize,
    maximum_encoded_bytes: u64,
}

/// Canonically ordered, content-committed data required after a state snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapContinuation {
    records: Vec<BootstrapContinuationRecord>,
    encoded_bytes: u64,
    commitment: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BootstrapContinuationLimitsError {
    #[error("bootstrap continuation must allow at least one record")]
    ZeroRecords,
    #[error("bootstrap continuation keys must allow at least one byte")]
    ZeroKeyBytes,
    #[error("bootstrap continuation values must allow at least one byte")]
    ZeroValueBytes,
    #[error("bootstrap continuation must allow its fixed header")]
    EncodedBytesTooSmall,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BootstrapContinuationError {
    #[error("unsupported bootstrap continuation format {0}")]
    Format(u16),
    #[error("bootstrap continuation is empty")]
    Empty,
    #[error("bootstrap continuation exceeds its record limit")]
    RecordLimit,
    #[error("bootstrap continuation record count exceeds its encoded bytes")]
    RecordEncoding,
    #[error("bootstrap continuation record key is empty")]
    EmptyKey,
    #[error("bootstrap continuation record value is empty")]
    EmptyValue,
    #[error("bootstrap continuation record key exceeds its limit")]
    KeyLimit,
    #[error("bootstrap continuation record value exceeds its limit")]
    ValueLimit,
    #[error("bootstrap continuation record length cannot be represented")]
    RecordLength,
    #[error("bootstrap continuation exceeds its byte limit")]
    ByteLimit,
    #[error("bootstrap continuation byte count overflowed")]
    ByteOverflow,
    #[error("bootstrap continuation records are not canonically ordered")]
    NonCanonicalOrder,
    #[error("bootstrap continuation record kind {0} is unsupported")]
    RecordKind(u8),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl BootstrapContinuationRecordKind {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    fn from_byte(value: u8) -> Result<Self, BootstrapContinuationError> {
        match value {
            0 => Ok(Self::CertifiedCut),
            1 => Ok(Self::DaaState),
            2 => Ok(Self::StateNode),
            3 => Ok(Self::CommitteeMembers),
            4 => Ok(Self::Registration),
            5 => Ok(Self::RetainedWork),
            6 => Ok(Self::AvailableWork),
            7 => Ok(Self::SettlementState),
            8 => Ok(Self::PrivateAnchor),
            9 => Ok(Self::PrivateValue),
            _ => Err(BootstrapContinuationError::RecordKind(value)),
        }
    }
}

impl BootstrapContinuationRecord {
    pub fn new(kind: BootstrapContinuationRecordKind, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            kind,
            key,
            value,
            stored: None,
        }
    }

    pub const fn kind(&self) -> BootstrapContinuationRecordKind {
        self.kind
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn value_len(&self) -> usize {
        self.stored.as_ref().map_or(self.value.len(), |s| s.len)
    }

    pub fn is_stored(&self) -> bool {
        self.stored.is_some()
    }

    pub fn store_cut(
        mut self,
        reader: Arc<dyn ContinuationReader>,
        offset: u64,
    ) -> Result<Self, BootstrapContinuationError> {
        if self.kind != BootstrapContinuationRecordKind::CertifiedCut || self.is_stored() {
            return Err(BootstrapContinuationError::RecordEncoding);
        }
        let digest = self.commitment()?;
        self.stored = Some(Box::new(StoredValue {
            reader,
            offset,
            len: self.value.len(),
            digest,
        }));
        self.value = Vec::new();
        Ok(self)
    }

    pub fn value(&self) -> io::Result<Cow<'_, [u8]>> {
        let Some(stored) = &self.stored else {
            return Ok(Cow::Borrowed(&self.value));
        };
        let bytes = stored.reader.read_at(stored.offset, stored.len)?;
        if bytes.len() != stored.len || self.digest(&bytes).ok() != Some(stored.digest) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Cow::Owned(bytes))
    }

    pub fn commitment(&self) -> Result<Hash384, BootstrapContinuationError> {
        if let Some(stored) = &self.stored {
            return Ok(stored.digest);
        }
        self.digest(&self.value)
    }

    fn digest(&self, value: &[u8]) -> Result<Hash384, BootstrapContinuationError> {
        let key_length = u32::try_from(self.key.len())
            .map_err(|_| BootstrapContinuationError::RecordLength)?
            .to_be_bytes();
        let value_length = u32::try_from(value.len())
            .map_err(|_| BootstrapContinuationError::RecordLength)?
            .to_be_bytes();
        Ok(sha384_domain_hash(
            BOOTSTRAP_CONTINUATION_RECORD_DOMAIN,
            &[
                &[self.kind.as_byte()],
                &key_length,
                &self.key,
                &value_length,
                value,
            ],
        ))
    }

    fn write_to<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&[self.kind.as_byte()])?;
        let value = self.value()?;
        for bytes in [self.key(), value.as_ref()] {
            let len = u32::try_from(bytes.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
            writer.write_all(&len.to_be_bytes())?;
            writer.write_all(bytes)?;
        }
        Ok(())
    }
}

impl BootstrapContinuationLimits {
    pub fn new(
        maximum_records: u32,
        maximum_key_bytes: usize,
        maximum_value_bytes: usize,
        maximum_encoded_bytes: u64,
    ) -> Result<Self, BootstrapContinuationLimitsError> {
        if maximum_records == 0 {
            return Err(BootstrapContinuationLimitsError::ZeroRecords);
        }
        if maximum_key_bytes == 0 {
            return Err(BootstrapContinuationLimitsError::ZeroKeyBytes);
        }
        if maximum_value_bytes == 0 {
            return Err(BootstrapContinuationLimitsError::ZeroValueBytes);
        }
        if maximum_encoded_bytes < CONTINUATION_HEADER_BYTES {
            return Err(BootstrapContinuationLimitsError::EncodedBytesTooSmall);
        }
        Ok(Self {
            maximum_records,
            maximum_key_bytes,
            maximum_value_bytes,
            maximum_encoded_bytes,
        })
    }

    pub const fn maximum_records(self) -> u32 {
        self.maximum_records
    }

    pub const fn maximum_key_bytes(self) -> usize {
        self.maximum_key_bytes
    }

    pub const fn maximum_value_bytes(self) -> usize {
        self.maximum_value_bytes
    }

    pub const fn maximum_encoded_bytes(self) -> u64 {
        self.maximum_encoded_bytes
    }

    /// Checks one append before its bytes are retained by a continuation builder.
    pub fn admit_append(
        self,
        record_count: u32,
        encoded_bytes: u64,
        key_bytes: usize,
        value_bytes: usize,
    ) -> Result<u64, BootstrapContinuationError> {
        if key_bytes == 0 {
            return Err(BootstrapContinuationError::EmptyKey);
        }
        if value_bytes == 0 {
            return Err(BootstrapContinuationError::EmptyValue);
        }
        if key_bytes > self.maximum_key_bytes() {
            return Err(BootstrapContinuationError::KeyLimit);
        }
        if value_bytes > self.maximum_value_bytes() {
            return Err(BootstrapContinuationError::ValueLimit);
        }
        u32::try_from(key_bytes).map_err(|_| BootstrapContinuationError::RecordLength)?;
        u32::try_from(value_bytes).map_err(|_| BootstrapContinuationError::RecordLength)?;
        if record_count >= self.maximum_records() {
            return Err(BootstrapContinuationError::RecordLimit);
        }
        let key_bytes =
            u64::try_from(key_bytes).map_err(|_| BootstrapContinuationError::ByteOverflow)?;
        let value_bytes =
            u64::try_from(value_bytes).map_err(|_| BootstrapContinuationError::ByteOverflow)?;
        let record_bytes = CONTINUATION_RECORD_HEADER_BYTES
            .checked_add(key_bytes)
            .and_then(|total| total.checked_add(value_bytes))
            .ok_or(BootstrapContinuationError::ByteOverflow)?;
        let next = encoded_bytes
            .checked_add(record_bytes)
            .ok_or(BootstrapContinuationError::ByteOverflow)?;
        if next > self.maximum_encoded_bytes() {
            return Err(BootstrapContinuationError::ByteLimit);
        }
        Ok(next)
    }
}

impl BootstrapContinuation {
    pub const fn initial_encoded_bytes() -> u64 {
        CONTINUATION_HEADER_BYTES
    }

    pub fn new(
        records: Vec<BootstrapContinuationRecord>,
        limits: BootstrapContinuationLimits,
    ) -> Result<Self, BootstrapContinuationError> {
        let count =
            u32::try_from(records.len()).map_err(|_| BootstrapContinuationError::RecordLimit)?;
        let mut summary = stream::Accumulator::new(count, limits)?;
        for record in &records {
            summary.push(record)?;
        }
        let summary = summary.finish()?;
        Ok(Self {
            records,
            encoded_bytes: summary.encoded_bytes,
            commitment: summary.commitment,
        })
    }

    pub fn decode(
        bytes: &[u8],
        limits: BootstrapContinuationLimits,
    ) -> Result<Self, BootstrapContinuationError> {
        if u64::try_from(bytes.len()).map_err(|_| BootstrapContinuationError::ByteOverflow)?
            > limits.maximum_encoded_bytes()
        {
            return Err(BootstrapContinuationError::ByteLimit);
        }
        let mut decoder = Decoder::new(bytes);
        let format = decoder.u16()?;
        if format != BOOTSTRAP_CONTINUATION_FORMAT_V2 {
            return Err(BootstrapContinuationError::Format(format));
        }
        let record_count = decoder.u32()?;
        if record_count == 0 {
            return Err(BootstrapContinuationError::Empty);
        }
        if record_count > limits.maximum_records() {
            return Err(BootstrapContinuationError::RecordLimit);
        }
        let capacity =
            usize::try_from(record_count).map_err(|_| BootstrapContinuationError::RecordLimit)?;
        if capacity > decoder.remaining() / MIN_CONTINUATION_RECORD_BYTES {
            return Err(BootstrapContinuationError::RecordEncoding);
        }
        let mut records = Vec::new();
        for _ in 0..record_count {
            let kind = BootstrapContinuationRecordKind::from_byte(decoder.u8()?)?;
            let key = decoder
                .length_prefixed(limits.maximum_key_bytes())?
                .to_vec();
            let value = decoder
                .length_prefixed(limits.maximum_value_bytes())?
                .to_vec();
            records.push(BootstrapContinuationRecord::new(kind, key, value));
        }
        decoder.ensure_finished()?;
        let continuation = Self::new(records, limits)?;
        if continuation.encoded_bytes
            != u64::try_from(bytes.len()).map_err(|_| BootstrapContinuationError::ByteOverflow)?
        {
            return Err(BootstrapContinuationError::ByteLimit);
        }
        Ok(continuation)
    }

    pub fn write_to<W: std::io::Write>(&self, writer: W) -> std::io::Result<()> {
        self.write_until(writer, || false)
    }
    pub fn write_until<W: std::io::Write>(
        &self,
        mut writer: W,
        stop: impl Fn() -> bool,
    ) -> std::io::Result<()> {
        let count = u32::try_from(self.records.len()).expect("validated continuation count");
        writer.write_all(&self.format().to_be_bytes())?;
        writer.write_all(&count.to_be_bytes())?;
        for record in &self.records {
            if stop() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            record.write_to(&mut writer)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_to(&mut bytes)?;
        Ok(bytes)
    }

    pub fn resident_bytes(&self) -> u64 {
        self.records.iter().fold(self.encoded_bytes, |total, r| {
            if r.is_stored() {
                total - r.value_len() as u64
            } else {
                total
            }
        })
    }

    pub const fn format(&self) -> u16 {
        BOOTSTRAP_CONTINUATION_FORMAT_V2
    }

    pub const fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }

    pub const fn commitment(&self) -> Hash384 {
        self.commitment
    }

    pub fn records(&self) -> &[BootstrapContinuationRecord] {
        &self.records
    }
}

#[cfg(test)]
#[path = "tests/bootstrap_continuation.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/continuation_stream.rs"]
mod stream_tests;
