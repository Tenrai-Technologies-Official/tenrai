use super::*;
use std::io::{self, Read, Write};

#[derive(Debug, Error)]
pub enum ContinuationStreamError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContinuationSummary {
    pub records: u32,
    pub encoded_bytes: u64,
    pub commitment: Hash384,
}

pub(super) struct Accumulator {
    limits: BootstrapContinuationLimits,
    expected: u32,
    count: u32,
    bytes: u64,
    previous: Option<(BootstrapContinuationRecordKind, Vec<u8>)>,
    digest: Hash384,
}

impl Accumulator {
    pub(super) fn new(
        expected: u32,
        limits: BootstrapContinuationLimits,
    ) -> Result<Self, BootstrapContinuationError> {
        if expected == 0 {
            return Err(BootstrapContinuationError::Empty);
        }
        if expected > limits.maximum_records() {
            return Err(BootstrapContinuationError::RecordLimit);
        }
        Ok(Self {
            limits,
            expected,
            count: 0,
            bytes: CONTINUATION_HEADER_BYTES,
            previous: None,
            digest: Hash384::ZERO,
        })
    }

    pub(super) fn push(
        &mut self,
        record: &BootstrapContinuationRecord,
    ) -> Result<(), BootstrapContinuationError> {
        if self.count >= self.expected {
            return Err(BootstrapContinuationError::RecordEncoding);
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|(kind, key)| (*kind, key.as_slice()) >= (record.kind, record.key()))
        {
            return Err(BootstrapContinuationError::NonCanonicalOrder);
        }
        self.bytes = self.limits.admit_append(
            self.count,
            self.bytes,
            record.key.len(),
            record.value_len(),
        )?;
        self.digest = sha384_domain_hash(
            BOOTSTRAP_CONTINUATION_ACCUMULATOR_DOMAIN,
            &[self.digest.as_bytes(), record.commitment()?.as_bytes()],
        );
        let previous = self
            .previous
            .get_or_insert_with(|| (record.kind, Vec::new()));
        previous.0 = record.kind;
        previous.1.clone_from(&record.key);
        self.count += 1;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<ContinuationSummary, BootstrapContinuationError> {
        if self.count != self.expected {
            return Err(BootstrapContinuationError::RecordEncoding);
        }
        Ok(ContinuationSummary {
            records: self.count,
            encoded_bytes: self.bytes,
            commitment: sha384_domain_hash(
                BOOTSTRAP_CONTINUATION_DOMAIN,
                &[
                    &BOOTSTRAP_CONTINUATION_FORMAT_V2.to_be_bytes(),
                    &self.count.to_be_bytes(),
                    &self.bytes.to_be_bytes(),
                    self.digest.as_bytes(),
                ],
            ),
        })
    }
}

fn read_array<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

impl BootstrapContinuation {
    /// Write to a staging file. Only a complete, ordered stream returns a commitment.
    pub fn write_records<W: Write>(
        mut writer: W,
        count: u32,
        limits: BootstrapContinuationLimits,
        records: impl IntoIterator<Item = io::Result<BootstrapContinuationRecord>>,
    ) -> Result<ContinuationSummary, ContinuationStreamError> {
        let mut state = Accumulator::new(count, limits)?;
        writer.write_all(&BOOTSTRAP_CONTINUATION_FORMAT_V2.to_be_bytes())?;
        writer.write_all(&count.to_be_bytes())?;
        for record in records {
            let record = record?;
            state.push(&record)?;
            record.write_to(&mut writer)?;
        }
        writer.flush()?;
        Ok(state.finish()?)
    }

    /// The visitor may only stage records. Authenticate the finished stream before use.
    pub fn scan<R: Read>(
        mut reader: R,
        length: u64,
        limits: BootstrapContinuationLimits,
        mut visit: impl FnMut(BootstrapContinuationRecord) -> io::Result<()>,
    ) -> Result<ContinuationSummary, ContinuationStreamError> {
        use BootstrapContinuationError as Error;
        if length > limits.maximum_encoded_bytes() || length < CONTINUATION_HEADER_BYTES {
            return Err(Error::ByteLimit.into());
        }
        let format = u16::from_be_bytes(read_array(&mut reader)?);
        if format != BOOTSTRAP_CONTINUATION_FORMAT_V2 {
            return Err(Error::Format(format).into());
        }
        let count = u32::from_be_bytes(read_array(&mut reader)?);
        let mut state = Accumulator::new(count, limits)?;
        if u64::from(count)
            > (length - CONTINUATION_HEADER_BYTES) / MIN_CONTINUATION_RECORD_BYTES as u64
        {
            return Err(Error::RecordEncoding.into());
        }
        for i in 0..count {
            let reserved = u64::from(count - i - 1) * MIN_CONTINUATION_RECORD_BYTES as u64;
            let ceiling = length - reserved;
            let kind =
                BootstrapContinuationRecordKind::from_byte(read_array::<1>(&mut reader)?[0])?;
            let key_len = u32::from_be_bytes(read_array(&mut reader)?) as usize;
            if limits.admit_append(i, state.bytes, key_len, 1)? > ceiling {
                return Err(Error::RecordEncoding.into());
            }
            let mut key = vec![0; key_len];
            reader.read_exact(&mut key)?;
            let value_len = u32::from_be_bytes(read_array(&mut reader)?) as usize;
            if limits.admit_append(i, state.bytes, key_len, value_len)? > ceiling {
                return Err(Error::RecordEncoding.into());
            }
            let mut value = vec![0; value_len];
            reader.read_exact(&mut value)?;
            let record = BootstrapContinuationRecord::new(kind, key, value);
            state.push(&record)?;
            visit(record)?;
        }
        if state.bytes != length || reader.read(&mut [0u8; 1])? != 0 {
            return Err(Error::RecordEncoding.into());
        }
        Ok(state.finish()?)
    }
}
