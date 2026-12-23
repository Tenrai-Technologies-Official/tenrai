use super::{AddressRecord, record::MAX_RECORD_BYTES};
use crate::p2p::{
    codec::{FRAME_LENGTH_BYTES, read_frame, write_frame},
    metrics::{MessageClass, SwarmMetrics},
};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncWrite},
    request_response::Codec,
};
use std::{io, sync::Arc};
use tenrai_primitives::{
    Hash384,
    codec::{Reader, Writer},
};

pub(crate) const MAX_RECORDS_PER_MESSAGE: usize = 64;
pub(super) const MAX_DIGEST_ENTRIES: usize = 2 * MAX_RECORDS_PER_MESSAGE;
const MAX_MESSAGE_BYTES: usize = 2 + MAX_RECORDS_PER_MESSAGE * (2 + MAX_RECORD_BYTES);

const DIGEST: u8 = 1;
const RECORDS: u8 = 2;
const DONE: u8 = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AddressRequest {
    Digest(Vec<(Hash384, u64)>),
    Records(Vec<AddressRecord>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AddressResponse {
    Records(Vec<AddressRecord>),
    Done,
}

impl AddressRequest {
    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        let mut writer = Writer::default();
        match self {
            Self::Digest(entries) => {
                writer.u8(DIGEST);
                if entries.len() > MAX_DIGEST_ENTRIES {
                    return Err(malformed());
                }
                writer.u8(u8::try_from(entries.len()).map_err(|_| malformed())?);
                for (validator, sequence) in entries {
                    writer.bytes(validator.as_bytes());
                    writer.u64(*sequence);
                }
            }
            Self::Records(records) => write_records(&mut writer, records)?,
        }
        Ok(writer.finish())
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8().map_err(|_| malformed())? {
            DIGEST => {
                let count = usize::from(reader.u8().map_err(|_| malformed())?);
                if count > MAX_DIGEST_ENTRIES {
                    return Err(malformed());
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let validator = Hash384(reader.fixed().map_err(|_| malformed())?);
                    let sequence = reader.u64().map_err(|_| malformed())?;
                    entries.push((validator, sequence));
                }
                Self::Digest(entries)
            }
            RECORDS => Self::Records(read_records(&mut reader)?),
            _ => return Err(malformed()),
        };
        if !reader.is_empty() {
            return Err(malformed());
        }
        Ok(message)
    }
}

impl AddressResponse {
    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        let mut writer = Writer::default();
        match self {
            Self::Records(records) => write_records(&mut writer, records)?,
            Self::Done => writer.u8(DONE),
        }
        Ok(writer.finish())
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8().map_err(|_| malformed())? {
            RECORDS => Self::Records(read_records(&mut reader)?),
            DONE => Self::Done,
            _ => return Err(malformed()),
        };
        if !reader.is_empty() {
            return Err(malformed());
        }
        Ok(message)
    }
}

fn write_records(writer: &mut Writer, records: &[AddressRecord]) -> io::Result<()> {
    if records.len() > MAX_RECORDS_PER_MESSAGE {
        return Err(malformed());
    }
    writer.u8(RECORDS);
    writer.u8(u8::try_from(records.len()).map_err(|_| malformed())?);
    for record in records {
        let bytes = record.encode();
        writer.u16(u16::try_from(bytes.len()).map_err(|_| malformed())?);
        writer.bytes(&bytes);
    }
    Ok(())
}

fn read_records(reader: &mut Reader<'_>) -> io::Result<Vec<AddressRecord>> {
    let count = usize::from(reader.u8().map_err(|_| malformed())?);
    if count > MAX_RECORDS_PER_MESSAGE {
        return Err(malformed());
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(reader.u16().map_err(|_| malformed())?);
        let bytes = reader.bytes(length).map_err(|_| malformed())?;
        records.push(AddressRecord::decode(bytes)?);
    }
    Ok(records)
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "validator address message is malformed",
    )
}

#[derive(Clone)]
pub(crate) struct AddressCodec {
    metrics: Arc<SwarmMetrics>,
}

impl AddressCodec {
    pub(crate) fn new(metrics: Arc<SwarmMetrics>) -> Self {
        Self { metrics }
    }
}

impl Codec for AddressCodec {
    type Protocol = StreamProtocol;
    type Request = AddressRequest;
    type Response = AddressResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, MAX_MESSAGE_BYTES).await?;
        self.metrics
            .record_rx(MessageClass::PeerExchange, frame.len() + FRAME_LENGTH_BYTES);
        AddressRequest::decode(&frame)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, MAX_MESSAGE_BYTES).await?;
        self.metrics
            .record_rx(MessageClass::PeerExchange, frame.len() + FRAME_LENGTH_BYTES);
        AddressResponse::decode(&frame)
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = request.encode()?;
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, MAX_MESSAGE_BYTES).await?;
        self.metrics.record_tx(MessageClass::PeerExchange, bytes);
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        response: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = response.encode()?;
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, MAX_MESSAGE_BYTES).await?;
        self.metrics.record_tx(MessageClass::PeerExchange, bytes);
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/wire.rs"]
mod tests;
