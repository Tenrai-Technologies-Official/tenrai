use super::{read_frame, write_frame};
use crate::p2p::bootstrap_wire::{
    BootstrapRequest, BootstrapResponse, BootstrapWireError, MAX_BOOTSTRAP_REQUEST_BYTES,
    MAX_BOOTSTRAP_RESPONSE_BYTES,
};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncWrite, AsyncWriteExt},
    request_response::Codec as RequestResponseCodec,
};
use std::io;
use tokio::sync::OwnedSemaphorePermit;

/// Local physical admission travels with the payload through the transport future.
#[derive(Debug)]
pub(crate) struct BootstrapCodecResponse {
    response: BootstrapResponse,
    // Payloads must drop before admission, including cancellation and swarm teardown.
    _upload_permit: Option<OwnedSemaphorePermit>,
}

impl BootstrapCodecResponse {
    pub(crate) fn admitted(response: BootstrapResponse, permit: OwnedSemaphorePermit) -> Self {
        Self {
            response,
            _upload_permit: Some(permit),
        }
    }

    /// Only decoded remote replies take this path; they own no provider upload credit.
    pub(crate) fn into_received(self) -> BootstrapResponse {
        self.response
    }
}

impl From<BootstrapResponse> for BootstrapCodecResponse {
    fn from(response: BootstrapResponse) -> Self {
        Self {
            response,
            _upload_permit: None,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct BootstrapCodec;

impl RequestResponseCodec for BootstrapCodec {
    type Protocol = StreamProtocol;
    type Request = BootstrapRequest;
    type Response = BootstrapCodecResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, MAX_BOOTSTRAP_REQUEST_BYTES).await?;
        BootstrapRequest::decode(&frame).map_err(decode_error)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, MAX_BOOTSTRAP_RESPONSE_BYTES).await?;
        BootstrapResponse::decode(&frame)
            .map(BootstrapCodecResponse::from)
            .map_err(decode_error)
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
        write_frame(io, request.encode(), MAX_BOOTSTRAP_REQUEST_BYTES).await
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
        write_frame(io, response.response.encode(), MAX_BOOTSTRAP_RESPONSE_BYTES).await?;
        io.flush().await?;
        drop(response);
        Ok(())
    }
}

fn decode_error(error: BootstrapWireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
#[path = "bootstrap_tests.rs"]
mod tests;
