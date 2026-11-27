use crate::p2p::bootstrap_wire::BootstrapRequest;
use crate::p2p::codec::{BootstrapCodec, BootstrapCodecResponse};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncWrite},
    request_response::Codec,
};
use std::{io, sync::Arc};
use tenrai_traidag_storage::BootstrapMetadataReservation;

/// The physical connection-handler codec keeps admission after its pool is cancelled.
#[derive(Clone)]
pub(super) struct AdmittedBootstrapCodec {
    codec: BootstrapCodec,
    _memory: Option<Arc<BootstrapMetadataReservation>>,
}

impl AdmittedBootstrapCodec {
    pub(super) fn new(memory: Option<Arc<BootstrapMetadataReservation>>) -> Self {
        Self {
            codec: BootstrapCodec,
            _memory: memory,
        }
    }
}

impl Codec for AdmittedBootstrapCodec {
    type Protocol = StreamProtocol;
    type Request = BootstrapRequest;
    type Response = BootstrapCodecResponse;

    async fn read_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.codec.read_request(protocol, io).await
    }

    async fn read_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.codec.read_response(protocol, io).await
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        self.codec.write_request(protocol, io, request).await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        response: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        self.codec.write_response(protocol, io, response).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handler_clone_keeps_physical_memory_credit_after_the_pool_owner_drops() {
        let memory = Arc::new(BootstrapMetadataReservation::try_reserve(0).unwrap());
        let weak = Arc::downgrade(&memory);
        let codec = AdmittedBootstrapCodec::new(Some(Arc::clone(&memory)));
        let handler = codec.clone();
        drop(codec);
        drop(memory);
        assert_eq!(weak.strong_count(), 1);
        drop(handler);
        assert_eq!(weak.strong_count(), 0);
    }
}
