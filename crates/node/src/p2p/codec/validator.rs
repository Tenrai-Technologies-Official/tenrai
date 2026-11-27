use super::{
    ABSTENTION_BYTES, ABSTENTION_TAG, AvailabilityMessage, AvailabilityRequest,
    AvailabilityWireLimits, CERTIFICATE_REQUEST_BYTES, CERTIFICATE_REQUEST_TAG, ConsensusMessage,
    ConsensusRequest, ConsensusResponse, ConsensusWireLimits, FRAME_LENGTH_BYTES,
    HOLDINGS_REPORT_TAG, MAX_HOLDINGS_REPORT_BYTES, MAX_ROUTE_UPDATE_BYTES, MessageClass,
    ProposerAbstention, RouteRequest, RouteUpdate, SwarmMetrics, availability_decode_error,
    consensus_decode_error, decode_certificate_request, decode_consensus_response,
    decode_holdings_report, encode_consensus_response, encode_holdings_report, invalid_data,
    read_frame, read_tagged_frame, write_frame,
};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncWrite},
    request_response::Codec as RequestResponseCodec,
};
use std::{io, sync::Arc};

#[derive(Clone)]
pub(crate) struct ConsensusCodec {
    limits: ConsensusWireLimits,
    metrics: Arc<SwarmMetrics>,
}

impl ConsensusCodec {
    pub(crate) fn new(limits: ConsensusWireLimits, metrics: Arc<SwarmMetrics>) -> Self {
        Self { limits, metrics }
    }

    fn counted_read(&self, message: &ConsensusMessage, bytes: usize) {
        self.metrics
            .record_rx(MessageClass::of_consensus(message), bytes);
    }

    fn counted_write(&self, message: &ConsensusMessage, bytes: usize) {
        self.metrics
            .record_tx(MessageClass::of_consensus(message), bytes);
    }
}

impl RequestResponseCodec for ConsensusCodec {
    type Protocol = StreamProtocol;
    type Request = ConsensusRequest;
    type Response = ConsensusResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_tagged_frame(io, self.limits.max_frame_bytes(), |tag| match tag {
            CERTIFICATE_REQUEST_TAG => Some(CERTIFICATE_REQUEST_BYTES),
            HOLDINGS_REPORT_TAG => Some(MAX_HOLDINGS_REPORT_BYTES),
            ABSTENTION_TAG => Some(1 + ABSTENTION_BYTES),
            _ => self.limits.frame_limit(tag),
        })
        .await?;
        let bytes = frame.len() + FRAME_LENGTH_BYTES;
        if frame.first() == Some(&CERTIFICATE_REQUEST_TAG) {
            let height = decode_certificate_request(&frame)?;
            self.metrics.record_rx(MessageClass::Control, bytes);
            return Ok(ConsensusRequest::Certificate(height));
        }
        if frame.first() == Some(&HOLDINGS_REPORT_TAG) {
            let report = decode_holdings_report(&frame)?;
            self.metrics.record_rx(MessageClass::Control, bytes);
            return Ok(ConsensusRequest::Holdings(report));
        }
        if frame.first() == Some(&ABSTENTION_TAG) {
            let abstention = ProposerAbstention::from_bytes(&frame[1..])
                .map_err(|_| invalid_data("proposer abstention is malformed"))?;
            self.metrics.record_rx(MessageClass::Control, bytes);
            return Ok(ConsensusRequest::Abstention(Box::new(abstention)));
        }
        let message =
            ConsensusMessage::from_bytes(&frame, self.limits).map_err(consensus_decode_error)?;
        self.counted_read(&message, bytes);
        Ok(ConsensusRequest::Message(Arc::new(message)))
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, 2).await?;
        let bytes = frame.len() + FRAME_LENGTH_BYTES;
        let response = decode_consensus_response(&frame)?;
        self.metrics.record_rx(MessageClass::Control, bytes);
        Ok(response)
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
        match request {
            ConsensusRequest::Message(message) => {
                let payload = message.encode().map_err(consensus_decode_error)?;
                let bytes = payload.len() + FRAME_LENGTH_BYTES;
                write_frame(io, payload, self.limits.max_frame_bytes()).await?;
                self.counted_write(&message, bytes);
            }
            ConsensusRequest::Certificate(height) => {
                let mut payload = Vec::with_capacity(CERTIFICATE_REQUEST_BYTES);
                payload.push(CERTIFICATE_REQUEST_TAG);
                payload.extend_from_slice(&height.to_be_bytes());
                let bytes = payload.len() + FRAME_LENGTH_BYTES;
                write_frame(io, payload, self.limits.max_frame_bytes()).await?;
                self.metrics.record_tx(MessageClass::Control, bytes);
            }
            ConsensusRequest::Holdings(report) => {
                let payload = encode_holdings_report(&report)?;
                let bytes = payload.len() + FRAME_LENGTH_BYTES;
                write_frame(io, payload, self.limits.max_frame_bytes()).await?;
                self.metrics.record_tx(MessageClass::Control, bytes);
            }
            ConsensusRequest::Abstention(abstention) => {
                let mut payload = Vec::with_capacity(1 + ABSTENTION_BYTES);
                payload.push(ABSTENTION_TAG);
                payload.extend_from_slice(&abstention.encode());
                let bytes = payload.len() + FRAME_LENGTH_BYTES;
                write_frame(io, payload, self.limits.max_frame_bytes()).await?;
                self.metrics.record_tx(MessageClass::Control, bytes);
            }
        }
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
        let payload = encode_consensus_response(response);
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, 2).await?;
        self.metrics.record_tx(MessageClass::Control, bytes);
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct AvailabilityCodec {
    limits: AvailabilityWireLimits,
    metrics: Arc<SwarmMetrics>,
}

impl AvailabilityCodec {
    pub(crate) fn new(limits: AvailabilityWireLimits, metrics: Arc<SwarmMetrics>) -> Self {
        Self { limits, metrics }
    }

    fn counted_read(&self, message: &AvailabilityMessage, bytes: usize) {
        self.metrics
            .record_rx(MessageClass::of_availability(message), bytes);
    }

    fn counted_write(&self, message: &AvailabilityMessage, bytes: usize) {
        self.metrics
            .record_tx(MessageClass::of_availability(message), bytes);
    }
}

impl RequestResponseCodec for AvailabilityCodec {
    type Protocol = StreamProtocol;
    type Request = AvailabilityRequest;
    type Response = ConsensusResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_tagged_frame(io, self.limits.max_frame_bytes(), |tag| {
            self.limits.frame_limit(tag)
        })
        .await?;
        let bytes = frame.len() + FRAME_LENGTH_BYTES;
        let message = AvailabilityMessage::from_bytes(&frame, self.limits)
            .map_err(availability_decode_error)?;
        self.counted_read(&message, bytes);
        Ok(AvailabilityRequest(message))
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, 2).await?;
        let bytes = frame.len() + FRAME_LENGTH_BYTES;
        let response = decode_consensus_response(&frame)?;
        self.metrics.record_rx(MessageClass::Control, bytes);
        Ok(response)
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
        let payload = request.0.encode();
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, self.limits.max_frame_bytes()).await?;
        self.counted_write(&request.0, bytes);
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
        let payload = encode_consensus_response(response);
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, 2).await?;
        self.metrics.record_tx(MessageClass::Control, bytes);
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct RouteCodec {
    metrics: Arc<SwarmMetrics>,
}

impl RouteCodec {
    pub(crate) fn new(metrics: Arc<SwarmMetrics>) -> Self {
        Self { metrics }
    }
}

impl RequestResponseCodec for RouteCodec {
    type Protocol = StreamProtocol;
    type Request = RouteRequest;
    type Response = ConsensusResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, MAX_ROUTE_UPDATE_BYTES).await?;
        self.metrics
            .record_rx(MessageClass::Control, frame.len() + FRAME_LENGTH_BYTES);
        RouteUpdate::decode(&frame).map(RouteRequest)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_frame(io, 2).await?;
        self.metrics
            .record_rx(MessageClass::Control, frame.len() + FRAME_LENGTH_BYTES);
        decode_consensus_response(&frame)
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
        let payload = request.0.encode();
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, MAX_ROUTE_UPDATE_BYTES).await?;
        self.metrics.record_tx(MessageClass::Control, bytes);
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
        let payload = encode_consensus_response(response);
        let bytes = payload.len() + FRAME_LENGTH_BYTES;
        write_frame(io, payload, 2).await?;
        self.metrics.record_tx(MessageClass::Control, bytes);
        Ok(())
    }
}
