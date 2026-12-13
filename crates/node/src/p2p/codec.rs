use super::abstention::{ABSTENTION_BYTES, ProposerAbstention};
use super::metrics::{MessageClass, SwarmMetrics};
use super::{
    P2P_WIRE_VERSION,
    availability::{AvailabilityMessage, AvailabilityMessageError, AvailabilityWireLimits},
    consensus::{ConsensusMessage, ConsensusWireLimits},
    invalid_data,
    validator_overlay::{MAX_ROUTE_UPDATE_BYTES, RouteUpdate},
    wire::{
        MAX_AUTH_FRAME_BYTES, MAX_FRAME_BYTES, NodeAuthMessage, PeerLane, PeerMessage, WireLimits,
        decode_error,
    },
};
use libp2p::{
    PeerId, StreamProtocol,
    futures::{AsyncRead, AsyncWrite},
    request_response::Codec as RequestResponseCodec,
};
use std::io;
use std::sync::Arc;
use tenrai_primitives::Hash384;

mod bootstrap;
mod download;
mod framing;
pub(super) use download::Download;
mod validator;

pub(crate) use bootstrap::{BootstrapCodec, BootstrapCodecResponse};
use framing::read_tagged_frame;
pub(super) use framing::{read_frame, write_frame};
pub(crate) use validator::{AvailabilityCodec, ConsensusCodec, RouteCodec};

pub(super) const FRAME_LENGTH_BYTES: usize = size_of::<u32>();

#[derive(Clone)]
pub(super) struct TenraiCodec {
    limits: WireLimits,
    metrics: Arc<SwarmMetrics>,
    lane: PeerLane,
    expected_response_tag: Option<u8>,
    download: Option<Arc<Download>>,
}

impl TenraiCodec {
    pub(super) fn new(limits: WireLimits, metrics: Arc<SwarmMetrics>) -> Self {
        Self {
            limits,
            metrics,
            lane: PeerLane::Sync,
            expected_response_tag: None,
            download: None,
        }
    }

    pub(super) fn relay(limits: WireLimits, metrics: Arc<SwarmMetrics>) -> Self {
        Self {
            limits,
            metrics,
            lane: PeerLane::Relay,
            expected_response_tag: None,
            download: None,
        }
    }

    async fn read_message<T>(&self, io: &mut T, request: bool) -> io::Result<PeerMessage>
    where
        T: AsyncRead + Unpin + Send,
    {
        let frame = read_tagged_frame(io, MAX_FRAME_BYTES, |tag| {
            if !request
                && tag != PeerMessage::REJECT_TAG
                && self
                    .expected_response_tag
                    .is_some_and(|expected| tag != expected)
            {
                return None;
            }
            PeerMessage::frame_limit(tag, self.lane, request, self.limits)
        })
        .await?;
        let message = PeerMessage::decode(&frame, self.limits).map_err(decode_error)?;
        self.counted_read(&message, frame.len() + FRAME_LENGTH_BYTES);
        Ok(message)
    }

    fn counted_read(&self, message: &PeerMessage, bytes: usize) {
        self.metrics.record_rx(MessageClass::of(message), bytes);
    }

    fn counted_write(&self, message: &PeerMessage, bytes: usize) {
        self.metrics.record_tx(MessageClass::of(message), bytes);
    }
}

pub(super) struct WireRequest(pub(super) PeerMessage, pub(super) Option<Arc<Download>>);

pub(super) struct WireResponse(pub(super) PeerMessage);

/// What one validator asks of another on the consensus lane.
pub(crate) enum ConsensusRequest {
    /// A consensus object for the receiver's finality round, shared with the outbound queue.
    Message(Arc<ConsensusMessage>),
    /// The certificate of a height the receiver finalized and the sender has not.
    Certificate(u64),
    /// Blocks that entered the sender's pool, so that a proposer names what a quorum holds.
    Holdings(HoldingsReport),
    /// The sender will not propose at these heights; it would have to install cuts first.
    Abstention(Box<ProposerAbstention>),
}

/// The sender's finalized height and the blocks that entered its pool since its last report;
/// a report without blocks says the sender is still there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HoldingsReport {
    pub(crate) finalized_height: u64,
    /// The sender's public swarm peer. A proposer that lacks blocks a quorum signed for asks
    /// the signers that hold them there first; a wrong one only costs the order of the asking.
    pub(crate) swarm_peer: Option<PeerId>,
    pub(crate) ids: Vec<Hash384>,
}

/// Never a consensus message tag, so a request for a certificate cannot be taken for one.
const CERTIFICATE_REQUEST_TAG: u8 = 7;
const CERTIFICATE_REQUEST_BYTES: usize = 1 + size_of::<u64>();
/// Never a consensus message tag either.
const HOLDINGS_REPORT_TAG: u8 = 8;
const HOLDINGS_REPORT_HEADER_BYTES: usize = 1 + size_of::<u64>() + 1 + size_of::<u16>();
/// More than any peer ID the swarm uses.
const MAX_SWARM_PEER_BYTES: usize = 64;
const HOLDING_ID_BYTES: usize = size_of::<Hash384>();
pub(crate) const MAX_HOLDINGS_PER_REPORT: usize = 256;
const MAX_HOLDINGS_REPORT_BYTES: usize = HOLDINGS_REPORT_HEADER_BYTES
    + MAX_SWARM_PEER_BYTES
    + MAX_HOLDINGS_PER_REPORT * HOLDING_ID_BYTES;
/// Never a consensus message tag either.
const ABSTENTION_TAG: u8 = 9;

pub(crate) struct AvailabilityRequest(pub(crate) AvailabilityMessage);

pub(crate) struct RouteRequest(pub(crate) RouteUpdate);

pub(crate) enum ConsensusResponse {
    Ack,
    Reject(u8),
}

impl core::fmt::Debug for WireRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("WireRequest(..)")
    }
}

impl core::fmt::Debug for WireResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("WireResponse(..)")
    }
}

impl core::fmt::Debug for ConsensusRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConsensusRequest(..)")
    }
}

impl core::fmt::Debug for AvailabilityRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("AvailabilityRequest(..)")
    }
}

impl core::fmt::Debug for RouteRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RouteRequest(..)")
    }
}

impl core::fmt::Debug for ConsensusResponse {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ConsensusResponse(..)")
    }
}

impl From<PeerMessage> for WireRequest {
    fn from(message: PeerMessage) -> Self {
        Self(message, None)
    }
}

impl From<PeerMessage> for WireResponse {
    fn from(message: PeerMessage) -> Self {
        Self(message)
    }
}

/// Builds a protocol name that cannot negotiate across Tenrai chains.
pub(super) fn protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/tenrai/{chain_id}/sync/{P2P_WIRE_VERSION}"))
        .expect("Tenrai protocol names always start with a slash")
}

/// Builds the isolated relay protocol name for one Tenrai chain.
pub(super) fn relay_protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/tenrai/{chain_id}/relay/{P2P_WIRE_VERSION}"))
        .expect("Tenrai protocol names always start with a slash")
}

/// Builds the isolated snapshot-bootstrap protocol for one Tenrai chain.
pub(super) fn bootstrap_protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/tenrai/{chain_id}/bootstrap/{P2P_WIRE_VERSION}"))
        .expect("Tenrai protocol names always start with a slash")
}

/// Builds the isolated finality protocol for the validator overlay.
pub(super) fn validator_consensus_protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!(
        "/tenrai/{chain_id}/validator-consensus/{P2P_WIRE_VERSION}"
    ))
    .expect("Tenrai protocol names always start with a slash")
}

/// Builds the isolated availability-certification protocol for the validator overlay.
pub(super) fn validator_availability_protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!(
        "/tenrai/{chain_id}/validator-availability/{P2P_WIRE_VERSION}"
    ))
    .expect("Tenrai protocol names always start with a slash")
}

/// Builds the protocol validators use to tell each other which messages to forward.
pub(super) fn validator_route_protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!(
        "/tenrai/{chain_id}/validator-route/{P2P_WIRE_VERSION}"
    ))
    .expect("Tenrai protocol names always start with a slash")
}

impl RequestResponseCodec for TenraiCodec {
    type Protocol = StreamProtocol;
    type Request = WireRequest;
    type Response = WireResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.read_message(io, true).await.map(WireRequest::from)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let Some(download) = self.download.take() else {
            return self.read_message(io, false).await.map(WireResponse);
        };
        let mut reader = download.reader(io);
        let result = download
            .until_cancelled(self.read_message(&mut reader, false))
            .await;
        download.finish();
        result.map(WireResponse)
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
        // libp2p request-response uses one codec clone to write this request and read its reply.
        self.expected_response_tag = request.0.expected_response_tag();
        self.download = request.1;
        let write = write_counted(io, &request.0);
        let bytes = match &self.download {
            Some(download) => download.until_cancelled(write).await?,
            None => write.await?,
        };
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
        let bytes = write_counted(io, &response.0).await?;
        self.counted_write(&response.0, bytes);
        Ok(())
    }
}

async fn write_counted<T>(io: &mut T, message: &PeerMessage) -> io::Result<usize>
where
    T: AsyncWrite + Unpin + Send,
{
    let payload = message.encode();
    let bytes = payload.len() + FRAME_LENGTH_BYTES;
    write_frame(io, payload, MAX_FRAME_BYTES).await?;
    Ok(bytes)
}

pub(super) async fn read_auth_message<T>(io: &mut T) -> io::Result<NodeAuthMessage>
where
    T: AsyncRead + Unpin + Send,
{
    let frame = read_frame(io, MAX_AUTH_FRAME_BYTES).await?;
    NodeAuthMessage::decode(&frame).map_err(decode_error)
}

pub(super) async fn write_auth_message<T>(io: &mut T, message: NodeAuthMessage) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    write_frame(io, message.encode(), MAX_AUTH_FRAME_BYTES).await
}

fn encode_holdings_report(report: &HoldingsReport) -> io::Result<Vec<u8>> {
    let count = u16::try_from(report.ids.len())
        .ok()
        .filter(|count| usize::from(*count) <= MAX_HOLDINGS_PER_REPORT)
        .ok_or_else(|| invalid_data("a holdings report names at most 256 blocks"))?;
    let peer = report
        .swarm_peer
        .map(|peer| peer.to_bytes())
        .unwrap_or_default();
    let peer_length = u8::try_from(peer.len())
        .ok()
        .filter(|length| usize::from(*length) <= MAX_SWARM_PEER_BYTES)
        .ok_or_else(|| invalid_data("a holdings report names a short swarm peer"))?;
    let mut payload = Vec::with_capacity(
        HOLDINGS_REPORT_HEADER_BYTES + peer.len() + report.ids.len() * HOLDING_ID_BYTES,
    );
    payload.push(HOLDINGS_REPORT_TAG);
    payload.extend_from_slice(&report.finalized_height.to_be_bytes());
    payload.push(peer_length);
    payload.extend_from_slice(&peer);
    payload.extend_from_slice(&count.to_be_bytes());
    for id in &report.ids {
        payload.extend_from_slice(id.as_bytes());
    }
    Ok(payload)
}

/// A canonical swarm peer or none, then distinct block IDs, as many as the count says.
fn decode_holdings_report(frame: &[u8]) -> io::Result<HoldingsReport> {
    let short = || invalid_data("holdings report is too short");
    let finalized_height = u64::from_be_bytes(
        frame
            .get(1..9)
            .ok_or_else(short)?
            .try_into()
            .expect("the slice has eight bytes"),
    );
    let peer_length = usize::from(*frame.get(9).ok_or_else(short)?);
    if peer_length > MAX_SWARM_PEER_BYTES {
        return Err(invalid_data("holdings report names a long swarm peer"));
    }
    let ids_start = HOLDINGS_REPORT_HEADER_BYTES + peer_length;
    let peer_bytes = frame.get(10..10 + peer_length).ok_or_else(short)?;
    let swarm_peer = (peer_length > 0)
        .then(|| {
            PeerId::from_bytes(peer_bytes)
                .ok()
                .filter(|peer| peer.to_bytes() == peer_bytes)
                .ok_or_else(|| invalid_data("holdings report names a malformed swarm peer"))
        })
        .transpose()?;
    let count_bytes = frame.get(ids_start - 2..ids_start).ok_or_else(short)?;
    let count = usize::from(u16::from_be_bytes([count_bytes[0], count_bytes[1]]));
    if count > MAX_HOLDINGS_PER_REPORT || frame.len() != ids_start + count * HOLDING_ID_BYTES {
        return Err(invalid_data("holdings report has the wrong length"));
    }
    let (ids, _) = frame[ids_start..].as_chunks::<HOLDING_ID_BYTES>();
    let ids = ids.iter().map(|id| Hash384(*id)).collect::<Vec<_>>();
    let distinct = ids.iter().collect::<std::collections::HashSet<_>>().len();
    if distinct != ids.len() {
        return Err(invalid_data("holdings report names a block twice"));
    }
    Ok(HoldingsReport {
        finalized_height,
        swarm_peer,
        ids,
    })
}

/// A height above genesis, the only kind that has a certificate.
fn decode_certificate_request(frame: &[u8]) -> io::Result<u64> {
    let bytes = <[u8; CERTIFICATE_REQUEST_BYTES]>::try_from(frame)
        .map_err(|_| invalid_data("certificate request has the wrong length"))?;
    let height = u64::from_be_bytes(
        bytes[1..]
            .try_into()
            .expect("the request length was checked"),
    );
    if height == 0 {
        return Err(invalid_data("certificate request names no height"));
    }
    Ok(height)
}

fn encode_consensus_response(response: ConsensusResponse) -> Vec<u8> {
    match response {
        ConsensusResponse::Ack => vec![1],
        ConsensusResponse::Reject(code) => vec![2, code],
    }
}

fn decode_consensus_response(bytes: &[u8]) -> io::Result<ConsensusResponse> {
    match bytes {
        [1] => Ok(ConsensusResponse::Ack),
        [2, code] => Ok(ConsensusResponse::Reject(*code)),
        _ => Err(invalid_data("invalid consensus response")),
    }
}

fn consensus_decode_error(error: super::consensus::ConsensusMessageError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn availability_decode_error(error: AvailabilityMessageError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
#[path = "tests/transport/codec.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/transport/frame_limits.rs"]
mod frame_limit_tests;
