use tenrai_primitives::{
    Hash384,
    codec::{DecodeError, Reader, Writer},
    sha384_domain_hash,
};
use tenrai_traidag::{
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, MAX_CERTIFIED_SNAPSHOT_BRIDGE_ENCODED_BYTES,
    MAX_SNAPSHOT_SEGMENT_BYTES, MAX_SNAPSHOT_SEGMENTS, MAX_STATE_SNAPSHOT_MANIFEST_BYTES,
    SegmentDescriptor, SnapshotNamespace, TrustedFinalizedCheckpoint,
};
use thiserror::Error;

mod artifacts;
mod codec;
pub(crate) use artifacts::*;

pub(crate) const BOOTSTRAP_WIRE_VERSION: u16 = 2;
pub(crate) const MAX_BOOTSTRAP_REQUEST_BYTES: usize = 1024;
/// One request runs per connection, so at 300 ms of round trip this gives a provider about
/// 13 MiB/s; a segment takes four of them.
pub(crate) const MAX_BOOTSTRAP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_BOOTSTRAP_BRIDGE_OFFERS: usize = 8;
pub(crate) const MAX_BOOTSTRAP_BRIDGE_HOPS: usize = 4;
pub(crate) const MAX_BOOTSTRAP_RESPONSE_BYTES: usize =
    MAX_BOOTSTRAP_CHUNK_BYTES + MAX_BOOTSTRAP_REQUEST_BYTES + 16;
pub(crate) const MAX_BOOTSTRAP_BRIDGE_BYTES: u64 =
    MAX_CERTIFIED_SNAPSHOT_BRIDGE_ENCODED_BYTES as u64;
const MAX_BOOTSTRAP_SNAPSHOT_BYTES: u64 =
    MAX_SNAPSHOT_SEGMENTS as u64 * MAX_SNAPSHOT_SEGMENT_BYTES as u64;
pub(crate) const MAX_BOOTSTRAP_PACKAGE_BYTES: u64 = MAX_BOOTSTRAP_SNAPSHOT_BYTES
    + MAX_BOOTSTRAP_SNAPSHOT_BYTES
    + MAX_STATE_SNAPSHOT_MANIFEST_BYTES as u64;

const MAX_BOOTSTRAP_CONTINUATION_BYTES: u64 = MAX_BOOTSTRAP_SNAPSHOT_BYTES;
const BOOTSTRAP_PACKAGE_ID_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_PACKAGE_ID_V1";
const BOOTSTRAP_ARTIFACT_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_ARTIFACT_V1";
const BOOTSTRAP_CHECKPOINT_ID_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_CHECKPOINT_ID_V1";

const REQUEST_OFFER: u8 = 1;
const REQUEST_ARTIFACT: u8 = 2;
const REQUEST_BRIDGE: u8 = 3;
const REQUEST_BRIDGE_OFFERS: u8 = 4;
const RESPONSE_OFFER: u8 = 1;
const RESPONSE_ARTIFACT: u8 = 2;
const RESPONSE_REJECT: u8 = 3;
const RESPONSE_BRIDGE: u8 = 4;
const RESPONSE_BRIDGE_OFFERS: u8 = 5;

/// The fixed identifiers for a staged, immutable bootstrap package.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapOfferRequest {
    chain_id: Hash384,
    genesis_id: Hash384,
    checkpoint_id: Hash384,
}

/// A bootstrap artifact selected by the package manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapArtifact {
    Manifest,
    Continuation,
    Segment {
        namespace: SnapshotNamespace,
        index: u32,
    },
}

/// The complete length and immutable commitment expected for one artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapArtifactDescriptor {
    commitment: Hash384,
    encoded_bytes: u64,
}

/// Metadata for a static package. It does not authenticate or activate the package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapOffer {
    chain_id: Hash384,
    genesis_id: Hash384,
    checkpoint_id: Hash384,
    total_bytes: u64,
    manifest: BootstrapArtifactDescriptor,
    continuation: BootstrapArtifactDescriptor,
}

/// A fixed-size chunk request. The response length is derived from the descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapArtifactRequest {
    package_id: Hash384,
    artifact: BootstrapArtifact,
    descriptor: BootstrapArtifactDescriptor,
    offset: u64,
}

/// A chunk tied to its package, artifact, descriptor and exact byte range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapArtifactChunk {
    request: BootstrapArtifactRequest,
    bytes: Vec<u8>,
}

/// A bounded range request for one locally verified snapshot bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapSnapshotBridgeRequest {
    source_head: FinalizedHead,
    target_head: FinalizedHead,
    commitment: Hash384,
    encoded_bytes: u64,
    offset: u64,
}

/// One exact range of a certified snapshot bridge encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapSnapshotBridgeChunk {
    request: BootstrapSnapshotBridgeRequest,
    bytes: Vec<u8>,
}

/// A discovery query bound to a locally trusted bridge source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapSnapshotBridgeOffersRequest {
    chain_id: Hash384,
    genesis_id: Hash384,
    source_head: FinalizedHead,
    maximum_offers: u8,
}

/// One untrusted routing hint for a bridge download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapSnapshotBridgeOffer {
    target_head: FinalizedHead,
    commitment: Hash384,
    encoded_bytes: u64,
}

/// A bounded, canonically ordered response to a bridge discovery query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BootstrapSnapshotBridgeOffers {
    request: BootstrapSnapshotBridgeOffersRequest,
    offers: Vec<BootstrapSnapshotBridgeOffer>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapReject {
    Unavailable,
    Busy,
    InvalidRequest,
}

#[expect(
    clippy::large_enum_variant,
    reason = "bootstrap requests are handled one at a time; the gap is a few hundred bytes"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapRequest {
    Offer(BootstrapOfferRequest),
    Artifact(BootstrapArtifactRequest),
    SnapshotBridge(BootstrapSnapshotBridgeRequest),
    SnapshotBridgeOffers(BootstrapSnapshotBridgeOffersRequest),
}

#[expect(
    clippy::large_enum_variant,
    reason = "bootstrap responses are handled one at a time; the gap is a few hundred bytes"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapResponse {
    Offer(BootstrapOffer),
    Artifact(BootstrapArtifactChunk),
    SnapshotBridge(BootstrapSnapshotBridgeChunk),
    SnapshotBridgeOffers(BootstrapSnapshotBridgeOffers),
    Reject(BootstrapReject),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum BootstrapWireError {
    #[error("bootstrap wire frame exceeds its fixed limit")]
    FrameLimit,
    #[error("bootstrap wire version is unsupported")]
    Version,
    #[error("bootstrap wire message tag is invalid")]
    MessageTag,
    #[error("bootstrap wire artifact tag is invalid")]
    ArtifactTag,
    #[error("bootstrap wire rejection code is invalid")]
    RejectCode,
    #[error("bootstrap wire identifier must not be zero")]
    ZeroIdentifier,
    #[error("bootstrap artifact descriptor exceeds its fixed limit")]
    ArtifactLimit,
    #[error("bootstrap package total is invalid")]
    PackageTotal,
    #[error("bootstrap artifact offset is invalid")]
    Offset,
    #[error("bootstrap snapshot bridge head is invalid")]
    BridgeHead,
    #[error("bootstrap snapshot bridge source must precede its target")]
    BridgeOrder,
    #[error("bootstrap snapshot bridge exceeds its fixed limit")]
    BridgeLimit,
    #[error("bootstrap snapshot bridge offer count is invalid")]
    BridgeOfferLimit,
    #[error("bootstrap snapshot bridge offers are not canonically ordered")]
    BridgeOfferOrder,
    #[error("bootstrap segment descriptor does not match the package manifest")]
    SegmentDescriptor,
    #[error("an empty snapshot segment must not be requested over the network")]
    EmptySegmentRequest,
    #[error("bootstrap artifact chunk is not canonical")]
    ChunkLength,
    #[error("bootstrap response does not match its request")]
    RequestMismatch,
    #[error(transparent)]
    Decode(#[from] DecodeError),
}

impl BootstrapOfferRequest {
    pub(crate) fn new(
        chain_id: Hash384,
        genesis_id: Hash384,
        checkpoint_id: Hash384,
    ) -> Result<Self, BootstrapWireError> {
        require_identifier(chain_id)?;
        require_identifier(genesis_id)?;
        require_identifier(checkpoint_id)?;
        Ok(Self {
            chain_id,
            genesis_id,
            checkpoint_id,
        })
    }

    #[cfg(test)]
    pub(crate) const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    #[cfg(test)]
    pub(crate) const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    #[cfg(test)]
    pub(crate) const fn checkpoint_id(self) -> Hash384 {
        self.checkpoint_id
    }
}

impl BootstrapArtifact {
    fn tag(self) -> u8 {
        match self {
            Self::Manifest => 1,
            Self::Continuation => 3,
            Self::Segment { .. } => 4,
        }
    }

    fn descriptor_limit(self) -> u64 {
        match self {
            Self::Manifest => u64::try_from(MAX_STATE_SNAPSHOT_MANIFEST_BYTES)
                .expect("manifest limit fits in u64"),
            Self::Continuation => MAX_BOOTSTRAP_CONTINUATION_BYTES,
            Self::Segment { .. } => u64::from(MAX_SNAPSHOT_SEGMENT_BYTES),
        }
    }

    fn encode(self, writer: &mut Writer) {
        writer.u8(self.tag());
        if let Self::Segment { namespace, index } = self {
            writer.u8(namespace.as_byte());
            writer.u32(index);
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        match reader.u8()? {
            1 => Ok(Self::Manifest),
            3 => Ok(Self::Continuation),
            4 => {
                let namespace = SnapshotNamespace::from_byte(reader.u8()?)
                    .map_err(|_| BootstrapWireError::ArtifactTag)?;
                Ok(Self::Segment {
                    namespace,
                    index: reader.u32()?,
                })
            }
            _ => Err(BootstrapWireError::ArtifactTag),
        }
    }
}

impl BootstrapArtifactDescriptor {
    pub(crate) fn new(commitment: Hash384, encoded_bytes: u64) -> Result<Self, BootstrapWireError> {
        require_identifier(commitment)?;
        if encoded_bytes > MAX_BOOTSTRAP_PACKAGE_BYTES {
            return Err(BootstrapWireError::ArtifactLimit);
        }
        Ok(Self {
            commitment,
            encoded_bytes,
        })
    }

    pub(crate) const fn commitment(self) -> Hash384 {
        self.commitment
    }

    pub(crate) const fn encoded_bytes(self) -> u64 {
        self.encoded_bytes
    }

    /// Adapts a manifest descriptor for a segment request.
    pub(crate) fn for_segment(descriptor: SegmentDescriptor) -> Result<Self, BootstrapWireError> {
        Self::new(
            descriptor.segment_root(),
            u64::from(descriptor.encoded_bytes()),
        )
    }

    pub(crate) fn require_segment(
        self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapWireError> {
        if self.commitment != descriptor.segment_root()
            || self.encoded_bytes != u64::from(descriptor.encoded_bytes())
        {
            return Err(BootstrapWireError::SegmentDescriptor);
        }
        Ok(())
    }

    fn require_artifact(self, artifact: BootstrapArtifact) -> Result<(), BootstrapWireError> {
        if self.encoded_bytes > artifact.descriptor_limit()
            || (!matches!(artifact, BootstrapArtifact::Segment { .. }) && self.encoded_bytes == 0)
        {
            return Err(BootstrapWireError::ArtifactLimit);
        }
        Ok(())
    }

    fn encode(self, writer: &mut Writer) {
        put_id(writer, self.commitment);
        writer.u64(self.encoded_bytes);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        Self::new(read_id(reader)?, reader.u64()?)
    }
}

impl BootstrapOffer {
    pub(crate) fn new(
        request: BootstrapOfferRequest,
        total_bytes: u64,
        manifest: BootstrapArtifactDescriptor,
        continuation: BootstrapArtifactDescriptor,
    ) -> Result<Self, BootstrapWireError> {
        manifest.require_artifact(BootstrapArtifact::Manifest)?;
        continuation.require_artifact(BootstrapArtifact::Continuation)?;
        let core_bytes = manifest
            .encoded_bytes
            .checked_add(continuation.encoded_bytes)
            .ok_or(BootstrapWireError::PackageTotal)?;
        if total_bytes < core_bytes || total_bytes > MAX_BOOTSTRAP_PACKAGE_BYTES {
            return Err(BootstrapWireError::PackageTotal);
        }
        Ok(Self {
            chain_id: request.chain_id,
            genesis_id: request.genesis_id,
            checkpoint_id: request.checkpoint_id,
            total_bytes,
            manifest,
            continuation,
        })
    }

    pub(crate) fn package_id(&self) -> Hash384 {
        let total_bytes = self.total_bytes.to_be_bytes();
        let manifest_bytes = self.manifest.encoded_bytes.to_be_bytes();
        let continuation_bytes = self.continuation.encoded_bytes.to_be_bytes();
        sha384_domain_hash(
            BOOTSTRAP_PACKAGE_ID_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                self.genesis_id.as_bytes(),
                self.checkpoint_id.as_bytes(),
                self.manifest.commitment.as_bytes(),
                &manifest_bytes,
                self.continuation.commitment.as_bytes(),
                &continuation_bytes,
                &total_bytes,
            ],
        )
    }

    pub(crate) const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(crate) const fn manifest(&self) -> BootstrapArtifactDescriptor {
        self.manifest
    }

    pub(crate) const fn continuation(&self) -> BootstrapArtifactDescriptor {
        self.continuation
    }

    pub(crate) fn require_request(
        &self,
        request: BootstrapOfferRequest,
    ) -> Result<(), BootstrapWireError> {
        if self.chain_id != request.chain_id
            || self.genesis_id != request.genesis_id
            || self.checkpoint_id != request.checkpoint_id
        {
            return Err(BootstrapWireError::RequestMismatch);
        }
        Ok(())
    }

    fn encode(&self, writer: &mut Writer) {
        put_id(writer, self.chain_id);
        put_id(writer, self.genesis_id);
        put_id(writer, self.checkpoint_id);
        writer.u64(self.total_bytes);
        self.manifest.encode(writer);
        self.continuation.encode(writer);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        let request =
            BootstrapOfferRequest::new(read_id(reader)?, read_id(reader)?, read_id(reader)?)?;
        Self::new(
            request,
            reader.u64()?,
            BootstrapArtifactDescriptor::decode(reader)?,
            BootstrapArtifactDescriptor::decode(reader)?,
        )
    }
}
