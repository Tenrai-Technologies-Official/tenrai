use super::*;

impl BootstrapArtifactRequest {
    pub(crate) fn new(
        package_id: Hash384,
        artifact: BootstrapArtifact,
        descriptor: BootstrapArtifactDescriptor,
        offset: u64,
    ) -> Result<Self, BootstrapWireError> {
        require_identifier(package_id)?;
        descriptor.require_artifact(artifact)?;
        if matches!(artifact, BootstrapArtifact::Segment { .. }) && descriptor.encoded_bytes == 0 {
            return Err(BootstrapWireError::EmptySegmentRequest);
        }
        let request = Self {
            package_id,
            artifact,
            descriptor,
            offset,
        };
        request.expected_chunk_bytes()?;
        Ok(request)
    }

    pub(crate) const fn package_id(self) -> Hash384 {
        self.package_id
    }

    pub(crate) const fn artifact(self) -> BootstrapArtifact {
        self.artifact
    }

    #[cfg(test)]
    pub(crate) const fn descriptor(self) -> BootstrapArtifactDescriptor {
        self.descriptor
    }

    pub(crate) const fn offset(self) -> u64 {
        self.offset
    }

    pub(crate) fn expected_chunk_bytes(&self) -> Result<usize, BootstrapWireError> {
        let remaining = self
            .descriptor
            .encoded_bytes
            .checked_sub(self.offset)
            .ok_or(BootstrapWireError::Offset)?;
        if remaining == 0 {
            return Err(BootstrapWireError::Offset);
        }
        usize::try_from(remaining.min(MAX_BOOTSTRAP_CHUNK_BYTES as u64))
            .map_err(|_| BootstrapWireError::ChunkLength)
    }

    pub(crate) fn require_offer(&self, offer: &BootstrapOffer) -> Result<(), BootstrapWireError> {
        if self.package_id != offer.package_id() {
            return Err(BootstrapWireError::RequestMismatch);
        }
        let expected = match self.artifact {
            BootstrapArtifact::Manifest => Some(offer.manifest),
            BootstrapArtifact::Continuation => Some(offer.continuation),
            BootstrapArtifact::Segment { .. } => None,
        };
        if expected.is_some_and(|descriptor| descriptor != self.descriptor) {
            return Err(BootstrapWireError::RequestMismatch);
        }
        Ok(())
    }

    /// Requires a segment request to name the exact manifest descriptor.
    pub(crate) fn require_segment(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapWireError> {
        match self.artifact {
            BootstrapArtifact::Segment { namespace, index }
                if namespace == descriptor.namespace() && index == descriptor.index() =>
            {
                self.descriptor.require_segment(descriptor)
            }
            _ => Err(BootstrapWireError::SegmentDescriptor),
        }
    }

    pub(super) fn encode(self, writer: &mut Writer) {
        put_id(writer, self.package_id);
        self.artifact.encode(writer);
        self.descriptor.encode(writer);
        writer.u64(self.offset);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        Self::new(
            read_id(reader)?,
            BootstrapArtifact::decode(reader)?,
            BootstrapArtifactDescriptor::decode(reader)?,
            reader.u64()?,
        )
    }
}

impl BootstrapArtifactChunk {
    pub(crate) fn new(
        request: BootstrapArtifactRequest,
        bytes: Vec<u8>,
    ) -> Result<Self, BootstrapWireError> {
        if bytes.len() != request.expected_chunk_bytes()? {
            return Err(BootstrapWireError::ChunkLength);
        }
        Ok(Self { request, bytes })
    }

    pub(crate) const fn request(&self) -> BootstrapArtifactRequest {
        self.request
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn require_request(
        &self,
        request: BootstrapArtifactRequest,
    ) -> Result<(), BootstrapWireError> {
        if self.request != request {
            return Err(BootstrapWireError::RequestMismatch);
        }
        Ok(())
    }

    pub(super) fn encode(&self, writer: &mut Writer) {
        self.request.encode(writer);
        writer.u32(u32::try_from(self.bytes.len()).expect("bootstrap chunk size fits in u32"));
        writer.bytes(&self.bytes);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        let request = BootstrapArtifactRequest::decode(reader)?;
        let length = usize::try_from(reader.u32()?).map_err(|_| BootstrapWireError::ChunkLength)?;
        if length > MAX_BOOTSTRAP_CHUNK_BYTES {
            return Err(BootstrapWireError::ChunkLength);
        }
        Self::new(request, reader.bytes(length)?.to_vec())
    }
}

impl BootstrapSnapshotBridgeRequest {
    pub(crate) fn new(
        source_head: FinalizedHead,
        target_head: FinalizedHead,
        commitment: Hash384,
        encoded_bytes: u64,
        offset: u64,
    ) -> Result<Self, BootstrapWireError> {
        require_bridge_heads(source_head, target_head)?;
        require_identifier(commitment)?;
        if encoded_bytes == 0 || encoded_bytes > MAX_BOOTSTRAP_BRIDGE_BYTES {
            return Err(BootstrapWireError::BridgeLimit);
        }
        if !offset.is_multiple_of(MAX_BOOTSTRAP_CHUNK_BYTES as u64) || offset >= encoded_bytes {
            return Err(BootstrapWireError::Offset);
        }
        Ok(Self {
            source_head,
            target_head,
            commitment,
            encoded_bytes,
            offset,
        })
    }

    pub(crate) const fn source_head(self) -> FinalizedHead {
        self.source_head
    }

    pub(crate) const fn target_head(self) -> FinalizedHead {
        self.target_head
    }

    pub(crate) const fn commitment(self) -> Hash384 {
        self.commitment
    }

    pub(crate) const fn encoded_bytes(self) -> u64 {
        self.encoded_bytes
    }

    pub(crate) const fn offset(self) -> u64 {
        self.offset
    }

    pub(crate) fn expected_chunk_bytes(self) -> Result<usize, BootstrapWireError> {
        let remaining = self
            .encoded_bytes
            .checked_sub(self.offset)
            .ok_or(BootstrapWireError::Offset)?;
        if remaining == 0 {
            return Err(BootstrapWireError::Offset);
        }
        usize::try_from(remaining.min(MAX_BOOTSTRAP_CHUNK_BYTES as u64))
            .map_err(|_| BootstrapWireError::ChunkLength)
    }

    pub(super) fn encode(self, writer: &mut Writer) {
        put_finalized_head(writer, self.source_head);
        put_finalized_head(writer, self.target_head);
        put_id(writer, self.commitment);
        writer.u64(self.encoded_bytes);
        writer.u64(self.offset);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        Self::new(
            read_finalized_head(reader)?,
            read_finalized_head(reader)?,
            read_id(reader)?,
            reader.u64()?,
            reader.u64()?,
        )
    }
}

impl BootstrapSnapshotBridgeChunk {
    pub(crate) fn new(
        request: BootstrapSnapshotBridgeRequest,
        bytes: Vec<u8>,
    ) -> Result<Self, BootstrapWireError> {
        if bytes.len() != request.expected_chunk_bytes()? {
            return Err(BootstrapWireError::ChunkLength);
        }
        Ok(Self { request, bytes })
    }

    #[cfg(test)]
    pub(crate) const fn request(&self) -> BootstrapSnapshotBridgeRequest {
        self.request
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn require_request(
        &self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), BootstrapWireError> {
        if self.request != request {
            return Err(BootstrapWireError::RequestMismatch);
        }
        Ok(())
    }

    pub(super) fn encode(&self, writer: &mut Writer) {
        self.request.encode(writer);
        writer
            .u32(u32::try_from(self.bytes.len()).expect("bootstrap bridge chunk size fits in u32"));
        writer.bytes(&self.bytes);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        let request = BootstrapSnapshotBridgeRequest::decode(reader)?;
        let length = usize::try_from(reader.u32()?).map_err(|_| BootstrapWireError::ChunkLength)?;
        if length > MAX_BOOTSTRAP_CHUNK_BYTES {
            return Err(BootstrapWireError::ChunkLength);
        }
        Self::new(request, reader.bytes(length)?.to_vec())
    }
}

impl BootstrapSnapshotBridgeOffersRequest {
    pub(crate) fn new(
        chain_id: Hash384,
        genesis_id: Hash384,
        source_head: FinalizedHead,
        maximum_offers: u8,
    ) -> Result<Self, BootstrapWireError> {
        require_identifier(chain_id)?;
        require_identifier(genesis_id)?;
        require_bridge_source_head(source_head)?;
        if maximum_offers == 0 || usize::from(maximum_offers) > MAX_BOOTSTRAP_BRIDGE_OFFERS {
            return Err(BootstrapWireError::BridgeOfferLimit);
        }
        if source_head.chain_id() != chain_id {
            return Err(BootstrapWireError::BridgeHead);
        }
        Ok(Self {
            chain_id,
            genesis_id,
            source_head,
            maximum_offers,
        })
    }

    pub(crate) const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub(crate) const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    pub(crate) const fn source_head(self) -> FinalizedHead {
        self.source_head
    }

    pub(crate) const fn maximum_offers(self) -> u8 {
        self.maximum_offers
    }

    pub(super) fn encode(self, writer: &mut Writer) {
        put_id(writer, self.chain_id);
        put_id(writer, self.genesis_id);
        put_finalized_head(writer, self.source_head);
        writer.u8(self.maximum_offers);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        Self::new(
            read_id(reader)?,
            read_id(reader)?,
            read_finalized_head(reader)?,
            reader.u8()?,
        )
    }
}

impl BootstrapSnapshotBridgeOffer {
    pub(crate) fn new(
        target_head: FinalizedHead,
        commitment: Hash384,
        encoded_bytes: u64,
    ) -> Result<Self, BootstrapWireError> {
        require_bridge_target_head(target_head)?;
        require_identifier(commitment)?;
        if encoded_bytes == 0 || encoded_bytes > MAX_BOOTSTRAP_BRIDGE_BYTES {
            return Err(BootstrapWireError::BridgeLimit);
        }
        Ok(Self {
            target_head,
            commitment,
            encoded_bytes,
        })
    }

    pub(crate) const fn target_head(self) -> FinalizedHead {
        self.target_head
    }

    pub(crate) const fn commitment(self) -> Hash384 {
        self.commitment
    }

    pub(crate) const fn encoded_bytes(self) -> u64 {
        self.encoded_bytes
    }

    pub(crate) fn request(
        self,
        source_head: FinalizedHead,
    ) -> Result<BootstrapSnapshotBridgeRequest, BootstrapWireError> {
        BootstrapSnapshotBridgeRequest::new(
            source_head,
            self.target_head,
            self.commitment,
            self.encoded_bytes,
            0,
        )
    }

    pub(super) fn require_request(
        self,
        request: BootstrapSnapshotBridgeOffersRequest,
    ) -> Result<(), BootstrapWireError> {
        require_bridge_heads(request.source_head, self.target_head)
    }

    pub(super) fn encode(self, writer: &mut Writer) {
        put_finalized_head(writer, self.target_head);
        put_id(writer, self.commitment);
        writer.u64(self.encoded_bytes);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        Self::new(
            read_finalized_head(reader)?,
            read_id(reader)?,
            reader.u64()?,
        )
    }
}

impl BootstrapSnapshotBridgeOffers {
    pub(crate) fn new(
        request: BootstrapSnapshotBridgeOffersRequest,
        offers: Vec<BootstrapSnapshotBridgeOffer>,
    ) -> Result<Self, BootstrapWireError> {
        if offers.is_empty()
            || offers.len() > usize::from(request.maximum_offers)
            || offers.len() > MAX_BOOTSTRAP_BRIDGE_OFFERS
        {
            return Err(BootstrapWireError::BridgeOfferLimit);
        }
        for offer in &offers {
            offer.require_request(request)?;
        }
        if !offers
            .windows(2)
            .all(|pair| bridge_offer_precedes(pair[0], pair[1]))
        {
            return Err(BootstrapWireError::BridgeOfferOrder);
        }
        Ok(Self { request, offers })
    }

    pub(crate) fn offers(&self) -> &[BootstrapSnapshotBridgeOffer] {
        &self.offers
    }

    pub(crate) fn require_request(
        &self,
        request: BootstrapSnapshotBridgeOffersRequest,
    ) -> Result<(), BootstrapWireError> {
        (self.request == request)
            .then_some(())
            .ok_or(BootstrapWireError::RequestMismatch)
    }

    pub(super) fn encode(&self, writer: &mut Writer) {
        self.request.encode(writer);
        writer.u8(u8::try_from(self.offers.len()).expect("bridge offer count fits in u8"));
        for offer in &self.offers {
            offer.encode(writer);
        }
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        let request = BootstrapSnapshotBridgeOffersRequest::decode(reader)?;
        let count = usize::from(reader.u8()?);
        if count == 0 || count > MAX_BOOTSTRAP_BRIDGE_OFFERS {
            return Err(BootstrapWireError::BridgeOfferLimit);
        }
        let mut offers = Vec::with_capacity(count);
        for _ in 0..count {
            offers.push(BootstrapSnapshotBridgeOffer::decode(reader)?);
        }
        Self::new(request, offers)
    }
}

impl BootstrapReject {
    pub(super) fn encode(self, writer: &mut Writer) {
        writer.u8(match self {
            Self::Unavailable => 1,
            Self::Busy => 2,
            Self::InvalidRequest => 3,
        });
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, BootstrapWireError> {
        match reader.u8()? {
            1 => Ok(Self::Unavailable),
            2 => Ok(Self::Busy),
            3 => Ok(Self::InvalidRequest),
            _ => Err(BootstrapWireError::RejectCode),
        }
    }
}

impl BootstrapRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        writer.u16(BOOTSTRAP_WIRE_VERSION);
        match self {
            Self::Offer(request) => {
                writer.u8(REQUEST_OFFER);
                put_id(&mut writer, request.chain_id);
                put_id(&mut writer, request.genesis_id);
                put_id(&mut writer, request.checkpoint_id);
            }
            Self::Artifact(request) => {
                writer.u8(REQUEST_ARTIFACT);
                request.encode(&mut writer);
            }
            Self::SnapshotBridge(request) => {
                writer.u8(REQUEST_BRIDGE);
                request.encode(&mut writer);
            }
            Self::SnapshotBridgeOffers(request) => {
                writer.u8(REQUEST_BRIDGE_OFFERS);
                request.encode(&mut writer);
            }
        }
        writer.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, BootstrapWireError> {
        if bytes.len() > MAX_BOOTSTRAP_REQUEST_BYTES {
            return Err(BootstrapWireError::FrameLimit);
        }
        let mut reader = Reader::new(bytes);
        require_version(&mut reader)?;
        let message = match reader.u8()? {
            REQUEST_OFFER => Self::Offer(BootstrapOfferRequest::new(
                read_id(&mut reader)?,
                read_id(&mut reader)?,
                read_id(&mut reader)?,
            )?),
            REQUEST_ARTIFACT => Self::Artifact(BootstrapArtifactRequest::decode(&mut reader)?),
            REQUEST_BRIDGE => {
                Self::SnapshotBridge(BootstrapSnapshotBridgeRequest::decode(&mut reader)?)
            }
            REQUEST_BRIDGE_OFFERS => Self::SnapshotBridgeOffers(
                BootstrapSnapshotBridgeOffersRequest::decode(&mut reader)?,
            ),
            _ => return Err(BootstrapWireError::MessageTag),
        };
        ensure_finished(&reader)?;
        Ok(message)
    }
}

impl BootstrapResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        writer.u16(BOOTSTRAP_WIRE_VERSION);
        match self {
            Self::Offer(offer) => {
                writer.u8(RESPONSE_OFFER);
                offer.encode(&mut writer);
            }
            Self::Artifact(chunk) => {
                writer.u8(RESPONSE_ARTIFACT);
                chunk.encode(&mut writer);
            }
            Self::SnapshotBridge(chunk) => {
                writer.u8(RESPONSE_BRIDGE);
                chunk.encode(&mut writer);
            }
            Self::SnapshotBridgeOffers(offers) => {
                writer.u8(RESPONSE_BRIDGE_OFFERS);
                offers.encode(&mut writer);
            }
            Self::Reject(rejection) => {
                writer.u8(RESPONSE_REJECT);
                rejection.encode(&mut writer);
            }
        }
        writer.finish()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, BootstrapWireError> {
        if bytes.len() > MAX_BOOTSTRAP_RESPONSE_BYTES {
            return Err(BootstrapWireError::FrameLimit);
        }
        let mut reader = Reader::new(bytes);
        require_version(&mut reader)?;
        let message = match reader.u8()? {
            RESPONSE_OFFER => Self::Offer(BootstrapOffer::decode(&mut reader)?),
            RESPONSE_ARTIFACT => Self::Artifact(BootstrapArtifactChunk::decode(&mut reader)?),
            RESPONSE_REJECT => Self::Reject(BootstrapReject::decode(&mut reader)?),
            RESPONSE_BRIDGE => {
                Self::SnapshotBridge(BootstrapSnapshotBridgeChunk::decode(&mut reader)?)
            }
            RESPONSE_BRIDGE_OFFERS => {
                Self::SnapshotBridgeOffers(BootstrapSnapshotBridgeOffers::decode(&mut reader)?)
            }
            _ => return Err(BootstrapWireError::MessageTag),
        };
        ensure_finished(&reader)?;
        Ok(message)
    }

    #[cfg(test)]
    pub(crate) fn require_request(
        &self,
        request: &BootstrapRequest,
    ) -> Result<(), BootstrapWireError> {
        match (request, self) {
            (BootstrapRequest::Offer(request), Self::Offer(offer)) => {
                offer.require_request(*request)
            }
            (BootstrapRequest::Artifact(request), Self::Artifact(chunk)) => {
                chunk.require_request(*request)
            }
            (BootstrapRequest::SnapshotBridge(request), Self::SnapshotBridge(chunk)) => {
                chunk.require_request(*request)
            }
            (
                BootstrapRequest::SnapshotBridgeOffers(request),
                Self::SnapshotBridgeOffers(offers),
            ) => offers.require_request(*request),
            (_, Self::Reject(_)) => Ok(()),
            _ => Err(BootstrapWireError::RequestMismatch),
        }
    }
}
