use super::*;

/// Commits one core artifact before it is exposed in a package offer.
pub(crate) fn bootstrap_artifact_commitment(
    artifact: BootstrapArtifact,
    bytes: &[u8],
) -> Result<Hash384, BootstrapWireError> {
    require_core_artifact_bytes(artifact, bytes)?;
    Ok(bootstrap_artifact_commitment_unchecked(artifact, bytes))
}

/// Builds the descriptor used for a manifest or continuation offer field.
pub(crate) fn artifact_descriptor_for_bytes(
    artifact: BootstrapArtifact,
    bytes: &[u8],
) -> Result<BootstrapArtifactDescriptor, BootstrapWireError> {
    let encoded_bytes = require_core_artifact_bytes(artifact, bytes)?;
    BootstrapArtifactDescriptor::new(
        bootstrap_artifact_commitment_unchecked(artifact, bytes),
        encoded_bytes,
    )
}

/// Stable identifier for the checkpoint a peer snapshot must recover from.
pub(crate) fn bootstrap_checkpoint_id(checkpoint: TrustedFinalizedCheckpoint) -> Hash384 {
    let head = checkpoint.head().encode();
    sha384_domain_hash(
        BOOTSTRAP_CHECKPOINT_ID_DOMAIN,
        &[checkpoint.genesis_id().as_bytes(), &head],
    )
}

fn bootstrap_artifact_commitment_unchecked(artifact: BootstrapArtifact, bytes: &[u8]) -> Hash384 {
    sha384_domain_hash(BOOTSTRAP_ARTIFACT_DOMAIN, &[&[artifact.tag()], bytes])
}

fn require_core_artifact_bytes(
    artifact: BootstrapArtifact,
    bytes: &[u8],
) -> Result<u64, BootstrapWireError> {
    if matches!(artifact, BootstrapArtifact::Segment { .. }) {
        return Err(BootstrapWireError::ArtifactTag);
    }
    let encoded_bytes =
        u64::try_from(bytes.len()).map_err(|_| BootstrapWireError::ArtifactLimit)?;
    if encoded_bytes == 0 || encoded_bytes > artifact.descriptor_limit() {
        return Err(BootstrapWireError::ArtifactLimit);
    }
    Ok(encoded_bytes)
}

pub(super) fn require_identifier(value: Hash384) -> Result<(), BootstrapWireError> {
    if value == Hash384::ZERO {
        return Err(BootstrapWireError::ZeroIdentifier);
    }
    Ok(())
}

pub(super) fn require_version(reader: &mut Reader<'_>) -> Result<(), BootstrapWireError> {
    if reader.u16()? != BOOTSTRAP_WIRE_VERSION {
        return Err(BootstrapWireError::Version);
    }
    Ok(())
}

pub(super) fn put_id(writer: &mut Writer, value: Hash384) {
    writer.bytes(value.as_bytes());
}

pub(super) fn read_id(reader: &mut Reader<'_>) -> Result<Hash384, BootstrapWireError> {
    let value = Hash384(reader.fixed()?);
    require_identifier(value)?;
    Ok(value)
}

pub(super) fn put_finalized_head(writer: &mut Writer, head: FinalizedHead) {
    writer.bytes(&head.encode());
}

pub(super) fn read_finalized_head(
    reader: &mut Reader<'_>,
) -> Result<FinalizedHead, BootstrapWireError> {
    let bytes: [u8; FINALIZED_HEAD_RECORD_BYTES] = reader.fixed()?;
    FinalizedHead::decode_record(&bytes)
        .map(|decoded| decoded.into_head())
        .map_err(|_| BootstrapWireError::BridgeHead)
}

pub(super) fn require_bridge_heads(
    source_head: FinalizedHead,
    target_head: FinalizedHead,
) -> Result<(), BootstrapWireError> {
    require_bridge_source_head(source_head)?;
    require_bridge_target_head(target_head)?;
    // Upgrades between the heads change the rules but never lower the protocol version; the
    // rules of each height are checked when the bridge is verified.
    if source_head.chain_id() != target_head.chain_id()
        || source_head.protocol_version() > target_head.protocol_version()
    {
        return Err(BootstrapWireError::BridgeHead);
    }
    if source_head.height() >= target_head.height() {
        return Err(BootstrapWireError::BridgeOrder);
    }
    Ok(())
}

pub(super) fn bridge_offer_precedes(
    left: BootstrapSnapshotBridgeOffer,
    right: BootstrapSnapshotBridgeOffer,
) -> bool {
    compare_snapshot_bridge_descriptors(
        left.target_head,
        left.commitment,
        left.encoded_bytes,
        right.target_head,
        right.commitment,
        right.encoded_bytes,
    )
    .is_lt()
}

/// Keeps bridge choices stable when several peers offer the same source.
pub(crate) fn compare_snapshot_bridge_descriptors(
    left_target: FinalizedHead,
    left_commitment: Hash384,
    left_encoded_bytes: u64,
    right_target: FinalizedHead,
    right_commitment: Hash384,
    right_encoded_bytes: u64,
) -> std::cmp::Ordering {
    right_target
        .height()
        .cmp(&left_target.height())
        .then_with(|| left_target.encode().cmp(&right_target.encode()))
        .then_with(|| left_commitment.cmp(&right_commitment))
        .then_with(|| left_encoded_bytes.cmp(&right_encoded_bytes))
}

pub(super) fn require_bridge_source_head(head: FinalizedHead) -> Result<(), BootstrapWireError> {
    // The recovery coordinator, not this untrusted wire frame, decides whether
    // a height-zero source is this build's compiled genesis anchor.
    require_bridge_head_fields(head)
}

pub(super) fn require_bridge_target_head(head: FinalizedHead) -> Result<(), BootstrapWireError> {
    if head.height() == 0 {
        return Err(BootstrapWireError::BridgeHead);
    }
    require_bridge_head_fields(head)
}

fn require_bridge_head_fields(head: FinalizedHead) -> Result<(), BootstrapWireError> {
    if head.pacing_slot() != head.height()
        || head.chain_id() == Hash384::ZERO
        || head.protocol_version() == 0
        || head.cut_id() == Hash384::ZERO
        || head.state_root() == Hash384::ZERO
        || head.validator_set_id() == Hash384::ZERO
        || head.params_hash() == Hash384::ZERO
    {
        return Err(BootstrapWireError::BridgeHead);
    }
    Ok(())
}

pub(super) fn ensure_finished(reader: &Reader<'_>) -> Result<(), BootstrapWireError> {
    if !reader.is_empty() {
        return Err(BootstrapWireError::Decode(DecodeError::TrailingBytes));
    }
    Ok(())
}

pub(crate) fn continuation_hash(len: u64) -> sha2::Sha384 {
    use sha2::Digest;
    let mut hash = sha2::Sha384::new();
    hash.update((BOOTSTRAP_ARTIFACT_DOMAIN.len() as u16).to_be_bytes());
    hash.update(BOOTSTRAP_ARTIFACT_DOMAIN);
    hash.update(2u64.to_be_bytes());
    hash.update(1u64.to_be_bytes());
    hash.update([BootstrapArtifact::Continuation.tag()]);
    hash.update(len.to_be_bytes());
    hash
}
