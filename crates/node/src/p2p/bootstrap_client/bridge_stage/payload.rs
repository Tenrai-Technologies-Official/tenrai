use super::*;

pub(super) fn read_payload_manifest(
    root: &Path,
    binding: SnapshotBridgeBinding,
    mask: &PersistenceOffsetMask,
) -> Result<BridgePayloadManifest, SnapshotBridgeStageError> {
    let path = root.join(BRIDGE_AUTH_FILE);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(SnapshotBridgeStageError::Payload);
        }
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotBridgeStageError::Payload);
        }
        Err(error) => return Err(error.into()),
    };
    let minimum = u64::try_from(BRIDGE_AUTH_HEADER_BYTES + BRIDGE_AUTH_TRAILER_BYTES)
        .expect("bridge auth minimum fits u64");
    if metadata.len() < minimum {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let mut header = [0_u8; BRIDGE_AUTH_HEADER_BYTES];
    let mut file = File::open(&path)?;
    file.read_exact(&mut header)?;
    if !header.starts_with(BRIDGE_AUTH_MAGIC)
        || header[BRIDGE_AUTH_MAGIC.len()] != BRIDGE_AUTH_VERSION
    {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let nonce_offset = BRIDGE_AUTH_MAGIC.len() + 1;
    let nonce_end = nonce_offset + BRIDGE_AUTH_NONCE_BYTES;
    let nonce: [u8; BRIDGE_AUTH_NONCE_BYTES] = header[nonce_offset..nonce_end]
        .try_into()
        .map_err(|_| SnapshotBridgeStageError::Payload)?;
    let length_offset = nonce_end;
    let records_offset = length_offset + 8;
    let bytes = u64::from_be_bytes(
        header[length_offset..records_offset]
            .try_into()
            .map_err(|_| SnapshotBridgeStageError::Payload)?,
    );
    let records = u32::from_be_bytes(
        header[records_offset..]
            .try_into()
            .map_err(|_| SnapshotBridgeStageError::Payload)?,
    );
    let maximum_records = maximum_payload_records(binding.encoded_bytes)?;
    if u64::from(records) > maximum_records {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let expected = u64::try_from(BRIDGE_AUTH_HEADER_BYTES)
        .expect("bridge auth header fits u64")
        .checked_add(
            u64::from(records)
                .checked_mul(
                    u64::try_from(BRIDGE_AUTH_RECORD_BYTES)
                        .expect("bridge auth record size fits u64"),
                )
                .ok_or(SnapshotBridgeStageError::Payload)?,
        )
        .and_then(|bytes| {
            bytes.checked_add(
                u64::try_from(BRIDGE_AUTH_TRAILER_BYTES)
                    .expect("bridge auth trailer size fits u64"),
            )
        })
        .ok_or(SnapshotBridgeStageError::Payload)?;
    if metadata.len() != expected {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let expected = usize::try_from(expected).map_err(|_| SnapshotBridgeStageError::Payload)?;
    let mut encoded = vec![0_u8; expected];
    encoded[..BRIDGE_AUTH_HEADER_BYTES].copy_from_slice(&header);
    file.read_exact(&mut encoded[BRIDGE_AUTH_HEADER_BYTES..])?;
    if file.metadata()?.len()
        != u64::try_from(expected).expect("allocated bridge auth bytes fit u64")
    {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let trailer_start = encoded
        .len()
        .checked_sub(BRIDGE_AUTH_TRAILER_BYTES)
        .ok_or(SnapshotBridgeStageError::Payload)?;
    let tag: [u8; BRIDGE_AUTH_TAG_BYTES] = encoded[trailer_start..]
        .try_into()
        .map_err(|_| SnapshotBridgeStageError::Payload)?;
    if !mask.verify_tag(
        &context(BRIDGE_AUTH_CONTEXT, &encode_binding(binding)),
        &encoded[..trailer_start],
        &tag,
    ) {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let mut offset = BRIDGE_AUTH_HEADER_BYTES;
    let mut entries = Vec::with_capacity(usize::try_from(records).unwrap_or(usize::MAX));
    for _ in 0..records {
        let bytes = u32::from_be_bytes(
            encoded[offset..offset + 4]
                .try_into()
                .map_err(|_| SnapshotBridgeStageError::Payload)?,
        );
        offset += 4;
        let tag = encoded[offset..offset + BRIDGE_AUTH_TAG_BYTES]
            .try_into()
            .map_err(|_| SnapshotBridgeStageError::Payload)?;
        offset += BRIDGE_AUTH_TAG_BYTES;
        entries.push(BridgePayloadRecord { bytes, tag });
    }
    if offset != trailer_start {
        return Err(SnapshotBridgeStageError::Payload);
    }
    Ok(BridgePayloadManifest {
        nonce,
        bytes,
        records: entries,
    })
}

pub(super) fn write_payload_manifest(
    root: &Path,
    mask: &PersistenceOffsetMask,
    contexts: &BridgeMaskContexts,
    payload: &BridgePayloadManifest,
) -> Result<(), SnapshotBridgeStageError> {
    let bytes = encode_payload_manifest(mask, contexts, payload)?;
    write_stage_file(
        root,
        BRIDGE_AUTH_TEMPORARY_FILE,
        BRIDGE_AUTH_FILE,
        &bytes,
        StageFileKind::Payload,
    )
}

fn encode_payload_manifest(
    mask: &PersistenceOffsetMask,
    contexts: &BridgeMaskContexts,
    payload: &BridgePayloadManifest,
) -> Result<Vec<u8>, SnapshotBridgeStageError> {
    validate_payload_manifest(payload, contexts.expected_bytes)?;
    let records =
        u32::try_from(payload.records.len()).map_err(|_| SnapshotBridgeStageError::Payload)?;
    let capacity = BRIDGE_AUTH_HEADER_BYTES
        .checked_add(
            payload
                .records
                .len()
                .checked_mul(BRIDGE_AUTH_RECORD_BYTES)
                .ok_or(SnapshotBridgeStageError::Payload)?,
        )
        .and_then(|bytes| bytes.checked_add(BRIDGE_AUTH_TRAILER_BYTES))
        .ok_or(SnapshotBridgeStageError::Payload)?;
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(BRIDGE_AUTH_MAGIC);
    encoded.push(BRIDGE_AUTH_VERSION);
    encoded.extend_from_slice(&payload.nonce);
    encoded.extend_from_slice(&payload.bytes.to_be_bytes());
    encoded.extend_from_slice(&records.to_be_bytes());
    for record in &payload.records {
        encoded.extend_from_slice(&record.bytes.to_be_bytes());
        encoded.extend_from_slice(&record.tag);
    }
    let tag = mask.tag(&contexts.auth, &encoded);
    encoded.extend_from_slice(&tag);
    Ok(encoded)
}

pub(super) fn validate_payload_manifest(
    payload: &BridgePayloadManifest,
    expected_bytes: u64,
) -> Result<(), SnapshotBridgeStageError> {
    if payload.bytes > expected_bytes
        || u64::try_from(payload.records.len()).map_err(|_| SnapshotBridgeStageError::Payload)?
            > maximum_payload_records(expected_bytes)?
    {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let chunk_bytes =
        u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).expect("bootstrap chunk size fits u64");
    let mut total = 0_u64;
    for record in &payload.records {
        let bytes = u64::from(record.bytes);
        if bytes == 0 || bytes > chunk_bytes {
            return Err(SnapshotBridgeStageError::Payload);
        }
        total = total
            .checked_add(bytes)
            .ok_or(SnapshotBridgeStageError::Payload)?;
        if total > expected_bytes || (total < expected_bytes && bytes != chunk_bytes) {
            return Err(SnapshotBridgeStageError::Payload);
        }
    }
    if total != payload.bytes
        || (payload.bytes < expected_bytes && !payload.bytes.is_multiple_of(chunk_bytes))
    {
        return Err(SnapshotBridgeStageError::Payload);
    }
    Ok(())
}

fn maximum_payload_records(bytes: u64) -> Result<u64, SnapshotBridgeStageError> {
    let chunk_bytes =
        u64::try_from(MAX_BOOTSTRAP_CHUNK_BYTES).expect("bootstrap chunk size fits u64");
    if bytes == 0 {
        Ok(0)
    } else {
        bytes
            .checked_sub(1)
            .and_then(|bytes| bytes.checked_div(chunk_bytes))
            .and_then(|records| records.checked_add(1))
            .ok_or(SnapshotBridgeStageError::Payload)
    }
}

pub(super) fn verify_payload_records(
    path: &Path,
    binding: SnapshotBridgeBinding,
    payload: &BridgePayloadManifest,
    mask: &PersistenceOffsetMask,
    contexts: &BridgeMaskContexts,
) -> Result<(), SnapshotBridgeStageError> {
    let mut file = File::open(path)?;
    let mut buffer = Vec::new();
    let mut offset = 0_u64;
    for record in &payload.records {
        let bytes = usize::try_from(record.bytes).map_err(|_| SnapshotBridgeStageError::Payload)?;
        buffer.resize(bytes, 0);
        file.read_exact(&mut buffer)?;
        let context = contexts.chunk_context(offset, bytes)?;
        if !mask.verify_tag(&context, &buffer, &record.tag) {
            return Err(SnapshotBridgeStageError::Payload);
        }
        offset = offset
            .checked_add(u64::try_from(bytes).expect("record length fits u64"))
            .ok_or(SnapshotBridgeStageError::Payload)?;
    }
    if offset != payload.bytes || binding.encoded_bytes < offset {
        return Err(SnapshotBridgeStageError::Payload);
    }
    Ok(())
}

pub(super) fn read_masked_payload(
    root: &Path,
    payload: &BridgePayloadManifest,
) -> Result<Vec<u8>, SnapshotBridgeStageError> {
    let path = root.join(BRIDGE_FILE);
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != payload.bytes {
        return Err(SnapshotBridgeStageError::Payload);
    }
    let length = usize::try_from(payload.bytes).map_err(|_| SnapshotBridgeStageError::Payload)?;
    let mut bytes = Vec::with_capacity(length);
    File::open(path)?.read_to_end(&mut bytes)?;
    (bytes.len() == length)
        .then_some(bytes)
        .ok_or(SnapshotBridgeStageError::Payload)
}

pub(super) fn truncate_payload(path: &Path, bytes: u64) -> Result<(), SnapshotBridgeStageError> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn read_binding(
    root: &Path,
) -> Result<Option<SnapshotBridgeBinding>, SnapshotBridgeStageError> {
    let path = root.join(BINDING_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(SnapshotBridgeStageError::Binding)
        }
        Ok(metadata) if metadata.len() != BINDING_BYTES as u64 => {
            Err(SnapshotBridgeStageError::Binding)
        }
        Ok(_) => {
            let mut bytes = [0_u8; BINDING_BYTES];
            let mut file = File::open(path)?;
            file.read_exact(&mut bytes)?;
            if file.metadata()?.len() != BINDING_BYTES as u64 {
                return Err(SnapshotBridgeStageError::Binding);
            }
            decode_binding(&bytes).map(Some)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn write_binding(
    root: &Path,
    binding: SnapshotBridgeBinding,
) -> Result<(), SnapshotBridgeStageError> {
    write_stage_file(
        root,
        BINDING_TEMPORARY_FILE,
        BINDING_FILE,
        &encode_binding(binding),
        StageFileKind::Binding,
    )
}

fn write_stage_file(
    root: &Path,
    temporary_name: &str,
    destination_name: &str,
    bytes: &[u8],
    kind: StageFileKind,
) -> Result<(), SnapshotBridgeStageError> {
    let temporary = root.join(temporary_name);
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(kind.error());
        }
        Ok(_) => fs::remove_file(&temporary)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    let destination = root.join(destination_name);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(kind.error())
        }
        Ok(_) => replace_file_atomically(&temporary, &destination).map_err(|_| kind.error()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            install_file_atomically(&temporary, &destination).map_err(|_| kind.error())
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn encode_binding(binding: SnapshotBridgeBinding) -> [u8; BINDING_BYTES] {
    let mut bytes = [0_u8; BINDING_BYTES];
    bytes[..BINDING_MAGIC.len()].copy_from_slice(BINDING_MAGIC);
    let source_start = BINDING_MAGIC.len();
    let source_end = source_start + tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES;
    let target_end = source_end + tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES;
    let commitment_end = target_end + 48;
    let size_end = commitment_end + 8;
    bytes[source_start..source_end].copy_from_slice(&binding.source_head.encode());
    bytes[source_end..target_end].copy_from_slice(&binding.target_head.encode());
    bytes[target_end..commitment_end].copy_from_slice(binding.commitment.as_bytes());
    bytes[commitment_end..size_end].copy_from_slice(&binding.encoded_bytes.to_be_bytes());
    let checksum = sha384_domain_hash(BINDING_CHECKSUM_DOMAIN, &[&bytes[..size_end]]);
    bytes[size_end..].copy_from_slice(checksum.as_bytes());
    bytes
}

pub(super) fn decode_binding(
    bytes: &[u8],
) -> Result<SnapshotBridgeBinding, SnapshotBridgeStageError> {
    if bytes.len() != BINDING_BYTES || !bytes.starts_with(BINDING_MAGIC) {
        return Err(SnapshotBridgeStageError::Binding);
    }
    let source_start = BINDING_MAGIC.len();
    let source_end = source_start + tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES;
    let target_end = source_end + tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES;
    let commitment_end = target_end + 48;
    let size_end = commitment_end + 8;
    let checksum = sha384_domain_hash(BINDING_CHECKSUM_DOMAIN, &[&bytes[..size_end]]);
    if checksum.as_bytes() != &bytes[size_end..] {
        return Err(SnapshotBridgeStageError::Binding);
    }
    let source_head = FinalizedHead::decode_record(&bytes[source_start..source_end])
        .map_err(|_| SnapshotBridgeStageError::Binding)?
        .into_head();
    let target_head = FinalizedHead::decode_record(&bytes[source_end..target_end])
        .map_err(|_| SnapshotBridgeStageError::Binding)?
        .into_head();
    let commitment = Hash384(
        bytes[target_end..commitment_end]
            .try_into()
            .map_err(|_| SnapshotBridgeStageError::Binding)?,
    );
    let encoded_bytes = u64::from_be_bytes(
        bytes[commitment_end..size_end]
            .try_into()
            .map_err(|_| SnapshotBridgeStageError::Binding)?,
    );
    BootstrapSnapshotBridgeRequest::new(source_head, target_head, commitment, encoded_bytes, 0)
        .map_err(|_| SnapshotBridgeStageError::Binding)?;
    Ok(SnapshotBridgeBinding {
        source_head,
        target_head,
        commitment,
        encoded_bytes,
    })
}
