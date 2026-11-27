use super::super::bootstrap_wire::{BootstrapSnapshotBridgeRequest, MAX_BOOTSTRAP_CHUNK_BYTES};
use crate::p2p::persistence_mask::{PersistenceOffsetMask, load_or_create_persistence_mask_key};
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tenrai_platform::{install_file_atomically, replace_file_atomically};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::FinalizedHead;
use thiserror::Error;

mod payload;
use payload::*;

const STAGING_DIRECTORY: &str = ".traidag-bridge-recovery";
const BINDING_FILE: &str = "binding";
const BINDING_TEMPORARY_FILE: &str = "binding.tmp";
const BRIDGE_FILE: &str = "bridge.bin";
const BRIDGE_AUTH_FILE: &str = "bridge.auth";
const BRIDGE_AUTH_TEMPORARY_FILE: &str = "bridge.auth.tmp";
const BINDING_MAGIC: &[u8] = b"TRAI_BRIDGE_RECOVERY_V1";
const BINDING_CHECKSUM_DOMAIN: &[u8] = b"TRAI_BRIDGE_RECOVERY_BINDING_V1";
const BRIDGE_STREAM_CONTEXT: &[u8] = b"TRAI_BRIDGE_RECOVERY_STREAM_V1";
const BRIDGE_CHUNK_CONTEXT: &[u8] = b"TRAI_BRIDGE_RECOVERY_CHUNK_V1";
const BRIDGE_AUTH_CONTEXT: &[u8] = b"TRAI_BRIDGE_RECOVERY_AUTH_V1";
const BRIDGE_AUTH_MAGIC: &[u8] = b"TRAI_BRIDGE_AUTH_V1";
const BRIDGE_AUTH_VERSION: u8 = 1;
const BRIDGE_AUTH_TAG_BYTES: usize = 32;
const BRIDGE_AUTH_NONCE_BYTES: usize = 32;
const BRIDGE_AUTH_HEADER_BYTES: usize =
    BRIDGE_AUTH_MAGIC.len() + 1 + BRIDGE_AUTH_NONCE_BYTES + 8 + 4;
const BRIDGE_AUTH_RECORD_BYTES: usize = 4 + BRIDGE_AUTH_TAG_BYTES;
const BRIDGE_AUTH_TRAILER_BYTES: usize = BRIDGE_AUTH_TAG_BYTES;
const BINDING_BYTES: usize =
    BINDING_MAGIC.len() + tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES * 2 + 48 + 8 + 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SnapshotBridgeBinding {
    source_head: FinalizedHead,
    target_head: FinalizedHead,
    commitment: Hash384,
    encoded_bytes: u64,
}

impl SnapshotBridgeBinding {
    fn from_request(request: BootstrapSnapshotBridgeRequest) -> Self {
        Self {
            source_head: request.source_head(),
            target_head: request.target_head(),
            commitment: request.commitment(),
            encoded_bytes: request.encoded_bytes(),
        }
    }

    fn require_request(
        self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeStageError> {
        (self == Self::from_request(request))
            .then_some(())
            .ok_or(SnapshotBridgeStageError::Binding)
    }

    fn request(self) -> Result<BootstrapSnapshotBridgeRequest, SnapshotBridgeStageError> {
        BootstrapSnapshotBridgeRequest::new(
            self.source_head,
            self.target_head,
            self.commitment,
            self.encoded_bytes,
            0,
        )
        .map_err(|_| SnapshotBridgeStageError::Binding)
    }
}

struct BridgeMaskContexts {
    stream: Vec<u8>,
    chunk: Vec<u8>,
    auth: Vec<u8>,
    expected_bytes: u64,
}

impl BridgeMaskContexts {
    fn new(binding: SnapshotBridgeBinding, nonce: [u8; BRIDGE_AUTH_NONCE_BYTES]) -> Self {
        let encoded = encode_binding(binding);
        Self {
            stream: context_with_nonce(BRIDGE_STREAM_CONTEXT, &encoded, &nonce),
            chunk: context_with_nonce(BRIDGE_CHUNK_CONTEXT, &encoded, &nonce),
            auth: context(BRIDGE_AUTH_CONTEXT, &encoded),
            expected_bytes: binding.encoded_bytes,
        }
    }

    fn chunk_context(
        &self,
        offset: u64,
        bytes: usize,
    ) -> Result<Vec<u8>, SnapshotBridgeStageError> {
        let bytes = u64::try_from(bytes).map_err(|_| SnapshotBridgeStageError::Payload)?;
        let mut context = Vec::with_capacity(
            self.chunk
                .len()
                .checked_add(16)
                .ok_or(SnapshotBridgeStageError::Payload)?,
        );
        context.extend_from_slice(&self.chunk);
        context.extend_from_slice(&offset.to_be_bytes());
        context.extend_from_slice(&bytes.to_be_bytes());
        Ok(context)
    }
}

fn context(domain: &[u8], binding: &[u8]) -> Vec<u8> {
    let mut context = Vec::with_capacity(domain.len() + binding.len());
    context.extend_from_slice(domain);
    context.extend_from_slice(binding);
    context
}

fn context_with_nonce(
    domain: &[u8],
    binding: &[u8],
    nonce: &[u8; BRIDGE_AUTH_NONCE_BYTES],
) -> Vec<u8> {
    let mut context = Vec::with_capacity(domain.len() + binding.len() + nonce.len());
    context.extend_from_slice(domain);
    context.extend_from_slice(binding);
    context.extend_from_slice(nonce);
    context
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BridgePayloadRecord {
    bytes: u32,
    tag: [u8; BRIDGE_AUTH_TAG_BYTES],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BridgePayloadManifest {
    nonce: [u8; BRIDGE_AUTH_NONCE_BYTES],
    bytes: u64,
    records: Vec<BridgePayloadRecord>,
}

#[derive(Clone, Copy)]
enum StageFileKind {
    Binding,
    Payload,
}

impl StageFileKind {
    const fn error(self) -> SnapshotBridgeStageError {
        match self {
            Self::Binding => SnapshotBridgeStageError::Binding,
            Self::Payload => SnapshotBridgeStageError::Payload,
        }
    }
}

impl BridgePayloadManifest {
    fn fresh() -> Result<Self, SnapshotBridgeStageError> {
        let mut nonce = [0_u8; BRIDGE_AUTH_NONCE_BYTES];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| io::Error::other("operating system randomness is unavailable"))?;
        Ok(Self {
            nonce,
            bytes: 0,
            records: Vec::new(),
        })
    }

    fn append(
        &mut self,
        bytes: usize,
        tag: [u8; BRIDGE_AUTH_TAG_BYTES],
    ) -> Result<(), SnapshotBridgeStageError> {
        let bytes = u32::try_from(bytes).map_err(|_| SnapshotBridgeStageError::Payload)?;
        self.bytes = self
            .bytes
            .checked_add(u64::from(bytes))
            .ok_or(SnapshotBridgeStageError::Payload)?;
        self.records.push(BridgePayloadRecord { bytes, tag });
        Ok(())
    }
}

/// One local disk-backed bridge transfer slot.
pub(super) struct SnapshotBridgeStage {
    root: PathBuf,
    binding: SnapshotBridgeBinding,
    mask: PersistenceOffsetMask,
    contexts: BridgeMaskContexts,
    payload: BridgePayloadManifest,
}

#[derive(Debug, Error)]
pub(crate) enum SnapshotBridgeStageError {
    #[error("snapshot bridge recovery directory is malformed")]
    Directory,
    #[error("snapshot bridge recovery binding is malformed")]
    Binding,
    #[error("snapshot bridge recovery payload is malformed")]
    Payload,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl SnapshotBridgeStage {
    pub(super) fn existing_request(
        data_dir: &Path,
    ) -> Result<Option<BootstrapSnapshotBridgeRequest>, SnapshotBridgeStageError> {
        let data_dir = require_data_directory(data_dir)?;
        let root = data_dir.join(STAGING_DIRECTORY);
        match fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                Err(SnapshotBridgeStageError::Directory)
            }
            Ok(_) => read_binding(&root)?
                .map(SnapshotBridgeBinding::request)
                .transpose(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn prepare(
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<Self, SnapshotBridgeStageError> {
        let data_dir = require_data_directory(data_dir)?;
        let root = data_dir.join(STAGING_DIRECTORY);
        ensure_stage_directory(&root)?;
        let binding = SnapshotBridgeBinding::from_request(request);
        let mut reset = false;
        match read_binding(&root) {
            Ok(Some(previous)) if previous == binding => {}
            Ok(Some(_)) => return Err(SnapshotBridgeStageError::Binding),
            Ok(None) | Err(SnapshotBridgeStageError::Binding) => {
                discard_stage_contents(&root)?;
                write_binding(&root, binding)?;
                reset = true;
            }
            Err(error) => return Err(error),
        }
        let mask = load_or_create_persistence_mask_key(&data_dir)?.offset_mask();
        let (payload, contexts) = if reset {
            initialize_payload(&root, binding, &mask)?
        } else {
            match load_verified_payload(&root, binding, &mask) {
                Ok(payload) => payload,
                Err(SnapshotBridgeStageError::Payload) => {
                    discard_stage_contents(&root)?;
                    write_binding(&root, binding)?;
                    initialize_payload(&root, binding, &mask)?
                }
                Err(error) => return Err(error),
            }
        };
        Ok(Self {
            root,
            binding,
            mask,
            contexts,
            payload,
        })
    }

    pub(super) fn discard(&self) -> Result<(), SnapshotBridgeStageError> {
        discard_stage_contents(&self.root)
    }

    /// The directory the stage takes in `data_dir`.
    pub(super) fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(STAGING_DIRECTORY)
    }

    pub(super) fn discard_matching(
        data_dir: &Path,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<bool, SnapshotBridgeStageError> {
        let data_dir = require_data_directory(data_dir)?;
        let root = data_dir.join(STAGING_DIRECTORY);
        match fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                Err(SnapshotBridgeStageError::Directory)
            }
            Ok(_) => {
                let Some(binding) = read_binding(&root)? else {
                    return Ok(false);
                };
                binding.require_request(request)?;
                discard_stage_contents(&root)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn resume_offset(
        &self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<u64, SnapshotBridgeStageError> {
        self.binding.require_request(request)?;
        let (payload, _) = load_verified_payload(&self.root, self.binding, &self.mask)?;
        if payload != self.payload || payload.bytes > request.encoded_bytes() {
            return Err(SnapshotBridgeStageError::Payload);
        }
        Ok(payload.bytes)
    }

    pub(super) fn append(
        &mut self,
        request: BootstrapSnapshotBridgeRequest,
        bytes: &[u8],
    ) -> Result<(), SnapshotBridgeStageError> {
        self.binding.require_request(request)?;
        if bytes.len()
            != request
                .expected_chunk_bytes()
                .map_err(|_| SnapshotBridgeStageError::Payload)?
        {
            return Err(SnapshotBridgeStageError::Payload);
        }
        let path = self.payload_path();
        let existing = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(SnapshotBridgeStageError::Payload);
            }
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        if existing != request.offset() || self.payload.bytes != request.offset() {
            return Err(SnapshotBridgeStageError::Payload);
        }
        let mut masked = bytes.to_vec();
        self.mask
            .apply_at(&self.contexts.stream, request.offset(), &mut masked);
        let record_context = self
            .contexts
            .chunk_context(request.offset(), masked.len())?;
        let tag = self.mask.tag(&record_context, &masked);
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&masked)?;
        file.sync_data()?;
        let mut payload = self.payload.clone();
        payload.append(masked.len(), tag)?;
        write_payload_manifest(&self.root, &self.mask, &self.contexts, &payload)?;
        self.payload = payload;
        Ok(())
    }

    pub(super) fn read_complete(
        &self,
        request: BootstrapSnapshotBridgeRequest,
    ) -> Result<Vec<u8>, SnapshotBridgeStageError> {
        self.binding.require_request(request)?;
        let (payload, contexts) = load_verified_payload(&self.root, self.binding, &self.mask)?;
        if payload != self.payload || payload.bytes != request.encoded_bytes() {
            return Err(SnapshotBridgeStageError::Payload);
        }
        let mut bytes = read_masked_payload(&self.root, &payload)?;
        self.mask.apply_at(&contexts.stream, 0, &mut bytes);
        Ok(bytes)
    }

    pub(super) fn reset_payload(&mut self) -> Result<(), SnapshotBridgeStageError> {
        let payload = BridgePayloadManifest::fresh()?;
        let contexts = BridgeMaskContexts::new(self.binding, payload.nonce);
        let path = self.payload_path();
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                Err(SnapshotBridgeStageError::Payload)
            }
            Ok(_) => {
                fs::remove_file(path)?;
                write_payload_manifest(&self.root, &self.mask, &contexts, &payload)?;
                self.contexts = contexts;
                self.payload = payload;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                write_payload_manifest(&self.root, &self.mask, &contexts, &payload)?;
                self.contexts = contexts;
                self.payload = payload;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn payload_path(&self) -> PathBuf {
        self.root.join(BRIDGE_FILE)
    }
}

fn require_data_directory(path: &Path) -> Result<PathBuf, SnapshotBridgeStageError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SnapshotBridgeStageError::Directory);
    }
    Ok(path.canonicalize()?)
}

fn ensure_stage_directory(path: &Path) -> Result<(), SnapshotBridgeStageError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SnapshotBridgeStageError::Directory)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn discard_stage_contents(root: &Path) -> Result<(), SnapshotBridgeStageError> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        if name != BINDING_FILE
            && name != BINDING_TEMPORARY_FILE
            && name != BRIDGE_FILE
            && name != BRIDGE_AUTH_FILE
            && name != BRIDGE_AUTH_TEMPORARY_FILE
        {
            return Err(SnapshotBridgeStageError::Directory);
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SnapshotBridgeStageError::Directory);
        }
        fs::remove_file(path)?;
    }
    Ok(())
}

fn initialize_payload(
    root: &Path,
    binding: SnapshotBridgeBinding,
    mask: &PersistenceOffsetMask,
) -> Result<(BridgePayloadManifest, BridgeMaskContexts), SnapshotBridgeStageError> {
    let payload = BridgePayloadManifest::fresh()?;
    let contexts = BridgeMaskContexts::new(binding, payload.nonce);
    write_payload_manifest(root, mask, &contexts, &payload)?;
    Ok((payload, contexts))
}

fn load_verified_payload(
    root: &Path,
    binding: SnapshotBridgeBinding,
    mask: &PersistenceOffsetMask,
) -> Result<(BridgePayloadManifest, BridgeMaskContexts), SnapshotBridgeStageError> {
    let payload = read_payload_manifest(root, binding, mask)?;
    let contexts = BridgeMaskContexts::new(binding, payload.nonce);
    validate_payload_manifest(&payload, contexts.expected_bytes)?;
    let path = root.join(BRIDGE_FILE);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(SnapshotBridgeStageError::Payload);
        }
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if payload.bytes == 0 {
        if let Some(metadata) = metadata
            && metadata.len() != 0
        {
            truncate_payload(&path, 0)?;
        }
        return Ok((payload, contexts));
    }
    let Some(metadata) = metadata else {
        return Err(SnapshotBridgeStageError::Payload);
    };
    if metadata.len() < payload.bytes {
        return Err(SnapshotBridgeStageError::Payload);
    }
    verify_payload_records(&path, binding, &payload, mask, &contexts)?;
    if metadata.len() > payload.bytes {
        truncate_payload(&path, payload.bytes)?;
    }
    Ok((payload, contexts))
}

#[cfg(test)]
mod tests;
