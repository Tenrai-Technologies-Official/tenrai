use crate::{
    CanonicalDecodeError, Decoder, Encoder, MAX_SNAPSHOT_SEGMENT_BYTES, SnapshotNamespace,
};
use std::{error::Error, fmt};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const STATE_SNAPSHOT_FRAME_DOMAIN: &[u8] = b"TRAI_STATE_SNAPSHOT_FRAME_V1";
pub const SNAPSHOT_FRAME_HEADER_BYTES: usize = 1 + 48 + 4;
/// Far above any state node or record a snapshot carries, and independent of the segment size.
pub const MAX_SNAPSHOT_FRAME_VALUE_BYTES: usize = 1024 * 1024 - SNAPSHOT_FRAME_HEADER_BYTES;
pub const MAX_SNAPSHOT_FRAMES_PER_SEGMENT: usize =
    MAX_SNAPSHOT_SEGMENT_BYTES as usize / (SNAPSHOT_FRAME_HEADER_BYTES + 1);

const _: () = assert!(MAX_SNAPSHOT_SEGMENT_BYTES as usize > SNAPSHOT_FRAME_HEADER_BYTES);

/// Record classes carried by a canonical snapshot segment.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum SnapshotFrameKind {
    StateNode = 0,
    DirectValue = 1,
    CommitteeMembers = 2,
    EmissionRecord = 3,
    DaaRecord = 4,
    AnchorChange = 5,
}

/// One canonical snapshot record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotFrame {
    kind: SnapshotFrameKind,
    key: Hash384,
    value: Vec<u8>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotFrameError {
    #[error("snapshot frame kind {0} is unsupported")]
    UnknownKind(u8),
    #[error("snapshot frame value must not be empty")]
    EmptyValue,
    #[error("snapshot frame exceeds the protocol byte limit")]
    TooLarge,
    #[error("snapshot segment has too many frames")]
    TooManyFrames,
    #[error("snapshot frames are not canonically ordered")]
    NonCanonicalOrder,
    #[error("snapshot frame key is duplicated")]
    DuplicateFrame,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[derive(Debug)]
pub enum SnapshotFrameVisitError<E> {
    Frame(SnapshotFrameError),
    Visitor(E),
}

impl<E> From<SnapshotFrameError> for SnapshotFrameVisitError<E> {
    fn from(error: SnapshotFrameError) -> Self {
        Self::Frame(error)
    }
}

impl<E: fmt::Display> fmt::Display for SnapshotFrameVisitError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => error.fmt(formatter),
            Self::Visitor(error) => write!(formatter, "snapshot frame visitor failed: {error}"),
        }
    }
}

impl<E: Error + 'static> Error for SnapshotFrameVisitError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Visitor(error) => Some(error),
        }
    }
}

impl SnapshotFrameKind {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, SnapshotFrameError> {
        match value {
            0 => Ok(Self::StateNode),
            1 => Ok(Self::DirectValue),
            2 => Ok(Self::CommitteeMembers),
            3 => Ok(Self::EmissionRecord),
            4 => Ok(Self::DaaRecord),
            5 => Ok(Self::AnchorChange),
            _ => Err(SnapshotFrameError::UnknownKind(value)),
        }
    }
}

impl SnapshotFrame {
    pub fn new(
        kind: SnapshotFrameKind,
        key: Hash384,
        value: Vec<u8>,
    ) -> Result<Self, SnapshotFrameError> {
        validate_value(&value)?;
        Ok(Self { kind, key, value })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotFrameError> {
        if bytes.len() > MAX_SNAPSHOT_SEGMENT_BYTES as usize {
            return Err(SnapshotFrameError::TooLarge);
        }
        let mut decoder = Decoder::new(bytes);
        let frame = Self::decode_from(&mut decoder)?;
        decoder.ensure_finished()?;
        Ok(frame)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u8(self.kind.as_byte());
        encoder.hash384(self.key);
        encoder.u32(u32::try_from(self.value.len()).expect("validated snapshot frame length"));
        encoder.bytes(&self.value);
        encoder.finish()
    }

    pub const fn encoded_len(&self) -> usize {
        SNAPSHOT_FRAME_HEADER_BYTES + self.value.len()
    }

    pub fn commitment(&self) -> Hash384 {
        snapshot_frame_commitment(self.kind, self.key, &self.value)
            .expect("validated snapshot frame")
    }

    pub const fn kind(&self) -> SnapshotFrameKind {
        self.kind
    }

    pub const fn key(&self) -> Hash384 {
        self.key
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    fn decode_from(decoder: &mut Decoder<'_>) -> Result<Self, SnapshotFrameError> {
        let (kind, key, value) = decode_parts(decoder)?;
        Self::new(kind, key, value.to_vec())
    }

    fn ordering_key(&self) -> (SnapshotFrameKind, Hash384) {
        (self.kind, self.key)
    }
}

pub fn encode_snapshot_frames(frames: &[SnapshotFrame]) -> Result<Vec<u8>, SnapshotFrameError> {
    validate_sequence(frames)?;
    encode_frames(frames)
}

/// Encodes the frames of one segment of `namespace`, in the order its frames run in.
pub fn encode_segment_frames(
    namespace: SnapshotNamespace,
    frames: &[SnapshotFrame],
) -> Result<Vec<u8>, SnapshotFrameError> {
    if namespace.frames_in_key_order() {
        encode_snapshot_frames(frames)
    } else {
        encode_frames(frames)
    }
}

fn encode_frames(frames: &[SnapshotFrame]) -> Result<Vec<u8>, SnapshotFrameError> {
    if frames.len() > MAX_SNAPSHOT_FRAMES_PER_SEGMENT {
        return Err(SnapshotFrameError::TooManyFrames);
    }
    let mut encoded = Vec::new();
    for frame in frames {
        encoded.extend(frame.encode());
        if encoded.len() > MAX_SNAPSHOT_SEGMENT_BYTES as usize {
            return Err(SnapshotFrameError::TooLarge);
        }
    }
    Ok(encoded)
}

pub fn decode_snapshot_frames(bytes: &[u8]) -> Result<Vec<SnapshotFrame>, SnapshotFrameError> {
    let mut frames = Vec::new();
    visit_snapshot_frames(bytes, |kind, key, value| {
        frames.push(SnapshotFrame {
            kind,
            key,
            value: value.to_vec(),
        });
        Ok::<_, SnapshotFrameError>(())
    })
    .map_err(|error| match error {
        SnapshotFrameVisitError::Frame(error) | SnapshotFrameVisitError::Visitor(error) => error,
    })?;
    Ok(frames)
}

/// Visits bounded, canonically ordered frames without retaining a segment image.
pub fn visit_snapshot_frames<E>(
    bytes: &[u8],
    visitor: impl FnMut(SnapshotFrameKind, Hash384, &[u8]) -> Result<(), E>,
) -> Result<(), SnapshotFrameVisitError<E>> {
    visit_frames(bytes, true, visitor)
}

/// Visits the frames of one segment of `namespace`. Where it carries walked nodes or anchor
/// changes they run in an order their reader checks, and otherwise in key order.
pub fn visit_segment_frames<E>(
    namespace: SnapshotNamespace,
    bytes: &[u8],
    visitor: impl FnMut(SnapshotFrameKind, Hash384, &[u8]) -> Result<(), E>,
) -> Result<(), SnapshotFrameVisitError<E>> {
    visit_frames(bytes, namespace.frames_in_key_order(), visitor)
}

fn visit_frames<E>(
    bytes: &[u8],
    in_key_order: bool,
    mut visitor: impl FnMut(SnapshotFrameKind, Hash384, &[u8]) -> Result<(), E>,
) -> Result<(), SnapshotFrameVisitError<E>> {
    if bytes.len() > MAX_SNAPSHOT_SEGMENT_BYTES as usize {
        return Err(SnapshotFrameError::TooLarge.into());
    }

    let mut decoder = Decoder::new(bytes);
    let mut previous: Option<(SnapshotFrameKind, Hash384)> = None;
    let mut count = 0_usize;
    while !decoder.is_finished() {
        if count == MAX_SNAPSHOT_FRAMES_PER_SEGMENT {
            return Err(SnapshotFrameError::TooManyFrames.into());
        }
        let (kind, key, value) =
            decode_parts(&mut decoder).map_err(SnapshotFrameVisitError::Frame)?;
        let ordering_key = (kind, key);
        if let Some(last) = previous.filter(|_| in_key_order) {
            match last.cmp(&ordering_key) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => {
                    return Err(SnapshotFrameError::DuplicateFrame.into());
                }
                core::cmp::Ordering::Greater => {
                    return Err(SnapshotFrameError::NonCanonicalOrder.into());
                }
            }
        }
        visitor(kind, key, value).map_err(SnapshotFrameVisitError::Visitor)?;
        previous = Some(ordering_key);
        count += 1;
    }
    Ok(())
}

pub fn snapshot_frame_commitment(
    kind: SnapshotFrameKind,
    key: Hash384,
    value: &[u8],
) -> Result<Hash384, SnapshotFrameError> {
    validate_value(value)?;
    Ok(sha384_domain_hash(
        STATE_SNAPSHOT_FRAME_DOMAIN,
        &[
            &[kind.as_byte()],
            key.as_bytes(),
            &(u32::try_from(value.len()).map_err(|_| SnapshotFrameError::TooLarge)?).to_be_bytes(),
            value,
        ],
    ))
}

fn validate_sequence(frames: &[SnapshotFrame]) -> Result<(), SnapshotFrameError> {
    for pair in frames.windows(2) {
        match pair[0].ordering_key().cmp(&pair[1].ordering_key()) {
            core::cmp::Ordering::Less => {}
            core::cmp::Ordering::Equal => return Err(SnapshotFrameError::DuplicateFrame),
            core::cmp::Ordering::Greater => return Err(SnapshotFrameError::NonCanonicalOrder),
        }
    }
    Ok(())
}

fn decode_parts<'a>(
    decoder: &mut Decoder<'a>,
) -> Result<(SnapshotFrameKind, Hash384, &'a [u8]), SnapshotFrameError> {
    let kind = SnapshotFrameKind::from_byte(decoder.u8()?)?;
    let key = decoder.hash384()?;
    let length = usize::try_from(decoder.u32()?).map_err(|_| SnapshotFrameError::TooLarge)?;
    if length > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
        return Err(SnapshotFrameError::TooLarge);
    }
    let value = decoder.bytes(length)?;
    validate_value(value)?;
    Ok((kind, key, value))
}

fn validate_value(value: &[u8]) -> Result<(), SnapshotFrameError> {
    if value.is_empty() {
        return Err(SnapshotFrameError::EmptyValue);
    }
    if value.len() > MAX_SNAPSHOT_FRAME_VALUE_BYTES {
        return Err(SnapshotFrameError::TooLarge);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/snapshot_frame.rs"]
mod tests;
