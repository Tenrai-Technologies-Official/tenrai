use blake3::Hasher;
use subtle::ConstantTimeEq;
use thiserror::Error;

const FRAME_MAGIC: &[u8; 4] = b"TLM1";
const FRAME_VERSION: u8 = 1;
/// The value is its own key's preimage and is checked against it on every read, so the frame
/// carries no tag.
const CONTENT_FRAME_VERSION: u8 = 2;
const UTXO_LEAF_FRAME_VERSION: u8 = 3;
const FRAME_HEADER_BYTES: usize = FRAME_MAGIC.len() + 1 + 4;
const FRAME_TAG_BYTES: usize = 32;
const STREAM_CHUNK_BYTES: usize = 4 * 1024;
pub(crate) const LOCAL_MASK_FRAME_OVERHEAD: usize = FRAME_HEADER_BYTES + FRAME_TAG_BYTES;
const STREAM_DOMAIN: &[u8] = b"tenrai/local-persistence-mask/stream/v1";
const UTXO_LEAF_STREAM_DOMAIN: &[u8] = b"tenrai/local-persistence-mask/utxo-leaf/v1";
const TAG_DOMAIN: &[u8] = b"tenrai/local-persistence-mask/tag/v1";

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum LocalMaskError {
    #[error("local persistence frame has an invalid length")]
    Length,
    #[error("local persistence frame has an unsupported format")]
    Format,
    #[error("local persistence frame authentication failed")]
    Authentication,
}

/// Masks local values without changing their consensus encoding.
pub(crate) struct LocalMask {
    key: [u8; 32],
}

impl Drop for LocalMask {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

impl LocalMask {
    pub(crate) const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub(crate) fn frame(
        &self,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        let length = u32::try_from(plaintext.len()).map_err(|_| LocalMaskError::Length)?;
        let capacity = plaintext
            .len()
            .checked_add(LOCAL_MASK_FRAME_OVERHEAD)
            .ok_or(LocalMaskError::Length)?;
        let mut frame = Vec::with_capacity(capacity);
        frame.extend_from_slice(FRAME_MAGIC);
        frame.push(FRAME_VERSION);
        frame.extend_from_slice(&length.to_be_bytes());
        let ciphertext_start = frame.len();
        frame.extend_from_slice(plaintext);
        self.apply_stream(context, length, &mut frame[ciphertext_start..]);
        let tag = self.tag(context, &frame);
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    pub(crate) fn unframe(&self, context: &[u8], frame: &[u8]) -> Result<Vec<u8>, LocalMaskError> {
        if frame.len() < LOCAL_MASK_FRAME_OVERHEAD || !frame.starts_with(FRAME_MAGIC) {
            return Err(LocalMaskError::Format);
        }
        if frame[FRAME_MAGIC.len()] != FRAME_VERSION {
            return Err(LocalMaskError::Format);
        }
        let length_offset = FRAME_MAGIC.len() + 1;
        let length = u32::from_be_bytes(
            frame[length_offset..length_offset + 4]
                .try_into()
                .map_err(|_| LocalMaskError::Format)?,
        );
        let ciphertext_end = frame
            .len()
            .checked_sub(FRAME_TAG_BYTES)
            .ok_or(LocalMaskError::Format)?;
        let expected = usize::try_from(length)
            .map_err(|_| LocalMaskError::Length)?
            .checked_add(LOCAL_MASK_FRAME_OVERHEAD)
            .ok_or(LocalMaskError::Length)?;
        if frame.len() != expected {
            return Err(LocalMaskError::Length);
        }
        let tag = self.tag(context, &frame[..ciphertext_end]);
        if tag.ct_eq(&frame[ciphertext_end..]).unwrap_u8() != 1 {
            return Err(LocalMaskError::Authentication);
        }
        let mut plaintext = frame[FRAME_HEADER_BYTES..ciphertext_end].to_vec();
        self.apply_stream(context, length, &mut plaintext);
        Ok(plaintext)
    }

    /// Masks a value whose reader checks it against its key; nothing here authenticates it.
    pub(crate) fn frame_content(
        &self,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        self.frame_content_as(context, plaintext, CONTENT_FRAME_VERSION, STREAM_DOMAIN)
    }

    pub(crate) fn frame_utxo_leaf(
        &self,
        context: &[u8],
        record: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        self.frame_content_as(
            context,
            record,
            UTXO_LEAF_FRAME_VERSION,
            UTXO_LEAF_STREAM_DOMAIN,
        )
    }

    fn frame_content_as(
        &self,
        context: &[u8],
        plaintext: &[u8],
        version: u8,
        domain: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        let length = u32::try_from(plaintext.len()).map_err(|_| LocalMaskError::Length)?;
        let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + plaintext.len());
        frame.extend_from_slice(FRAME_MAGIC);
        frame.push(version);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(plaintext);
        self.apply_stream_in(domain, context, length, &mut frame[FRAME_HEADER_BYTES..]);
        Ok(frame)
    }

    pub(crate) fn is_content_frame(frame: &[u8]) -> bool {
        Self::is_frame_version(frame, CONTENT_FRAME_VERSION)
    }

    pub(crate) fn is_utxo_leaf_frame(frame: &[u8]) -> bool {
        Self::is_frame_version(frame, UTXO_LEAF_FRAME_VERSION)
    }

    fn is_frame_version(frame: &[u8], version: u8) -> bool {
        frame.len() >= FRAME_HEADER_BYTES
            && frame.starts_with(FRAME_MAGIC)
            && frame[FRAME_MAGIC.len()] == version
    }

    /// The masked bytes of a content frame, unchecked: the caller must check them against the
    /// key before anything uses them.
    pub(crate) fn unframe_content(
        &self,
        context: &[u8],
        frame: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        if !Self::is_content_frame(frame) {
            return Err(LocalMaskError::Format);
        }
        self.unframe_content_in(STREAM_DOMAIN, context, frame)
    }

    pub(crate) fn unframe_utxo_leaf(
        &self,
        context: &[u8],
        frame: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        if !Self::is_utxo_leaf_frame(frame) {
            return Err(LocalMaskError::Format);
        }
        self.unframe_content_in(UTXO_LEAF_STREAM_DOMAIN, context, frame)
    }

    fn unframe_content_in(
        &self,
        domain: &[u8],
        context: &[u8],
        frame: &[u8],
    ) -> Result<Vec<u8>, LocalMaskError> {
        let length_offset = FRAME_MAGIC.len() + 1;
        let length = u32::from_be_bytes(
            frame[length_offset..FRAME_HEADER_BYTES]
                .try_into()
                .map_err(|_| LocalMaskError::Format)?,
        );
        if usize::try_from(length).ok() != frame.len().checked_sub(FRAME_HEADER_BYTES) {
            return Err(LocalMaskError::Length);
        }
        let mut plaintext = frame[FRAME_HEADER_BYTES..].to_vec();
        self.apply_stream_in(domain, context, length, &mut plaintext);
        Ok(plaintext)
    }

    fn apply_stream(&self, context: &[u8], length: u32, bytes: &mut [u8]) {
        self.apply_stream_in(STREAM_DOMAIN, context, length, bytes);
    }

    fn apply_stream_in(&self, domain: &[u8], context: &[u8], length: u32, bytes: &mut [u8]) {
        self.apply_at(domain, context, length, 0, bytes)
    }

    pub(crate) fn apply_frame_at(
        &self,
        context: &[u8],
        length: u32,
        offset: u64,
        bytes: &mut [u8],
    ) {
        self.apply_at(STREAM_DOMAIN, context, length, offset, bytes)
    }
    fn apply_at(&self, domain: &[u8], context: &[u8], length: u32, offset: u64, bytes: &mut [u8]) {
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(domain);
        hasher.update(&(context.len() as u64).to_be_bytes());
        hasher.update(context);
        hasher.update(&length.to_be_bytes());
        let mut reader = hasher.finalize_xof();
        reader.set_position(offset);
        let mut stream = [0_u8; STREAM_CHUNK_BYTES];
        for chunk in bytes.chunks_mut(STREAM_CHUNK_BYTES) {
            reader.fill(&mut stream[..chunk.len()]);
            for (byte, mask) in chunk.iter_mut().zip(&stream) {
                *byte ^= mask;
            }
        }
    }

    fn tag(&self, context: &[u8], framed: &[u8]) -> [u8; FRAME_TAG_BYTES] {
        let mut hasher = self.tag_hasher(context);
        hasher.update(framed);
        *hasher.finalize().as_bytes()
    }

    pub(crate) fn frame_header(length: u32) -> [u8; FRAME_HEADER_BYTES] {
        let mut header = [0; FRAME_HEADER_BYTES];
        header[..4].copy_from_slice(FRAME_MAGIC);
        header[4] = FRAME_VERSION;
        header[5..].copy_from_slice(&length.to_be_bytes());
        header
    }

    pub(crate) fn tag_hasher(&self, context: &[u8]) -> Hasher {
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(TAG_DOMAIN);
        hasher.update(&(context.len() as u64).to_be_bytes());
        hasher.update(context);
        hasher
    }
}

#[cfg(test)]
#[path = "tests/state/local_mask.rs"]
mod tests;
