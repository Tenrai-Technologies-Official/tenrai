use super::{
    BootstrapBundlePackageError as Error, BootstrapMetadataReservation, layout, spool::Scratch,
};
use crate::rocks::local_mask::{LOCAL_MASK_FRAME_OVERHEAD, LocalMask};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex},
};
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationLimits, BootstrapContinuationRecordKind,
    ContinuationReader, ContinuationStreamError,
};

const PIECE: usize = 256 * 1024;
const FRAME: u64 = 1 << 30;
const EXTRA: u64 = LOCAL_MASK_FRAME_OVERHEAD as u64;

#[derive(Clone, Debug)]
pub struct ContinuationBlob {
    inner: Arc<dyn ContinuationReader>,
    len: usize,
    digest: blake3::Hash,
    memory: Option<Arc<Vec<u8>>>,
}

impl PartialEq for ContinuationBlob {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.digest == other.digest
    }
}
impl Eq for ContinuationBlob {}

#[derive(Debug)]
struct Memory(Arc<Vec<u8>>);
impl ContinuationReader for Memory {
    fn read_at(&self, start: u64, len: usize) -> io::Result<Vec<u8>> {
        let start = start as usize;
        Ok(self
            .0
            .get(start..start.saturating_add(len))
            .ok_or(io::ErrorKind::UnexpectedEof)?
            .to_vec())
    }
}
impl From<Vec<u8>> for ContinuationBlob {
    fn from(bytes: Vec<u8>) -> Self {
        let data = Arc::new(bytes);
        Self {
            len: data.len(),
            digest: blake3::hash(&data),
            inner: Arc::new(Memory(data.clone())),
            memory: Some(data),
        }
    }
}

pub(super) fn masked_size(n: u64) -> Result<u64, Error> {
    n.checked_add(n.div_ceil(FRAME).max(1) * EXTRA)
        .ok_or(Error::ByteOverflow)
}
pub(super) fn plain_size(n: u64) -> Result<u64, Error> {
    let plain = n
        .checked_sub(n.div_ceil(FRAME + EXTRA).max(1) * EXTRA)
        .ok_or(Error::ArtifactChanged)?;
    if masked_size(plain)? != n {
        return Err(Error::ArtifactChanged);
    }
    Ok(plain)
}

pub(super) struct Masking(pub LocalMask, pub Vec<u8>);
impl Masking {
    fn frame(&self, total: u64, pos: u64) -> (Vec<u8>, u32) {
        let start = pos / FRAME * FRAME;
        let mut context = self.1.clone();
        if total > FRAME {
            context.extend_from_slice(b"/continuation-frames/v1");
            context.extend_from_slice(&total.to_be_bytes());
            context.extend_from_slice(&start.to_be_bytes());
        }
        (context, (total - start).min(FRAME) as u32)
    }
}

struct Backing {
    file: File,
    mask: Option<Masking>,
    hashes: Vec<blake3::Hash>,
    total: u64,
    cached: Option<(u64, Vec<u8>)>,
}
struct Disk(Mutex<Backing>);
impl std::fmt::Debug for Disk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Continuation file")
    }
}

impl ContinuationReader for Disk {
    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut b = self
            .0
            .lock()
            .map_err(|_| io::Error::other("continuation lock"))?;
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > b.total)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let at = offset + out.len() as u64;
            let start = at / PIECE as u64 * PIECE as u64;
            if b.cached.as_ref().is_none_or(|(p, _)| *p != start) {
                let physical = if b.mask.is_some() {
                    start + start / FRAME * EXTRA + 9
                } else {
                    start
                };
                let mut bytes = vec![0; (b.total - start).min(PIECE as u64) as usize];
                b.file.seek(SeekFrom::Start(physical))?;
                b.file.read_exact(&mut bytes)?;
                if blake3::hash(&bytes) != b.hashes[start as usize / PIECE] {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if let Some(mask) = &b.mask {
                    let (context, n) = mask.frame(b.total, start);
                    mask.0
                        .apply_frame_at(&context, n, start % FRAME, &mut bytes);
                }
                b.cached = Some((start, bytes));
            }
            let bytes = &b.cached.as_ref().unwrap().1[(at - start) as usize..];
            out.extend_from_slice(&bytes[..bytes.len().min(len - out.len())]);
        }
        Ok(out)
    }
}

impl ContinuationBlob {
    pub(crate) const METADATA_LIMIT: u64 = 1 << 30;
    pub const MEMORY_LIMIT: u64 = 32 * 1024 * 1024;
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn memory_budget(n: u64) -> u64 {
        if n <= Self::MEMORY_LIMIT {
            n
        } else {
            32 * 1024 * 1024 + n.div_ceil(PIECE as u64) * 64
        }
    }
    pub(crate) fn charge(&self) -> u64 {
        self.memory.as_ref().map_or_else(
            || Self::memory_budget(self.len as u64),
            |m| m.capacity() as u64,
        )
    }
    pub fn range(&self, start: u64, len: usize) -> io::Result<Vec<u8>> {
        if start
            .checked_add(len as u64)
            .is_none_or(|end| end > self.len as u64)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.inner.read_at(start, len)
    }
    pub fn reader(&self) -> impl Read + '_ {
        BlobReader { blob: self, pos: 0 }
    }
    pub(super) fn write_to(&self, out: &mut File, mask: Option<Masking>) -> io::Result<()> {
        if mask.is_none() {
            io::copy(&mut self.reader(), out)?;
            return Ok(());
        }
        let mask = mask.unwrap();
        let total = self.len as u64;
        for start in (0..total).step_by(FRAME as usize) {
            let (context, len) = mask.frame(total, start);
            let mut tag = mask.0.tag_hasher(&context);
            let header = LocalMask::frame_header(len);
            out.write_all(&header)?;
            tag.update(&header);
            for offset in (0..u64::from(len)).step_by(PIECE) {
                let mut bytes =
                    self.range(start + offset, (len as usize - offset as usize).min(PIECE))?;
                mask.0.apply_frame_at(&context, len, offset, &mut bytes);
                tag.update(&bytes);
                out.write_all(&bytes)?;
            }
            out.write_all(tag.finalize().as_bytes())?;
        }
        Ok(())
    }

    pub(super) fn open(
        root: &Path,
        path: &Path,
        maximum: u64,
        budget: &mut layout::PackageBudget,
        mask: Option<Masking>,
    ) -> Result<Self, Error> {
        let (mut file, physical) = layout::open_regular_file(root, path)?;
        let total = if mask.is_some() {
            plain_size(physical)?
        } else {
            physical
        };
        if total > maximum {
            return Err(Error::ArtifactByteLimit);
        }
        budget.include(total)?;
        let len = usize::try_from(total).map_err(|_| Error::ArtifactByteLimit)?;
        let mut hashes = Vec::new();
        let mut digest = blake3::Hasher::new();
        let mut memory = (total <= Self::MEMORY_LIMIT).then(|| Vec::with_capacity(len));
        let mut bytes = vec![0; PIECE.min(len)];
        for start in (0..total).step_by(FRAME as usize) {
            let mut auth = if let Some(mask) = &mask {
                let (context, n) = mask.frame(total, start);
                let mut tag = mask.0.tag_hasher(&context);
                let mut header = [0; 9];
                file.read_exact(&mut header)?;
                if header != LocalMask::frame_header(n) {
                    return Err(Error::ArtifactChanged);
                }
                tag.update(&header);
                Some((mask, context, n, tag))
            } else {
                None
            };
            for at in (start..(start + FRAME).min(total)).step_by(PIECE) {
                let piece = &mut bytes[..(len - at as usize).min(PIECE)];
                file.read_exact(piece)?;
                if memory.is_none() {
                    hashes.push(blake3::hash(piece));
                }
                if let Some((mask, context, n, tag)) = &mut auth {
                    tag.update(piece);
                    mask.0.apply_frame_at(context, *n, at - start, piece);
                }
                digest.update(piece);
                if let Some(m) = &mut memory {
                    m.extend_from_slice(piece);
                }
            }
            if let Some((_, _, _, tag)) = auth {
                let mut stored = [0; 32];
                file.read_exact(&mut stored)?;
                if tag.finalize() != stored {
                    return Err(Error::ArtifactChanged);
                }
            }
        }
        if file.metadata()?.len() != physical || file.stream_position()? != physical {
            return Err(Error::ArtifactChanged);
        }
        if let Some(m) = memory {
            return Ok(m.into());
        }
        let inner = Arc::new(Disk(Mutex::new(Backing {
            file,
            mask,
            hashes,
            total,
            cached: None,
        })));
        Ok(Self {
            len,
            digest: digest.finalize(),
            inner,
            memory: None,
        })
    }

    pub(super) fn decode(
        &self,
        limits: BootstrapContinuationLimits,
        admission: &mut BootstrapMetadataReservation,
    ) -> Result<BootstrapContinuation, Error> {
        if let Some(m) = &self.memory {
            return Ok(BootstrapContinuation::decode(m, limits)?);
        }
        let mut records = Vec::new();
        let mut offset = BootstrapContinuation::initial_encoded_bytes();
        let mut cut_payload = 0;
        let mut retained = admission.bytes();
        let mut failure = None;
        let result = BootstrapContinuation::scan(
            io::BufReader::with_capacity(PIECE, self.reader()),
            self.len as u64,
            limits,
            |record| {
                let len = record.value_len();
                offset += 9 + record.key().len() as u64;
                let stored = record.kind() == BootstrapContinuationRecordKind::CertifiedCut;
                if stored {
                    cut_payload += len as u64;
                }
                if offset + len as u64 - cut_payload > Self::METADATA_LIMIT {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                retained = retained
                    .checked_add(if stored { 512 } else { 512 + len as u64 })
                    .ok_or(io::ErrorKind::InvalidData)?;
                if retained > admission.bytes()
                    && let Err(e) = admission.resize(retained.saturating_add(4 * 1024 * 1024))
                {
                    failure = Some(e);
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                records.push(if stored {
                    record
                        .store_cut(self.inner.clone(), offset)
                        .map_err(io::Error::other)?
                } else {
                    record
                });
                offset += len as u64;
                Ok(())
            },
        );
        if let Some(err) = failure {
            return Err(err.into());
        }
        let summary = result.map_err(|e| match e {
            ContinuationStreamError::Io(e) => Error::Io(e),
            ContinuationStreamError::Continuation(e) => Error::Continuation(e),
        })?;
        let data = BootstrapContinuation::new(records, limits)?;
        if data.commitment() != summary.commitment || data.encoded_bytes() != self.len as u64 {
            return Err(Error::ArtifactChanged);
        }
        Ok(data)
    }

    pub(super) fn in_memory(&self) -> Option<&[u8]> {
        self.memory.as_deref().map(Vec::as_slice)
    }
}

struct BlobReader<'a> {
    blob: &'a ContinuationBlob,
    pos: u64,
}
impl Read for BlobReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.blob.len - self.pos as usize);
        if n > 0 {
            if let Some(bytes) = self.blob.in_memory() {
                out[..n].copy_from_slice(&bytes[self.pos as usize..self.pos as usize + n]);
            } else {
                out[..n].copy_from_slice(&self.blob.range(self.pos, n)?);
            }
            self.pos += n as u64;
        }
        Ok(n)
    }
}

#[derive(Debug)]
struct DownloadFile {
    scratch: Scratch,
    len: usize,
    cached: Mutex<Option<(usize, Vec<u8>)>>,
}
impl ContinuationReader for DownloadFile {
    fn read_at(&self, start: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut cached = self
            .cached
            .lock()
            .map_err(|_| io::Error::other("download lock"))?;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let at = start as usize + out.len();
            let index = at / PIECE;
            if cached.as_ref().is_none_or(|(i, _)| *i != index) {
                let bytes = self.scratch.read_at(
                    index as u64 * (PIECE as u64 + EXTRA),
                    PIECE.min(self.len - index * PIECE),
                )?;
                *cached = Some((index, bytes));
            }
            let bytes = &cached.as_ref().unwrap().1[at % PIECE..];
            out.extend_from_slice(&bytes[..bytes.len().min(len - out.len())]);
        }
        Ok(out)
    }
}

pub struct ContinuationDownload {
    expected: usize,
    used: usize,
    scratch: Option<Scratch>,
    buffer: Vec<u8>,
    hash: blake3::Hasher,
}

impl ContinuationDownload {
    pub fn staged_bytes(length: u64) -> Result<u64, Error> {
        masked_size(length)
    }
    pub fn staging_bytes(length: u64) -> Result<u64, Error> {
        length
            .checked_add(length.div_ceil(PIECE as u64) * EXTRA)
            .and_then(|n| n.checked_add(masked_size(length).ok()?))
            .ok_or(Error::ByteOverflow)
    }
    pub fn new(dir: &Path, expected: usize) -> io::Result<Self> {
        let scratch = if expected as u64 > ContinuationBlob::MEMORY_LIMIT {
            Some(Scratch::new(dir)?)
        } else {
            None
        };
        let capacity = if scratch.is_some() { PIECE } else { expected };
        Ok(Self {
            expected,
            used: 0,
            scratch,
            buffer: Vec::with_capacity(capacity),
            hash: blake3::Hasher::new(),
        })
    }
    pub fn append(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > self.expected - self.used {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.used += bytes.len();
        self.hash.update(bytes);
        if let Some(scratch) = &self.scratch {
            while !bytes.is_empty() {
                let n = bytes.len().min(PIECE - self.buffer.len());
                self.buffer.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                if self.buffer.len() == PIECE {
                    scratch.append(&self.buffer)?;
                    self.buffer.clear();
                }
            }
        } else {
            self.buffer.extend_from_slice(bytes)
        }
        Ok(())
    }
    pub fn finish(self) -> io::Result<ContinuationBlob> {
        if self.used != self.expected {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let Some(scratch) = self.scratch else {
            return Ok(self.buffer.into());
        };
        if !self.buffer.is_empty() {
            scratch.append(&self.buffer)?;
        }
        Ok(ContinuationBlob {
            len: self.used,
            inner: Arc::new(DownloadFile {
                scratch,
                len: self.used,
                cached: Mutex::new(None),
            }),
            digest: self.hash.finalize(),
            memory: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_offsets_do_not_wrap_above_four_gib() {
        for n in [1, FRAME - 1, FRAME, FRAME + 1, 4 * FRAME + 28, 128 * FRAME] {
            assert_eq!(plain_size(masked_size(n).unwrap()).unwrap(), n);
        }
        assert!(plain_size(FRAME + EXTRA + 1).is_err());
        assert!(masked_size(u64::MAX).is_err());
        let mask = Masking(LocalMask::new([2; 32]), vec![1, 2, 3]);
        assert_eq!(mask.frame(FRAME, 0).0, mask.1);
        assert_ne!(
            mask.frame(FRAME + 5, FRAME).0,
            mask.frame(FRAME + 6, FRAME).0
        );
        assert_ne!(mask.frame(FRAME + 5, 0).0, mask.frame(FRAME + 5, FRAME).0);
    }
    #[test]
    fn streamed_local_frame_matches_the_original_mask() {
        let path = std::env::temp_dir().join(format!("tenrai-frame-{}", std::process::id()));
        let context = b"fixture";
        let data = vec![0x67; PIECE * 2 + 37];
        let mask = LocalMask::new([1; 32]);
        let expected = mask.frame(context, &data).unwrap();
        let blob = ContinuationBlob::from(data);
        blob.write_to(
            &mut File::create_new(&path).unwrap(),
            Some(Masking(mask, context.to_vec())),
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        std::fs::remove_file(&path).unwrap();
    }
}
