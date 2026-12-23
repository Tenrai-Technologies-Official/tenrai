use crate::rocks::local_mask::{LOCAL_MASK_FRAME_OVERHEAD, LocalMask};
use rand_core::{OsRng, RngCore};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Mutex,
};
use tenrai_traidag::ContinuationReader;

// Scratch data never survives a process exit.
pub(crate) struct Scratch {
    file: Mutex<File>,
    mask: LocalMask,
}

impl std::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scratch")
    }
}

impl Scratch {
    pub(crate) fn new(dir: &Path) -> io::Result<Self> {
        let mut random = [0; 48];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| io::Error::other("snapshot scratch randomness"))?;
        let path = dir.join(format!(
            ".continuation-{:032x}",
            u128::from_be_bytes(random[..16].try_into().unwrap())
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0).custom_flags(0x04000000); // FILE_FLAG_DELETE_ON_CLOSE
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        #[cfg(not(windows))]
        std::fs::remove_file(path)?;
        let mask = LocalMask::new(random[16..].try_into().unwrap());
        random.fill(0);
        Ok(Self {
            file: Mutex::new(file),
            mask,
        })
    }
    pub(crate) fn append(&self, bytes: &[u8]) -> io::Result<u64> {
        let mut f = self
            .file
            .lock()
            .map_err(|_| io::Error::other("snapshot scratch lock"))?;
        let offset = f.seek(SeekFrom::End(0))?;
        let frame = self
            .mask
            .frame(&offset.to_be_bytes(), bytes)
            .map_err(io::Error::other)?;
        f.write_all(&frame)?;
        Ok(offset)
    }
}
impl ContinuationReader for Scratch {
    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut frame = vec![
            0;
            len.checked_add(LOCAL_MASK_FRAME_OVERHEAD)
                .ok_or(io::ErrorKind::InvalidInput)?
        ];
        let mut f = self
            .file
            .lock()
            .map_err(|_| io::Error::other("snapshot scratch lock"))?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut frame)?;
        drop(f);
        self.mask
            .unframe(&offset.to_be_bytes(), &frame)
            .map_err(io::Error::other)
    }
}
