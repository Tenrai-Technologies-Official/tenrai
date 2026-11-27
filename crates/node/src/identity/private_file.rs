use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, File, Metadata},
    io::{self, Write},
    path::{Path, PathBuf},
};

const MAX_STAGE_ATTEMPTS: usize = 32;

pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    tenrai_platform::create_private_file(path)
}

/// Writes `bytes` as a new private file at `path` in one step, so a crash leaves no file or the
/// whole one, never a short key that stops the next start. `false` when `path` existed already
/// or another start put it there first; the caller then reads that one.
pub(crate) fn install_private_file(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    for _ in 0..MAX_STAGE_ATTEMPTS {
        let stage = stage_path(path)?;
        let mut file = match create_private_file(&stage) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&stage);
            return Err(error);
        }
        return match tenrai_platform::install_file_atomically(&stage, path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&stage);
                Ok(false)
            }
            Err(error) => {
                let _ = fs::remove_file(&stage);
                Err(error)
            }
        };
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a staging path for a private file",
    ))
}

/// The start of every staging name for `path`.
pub(crate) fn stage_prefix(path: &Path) -> io::Result<String> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "private file has no name"))?;
    Ok(format!(".{}-", name.to_string_lossy()))
}

fn stage_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "private file has no parent directory",
        )
    })?;
    let mut nonce = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| io::Error::other("operating system randomness is unavailable"))?;
    Ok(parent.join(format!("{}{}.tmp", stage_prefix(path)?, hex::encode(nonce))))
}

pub(crate) fn open_private_file(path: &Path) -> io::Result<File> {
    tenrai_platform::open_private_read_file(path)
}

pub(crate) fn validate_private_metadata(metadata: &Metadata, name: &'static str) -> io::Result<()> {
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} is not a regular file"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_private_file(
    file: &File,
    metadata: &Metadata,
    name: &'static str,
) -> io::Result<()> {
    validate_private_metadata(metadata, name)?;
    tenrai_platform::validate_private_file(file).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{name} has unsafe local access controls: {error}"),
        )
    })
}

#[cfg(test)]
mod tests;
