use anyhow::{Context, Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) fn read<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> Result<Option<T>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("cannot read {}", path.display())),
    };
    if !metadata.file_type().is_file() || metadata.len() > max_bytes {
        bail!("{} is not a {what} this wallet can use", path.display());
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text)
        .map(Some)
        .with_context(|| format!("{} is not a {what} this wallet can use", path.display()))
}

/// A crash leaves either the old or the new file, never half of one.
pub(crate) fn write<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut staging = path.as_os_str().to_owned();
    staging.push(".tmp");
    let staging = PathBuf::from(staging);
    let written = fs::File::create(&staging)
        .and_then(|mut handle| {
            handle
                .write_all(format!("{text}\n").as_bytes())
                .and_then(|()| handle.sync_all())
        })
        .and_then(|()| tenrai_platform::put_file_atomically(&staging, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&staging);
        return Err(error).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(())
}

pub(crate) fn read_bounded(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !metadata.is_file() || metadata.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        bail!("{label} must be a regular file no larger than {limit} bytes");
    }
    fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

pub(crate) fn write_new(path: &Path, bytes: &[u8], limit: usize, label: &str) -> Result<()> {
    if bytes.len() > limit {
        bail!("{label} is larger than {limit} bytes");
    }
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("{} already exists; choose another file", path.display())
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot create {}", path.display()));
        }
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    result.with_context(|| format!("cannot write {}", path.display()))
}
