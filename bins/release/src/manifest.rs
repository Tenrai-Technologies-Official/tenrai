use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use tenrai_primitives::codec::Writer;

pub const MANIFEST_FORMAT: u16 = 1;
pub const DIGEST_BYTES: usize = 48;

const MANIFEST_DOMAIN: &[u8] = b"TRAI/RELEASE/MANIFEST/1";
const MAX_VERSION_BYTES: usize = 64;
const MAX_COMMIT_BYTES: usize = 64;
const MAX_PATH_BYTES: usize = 512;
const MAX_ARTIFACTS: usize = 1024;
const READ_CHUNK_BYTES: usize = 1 << 20;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub path: String,
    pub bytes: u64,
    pub sha384: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub format: u16,
    pub version: String,
    pub commit: String,
    pub artifacts: Vec<Artifact>,
}

impl ReleaseManifest {
    pub fn build(version: &str, commit: &str, root: &Path, paths: &[PathBuf]) -> Result<Self> {
        validate_text(version, MAX_VERSION_BYTES, "version")?;
        validate_commit(commit)?;
        if paths.is_empty() || paths.len() > MAX_ARTIFACTS {
            bail!("a release manifest needs between 1 and {MAX_ARTIFACTS} artifacts");
        }

        let mut artifacts = Vec::with_capacity(paths.len());
        for path in paths {
            let relative = relative_path(root, path)?;
            let (bytes, digest) = digest_file(&root.join(&relative))?;
            artifacts.push(Artifact {
                path: relative,
                bytes,
                sha384: hex::encode(digest),
            });
        }
        artifacts.sort_by(|left, right| left.path.cmp(&right.path));
        for pair in artifacts.windows(2) {
            if pair[0].path == pair[1].path {
                bail!("artifact {} is listed twice", pair[0].path);
            }
        }

        Ok(Self {
            format: MANIFEST_FORMAT,
            version: version.to_owned(),
            commit: commit.to_ascii_lowercase(),
            artifacts,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != MANIFEST_FORMAT {
            bail!("unsupported release manifest format {}", self.format);
        }
        validate_text(&self.version, MAX_VERSION_BYTES, "version")?;
        validate_commit(&self.commit)?;
        if self.artifacts.is_empty() || self.artifacts.len() > MAX_ARTIFACTS {
            bail!("a release manifest needs between 1 and {MAX_ARTIFACTS} artifacts");
        }
        for artifact in &self.artifacts {
            validate_text(&artifact.path, MAX_PATH_BYTES, "artifact path")?;
            if artifact.path.starts_with('/')
                || artifact.path.contains('\\')
                || artifact
                    .path
                    .split('/')
                    .any(|part| part == ".." || part.is_empty())
            {
                bail!(
                    "artifact path {} is not a canonical relative path",
                    artifact.path
                );
            }
            if decode_digest(&artifact.sha384).is_none() {
                bail!("artifact {} has an invalid SHA-384 digest", artifact.path);
            }
        }
        for pair in self.artifacts.windows(2) {
            if pair[0].path >= pair[1].path {
                bail!("release manifest artifacts are not in canonical order");
            }
        }
        Ok(())
    }

    pub fn signable(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = Writer::default();
        writer.bytes(MANIFEST_DOMAIN);
        writer.u16(self.format);
        writer.u16(self.version.len() as u16);
        writer.bytes(self.version.as_bytes());
        writer.u16(self.commit.len() as u16);
        writer.bytes(self.commit.as_bytes());
        writer.u32(self.artifacts.len() as u32);
        for artifact in &self.artifacts {
            writer.u16(artifact.path.len() as u16);
            writer.bytes(artifact.path.as_bytes());
            writer.u64(artifact.bytes);
            let digest = decode_digest(&artifact.sha384)
                .context("artifact digest is not 48 hexadecimal bytes")?;
            writer.bytes(&digest);
        }
        Ok(writer.finish())
    }

    pub fn digest(&self) -> Result<[u8; DIGEST_BYTES]> {
        Ok(Sha384::digest(self.signable()?).into())
    }

    pub fn verify_artifacts(&self, root: &Path) -> Result<()> {
        self.validate()?;
        for artifact in &self.artifacts {
            let path = root.join(&artifact.path);
            let (bytes, digest) = digest_file(&path)
                .with_context(|| format!("cannot read artifact {}", artifact.path))?;
            if bytes != artifact.bytes {
                bail!(
                    "artifact {} has {bytes} bytes, the manifest records {}",
                    artifact.path,
                    artifact.bytes
                );
            }
            if hex::encode(digest) != artifact.sha384 {
                bail!(
                    "artifact {} does not match its manifest digest",
                    artifact.path
                );
            }
        }
        Ok(())
    }
}

fn validate_text(value: &str, maximum: usize, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > maximum {
        bail!("{label} must be between 1 and {maximum} bytes");
    }
    if value.chars().any(|c| c.is_control()) {
        bail!("{label} must not contain control characters");
    }
    Ok(())
}

fn validate_commit(commit: &str) -> Result<()> {
    validate_text(commit, MAX_COMMIT_BYTES, "commit")?;
    if !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("commit must be hexadecimal");
    }
    if commit.len() != 40 && commit.len() != 64 {
        bail!("commit must be a 40- or 64-character hexadecimal revision");
    }
    Ok(())
}

fn decode_digest(value: &str) -> Option<[u8; DIGEST_BYTES]> {
    if value.len() != DIGEST_BYTES * 2 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if value.chars().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

fn relative_path(root: &Path, path: &Path) -> Result<String> {
    let absolute = path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", path.display()))?;
    let base = root
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", root.display()))?;
    let relative = absolute
        .strip_prefix(&base)
        .with_context(|| format!("{} is outside {}", path.display(), root.display()))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(
                part.to_str()
                    .context("artifact paths must be UTF-8")?
                    .to_owned(),
            ),
            _ => bail!("{} is not a plain relative path", path.display()),
        }
    }
    if parts.is_empty() {
        bail!("{} does not name a file", path.display());
    }
    Ok(parts.join("/"))
}

fn digest_file(path: &Path) -> Result<(u64, [u8; DIGEST_BYTES])> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha384::new();
    let mut buffer = vec![0_u8; READ_CHUNK_BYTES];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .context("artifact size overflows u64")?;
        hasher.update(&buffer[..read]);
    }
    Ok((total, hasher.finalize().into()))
}

#[cfg(test)]
mod tests;
