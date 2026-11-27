use crate::{TransportError, server_config};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const MAX_PEM_BYTES: u64 = 1 << 20;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_JOURNAL_MAX_BYTES: u64 = 128;
const PAIR_JOURNAL_TAG: &str = "tenrai-tls-pair-v1";
const STAGING_ATTEMPTS: usize = 32;

static NEXT_STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

pub fn acceptor(cert: &Path, key: &Path, alpn: &[u8]) -> Result<TlsAcceptor, TransportError> {
    let config = server_config(
        read_certificates(cert)?,
        read_private_key(key)?,
        vec![alpn.to_vec()],
    )?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Gives the handshake ten seconds and refuses a client that did not agree on `alpn`.
pub async fn accept(
    acceptor: &TlsAcceptor,
    socket: TcpStream,
    alpn: &[u8],
) -> Result<TlsStream<TcpStream>, TransportError> {
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)?
        .map_err(TransportError::Handshake)?;
    require_alpn(stream.get_ref().1.alpn_protocol(), alpn)?;
    Ok(stream)
}

fn require_alpn(negotiated: Option<&[u8]>, alpn: &[u8]) -> Result<(), TransportError> {
    if negotiated == Some(alpn) {
        return Ok(());
    }
    Err(TransportError::Alpn(
        String::from_utf8_lossy(alpn).into_owned(),
    ))
}

pub fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let file = open_bounded(path)?;
    let certificates = CertificateDer::pem_reader_iter(file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| pem(path, "is not a PEM certificate chain"))?;
    if certificates.is_empty() {
        return Err(pem(path, "contains no certificate"));
    }
    Ok(certificates)
}

pub fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TransportError> {
    let file = tenrai_platform::open_private_read_file(path)
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    tenrai_platform::validate_private_file(&file)
        .map_err(|error| pem(path, &format!("must be private: {error}")))?;
    bounded_file(path, &file)?;
    PrivateKeyDer::from_pem_reader(file).map_err(|_| pem(path, "is not a PEM private key"))
}

/// Writes a self-signed certificate for `names` and its key when neither file exists; true when it did.
pub fn create_self_signed(
    cert: &Path,
    key: &Path,
    names: &[String],
) -> Result<bool, TransportError> {
    let paths = PairPaths::new(cert, key)?;
    create_parent(cert)?;
    let _lock = tenrai_platform::lock_exclusive_file(&paths.lock).map_err(|error| {
        pem(
            cert,
            &format!("is being initialized by another process: {error}"),
        )
    })?;

    if let Some(nonce) = read_pair_journal(&paths.journal)? {
        let incomplete = !pair_is_complete(&paths)?;
        finish_staged_pair(&paths, &nonce)?;
        return Ok(incomplete);
    }

    match (regular_file_exists(cert)?, regular_file_exists(key)?) {
        (true, true) => {
            verify_pair(cert, key)?;
            Ok(false)
        }
        (true, false) => Err(pem(cert, "exists without its key")),
        (false, true) => Err(pem(key, "exists without its certificate")),
        (false, false) => {
            let nonce = stage_new_pair(&paths, names)?;
            finish_staged_pair(&paths, &nonce)?;
            Ok(true)
        }
    }
}

struct PairPaths<'a> {
    cert: &'a Path,
    key: &'a Path,
    journal: PathBuf,
    lock: PathBuf,
}

impl<'a> PairPaths<'a> {
    fn new(cert: &'a Path, key: &'a Path) -> Result<Self, TransportError> {
        if cert == key {
            return Err(pem(cert, "certificate and key paths must differ"));
        }
        if parent_directory(cert) != parent_directory(key) {
            return Err(pem(cert, "certificate and key must share one directory"));
        }
        Ok(Self {
            cert,
            key,
            journal: sidecar(cert, ".tls-pair")?,
            lock: sidecar(cert, ".tls-pair.lock")?,
        })
    }

    fn certificate_stage(&self, nonce: &str) -> Result<PathBuf, TransportError> {
        staging_path(self.cert, "certificate", nonce)
    }

    fn key_stage(&self, nonce: &str) -> Result<PathBuf, TransportError> {
        staging_path(self.key, "key", nonce)
    }

    fn journal_stage(&self, nonce: &str) -> Result<PathBuf, TransportError> {
        staging_path(&self.journal, "journal", nonce)
    }
}

fn stage_new_pair(paths: &PairPaths<'_>, names: &[String]) -> Result<String, TransportError> {
    let made = rcgen::generate_simple_self_signed(names.to_vec())
        .map_err(|error| pem(paths.cert, &format!("cannot be created: {error}")))?;
    let certificate = made.cert.pem();
    let key = made.key_pair.serialize_pem();

    for _ in 0..STAGING_ATTEMPTS {
        let nonce = next_staging_nonce();
        if stage_pair(paths, certificate.as_bytes(), key.as_bytes(), &nonce)? == StageResult::Ready
        {
            return Ok(nonce);
        }
    }
    Err(pem(
        &paths.journal,
        "cannot reserve a unique TLS staging name",
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StageResult {
    Ready,
    Collision,
}

fn stage_pair(
    paths: &PairPaths<'_>,
    certificate: &[u8],
    key: &[u8],
    nonce: &str,
) -> Result<StageResult, TransportError> {
    let certificate_stage = paths.certificate_stage(nonce)?;
    let key_stage = paths.key_stage(nonce)?;
    let journal_stage = paths.journal_stage(nonce)?;
    match write_private_new(&key_stage, key) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(StageResult::Collision);
        }
        Err(error) => return Err(pem(&key_stage, &format!("cannot be written: {error}"))),
    }
    match write_new(&certificate_stage, certificate) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            remove_private_stage(&key_stage)?;
            return Ok(StageResult::Collision);
        }
        Err(error) => {
            remove_private_stage(&key_stage)?;
            return Err(pem(
                &certificate_stage,
                &format!("cannot be written: {error}"),
            ));
        }
    }
    if let Err(error) = verify_pair(&certificate_stage, &key_stage) {
        remove_staged_pair(&certificate_stage, &key_stage)?;
        return Err(error);
    }
    match write_private_new(&journal_stage, journal_bytes(nonce).as_bytes()) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            remove_staged_pair(&certificate_stage, &key_stage)?;
            return Ok(StageResult::Collision);
        }
        Err(error) => {
            remove_staged_pair(&certificate_stage, &key_stage)?;
            return Err(pem(&journal_stage, &format!("cannot be written: {error}")));
        }
    }
    if let Err(error) = tenrai_platform::install_file_atomically(&journal_stage, &paths.journal) {
        remove_private_stage(&journal_stage)?;
        remove_staged_pair(&certificate_stage, &key_stage)?;
        return Err(pem(
            &paths.journal,
            &format!("cannot be installed: {error}"),
        ));
    }
    Ok(StageResult::Ready)
}

fn finish_staged_pair(paths: &PairPaths<'_>, nonce: &str) -> Result<(), TransportError> {
    let certificate_stage = paths.certificate_stage(nonce)?;
    let key_stage = paths.key_stage(nonce)?;
    let certificate = regular_file_exists(paths.cert)?;
    let key = regular_file_exists(paths.key)?;
    match (certificate, key) {
        (true, true) => verify_pair(paths.cert, paths.key)?,
        (false, false) => {
            verify_pair(&certificate_stage, &key_stage)?;
            install_stage(&key_stage, paths.key)?;
            install_stage(&certificate_stage, paths.cert)?;
        }
        (false, true) => {
            verify_pair(&certificate_stage, paths.key)?;
            install_stage(&certificate_stage, paths.cert)?;
        }
        (true, false) => {
            verify_pair(paths.cert, &key_stage)?;
            install_stage(&key_stage, paths.key)?;
        }
    }
    verify_pair(paths.cert, paths.key)?;
    remove_private_stage(&paths.journal)
}

fn pair_is_complete(paths: &PairPaths<'_>) -> Result<bool, TransportError> {
    Ok(regular_file_exists(paths.cert)? && regular_file_exists(paths.key)?)
}

fn verify_pair(cert: &Path, key: &Path) -> Result<(), TransportError> {
    server_config(read_certificates(cert)?, read_private_key(key)?, Vec::new()).map(|_| ())
}

fn install_stage(source: &Path, destination: &Path) -> Result<(), TransportError> {
    tenrai_platform::install_file_atomically(source, destination)
        .map_err(|error| pem(destination, &format!("cannot be installed: {error}")))
}

fn read_pair_journal(path: &Path) -> Result<Option<String>, TransportError> {
    if !regular_file_exists(path)? {
        return Ok(None);
    }
    let file = tenrai_platform::open_private_read_file(path)
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    tenrai_platform::validate_private_file(&file)
        .map_err(|error| pem(path, &format!("must be private: {error}")))?;
    let metadata = file
        .metadata()
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > PAIR_JOURNAL_MAX_BYTES {
        return Err(pem(path, "must be a small regular TLS pair journal"));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(PAIR_JOURNAL_MAX_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| pem(path, "is not valid UTF-8"))?;
    let Some((tag, tail)) = text.split_once('\n') else {
        return Err(pem(path, "has an invalid TLS pair journal format"));
    };
    let Some(nonce) = tail.strip_suffix('\n') else {
        return Err(pem(path, "has an invalid TLS pair journal format"));
    };
    if tag != PAIR_JOURNAL_TAG || !valid_nonce(nonce) {
        return Err(pem(path, "has an invalid TLS pair journal format"));
    }
    Ok(Some(nonce.to_owned()))
}

fn journal_bytes(nonce: &str) -> String {
    format!("{PAIR_JOURNAL_TAG}\n{nonce}\n")
}

fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = tenrai_platform::create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn remove_staged_pair(cert: &Path, key: &Path) -> Result<(), TransportError> {
    remove_regular_stage(cert)?;
    remove_private_stage(key)
}

fn remove_regular_stage(path: &Path) -> Result<(), TransportError> {
    if regular_file_exists(path)? {
        fs::remove_file(path).map_err(|error| pem(path, &format!("cannot be removed: {error}")))?;
    }
    Ok(())
}

fn remove_private_stage(path: &Path) -> Result<(), TransportError> {
    if !regular_file_exists(path)? {
        return Ok(());
    }
    let file = tenrai_platform::open_private_read_file(path)
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    tenrai_platform::validate_private_file(&file)
        .map_err(|error| pem(path, &format!("must be private: {error}")))?;
    drop(file);
    fs::remove_file(path).map_err(|error| pem(path, &format!("cannot be removed: {error}")))
}

fn create_parent(path: &Path) -> Result<(), TransportError> {
    let parent = parent_directory(path);
    fs::create_dir_all(parent).map_err(|error| pem(parent, &format!("cannot be created: {error}")))
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sidecar(path: &Path, suffix: &str) -> Result<PathBuf, TransportError> {
    if path.file_name().is_none() {
        return Err(pem(path, "must name a file"));
    }
    let mut result = path.as_os_str().to_owned();
    result.push(suffix);
    Ok(PathBuf::from(result))
}

fn staging_path(path: &Path, kind: &str, nonce: &str) -> Result<PathBuf, TransportError> {
    sidecar(path, &format!(".tls-{kind}-{nonce}.next"))
}

fn next_staging_nonce() -> String {
    let serial = NEXT_STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}-{:x}-{:x}", std::process::id(), now, serial)
}

fn valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 96
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

fn regular_file_exists(path: &Path) -> Result<bool, TransportError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(pem(path, "must not be a symbolic link"))
        }
        Ok(metadata) if !metadata.is_file() => Err(pem(path, "must be a regular file")),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(pem(path, &format!("cannot be inspected: {error}"))),
    }
}

fn open_bounded(path: &Path) -> Result<fs::File, TransportError> {
    regular_file_exists(path)?;
    let file =
        fs::File::open(path).map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    bounded_file(path, &file)?;
    Ok(file)
}

fn bounded_file(path: &Path, file: &fs::File) -> Result<(), TransportError> {
    let metadata = file
        .metadata()
        .map_err(|error| pem(path, &format!("cannot be read: {error}")))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_PEM_BYTES {
        return Err(pem(path, "must be a regular PEM file of at most 1 MiB"));
    }
    Ok(())
}

fn pem(path: &Path, problem: &str) -> TransportError {
    TransportError::Pem {
        path: path.to_path_buf(),
        problem: problem.to_owned(),
    }
}

#[cfg(test)]
#[path = "tests/server.rs"]
mod tests;
