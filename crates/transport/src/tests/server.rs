use super::*;
use crate::{client_config, server_config};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use std::{
    net::SocketAddr,
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_rustls::TlsConnector;

const ALPN: &[u8] = b"tenrai-test/1";

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Server {
    address: SocketAddr,
    roots: RootCertStore,
    outcome: JoinHandle<Result<(), TransportError>>,
}

async fn server() -> Server {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into();
    let config = server_config(vec![certificate.clone()], key, vec![ALPN.to_vec()]).unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let outcome = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        accept(&acceptor, socket, ALPN).await.map(|_| ())
    });
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    Server {
        address,
        roots,
        outcome,
    }
}

async fn connect(config: ClientConfig, address: SocketAddr) -> std::io::Result<()> {
    let socket = TcpStream::connect(address).await?;
    let name = ServerName::try_from("localhost").unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map(|_| ())
}

fn test_directory(label: &str) -> std::path::PathBuf {
    let serial = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-transport-{label}-{}-{serial}",
        std::process::id()
    ))
}

#[tokio::test]
async fn a_pinned_client_with_the_right_alpn_gets_through() {
    let server = server().await;
    let config = client_config(server.roots, vec![ALPN.to_vec()]).unwrap();

    connect(config, server.address).await.unwrap();
    server.outcome.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_client_without_the_hybrid_key_exchange_is_refused() {
    let server = server().await;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(server.roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];

    assert!(connect(config, server.address).await.is_err());
    assert!(matches!(
        server.outcome.await.unwrap(),
        Err(TransportError::Handshake(_))
    ));
}

#[tokio::test]
async fn a_client_with_another_alpn_is_refused() {
    let server = server().await;
    let config = client_config(server.roots, vec![b"tenrai-test/2".to_vec()]).unwrap();

    assert!(connect(config, server.address).await.is_err());
    assert!(server.outcome.await.unwrap().is_err());
}

#[tokio::test]
async fn a_client_without_alpn_is_refused() {
    let server = server().await;
    let config = client_config(server.roots, Vec::new()).unwrap();

    let _ = connect(config, server.address).await;
    assert!(matches!(
        server.outcome.await.unwrap(),
        Err(TransportError::Alpn(_))
    ));
}

#[tokio::test]
async fn a_created_certificate_serves_clients_that_trust_its_file() {
    let dir = test_directory("own");
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let names = ["localhost".to_owned(), "127.0.0.1".to_owned()];
    assert!(create_self_signed(&cert, &key, &names).unwrap());
    assert!(!create_self_signed(&cert, &key, &names).unwrap());
    assert!(!sidecar(&cert, ".tls-pair").unwrap().exists());

    let acceptor = acceptor(&cert, &key, ALPN).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let outcome = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        accept(&acceptor, socket, ALPN).await.map(|_| ())
    });
    let mut roots = RootCertStore::empty();
    for certificate in read_certificates(&cert).unwrap() {
        roots.add(certificate).unwrap();
    }
    connect(client_config(roots, vec![ALPN.to_vec()]).unwrap(), address)
        .await
        .unwrap();
    outcome.await.unwrap().unwrap();

    let certificate = fs::read(&cert).unwrap();
    fs::remove_file(&key).unwrap();
    assert!(create_self_signed(&cert, &key, &names).is_err());
    assert_eq!(fs::read(&cert).unwrap(), certificate);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn initialization_reports_a_busy_pair_lock_without_touching_the_files() {
    let dir = test_directory("busy");
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let names = ["localhost".to_owned()];
    let lock =
        tenrai_platform::lock_exclusive_file(&sidecar(&cert, ".tls-pair.lock").unwrap()).unwrap();

    let error = create_self_signed(&cert, &key, &names).unwrap_err();
    assert!(error.to_string().contains("being initialized"));
    assert!(!cert.exists() && !key.exists());

    drop(lock);
    assert!(create_self_signed(&cert, &key, &names).unwrap());
    assert!(acceptor(&cert, &key, ALPN).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_staged_pair_recovers_after_key_promotion() {
    let dir = test_directory("recover");
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let names = ["localhost".to_owned()];
    let paths = PairPaths::new(&cert, &key).unwrap();
    let nonce = stage_new_pair(&paths, &names).unwrap();
    let journal = paths.journal.clone();
    let staged_key = paths.key_stage(&nonce).unwrap();
    tenrai_platform::install_file_atomically(&staged_key, &key).unwrap();
    assert!(!cert.exists() && key.exists() && journal.exists());

    assert!(create_self_signed(&cert, &key, &names).unwrap());
    assert!(cert.exists() && key.exists());
    assert!(!journal.exists());
    assert!(acceptor(&cert, &key, ALPN).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn staging_collisions_only_remove_files_created_by_the_attempt() {
    let dir = test_directory("staging-collision");
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let paths = PairPaths::new(&cert, &key).unwrap();
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let nonce = "certificate-collision";
    let certificate_stage = paths.certificate_stage(nonce).unwrap();
    let key_stage = paths.key_stage(nonce).unwrap();
    fs::write(&certificate_stage, b"occupied").unwrap();
    assert_eq!(
        stage_pair(
            &paths,
            made.cert.pem().as_bytes(),
            made.key_pair.serialize_pem().as_bytes(),
            nonce,
        )
        .unwrap(),
        StageResult::Collision
    );
    assert!(certificate_stage.exists());
    assert!(!key_stage.exists());

    let nonce = "journal-collision";
    let certificate_stage = paths.certificate_stage(nonce).unwrap();
    let key_stage = paths.key_stage(nonce).unwrap();
    let journal_stage = paths.journal_stage(nonce).unwrap();
    let mut file = tenrai_platform::create_private_file(&journal_stage).unwrap();
    file.write_all(b"occupied").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(
        stage_pair(
            &paths,
            made.cert.pem().as_bytes(),
            made.key_pair.serialize_pem().as_bytes(),
            nonce,
        )
        .unwrap(),
        StageResult::Collision
    );
    assert!(journal_stage.exists());
    assert!(!certificate_stage.exists() && !key_stage.exists());
    assert!(!paths.journal.exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_certificate_pair_must_share_one_directory() {
    assert!(PairPaths::new(Path::new("cert.pem"), Path::new("keys/key.pem")).is_err());
}

#[test]
fn concurrent_initializers_leave_one_valid_pair() {
    let dir = test_directory("concurrent");
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let names = vec!["localhost".to_owned()];
    let barrier = Arc::new(Barrier::new(3));
    let start = |barrier: Arc<Barrier>| {
        let cert = cert.clone();
        let key = key.clone();
        let names = names.clone();
        thread::spawn(move || {
            barrier.wait();
            create_self_signed(&cert, &key, &names)
        })
    };
    let first = start(Arc::clone(&barrier));
    let second = start(Arc::clone(&barrier));
    barrier.wait();
    let outcomes = [first.join().unwrap(), second.join().unwrap()];

    assert!(
        outcomes
            .iter()
            .any(|outcome| outcome.as_ref().is_ok_and(|created| *created))
    );
    assert!(read_private_key(&key).is_ok());
    assert!(acceptor(&cert, &key, ALPN).is_ok());
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_group_readable_tls_key_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_directory("permissions");
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(&cert, made.cert.pem()).unwrap();
    let mut file = tenrai_platform::create_private_file(&key).unwrap();
    file.write_all(made.key_pair.serialize_pem().as_bytes())
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();

    assert!(read_private_key(&key).is_err());
    assert!(acceptor(&cert, &key, ALPN).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_certificate_symlink_is_rejected() {
    use std::os::unix::fs::symlink;

    let dir = test_directory("certificate-symlink");
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("certificate-target.pem");
    let link = dir.join("certificate.pem");
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(&target, made.cert.pem()).unwrap();
    symlink(&target, &link).unwrap();

    assert!(read_certificates(&link).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn pem_files_must_exist_hold_pem_and_stay_small() {
    let dir = std::env::temp_dir().join(format!("tenrai-transport-pem-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (empty, garbage, large) = (dir.join("empty"), dir.join("garbage"), dir.join("large"));
    fs::write(&empty, b"").unwrap();
    fs::write(&garbage, b"not a certificate").unwrap();
    fs::write(&large, vec![b'-'; (MAX_PEM_BYTES + 1) as usize]).unwrap();

    assert!(read_certificates(&dir.join("absent")).is_err());
    for path in [&empty, &garbage, &large] {
        assert!(read_certificates(path).is_err(), "{}", path.display());
        assert!(read_private_key(path).is_err(), "{}", path.display());
    }
    assert!(acceptor(&garbage, &garbage, ALPN).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn only_the_expected_alpn_is_accepted() {
    assert!(require_alpn(Some(ALPN), ALPN).is_ok());
    assert!(require_alpn(None, ALPN).is_err());
    assert!(require_alpn(Some(b"http/1.1"), ALPN).is_err());
}
