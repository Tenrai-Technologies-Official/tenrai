mod server;

pub use server::{accept, acceptor, create_self_signed, read_certificates, read_private_key};

use reqwest::ClientBuilder;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::Resumption,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::{path::PathBuf, sync::Arc};
use thiserror::Error;

pub const REQUIRED_KX_GROUP: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;
/// Key-exchange policy label for startup logs.
pub const TLS_POLICY: &str = "TLS 1.3 hybrid X25519MLKEM768 key exchange";
const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const HTTP11_ALPN: &[u8] = b"http/1.1";

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("the TLS provider does not enforce X25519MLKEM768")]
    KeyExchange,
    #[error("Rustls did not retain a process TLS provider")]
    ProviderUnavailable,
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("{}: {problem}", .path.display())]
    Pem { path: PathBuf, problem: String },
    #[error("TLS handshake timed out")]
    HandshakeTimeout,
    #[error("TLS handshake failed: {0}")]
    Handshake(std::io::Error),
    #[error("the client did not negotiate the ALPN protocol {0}")]
    Alpn(String),
}

/// Returns a provider that offers exactly the required hybrid key exchange.
pub fn pinned_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Installs Tenrai's policy before a default Rustls builder is used.
pub fn install_pinned_provider() -> Result<(), TransportError> {
    if let Some(provider) = CryptoProvider::get_default() {
        return require_pinned_provider(provider);
    }

    if pinned_provider().install_default().is_ok() {
        return Ok(());
    }
    let provider = CryptoProvider::get_default().ok_or(TransportError::ProviderUnavailable)?;
    require_pinned_provider(provider)
}

pub fn require_pinned_provider(provider: &CryptoProvider) -> Result<(), TransportError> {
    match provider.kx_groups.as_slice() {
        [group] if group.name() == REQUIRED_KX_GROUP => Ok(()),
        _ => Err(TransportError::KeyExchange),
    }
}

pub fn client_config(
    roots: RootCertStore,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, TransportError> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(pinned_provider()))
        .with_protocol_versions(TLS13_ONLY)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols;
    // Disable resumption to require a fresh hybrid exchange for each session.
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

pub fn webpki_client_config(alpn_protocols: Vec<Vec<u8>>) -> Result<ClientConfig, TransportError> {
    client_config(webpki_root_store(), alpn_protocols)
}

pub fn webpki_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub fn http_client_builder() -> Result<ClientBuilder, TransportError> {
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(webpki_client_config(vec![HTTP11_ALPN.to_vec()])?))
}

pub fn server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, TransportError> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(pinned_provider()))
        .with_protocol_versions(TLS13_ONLY)?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;
    config.alpn_protocols = alpn_protocols;
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}

#[cfg(test)]
mod tests;
