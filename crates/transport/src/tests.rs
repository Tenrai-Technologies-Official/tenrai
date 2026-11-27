use super::*;

#[test]
fn client_configuration_has_no_classical_key_exchange_fallback() {
    let config = webpki_client_config(vec![b"tenrai-test".to_vec()]).unwrap();

    assert_eq!(config.alpn_protocols, vec![b"tenrai-test".to_vec()]);
    assert_eq!(config.crypto_provider().kx_groups.len(), 1);
    assert_eq!(
        config.crypto_provider().kx_groups[0].name(),
        REQUIRED_KX_GROUP
    );
    assert!(require_pinned_provider(config.crypto_provider()).is_ok());
    assert!(!config.enable_early_data);
    assert!(format!("{:?}", config.resumption).contains("NoClientSessionStorage"));
}

#[test]
fn server_configuration_has_no_classical_key_exchange_fallback() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key =
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into();
    let config = server_config(vec![certificate], key, vec![b"tenrai-test".to_vec()]).unwrap();

    assert_eq!(config.crypto_provider().kx_groups.len(), 1);
    assert_eq!(
        config.crypto_provider().kx_groups[0].name(),
        REQUIRED_KX_GROUP
    );
    assert!(require_pinned_provider(config.crypto_provider()).is_ok());
    assert_eq!(config.max_early_data_size, 0);
    assert_eq!(config.send_tls13_tickets, 0);
}

#[test]
fn default_provider_is_not_accepted_as_a_pinned_policy() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();

    assert!(require_pinned_provider(&provider).is_err());
}
