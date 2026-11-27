use super::*;

const RPC_URL: &str = "http://127.0.0.1:28701";
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn wallet_file() -> PathBuf {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-settings-{}-{serial}.vault",
        std::process::id()
    ))
}

fn endpoint(service: Option<&str>, fallback: Option<&str>) -> Endpoint {
    Endpoint {
        service: service.map(str::to_owned),
        fallback: fallback.map(str::to_owned),
        identity: None,
        trust_file: None,
        ignore_payloads: false,
        send_when_not_synced: false,
        unattended: false,
    }
}

#[test]
fn a_wallet_without_settings_uses_this_machines_node_and_else_the_public_api() {
    let targets = targets(&endpoint(None, None), Some(&wallet_file())).unwrap();
    assert_eq!(targets.service, RPC_URL);
    assert_eq!(targets.fallback.as_deref(), Some(PUBLIC_API_URL));
    assert_eq!(
        targets,
        super::targets(&endpoint(None, None), None).unwrap()
    );
}

#[test]
fn sends_wait_for_the_node_unless_the_flag_or_the_settings_allow_them() {
    let file = wallet_file();
    let usual = targets(&endpoint(None, None), Some(&file)).unwrap();
    assert_eq!(usual.sync_wait, Some(SEND_SYNC_WAIT));
    let mut daemon = endpoint(None, None);
    daemon.unattended = true;
    assert_eq!(
        targets(&daemon, None).unwrap().sync_wait,
        Some(Duration::ZERO)
    );
    let mut flag = endpoint(None, None);
    flag.send_when_not_synced = true;
    assert_eq!(targets(&flag, None).unwrap().sync_wait, None);
    let path = Settings::path(&file);
    std::fs::write(&path, r#"{"send_when_not_synced":true}"#).unwrap();
    assert_eq!(targets(&daemon, Some(&file)).unwrap().sync_wait, None);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn the_daemon_never_changes_its_service_by_itself() {
    let mut unattended = endpoint(None, None);
    unattended.unattended = true;
    assert_eq!(targets(&unattended, None).unwrap().fallback, None);
    unattended.fallback = Some("public".to_owned());
    assert_eq!(
        targets(&unattended, None).unwrap().fallback.as_deref(),
        Some(PUBLIC_API_URL)
    );
}

#[test]
fn names_stand_for_the_node_and_the_public_api() {
    let mainnet = Ports::MAINNET;
    assert_eq!(service_url("node", mainnet), RPC_URL);
    assert_eq!(service_url(" public ", mainnet), PUBLIC_API_URL);
    assert_eq!(
        service_url("https://node.example", mainnet),
        "https://node.example"
    );
    assert_eq!(service_url("127.0.0.1", mainnet), RPC_URL);
    assert_eq!(
        service_url("192.168.1.5:9", mainnet),
        "http://192.168.1.5:9"
    );
    assert_eq!(service_url("[::1]", mainnet), "http://[::1]:28701");
}

#[test]
fn the_network_moves_the_node_port() {
    let development = tenrai_primitives::AddressNetwork::Development.ports();
    assert_eq!(service_url("node", development), "http://127.0.0.1:28711");
    assert_eq!(
        service_url("192.168.1.5", development),
        "http://192.168.1.5:28711"
    );
    assert_eq!(
        service_url("192.168.1.5", Ports::TESTNET),
        "http://192.168.1.5:28706"
    );
}

#[test]
fn the_command_line_wins_over_the_settings_file() {
    let file = wallet_file();
    let path = Settings::path(&file);
    Settings {
        service: Some("public".to_owned()),
        fallback: Some("https://backup.example".to_owned()),
        ..Settings::default()
    }
    .save(&path)
    .unwrap();

    let saved = targets(&endpoint(None, None), Some(&file)).unwrap();
    assert_eq!(saved.service, PUBLIC_API_URL);
    assert_eq!(saved.fallback.as_deref(), Some("https://backup.example"));

    let given = targets(&endpoint(Some("node"), Some("public")), Some(&file)).unwrap();
    assert_eq!(given.service, RPC_URL);
    assert_eq!(given.fallback.as_deref(), Some(PUBLIC_API_URL));

    let without = targets(&endpoint(None, Some("none")), Some(&file)).unwrap();
    assert_eq!(without.fallback, None);
    let none_saved = wallet_file();
    Settings {
        fallback: Some("none".to_owned()),
        ..Settings::default()
    }
    .save(&Settings::path(&none_saved))
    .unwrap();
    assert_eq!(
        targets(&endpoint(None, None), Some(&none_saved))
            .unwrap()
            .fallback,
        None
    );
    let _ = std::fs::remove_file(Settings::path(&none_saved));
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_fallback_to_the_same_service_is_no_fallback() {
    let targets = targets(&endpoint(Some("public"), Some("public")), None).unwrap();
    assert_eq!(targets.fallback, None);
}

#[test]
fn a_settings_file_with_unknown_or_empty_entries_is_refused() {
    let file = wallet_file();
    let path = Settings::path(&file);
    std::fs::write(&path, r#"{"service":"public","color":"blue"}"#).unwrap();
    assert!(Settings::load(&path).is_err());
    std::fs::write(&path, r#"{"service":" "}"#).unwrap();
    assert!(Settings::load(&path).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn payloads_are_ignored_from_the_command_line_or_the_settings_file() {
    let file = wallet_file();
    assert!(
        !targets(&endpoint(None, None), Some(&file))
            .unwrap()
            .ignore_payloads
    );
    let mut flagged = endpoint(None, None);
    flagged.ignore_payloads = true;
    assert!(targets(&flagged, Some(&file)).unwrap().ignore_payloads);
    Settings {
        ignore_payloads: true,
        ..Settings::default()
    }
    .save(&Settings::path(&file))
    .unwrap();
    assert!(
        targets(&endpoint(None, None), Some(&file))
            .unwrap()
            .ignore_payloads
    );
    let saved = std::fs::read_to_string(Settings::path(&file)).unwrap();
    assert!(saved.contains("\"ignore_payloads\": true"), "{saved}");
    let _ = std::fs::remove_file(Settings::path(&file));
}
