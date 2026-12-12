use super::*;
use crate::cli::parse_cli;
use clap::Parser;
use tenrai_primitives::params::mining::{
    BAN_CHECK_SHARES, BAN_INVALID_PERCENT, MAX_CLIENTS, MAX_CLIENTS_PER_IP,
};

fn cli(args: &[&str]) -> Cli {
    Cli::try_parse_from(["tenrai-stratum-bridge"].iter().chain(args)).unwrap()
}

fn config(args: &[&str]) -> Result<BridgeConfig> {
    BridgeConfig::build(&cli(args), Some(&own_folder()))
}

fn own_folder() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("tenrai-bridge-own-{}-{serial}", std::process::id()))
}

#[test]
fn defaults_serve_the_local_node_on_loopback_with_the_dashboard() {
    let config = config(&[]).unwrap();
    assert_eq!(config.node, "http://127.0.0.1:28702");
    assert_eq!(
        config.listeners,
        [ListenerConfig {
            address: "127.0.0.1:28720".parse().unwrap(),
            tls: false,
            protocol: Protocol::V1,
            web: false,
        }]
    );
    assert!(config.password.is_none() && config.chain_id.is_none());
    assert!(config.tls_v1.is_none() && config.tls_v2.is_none());
    assert!(config.tag.is_none() && config.allow.is_empty());
    assert_eq!(config.api_bind, Some("127.0.0.1:28771".parse().unwrap()));
    assert!(config.dashboard);
    assert_eq!(
        (config.max_clients, config.max_clients_per_ip),
        (MAX_CLIENTS, MAX_CLIENTS_PER_IP)
    );
    assert!(config.verify_concurrency > 0 && config.candidate_concurrency > 0);
    assert_eq!(config.candidate_queue, 512);
}

#[test]
fn the_api_and_the_dashboard_can_be_switched_off() {
    assert!(config(&["--no-api"]).unwrap().api_bind.is_none());
    assert!(!config(&["--no-dashboard"]).unwrap().dashboard);
}

#[test]
fn the_explorer_link_defaults_to_the_public_explorer_and_can_be_switched_off() {
    assert_eq!(
        config(&[]).unwrap().explorer_url.as_deref(),
        Some("https://explorer.tenrai-technologies.org/")
    );
    assert_eq!(
        config(&["--explorer-url", "http://127.0.0.1:28780"])
            .unwrap()
            .explorer_url
            .as_deref(),
        Some("http://127.0.0.1:28780/")
    );
    assert!(
        config(&["--explorer-url", ""])
            .unwrap()
            .explorer_url
            .is_none()
    );
    for wrong in [
        "ftp://explorer.example/",
        "https://explorer.example/?x=1",
        "https://explorer.example/#/",
        "javascript:alert(1)",
        "https://a b/",
    ] {
        assert!(config(&["--explorer-url", wrong]).is_err(), "{wrong}");
    }
}

#[test]
fn a_pool_tag_is_checked_like_any_miner_tag() {
    let config = config(&["--tag", "/MyPool/"]).unwrap();
    assert_eq!(config.tag.as_deref(), Some("/MyPool/"));
    assert!(Cli::try_parse_from(["tenrai-stratum-bridge", "--tag", "<b>pool</b>"]).is_err());
}

#[test]
fn remote_plain_listeners_are_refused() {
    assert!(config(&["--listen", "0.0.0.0:28720"]).is_err());
    let folder = own_folder();
    let secure = |args: &[&str]| BridgeConfig::build(&cli(args), Some(&folder));
    let lan = secure(&[
        "--listen-tls",
        "0.0.0.0:28721",
        "--allow",
        "192.168.1.0/24,10.0.0.0/8",
    ])
    .unwrap();
    assert_eq!(lan.allow.len(), 2);
    assert!(secure(&["--listen-tls", "0.0.0.0:28721", "--public"]).is_ok());
    let _ = std::fs::remove_dir_all(&folder);
    assert!(Cli::try_parse_from(["tenrai-stratum-bridge", "--allow", "lan"]).is_err());
}

#[test]
fn tls_listeners_without_a_certificate_get_the_bridges_own() {
    assert!(Cli::try_parse_from(["tenrai-stratum-bridge", "--tls-cert", "bridge.crt"]).is_err());
    assert!(config(&["--tls-name", "bridge.example"]).is_err());
    let folder = own_folder();
    let tls = [
        "--listen-tls",
        "127.0.0.1:28721",
        "--tls-name",
        "bridge.example",
    ];
    let own = BridgeConfig::build(&cli(&tls), Some(&folder)).unwrap();
    assert!(own.tls_v1.is_some() && own.tls_v2.is_none());
    let certificate = std::fs::read(folder.join(OWN_CERTIFICATE)).unwrap();
    assert!(folder.join(OWN_KEY).is_file());

    let again = ["--listen-v2-tls", "127.0.0.1:28722"];
    assert!(
        BridgeConfig::build(&cli(&again), Some(&folder))
            .unwrap()
            .tls_v2
            .is_some()
    );
    assert_eq!(
        std::fs::read(folder.join(OWN_CERTIFICATE)).unwrap(),
        certificate
    );
    assert!(BridgeConfig::build(&cli(&again), None).is_err());
    let unsafe_name = [
        "--listen-tls",
        "127.0.0.1:28721",
        "--tls-name",
        "bridge example",
    ];
    assert!(BridgeConfig::build(&cli(&unsafe_name), Some(&own_folder())).is_err());
    let _ = std::fs::remove_dir_all(folder);
}

#[test]
fn v1_stays_on_beside_v2_until_switched_off() {
    let dir = std::env::temp_dir().join(format!("tenrai-bridge-v2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("bridge.crt"), dir.join("bridge.key"));
    assert!(tenrai_transport::create_self_signed(&cert, &key, &["localhost".to_owned()],).unwrap());
    let tls = [
        "--tls-cert",
        cert.to_str().unwrap(),
        "--tls-key",
        key.to_str().unwrap(),
    ];
    let with = |args: &[&str]| config(&[args, &tls[..]].concat());
    let listener = |address: &str, tls, protocol| ListenerConfig {
        address: address.parse().unwrap(),
        tls,
        protocol,
        web: false,
    };

    let both = with(&["--listen-v2-tls", "127.0.0.1:28722"]).unwrap();
    assert_eq!(
        both.listeners,
        [
            listener("127.0.0.1:28720", false, Protocol::V1),
            listener("127.0.0.1:28722", true, Protocol::V2),
        ]
    );
    assert!(both.tls_v1.is_none() && both.tls_v2.is_some());
    let all = with(&[
        "--listen-tls",
        "127.0.0.1:28721",
        "--listen-v2-tls",
        "127.0.0.1:28722",
    ])
    .unwrap();
    assert_eq!(all.listeners.len(), 2);
    assert!(all.tls_v1.is_some() && all.tls_v2.is_some());
    let only = with(&["--listen-v2-tls", "127.0.0.1:28722", "--no-v1"]).unwrap();
    assert_eq!(
        only.listeners,
        [listener("127.0.0.1:28722", true, Protocol::V2)]
    );

    assert!(config(&["--no-v1"]).is_err());
    assert!(with(&["--no-v1", "--listen-tls", "127.0.0.1:28721"]).is_err());
    assert!(
        with(&[
            "--no-v1",
            "--listen",
            "127.0.0.1:28720",
            "--listen-v2-tls",
            "127.0.0.1:28722"
        ])
        .is_err()
    );
    assert!(with(&["--listen-v2-tls", "0.0.0.0:28722"]).is_err());
    assert!(with(&["--listen-v2-tls", "0.0.0.0:28722", "--public"]).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn listeners_add_up_but_may_not_repeat() {
    let config_both = config(&["--listen", "127.0.0.1:28720,[::1]:28720"]).unwrap();
    assert_eq!(config_both.listeners.len(), 2);
    assert!(config(&["--listen", "127.0.0.1:28720", "--listen", "127.0.0.1:28720"]).is_err());
}

#[test]
fn web_pages_get_a_websocket_listener_only_when_asked() {
    let plain = config(&[]).unwrap();
    assert!(plain.listeners.iter().all(|listener| !listener.web));

    let web = config(&[
        "--listen-ws",
        "127.0.0.1:28723",
        "--ws-origin",
        "https://Miner.Example",
    ])
    .unwrap();
    let listener = web.listeners.iter().find(|listener| listener.web).unwrap();
    assert_eq!(listener.address, "127.0.0.1:28723".parse().unwrap());
    assert!(!listener.tls && listener.protocol == Protocol::V1);
    assert!(
        web.listeners.iter().any(|listener| !listener.web),
        "the default V1 listener stays"
    );
    assert!(web.web_origins.admits(Some("https://miner.example")));
    assert!(!web.web_origins.admits(Some("https://other.example")));

    assert!(config(&["--listen-ws", "0.0.0.0:28723"]).is_err());
    assert!(
        config(&[
            "--listen-ws",
            "127.0.0.1:28723",
            "--ws-origin",
            "miner.example"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "tenrai-stratum-bridge",
            "--ws-origin",
            "https://miner.example"
        ])
        .is_err()
    );
    assert!(
        config(&[
            "--listen",
            "127.0.0.1:28720",
            "--listen-ws",
            "127.0.0.1:28720"
        ])
        .is_err()
    );
}

#[test]
fn autoban_is_off_until_switched_on() {
    assert!(config(&[]).unwrap().ban.is_none());
    let ban = config(&["--autoban", "--ban-time", "60"])
        .unwrap()
        .ban
        .unwrap();
    assert_eq!(ban.duration, Duration::from_secs(60));
    assert_eq!(
        (ban.invalid_percent, ban.check_shares, ban.strikes),
        (BAN_INVALID_PERCENT, BAN_CHECK_SHARES, BAN_STRIKES)
    );
    for args in [
        ["--autoban", "--ban-time", "0"],
        ["--autoban", "--ban-invalid-percent", "0"],
        ["--autoban", "--ban-invalid-percent", "101"],
        ["--autoban", "--ban-check-shares", "0"],
    ] {
        assert!(config(&args).is_err(), "{args:?}");
    }
}

#[test]
fn chain_pins_limits_and_difficulties_are_validated() {
    assert!(Cli::try_parse_from(["tenrai-stratum-bridge", "--chain-id", "abcd"]).is_err());
    for (flag, value) in [
        ("--start-difficulty", "0.5"),
        ("--start-difficulty", "inf"),
        ("--min-difficulty", "inf"),
        ("--max-difficulty", "0"),
        ("--share-interval", "abc"),
        ("--share-interval", "-1"),
    ] {
        assert!(Cli::try_parse_from(["tenrai-stratum-bridge", flag, value]).is_err());
    }
    assert!(config(&["--share-interval", "0"]).is_err());
    assert!(config(&["--share-interval", "3601"]).is_err());
    assert_eq!(
        config(&[]).unwrap().vardiff.share_interval,
        Duration::from_secs(20)
    );
    assert!(!config(&[]).unwrap().vardiff.allow_above_network);
    assert!(config(&["--max-difficulty", "100", "--start-difficulty", "1000"]).is_err());
    assert!(config(&["--verify-concurrency", "65"]).is_err());
    assert!(config(&["--candidate-concurrency", "33"]).is_err());
    assert!(config(&["--candidate-queue", "0"]).is_err());
    assert!(config(&["--max-clients", "0"]).is_err());
    assert!(config(&["--max-clients", "65537"]).is_err());
    assert!(config(&["--max-clients", "10", "--max-clients-per-ip", "11"]).is_err());
}

#[test]
fn a_config_file_is_read_and_the_command_line_wins() {
    let path =
        std::env::temp_dir().join(format!("tenrai-bridge-config-{}.json", std::process::id()));
    std::fs::write(
        &path,
        r#"{
            "listen": "127.0.0.1:3400",
            "autoban": true,
            "ban-time": 60,
            "start-difficulty": "1024",
            "allow-share-difficulty-above-network": true
        }"#,
    )
    .unwrap();
    let cli = parse_cli(
        [
            "tenrai-stratum-bridge",
            "--config",
            path.to_str().unwrap(),
            "--ban-time",
            "90",
        ]
        .map(Into::into)
        .to_vec(),
    )
    .unwrap();
    let config = BridgeConfig::from_cli(&cli).unwrap();
    assert_eq!(
        config.listeners[0].address,
        "127.0.0.1:3400".parse().unwrap()
    );
    assert_eq!(config.ban.unwrap().duration, Duration::from_secs(90));
    assert_eq!(config.vardiff.start, ShareDifficulty::from_u64(1_024));
    assert!(config.vardiff.allow_above_network);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_network_brings_its_own_ports() {
    let development = config(&["--network", "development", "--listen-ws", "127.0.0.1"]).unwrap();
    assert_eq!(development.node, "http://127.0.0.1:28712");
    assert_eq!(
        development
            .listeners
            .iter()
            .map(|listener| listener.address.port())
            .collect::<Vec<_>>(),
        [28728, 28731]
    );
    assert_eq!(
        development.api_bind,
        Some("127.0.0.1:28777".parse().unwrap())
    );

    let testnet = config(&["--network", "testnet100", "--node", "localhost"]).unwrap();
    assert_eq!(testnet.node, "http://localhost:28707");
    assert_eq!(testnet.listeners[0].address.port(), 28724);
}
