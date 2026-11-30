use super::*;
use tenrai_primitives::params::network::Ports;

const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

fn parse_args(args: &[&str]) -> Result<Cli> {
    parse(
        std::iter::once("tenrai-miner")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect(),
    )
}

fn settings(args: &[&str]) -> Settings {
    Settings::from_cli(parse_args(args).unwrap()).unwrap()
}

#[test]
fn the_default_is_hybrid_opencl_mining_on_the_local_node() {
    let settings = settings(&["-a", ADDRESS]);
    assert!(settings.cpu && settings.gpu && settings.fallback);
    assert_eq!(settings.backend, GpuBackend::Auto);
    let Mode::Node(node) = settings.mode else {
        panic!("node mining is the default");
    };
    assert_eq!(node.url, "http://127.0.0.1:28712");
    assert_eq!(node.tag, concat!("Tenrai Ref v", env!("CARGO_PKG_VERSION")));
}

#[test]
fn statistics_and_the_dashboard_are_on_by_default() {
    let settings = settings(&["-a", ADDRESS]);
    assert_eq!(settings.api_bind, Some("127.0.0.1:28776".parse().unwrap()));
    assert!(settings.dashboard);
    assert_eq!(settings.tenq_mode, TenQMode::Full);
    assert!(
        self::settings(&["-a", ADDRESS, "--no-api"])
            .api_bind
            .is_none()
    );
    let plain = self::settings(&["-a", ADDRESS, "--no-dashboard"]);
    assert!(!plain.dashboard && plain.api_bind.is_some());
    let moved = self::settings(&["-a", ADDRESS, "--api-bind", "0.0.0.0:4100"]);
    assert_eq!(moved.api_bind, Some("0.0.0.0:4100".parse().unwrap()));
}

#[test]
fn tenq_light_mines_on_cpu_and_gpu() {
    let light = settings(&["-a", ADDRESS, "--tenq-mode", "light"]);
    assert_eq!(light.tenq_mode, TenQMode::Light);
    assert!(light.cpu && light.gpu);
    let gpu = settings(&["-a", ADDRESS, "--tenq-mode", "light", "--gpu-only"]);
    assert!(!gpu.cpu && gpu.gpu);
    assert_eq!(settings(&["-a", ADDRESS]).tenq_mode, TenQMode::Full);
}

#[test]
fn mining_needs_an_address_and_says_how_to_give_one() {
    let Err(refused) = Settings::from_cli(parse_args(&[]).unwrap()) else {
        panic!("a miner without an address started");
    };
    let refused = refused.to_string();
    assert!(refused.contains("--mining-address"), "{refused}");
    assert!(refused.contains("tenrai-miner.json"), "{refused}");
    let through_a_bridge = parse_args(&["--stratum", "127.0.0.1"]).unwrap();
    assert!(Settings::from_cli(through_a_bridge).is_err());
}

#[test]
fn two_cpu_threads_mine_unless_another_number_is_named() {
    assert_eq!(settings(&["-a", ADDRESS]).threads, None);
    assert_eq!(
        settings(&["-a", ADDRESS, "-t", "6"]).threads,
        Some(Threads::Count(6))
    );
    assert_eq!(
        settings(&["-a", ADDRESS, "--threads", "all"]).threads,
        Some(Threads::All)
    );
    for refused in ["0", "-1", "many", ""] {
        assert!(
            parse_args(&["-a", ADDRESS, "-t", refused]).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn a_mistyped_address_stops_the_miner_at_once() {
    assert!(parse_args(&["-a", "dtrai1x"]).is_err());
    assert!(parse_args(&["-a", "trai:qyq3zyg3zyg3zyg3"]).is_err());
    let mut typo = ADDRESS.to_owned();
    typo.replace_range(30..31, "x");
    assert!(parse_args(&["-a", &typo]).is_err());
}

#[test]
fn stratum_urls_become_a_failover_list() {
    let settings = settings(&[
        "-a",
        ADDRESS,
        "-w",
        "rig7",
        "--stratum",
        "stratum+tcp://127.0.0.1:28720,stratum+tls://pool.example:28744,stratum2+tls://pool.example:28746",
    ]);
    let Mode::Stratum(stratum) = settings.mode else {
        panic!("a stratum URL selects stratum mining");
    };
    assert_eq!(stratum.login, format!("{ADDRESS}.rig7"));
    assert_eq!(stratum.retry_delay, Duration::from_secs(5));
    assert_eq!(stratum.pools.len(), 3);
    assert!(!stratum.pools[0].tls && stratum.pools[1].tls && stratum.pools[2].tls);
    assert_eq!(stratum.pools[1].host, "pool.example");
    assert_eq!(stratum.pools[1].port, 28744);
    let protocols: Vec<_> = stratum.pools.iter().map(|pool| pool.protocol).collect();
    assert_eq!(protocols, [Protocol::V1, Protocol::V1, Protocol::V2]);
}

#[test]
fn v2_runs_over_tls_only() {
    assert!(Pool::parse("stratum2+tcp://127.0.0.1:28722", Ports::MAINNET).is_err());
    assert!(Pool::parse("stratum2://127.0.0.1:28722", Ports::MAINNET).is_err());
    let pool = Pool::parse("stratum2+tls://pool.example:28722", Ports::MAINNET).unwrap();
    assert!(pool.tls && pool.protocol == Protocol::V2);
}

#[test]
fn a_reconnect_may_change_the_port_but_not_the_host() {
    let pool = Pool::parse("stratum2+tls://pool.example:28722", Ports::MAINNET).unwrap();
    assert_eq!(pool.moved("", 0).unwrap(), pool);
    let moved = pool.moved("POOL.example", 28723).unwrap();
    assert_eq!(moved.url, "stratum2+tls://pool.example:28723");
    assert_eq!((moved.port, moved.protocol), (28723, Protocol::V2));
    assert!(pool.moved("evil.example", 28722).is_err());
    let local = Pool::parse("stratum2+tls://[::1]:28722", Ports::MAINNET).unwrap();
    assert_eq!(
        local.moved("", 3400).unwrap().url,
        "stratum2+tls://[::1]:3400"
    );
}

#[test]
fn a_worker_name_is_plain_text() {
    assert!(parse_args(&["-a", ADDRESS, "-w", "rig 7"]).is_err());
    assert!(parse_args(&["-a", ADDRESS, "-w", "<b>rig</b>"]).is_err());
    assert!(parse_args(&["-a", ADDRESS, "-w", "rig-7.gpu_0"]).is_ok());
}

#[test]
fn a_host_alone_uses_tls_by_default() {
    assert_eq!(
        Pool::parse("pool.example", Ports::MAINNET).unwrap().url,
        "stratum+tls://pool.example:28721"
    );
    assert_eq!(
        Pool::parse("127.0.0.1:9", Ports::MAINNET).unwrap().url,
        "stratum+tls://127.0.0.1:9"
    );
    assert_eq!(
        Pool::parse("stratum+tls://pool.example", Ports::MAINNET)
            .unwrap()
            .port,
        28721
    );
    assert_eq!(
        Pool::parse("stratum2+tls://[::1]", Ports::MAINNET)
            .unwrap()
            .url,
        "stratum2+tls://[::1]:28722"
    );
}

#[test]
fn bad_stratum_urls_and_tags_are_refused() {
    assert!(Pool::parse("http://127.0.0.1:28720", Ports::MAINNET).is_err());
    assert!(Pool::parse("stratum+tcp://pool.example:28720", Ports::MAINNET).is_err());
    assert!(Pool::parse("stratum+tcp://127.0.0.1:28720", Ports::MAINNET).is_ok());
    assert!(Pool::parse("stratum+tcp://localhost:28720", Ports::MAINNET).is_ok());
    assert!(Pool::parse("stratum+tcp://127.0.0.1:0", Ports::MAINNET).is_err());
    assert!(Pool::parse("stratum+tcp://:28720", Ports::MAINNET).is_err());
    assert!(parse_args(&["--tag", "<b>x</b>"]).is_err());
    assert!(parse_args(&["--tag", ""]).is_ok());
}

#[test]
fn device_switches_and_intensity_lists() {
    let settings = settings(&[
        "-a",
        ADDRESS,
        "--gpu-only",
        "--backend",
        "cuda",
        "--no-fallback",
        "-i",
        "100,200",
    ]);
    assert!(!settings.cpu && settings.gpu && !settings.fallback);
    assert_eq!(settings.backend, GpuBackend::Cuda);
    assert_eq!(
        self::settings(&["-a", ADDRESS, "--backend", "opencl-1.2"]).backend,
        GpuBackend::OpenCl12
    );
    assert_eq!(
        self::settings(&["-a", ADDRESS, "--backend", "opencl-3.0"]).backend,
        GpuBackend::OpenCl30
    );
    assert!(parse_args(&["--backend", "vulkan"]).is_err());
    assert_eq!(settings.gpu_tuning(1), Tuning::Fixed(200));
    assert_eq!(settings.gpu_tuning(2), Tuning::Auto);
    assert_eq!(settings.cpu_tuning(0), Tuning::Auto);
    assert_eq!(
        self::settings(&["-a", ADDRESS, "-i", "64"]).gpu_tuning(5),
        Tuning::Fixed(64)
    );
    let standard = self::settings(&["-a", ADDRESS, "--no-autotune", "--cpu-batch", "8,16"]);
    assert_eq!(standard.gpu_tuning(0), Tuning::Standard);
    assert_eq!(standard.cpu_tuning(1), Tuning::Fixed(16));
    assert_eq!(standard.cpu_tuning(2), Tuning::Standard);
    assert!(Settings::from_cli(parse_args(&["-a", ADDRESS, "--cpu-batch", "0"]).unwrap()).is_err());
    assert!(parse_args(&["--cpu-only", "--gpu-only"]).is_err());
    assert!(parse_args(&["-t", "4", "--reserve-threads", "0"]).is_err());
    assert_eq!(
        self::settings(&["-a", ADDRESS, "--reserve-threads", "0"]).reserve_threads,
        Some(0)
    );
}

#[test]
fn gpu_duty_cycle_is_a_percentage() {
    assert_eq!(settings(&["-a", ADDRESS]).gpu_duty_cycle, 100);
    for (input, expected) in [("1", 1), ("10", 10), ("100", 100)] {
        assert_eq!(
            settings(&["-a", ADDRESS, "--gpu-duty-cycle", input]).gpu_duty_cycle,
            expected
        );
    }
    for refused in ["0", "101", "-1"] {
        assert!(parse_args(&["--gpu-duty-cycle", refused]).is_err());
    }
}

#[test]
fn a_config_file_is_merged_and_the_command_line_wins() {
    let path =
        std::env::temp_dir().join(format!("tenrai-miner-config-{}.json", std::process::id()));
    std::fs::write(
        &path,
        format!(
            r#"{{"mining-address": "{ADDRESS}", "threads": 3, "backend": "cuda", "cpu-only": false, "devices": [0, 2], "gpu-duty-cycle": 40}}"#
        ),
    )
    .unwrap();
    let config = path.to_str().unwrap();
    let settings = settings(&["--config", config, "--threads", "5"]);
    assert_eq!(settings.threads, Some(Threads::Count(5)));
    assert_eq!(settings.gpu_duty_cycle, 40);
    assert!(settings.backend == GpuBackend::Cuda && settings.gpu);
    assert_eq!(settings.devices, vec![0, 2]);
    let Mode::Node(node) = settings.mode else {
        panic!("node mode");
    };
    assert_eq!(node.mining_address, ADDRESS);
    assert_eq!(
        parse_args(&["--config", config, "--gpu-duty-cycle", "10"])
            .unwrap()
            .gpu_duty_cycle,
        10
    );
    std::fs::write(&path, r#"["not", "an", "object"]"#).unwrap();
    assert!(parse_args(&["--config", config]).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_benchmark_defaults_to_the_production_profile() {
    assert!(matches!(
        settings(&["--benchmark"]).mode,
        Mode::Benchmark(Network::Mainnet)
    ));
    assert!(matches!(
        settings(&["--benchmark", "development"]).mode,
        Mode::Benchmark(Network::Development)
    ));
}

#[test]
fn stratum_chain_pin_is_kept_and_cannot_override_mainnet_genesis() {
    let pin = Hash384([9; 48]);
    let config = settings(&[
        "-a",
        ADDRESS,
        "--stratum",
        "stratum+tcp://127.0.0.1:28720",
        "--chain-id",
        &pin.to_hex(),
    ]);
    let Mode::Stratum(stratum) = config.mode else {
        panic!("stratum expected");
    };
    assert_eq!(stratum.chain_id, Some(pin));
    let mainnet = Address::parse(ADDRESS)
        .unwrap()
        .address
        .to_text(AddressNetwork::Mainnet);
    let args = parse_args(&[
        "-a",
        &mainnet,
        "--stratum",
        "stratum+tcp://127.0.0.1:28720",
        "--chain-id",
        &pin.to_hex(),
    ])
    .unwrap();
    assert!(Settings::from_cli(args).is_err());
}
