use crate::cli::{Cli, Command};
use clap::Parser;

#[test]
fn endpoint_command_accepts_direct_routes() {
    let cli = Cli::try_parse_from([
        "tenraid",
        "validator-endpoint",
        "--network",
        "testnet",
        "--route",
        "/ip4/198.51.100.7/tcp/28704",
        "--route",
        "/ip4/198.51.100.7/udp/28704/quic-v1",
    ])
    .unwrap();
    let Command::ValidatorEndpoint(args) = cli.command else {
        panic!("validator endpoint command must parse");
    };
    assert_eq!(args.route.len(), 2);
}

#[test]
fn endpoint_command_works_without_routes() {
    let cli =
        Cli::try_parse_from(["tenraid", "validator-endpoint", "--network", "testnet"]).unwrap();
    let Command::ValidatorEndpoint(args) = cli.command else {
        panic!("validator endpoint command must parse");
    };
    assert!(args.route.is_empty());
}
