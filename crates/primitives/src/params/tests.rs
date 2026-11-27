use super::network::Ports;
use std::collections::BTreeSet;

#[test]
fn every_network_has_its_own_ports_inside_the_block() {
    let mut seen = BTreeSet::new();
    for ports in [Ports::MAINNET, Ports::TESTNET, Ports::DEVELOPMENT] {
        for port in [
            ports.p2p,
            ports.rpc,
            ports.mining,
            ports.wallet_rpc,
            ports.validator_overlay,
            ports.gateway,
            ports.stratum,
            ports.stratum_tls,
            ports.stratum_v2,
            ports.stratum_ws,
            ports.miner_api,
            ports.stratum_api,
        ] {
            assert!((28_700..28_780).contains(&port), "{port}");
            assert!(seen.insert(port), "{port} is used twice");
        }
    }
    assert_eq!(Ports::MAINNET.rpc_url(), "http://127.0.0.1:28701");
    assert_eq!(Ports::TESTNET.p2p, 28_705);
    assert_eq!(Ports::DEVELOPMENT.mining_url(), "http://127.0.0.1:28712");
    assert_eq!(Ports::DEVELOPMENT.stratum_ws, 28_731);
}
