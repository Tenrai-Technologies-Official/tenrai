use super::*;

#[test]
fn the_whole_committee_can_connect_at_once() {
    use tenrai_primitives::params::consensus::{DEVELOPMENT, MAINNET, TESTNET, TESTNET_100};
    let config = BehaviourConfig::validator_overlay();

    for params in [MAINNET, TESTNET, TESTNET_100, DEVELOPMENT] {
        let others = params.max_active_validators - 1;
        assert!(config.max_pending_inbound >= others);
        assert!(config.max_pending_outbound >= others);
        assert!(config.max_established_inbound >= others);
        assert!(config.max_established_outbound >= others);
        assert!(config.max_established_total >= others);
    }
}

#[test]
fn protocols_stay_bounded() {
    let config = BehaviourConfig::validator_overlay();

    assert_eq!(config.consensus_max_concurrent_streams, 32);
    assert_eq!(config.availability_max_concurrent_streams, 32);
    assert!(!config.consensus_request_timeout.is_zero());
    assert!(!config.availability_request_timeout.is_zero());
}

#[test]
fn upnp_stays_off_without_the_switch() {
    use libp2p::{PeerId, identity::Keypair, relay};
    let profile = crate::p2p::load_fixture::profile_for(tenrai_traidag::Network::Mainnet);
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let (_, relay_client) = relay::client::new(peer);

    let behaviour = Behaviour::new(
        Hash384([4; 48]),
        ConsensusWireLimits::for_rules(profile.into()),
        AvailabilityWireLimits::for_rules(profile.into()),
        SwarmMetrics::new(),
        BehaviourConfig::validator_overlay(),
        relay_client,
        false,
    );

    assert!(!behaviour.upnp.is_enabled());
}
