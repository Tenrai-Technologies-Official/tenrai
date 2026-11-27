use super::*;
use crate::p2p::{metrics::SwarmMetrics, wire::test_wire_limits};

fn book() -> Arc<AddressBook> {
    Arc::new(AddressBook::new(Hash384([7; 48])))
}

#[test]
fn disabled_upnp_does_not_require_a_gateway() {
    let key = identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    let (_, relay_client) = relay::client::new(peer_id);
    let config = BehaviourConfig {
        enable_upnp: false,
        ..BehaviourConfig::default()
    };

    let behaviour = Behaviour::new(
        &key,
        Hash384([7; 48]),
        test_wire_limits(),
        SwarmMetrics::new(),
        relay_client,
        config,
        book(),
    )
    .unwrap();
    assert!(!behaviour.upnp.is_enabled());
}

#[test]
fn upnp_is_disabled_by_default() {
    assert!(!BehaviourConfig::default().enable_upnp);
}

#[test]
fn bootstrap_lane_is_disabled_without_a_responder() {
    let key = identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    let (_, relay_client) = relay::client::new(peer_id);

    let behaviour = Behaviour::new(
        &key,
        Hash384([8; 48]),
        test_wire_limits(),
        SwarmMetrics::new(),
        relay_client,
        BehaviourConfig::default(),
        book(),
    )
    .unwrap();

    assert!(!behaviour.bootstrap.is_enabled());
}

#[test]
fn bootstrap_lane_is_enabled_only_with_its_responder_config() {
    let key = identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    let (_, relay_client) = relay::client::new(peer_id);

    let behaviour = Behaviour::new(
        &key,
        Hash384([9; 48]),
        test_wire_limits(),
        SwarmMetrics::new(),
        relay_client,
        BehaviourConfig::default().with_bootstrap_responder(),
        book(),
    )
    .unwrap();

    assert!(behaviour.bootstrap.is_enabled());
}

#[test]
fn zero_request_stream_limit_is_rejected() {
    let error = BehaviourConfig {
        max_request_streams_per_connection: 0,
        ..BehaviourConfig::default()
    }
    .maximum_established()
    .unwrap_err();

    assert!(matches!(error, BehaviourConfigError::ZeroRequestStreams));
}

#[test]
fn a_connection_carries_every_request_both_peers_may_have_in_flight() {
    let protocols = SYNC_MAX_REQUEST_STREAMS_PER_CONNECTION
        + RELAY_MAX_REQUEST_STREAMS_PER_CONNECTION
        + BOOTSTRAP_MAX_REQUEST_STREAMS_PER_CONNECTION
        + ADDRESS_MAX_REQUEST_STREAMS_PER_CONNECTION;

    const { assert!(SYNC_MAX_REQUEST_STREAMS_PER_CONNECTION >= 2 * MAX_PENDING_SYNC_PER_PEER) };
    const {
        assert!(RELAY_MAX_REQUEST_STREAMS_PER_CONNECTION >= 2 * MAX_PENDING_RELAY_REQUESTS_PER_PEER)
    };
    assert!(protocols + 8 <= super::super::super::transport::DIRECT_MAX_MULTIPLEXED_STREAMS);
}

#[test]
fn relay_limits_are_shorter_and_independent() {
    let config = BehaviourConfig::default();

    assert!(config.relay_request_timeout < config.request_timeout);
    assert!(
        config.max_request_streams_per_connection + config.max_relay_request_streams_per_connection
            <= super::super::super::transport::DIRECT_MAX_MULTIPLEXED_STREAMS
    );
    assert_eq!(config.relay_request_timeout, RELAY_REQUEST_TIMEOUT);
    assert_eq!(
        config.max_relay_request_streams_per_connection,
        RELAY_MAX_REQUEST_STREAMS_PER_CONNECTION
    );
    assert!(config.maximum_established().is_ok());
}

#[test]
fn relay_timeouts_stay_below_sync_and_its_streams_leave_sync_room() {
    let timeout_error = BehaviourConfig {
        relay_request_timeout: SYNC_REQUEST_TIMEOUT,
        ..BehaviourConfig::default()
    }
    .maximum_established()
    .unwrap_err();
    assert!(matches!(
        timeout_error,
        BehaviourConfigError::RelayTimeoutNotShorter
    ));

    let streams_error = BehaviourConfig {
        max_relay_request_streams_per_connection:
            super::super::super::transport::DIRECT_MAX_MULTIPLEXED_STREAMS,
        ..BehaviourConfig::default()
    }
    .maximum_established()
    .unwrap_err();
    assert!(matches!(
        streams_error,
        BehaviourConfigError::RequestStreamsExceedConnection
    ));
}

#[test]
fn bootstrap_lane_requires_one_short_lived_stream() {
    let timeout_error = BehaviourConfig {
        bootstrap_responder: Some(BootstrapResponderConfig {
            request_timeout: Duration::ZERO,
            ..BootstrapResponderConfig::default()
        }),
        ..BehaviourConfig::default()
    }
    .maximum_established()
    .unwrap_err();
    assert!(matches!(
        timeout_error,
        BehaviourConfigError::ZeroBootstrapRequestTimeout
    ));

    let streams_error = BehaviourConfig {
        bootstrap_responder: Some(BootstrapResponderConfig {
            max_request_streams_per_connection: 2,
            ..BootstrapResponderConfig::default()
        }),
        ..BehaviourConfig::default()
    }
    .maximum_established()
    .unwrap_err();
    assert!(matches!(
        streams_error,
        BehaviourConfigError::InvalidBootstrapRequestStreams
    ));
}

#[test]
fn configured_connection_limits_are_retained() {
    let config = BehaviourConfig::with_connection_limits(false, 64, 16, 64, 16).unwrap();

    assert!(!config.enable_upnp);
    assert_eq!(config.max_pending_inbound, 64);
    assert_eq!(config.max_pending_outbound, 16);
    assert_eq!(config.max_established_inbound, 64);
    assert_eq!(config.max_established_outbound, 16);
    assert_eq!(config.maximum_established().unwrap(), 80);
}

#[test]
fn zero_pending_connection_limit_is_rejected() {
    let error = BehaviourConfig::with_connection_limits(true, 0, 8, 24, 8).unwrap_err();

    assert!(matches!(error, BehaviourConfigError::ZeroConnectionLimit));
}

#[test]
fn the_relay_service_is_off_unless_asked_for() {
    let key = identity::Keypair::generate_ed25519();
    let peer_id = PeerId::from(key.public());
    let build = |config| {
        let (_, relay_client) = relay::client::new(peer_id);
        Behaviour::new(
            &key,
            Hash384([10; 48]),
            test_wire_limits(),
            SwarmMetrics::new(),
            relay_client,
            config,
            book(),
        )
        .unwrap()
    };

    assert!(!build(BehaviourConfig::default()).relay_service.is_enabled());
    assert!(
        build(BehaviourConfig::default().with_relay_service(true))
            .relay_service
            .is_enabled()
    );
}
