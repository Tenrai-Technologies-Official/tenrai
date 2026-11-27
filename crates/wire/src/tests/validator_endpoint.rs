use crate::{
    CanonicalDecodeError, Decoder, ValidatorOverlayEndpoint, ValidatorOverlayEndpointError,
    ValidatorOverlayHost, ValidatorOverlayRoute,
};

fn route(marker: u8) -> ValidatorOverlayRoute {
    ValidatorOverlayRoute::tcp(
        ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
        4_000 + marker as u16,
    )
    .unwrap()
}

fn peer_id(marker: u8) -> Vec<u8> {
    let mut bytes = vec![0, 32];
    bytes.extend([marker; 32]);
    bytes
}

fn endpoint(routes: Vec<ValidatorOverlayRoute>) -> ValidatorOverlayEndpoint {
    ValidatorOverlayEndpoint::new(vec![7; 32], peer_id(8), routes).unwrap()
}

#[test]
fn endpoint_round_trips_with_canonical_routes() {
    let endpoint = endpoint(vec![route(1), route(2)]);
    let bytes = endpoint.canonical_bytes();

    assert_eq!(
        ValidatorOverlayEndpoint::from_canonical_bytes(&bytes),
        Ok(endpoint)
    );
}

#[test]
fn endpoint_rejects_reordered_or_repeated_routes() {
    assert_eq!(
        ValidatorOverlayEndpoint::new(vec![7; 32], peer_id(8), vec![route(2), route(1)]),
        Err(ValidatorOverlayEndpointError::RouteOrder)
    );
    assert_eq!(
        ValidatorOverlayEndpoint::new(vec![7; 32], peer_id(8), vec![route(1), route(1)]),
        Err(ValidatorOverlayEndpointError::RouteOrder)
    );
}

#[test]
fn operator_routes_are_sorted_without_accepting_duplicates() {
    let canonical =
        ValidatorOverlayEndpoint::canonicalized(vec![7; 32], peer_id(8), vec![route(2), route(1)])
            .unwrap();
    assert_eq!(canonical.routes(), &[route(1), route(2)]);

    assert_eq!(
        ValidatorOverlayEndpoint::canonicalized(vec![7; 32], peer_id(8), vec![route(1), route(1)]),
        Err(ValidatorOverlayEndpointError::RouteOrder)
    );
}

#[test]
fn endpoint_requires_a_canonical_peer_identifier() {
    assert_eq!(
        ValidatorOverlayEndpoint::new(vec![7; 32], vec![8; 32], vec![route(1)]),
        Err(ValidatorOverlayEndpointError::PeerId)
    );
    assert_eq!(
        ValidatorOverlayEndpoint::new(vec![7; 32], vec![0x80, 0, 32], vec![route(1)]),
        Err(ValidatorOverlayEndpointError::PeerId)
    );
}

#[test]
fn endpoint_rejects_noncanonical_dns_and_trailing_bytes() {
    assert_eq!(
        ValidatorOverlayHost::dns("Validator.Example"),
        Err(ValidatorOverlayEndpointError::Dns)
    );
    assert_eq!(
        ValidatorOverlayHost::dns("192.0.2.1"),
        Err(ValidatorOverlayEndpointError::Dns)
    );

    let mut bytes = endpoint(vec![route(1)]).canonical_bytes();
    bytes.push(0);
    assert_eq!(
        ValidatorOverlayEndpoint::from_canonical_bytes(&bytes),
        Err(ValidatorOverlayEndpointError::Decode(
            CanonicalDecodeError::TrailingBytes
        ))
    );

    let mut decoder = Decoder::new(&bytes);
    assert!(ValidatorOverlayEndpoint::decode(&mut decoder).is_ok());
    assert_eq!(
        decoder.ensure_finished(),
        Err(CanonicalDecodeError::TrailingBytes)
    );
}

#[test]
fn an_unreachable_validator_registers_no_routes() {
    let endpoint = endpoint(Vec::new());
    let bytes = endpoint.canonical_bytes();

    assert_eq!(
        ValidatorOverlayEndpoint::from_canonical_bytes(&bytes),
        Ok(endpoint)
    );
    assert_eq!(
        ValidatorOverlayEndpoint::new(
            vec![7; 32],
            peer_id(8),
            (1..=5).map(route).collect::<Vec<_>>()
        ),
        Err(ValidatorOverlayEndpointError::RouteCount)
    );
}
