use crate::OperationView;
use tenrai_primitives::{AddressNetwork, SpendLock};
use tenrai_wire::{
    NativeOperation, ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute,
};

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([198, 51, 100, marker]), 4_200)
                .unwrap(),
        ],
    )
    .unwrap()
}

#[test]
fn staking_operation_views_expose_the_committed_overlay_endpoint() {
    let endpoint = endpoint(51);
    let lock = SpendLock::for_mldsa65(&[7; 1_952]);
    let register = NativeOperation::Register {
        consensus_public_key: [8; 1_952],
        endpoint: endpoint.clone(),
        owner_lock: lock,
        reward_lock: lock,
        self_bond_amount: 900,
        commission_bps: 100,
    };
    let rotate = NativeOperation::Rotate {
        validator_id: tenrai_primitives::Hash384([9; 48]),
        expected_owner_nonce: 3,
        new_consensus_public_key: [10; 1_952],
        endpoint: endpoint.clone(),
    };
    let commission = NativeOperation::Commission {
        validator_id: tenrai_primitives::Hash384([11; 48]),
        expected_owner_nonce: 4,
        commission_bps: 325,
    };
    let endpoint_change = NativeOperation::Endpoint {
        validator_id: tenrai_primitives::Hash384([12; 48]),
        expected_owner_nonce: 5,
        expected_consensus_key_version: 6,
        consensus_public_key: [13; 1_952],
        endpoint: endpoint.clone(),
    };

    let register = serde_json::to_value(OperationView::from_operation(
        &register,
        AddressNetwork::Testnet,
    ))
    .unwrap();
    let rotate = serde_json::to_value(OperationView::from_operation(
        &rotate,
        AddressNetwork::Testnet,
    ))
    .unwrap();
    let commission = serde_json::to_value(OperationView::from_operation(
        &commission,
        AddressNetwork::Testnet,
    ))
    .unwrap();
    let endpoint_change = serde_json::to_value(OperationView::from_operation(
        &endpoint_change,
        AddressNetwork::Testnet,
    ))
    .unwrap();
    let expected = hex::encode(endpoint.canonical_bytes());

    assert_eq!(register["data"]["overlay_endpoint_hex"], expected);
    assert_eq!(register["data"]["commission_bps"], 100);
    assert_eq!(rotate["data"]["overlay_endpoint_hex"], expected);
    assert_eq!(commission["type"], "commission");
    assert_eq!(commission["data"]["commission_bps"], 325);
    assert_eq!(endpoint_change["type"], "endpoint");
    assert_eq!(endpoint_change["data"]["expected_consensus_key_version"], 6);
    assert_eq!(endpoint_change["data"]["overlay_endpoint_hex"], expected);
}
