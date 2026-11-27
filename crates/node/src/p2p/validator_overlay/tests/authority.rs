use super::*;
use libp2p::identity;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{ActiveValidator, CommitteeLimits};

const CHAIN_ID: Hash384 = Hash384([0x61; 48]);
const PROTOCOL_VERSION: u16 = 1;

fn endpoint(marker: u8, port: u16) -> ValidatorOverlayEndpoint {
    let peer = PeerId::from(identity::Keypair::generate_ed25519().public());
    ValidatorOverlayEndpoint::new(
        vec![marker; NODE_ID_BYTES],
        peer.to_bytes(),
        vec![
            ValidatorOverlayRoute::new(
                ValidatorOverlayHost::ipv4([198, 51, 100, marker]),
                port,
                ValidatorOverlayTransport::Tcp,
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn committee(endpoints: Vec<ValidatorOverlayEndpoint>) -> ActiveCommittee {
    let mut validators = endpoints
        .into_iter()
        .enumerate()
        .map(|(index, endpoint)| ActiveValidator {
            validator_id: Hash384([u8::try_from(index + 1).unwrap(); 48]),
            consensus_public_key: MlDsa65KeygenSeed::from_bytes(
                [u8::try_from(index + 1).unwrap(); 32],
            )
            .public_key()
            .to_bytes(),
            endpoint,
            weight: 100,
        })
        .collect::<Vec<_>>();
    validators.sort_by(|left, right| {
        right
            .weight
            .cmp(&left.weight)
            .then_with(|| left.validator_id.cmp(&right.validator_id))
    });
    ActiveCommittee::new(
        CHAIN_ID,
        PROTOCOL_VERSION,
        u128::try_from(validators.len()).unwrap() * 100,
        validators,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .unwrap()
}

#[test]
fn authority_uses_certified_committee_endpoints() {
    let committee = committee(vec![endpoint(1, 28703), endpoint(2, 28704)]);
    let authority = ValidatorOverlayAuthority::from_committee(&committee).unwrap();

    assert_eq!(authority.validator_set_id(), committee.validator_set_id());
    assert_eq!(authority.members_root(), committee.members_root().unwrap());
    assert_eq!(authority.members().len(), 2);
    let member = authority.members().first().unwrap();
    assert_eq!(
        authority
            .endpoint(member.peer_id())
            .unwrap()
            .node_identity(),
        member.node_identity()
    );
    assert_eq!(member.addresses().len(), 1);
}

#[test]
fn endpoint_changes_committee_members_root_without_changing_validator_set() {
    let first = committee(vec![endpoint(3, 28703)]);
    let second = committee(vec![endpoint(3, 28704)]);

    assert_eq!(first.validator_set_id(), second.validator_set_id());
    assert_ne!(
        first.members_root().unwrap(),
        second.members_root().unwrap()
    );
}
