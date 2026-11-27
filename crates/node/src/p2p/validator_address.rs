mod book;
mod record;
mod wire;

pub(crate) use book::{AddressBook, Offered};
pub(crate) use record::{AddressKind, AddressRecord, RecordFields, address_kind, unix_now};
pub(crate) use wire::{AddressCodec, AddressRequest, AddressResponse, MAX_RECORDS_PER_MESSAGE};

use libp2p::StreamProtocol;
use tenrai_primitives::Hash384;

pub(crate) const MAX_RECORD_LIFETIME_SECS: u64 = 2 * 60 * 60;
pub(crate) const RECORD_LIFETIME_SECS: u64 = 60 * 60;
pub(crate) const MAX_CLOCK_SKEW_SECS: u64 = 10 * 60;
/// Per validator, on the records' own clock; stops record floods.
pub(crate) const MIN_RECORD_INTERVAL_SECS: u64 = 10;

pub(crate) fn protocol_for_chain(chain_id: Hash384) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!(
        "/tenrai/{chain_id}/validator-address/{}",
        super::P2P_WIRE_VERSION
    ))
    .expect("Tenrai protocol names always start with a slash")
}

#[cfg(test)]
pub(crate) fn test_committee(
    chain_id: Hash384,
    members: &[(
        Hash384,
        crate::p2p::node_auth::NodeIdentityId,
        libp2p::PeerId,
    )],
) -> tenrai_traidag::ActiveCommittee {
    use tenrai_auth::MlDsa65KeygenSeed;
    use tenrai_traidag::{
        ActiveCommittee, ActiveValidator, CommitteeLimits, ValidatorOverlayEndpoint,
    };

    let mut validators = members
        .iter()
        .map(|(validator_id, identity, peer)| ActiveValidator {
            validator_id: *validator_id,
            consensus_public_key: MlDsa65KeygenSeed::from_bytes(
                validator_id.0[..32].try_into().unwrap(),
            )
            .public_key()
            .to_bytes(),
            endpoint: ValidatorOverlayEndpoint::new(
                identity.to_bytes().to_vec(),
                peer.to_bytes(),
                Vec::new(),
            )
            .unwrap(),
            weight: 100,
        })
        .collect::<Vec<_>>();
    validators.sort_by_key(|validator| validator.validator_id);
    ActiveCommittee::new(
        chain_id,
        1,
        100 * u128::try_from(validators.len()).unwrap(),
        validators,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .unwrap()
}
