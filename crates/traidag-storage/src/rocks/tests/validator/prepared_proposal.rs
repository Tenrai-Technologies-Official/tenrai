use super::{PreparedProposalSlot, TraiDagStore, ValidatorJournalError, schema};
use crate::{
    StoreIdentity,
    certified_record::test_availability_receipt,
    rocks::test_support::{remove_test_directory, test_directory},
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityBatchLimits, CutCandidate, CutCommitment, CutTransitionProof,
    ParentPrecommitReceipt, Proposal, ProposalBody, ProposalEnvelope, ProposalEnvelopeLimits,
    ProposalEnvelopeParts, StateCommitment, ValueRoot, no_transition_id,
};

const PROTOCOL_VERSION: u16 = 1;
const VALIDATOR_SET_ID: Hash384 = Hash384([4; 48]);

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(hash(1), hash(2), hash(3)).unwrap()
}

fn limits() -> ProposalEnvelopeLimits {
    ProposalEnvelopeLimits::new(
        3,
        AvailabilityBatchLimits {
            max_entries: 0,
            max_encoded_bytes: 0,
            max_logical_mass: 0,
            max_authorizations: 0,
        },
        1,
        10_000,
        2,
        2,
    )
}

fn envelope(identity: StoreIdentity, height: u64, view: u64, marker: u8) -> ProposalEnvelope {
    let previous_cut_id = hash(marker.wrapping_add(14));
    let availability_receipt = test_availability_receipt(
        identity.chain_id(),
        PROTOCOL_VERSION,
        identity.params_hash(),
        height.checked_sub(1).unwrap(),
        previous_cut_id,
        VALIDATOR_SET_ID,
        height,
    );
    let state = StateCommitment::new(
        PROTOCOL_VERSION,
        height,
        ValueRoot::new(hash(marker), u128::from(marker) + 1),
        hash(marker.wrapping_add(1)),
        tenrai_traidag::AvailabilityQueue::empty_root(),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        hash(marker.wrapping_add(4)),
        hash(marker.wrapping_add(5)),
        hash(marker.wrapping_add(6)),
        hash(marker.wrapping_add(7)),
        hash(marker.wrapping_add(8)),
        hash(marker.wrapping_add(9)),
        hash(marker.wrapping_add(10)),
        hash(marker.wrapping_add(11)),
        hash(marker.wrapping_add(12)),
        hash(marker.wrapping_add(13)),
        identity.params_hash(),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            identity.chain_id(),
            PROTOCOL_VERSION,
            height,
            height,
            previous_cut_id,
            hash(marker.wrapping_add(15)),
            hash(marker.wrapping_add(16)),
            state.root(),
            VALIDATOR_SET_ID,
            identity.params_hash(),
            no_transition_id(),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
    let body = ProposalBody::new(
        identity.chain_id(),
        PROTOCOL_VERSION,
        VALIDATOR_SET_ID,
        height,
        view,
        candidate.id(),
        None,
        Hash384::ZERO,
    )
    .unwrap();
    let proposal = Proposal::sign(
        body,
        0,
        &MlDsa65KeygenSeed::from_bytes([marker; 32]),
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    ProposalEnvelope::new(
        ProposalEnvelopeParts {
            proposal,
            candidate,
            parent_precommit_receipt: ParentPrecommitReceipt::not_sampled(),
            transition: CutTransitionProof::ordinary(),
            registration_ids: vec![hash(marker.wrapping_add(17))],
            availability_receipt,
            polc: None,
        },
        limits(),
    )
    .unwrap()
}

fn slot(envelope: &ProposalEnvelope) -> PreparedProposalSlot {
    PreparedProposalSlot::from_body(envelope.proposal().body())
}

fn key(chain_id: Hash384, slot: PreparedProposalSlot) -> Vec<u8> {
    let mut key = Vec::with_capacity(114);
    key.extend_from_slice(chain_id.as_bytes());
    key.extend_from_slice(&slot.protocol_version().to_be_bytes());
    key.extend_from_slice(slot.validator_set_id().as_bytes());
    key.extend_from_slice(&slot.height().to_be_bytes());
    key.extend_from_slice(&slot.view().to_be_bytes());
    key
}

#[test]
fn prepared_proposal_survives_restart_and_refuses_a_conflicting_slot() {
    let path = test_directory("prepared-proposal-restart");
    let first = envelope(identity(), 7, 2, 8);
    let conflicting = envelope(identity(), 7, 2, 9);
    let slot = slot(&first);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.record_prepared_proposal(&first, limits()).unwrap();
    store.record_prepared_proposal(&first, limits()).unwrap();
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(
        store.prepared_proposal(slot, limits()).unwrap(),
        Some(first)
    );
    assert!(matches!(
        store.record_prepared_proposal(&conflicting, limits()),
        Err(ValidatorJournalError::PreparedProposalConflict)
    ));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn prepared_proposals_clear_a_finalized_height_in_one_batch() {
    let path = test_directory("prepared-proposal-clear");
    let first = envelope(identity(), 9, 1, 10);
    let second = envelope(identity(), 9, 2, 11);
    let next = envelope(identity(), 10, 0, 12);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store.record_prepared_proposal(&first, limits()).unwrap();
    store.record_prepared_proposal(&second, limits()).unwrap();
    store.record_prepared_proposal(&next, limits()).unwrap();

    assert!(matches!(
        store.clear_prepared_proposals_for_height(9, 1, limits()),
        Err(ValidatorJournalError::PreparedProposalClearLimit)
    ));
    assert_eq!(
        store
            .clear_prepared_proposals_for_height(9, 2, limits())
            .unwrap(),
        2
    );
    assert_eq!(
        store.prepared_proposal(slot(&first), limits()).unwrap(),
        None
    );
    assert_eq!(
        store.prepared_proposal(slot(&second), limits()).unwrap(),
        None
    );
    assert_eq!(
        store.prepared_proposal(slot(&next), limits()).unwrap(),
        Some(next)
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn prepared_proposal_records_reject_foreign_and_tampered_data() {
    let path = test_directory("prepared-proposal-integrity");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let foreign_identity = StoreIdentity::new(hash(31), hash(32), hash(33)).unwrap();
    assert!(matches!(
        store.record_prepared_proposal(&envelope(foreign_identity, 4, 0, 34), limits()),
        Err(ValidatorJournalError::WrongChain)
    ));

    let valid = envelope(identity(), 4, 0, 35);
    let valid_slot = slot(&valid);
    store.record_prepared_proposal(&valid, limits()).unwrap();
    let column = store.cf(schema::CF_VALIDATOR_PREPARED_PROPOSAL).unwrap();
    let mut record = store
        .db
        .get_cf(&column, key(identity().chain_id(), valid_slot))
        .unwrap()
        .unwrap();
    record[115] ^= 1;
    store
        .db
        .put_cf(&column, key(identity().chain_id(), valid_slot), record)
        .unwrap();
    assert!(matches!(
        store.prepared_proposal(valid_slot, limits()),
        Err(ValidatorJournalError::MalformedPreparedProposal)
    ));
    drop(column);
    drop(store);
    remove_test_directory(path);
}
