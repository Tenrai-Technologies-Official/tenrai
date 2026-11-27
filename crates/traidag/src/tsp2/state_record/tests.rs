use super::super::private_note_log::Tsp2PrivateNoteLogEntry;
use super::*;
use crate::{
    AvailabilityQueue, ValueRoot,
    tsp2::{TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2NullifierSet, Tsp2PrivateNoteLogState},
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn private_note_log_state() -> Tsp2PrivateNoteLogState {
    Tsp2PrivateNoteLogState::empty()
}

fn extension(private_note_log_state: &Tsp2PrivateNoteLogState) -> Tsp2StateExtension {
    Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        private_note_log_state.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        crate::tsp2::lane::Tsp2LaneState::empty().root(),
        crate::tsp2::Tsp2RecipientRegistryBundle::empty().root(),
        hash(33),
    )
    .unwrap()
}

fn finalized_state(
    extension: Tsp2StateExtension,
    height: u64,
    params_marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        7,
        height,
        ValueRoot::new(hash(20), 21),
        hash(22),
        AvailabilityQueue::empty_root(),
        hash(23),
        hash(24),
        hash(25),
        hash(26),
        hash(27),
        hash(28),
        hash(29),
        hash(30),
        hash(31),
        hash(32),
        hash(34),
        extension.root(),
        hash(params_marker),
    )
}

fn finalized_head(state: StateCommitment, cut_marker: u8) -> FinalizedHead {
    FinalizedHead::test_head(
        hash(40),
        state.protocol_version(),
        state.height(),
        hash(cut_marker),
        state.root(),
        hash(41),
        state.params_hash(),
    )
}

fn record() -> (Tsp2StateRecord, FinalizedHead, StateCommitment) {
    let private_note_log_state = private_note_log_state();
    let extension = extension(&private_note_log_state);
    let state = finalized_state(extension, 42, 34);
    let head = finalized_head(state, 1);
    let record =
        Tsp2StateRecord::for_finalized_state(head, &state, extension, private_note_log_state)
            .unwrap();
    (record, head, state)
}

#[test]
fn record_round_trips_in_one_fixed_canonical_layout() {
    let (record, head, state) = record();
    let bytes = record.canonical_bytes();

    assert_eq!(TSP2_STATE_RECORD_BYTES, 6_866);
    assert_eq!(bytes.len(), TSP2_STATE_RECORD_BYTES);
    assert_eq!(&bytes[..2], &TSP2_STATE_RECORD_VERSION.to_be_bytes());
    assert_eq!(&bytes[2..4], &record.protocol_version().to_be_bytes());
    assert_eq!(&bytes[4..52], record.chain_id().as_bytes());
    assert_eq!(&bytes[52..100], record.rules_hash().as_bytes());
    assert_eq!(&bytes[100..108], &record.height().to_be_bytes());
    assert_eq!(&bytes[108..156], record.cut_id().as_bytes());
    assert_eq!(&bytes[156..204], record.state_root().as_bytes());
    assert_eq!(
        &bytes[204..252],
        record.extension_descriptor_digest().as_bytes()
    );
    assert_eq!(
        &bytes[252..252 + TSP2_STATE_EXTENSION_BYTES],
        &record.extension().canonical_bytes()
    );
    let log_offset = 252 + TSP2_STATE_EXTENSION_BYTES;
    assert_eq!(
        &bytes[log_offset..],
        &record.private_note_log_state().canonical_bytes()
    );
    assert_eq!(
        Tsp2StateRecord::decode_for_finalized_state(&bytes, head, &state),
        Ok(record.clone())
    );
    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(&bytes)
            .unwrap()
            .authenticate_against_finalized_state(head, &state),
        Ok(record)
    );
}

#[test]
fn record_rejects_noncanonical_outer_or_private_note_log_data() {
    let (record, _, _) = record();

    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(
            &record.canonical_bytes()[..TSP2_STATE_RECORD_BYTES - 1]
        ),
        Err(Tsp2StateRecordError::WrongLength)
    );
    let mut previous = [0_u8; 3_798];
    previous[..2].copy_from_slice(&TSP2_STATE_RECORD_VERSION.to_be_bytes());
    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(&previous),
        Err(Tsp2StateRecordError::WrongLength)
    );

    let mut wrong_version = record.canonical_bytes();
    wrong_version[..2].copy_from_slice(&3_u16.to_be_bytes());
    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(&wrong_version),
        Err(Tsp2StateRecordError::UnsupportedVersion(3))
    );

    let mut wrong_descriptor = record.canonical_bytes();
    wrong_descriptor[204] ^= 1;
    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(&wrong_descriptor),
        Err(Tsp2StateRecordError::ExtensionDescriptorMismatch)
    );

    let mut zero_chain = record.canonical_bytes();
    zero_chain[4..52].fill(0);
    assert_eq!(
        Tsp2UntrustedStateRecord::from_bytes(&zero_chain),
        Err(Tsp2StateRecordError::ZeroChainId)
    );

    let mut altered_tree = record.canonical_bytes();
    let private_log_offset = 252 + TSP2_STATE_EXTENSION_BYTES;
    let tree_root_offset = private_log_offset + 50 + 2 + 48 + 1 + 1;
    altered_tree[tree_root_offset] ^= 1;
    assert!(matches!(
        Tsp2UntrustedStateRecord::from_bytes(&altered_tree),
        Err(Tsp2StateRecordError::PrivateNoteLog(_))
    ));
}

#[test]
fn record_requires_the_compact_private_note_log_commitment_in_its_extension() {
    let (record, _, _) = record();
    let mut advanced = record.private_note_log_state().clone();
    advanced
        .append(
            Tsp2PrivateNoteLogEntry::new(
                hash(90),
                hash(91),
                crate::tsp2::tsp2_test_creation_lineage(90),
            )
            .unwrap(),
        )
        .unwrap();

    assert_eq!(
        Tsp2StateRecord::new(
            Tsp2RecordIdentity {
                chain_id: record.chain_id(),
                rules_hash: record.rules_hash(),
                protocol_version: record.protocol_version(),
                height: record.height(),
                cut_id: record.cut_id(),
                state_root: record.state_root(),
            },
            record.extension(),
            advanced,
        ),
        Err(Tsp2StateRecordError::PrivateNoteLogStateRootMismatch)
    );
}

#[test]
fn record_requires_the_exact_finalized_state_binding() {
    let (record, head, state) = record();
    assert_eq!(
        record.validate_against_finalized_state(head, &state),
        Ok(())
    );

    let other_head = FinalizedHead::test_head(
        head.chain_id(),
        head.protocol_version(),
        head.height(),
        hash(99),
        head.state_root(),
        hash(41),
        head.params_hash(),
    );
    assert_eq!(
        record.validate_against_finalized_state(other_head, &state),
        Err(Tsp2StateRecordError::CutIdMismatch)
    );

    let other_state = finalized_state(record.extension(), state.height() + 1, 34);
    assert_eq!(
        record.validate_against_finalized_state(head, &other_state),
        Err(Tsp2StateRecordError::FinalizedHeightMismatch)
    );
}

#[test]
fn structurally_valid_raw_record_requires_local_finality_authentication() {
    let (record, authenticated_head, authenticated_state) = record();

    let mut forged_log = record.private_note_log_state().clone();
    forged_log
        .append(
            Tsp2PrivateNoteLogEntry::new(
                hash(90),
                hash(91),
                crate::tsp2::tsp2_test_creation_lineage(90),
            )
            .unwrap(),
        )
        .unwrap();
    let forged_extension = extension(&forged_log);
    let forged_state = finalized_state(forged_extension, authenticated_state.height(), 34);
    let forged_head = FinalizedHead::test_head(
        authenticated_head.chain_id(),
        forged_state.protocol_version(),
        forged_state.height(),
        authenticated_head.cut_id(),
        forged_state.root(),
        hash(41),
        forged_state.params_hash(),
    );
    let forged_record = Tsp2StateRecord::for_finalized_state(
        forged_head,
        &forged_state,
        forged_extension,
        forged_log,
    )
    .unwrap();
    let forged_bytes = forged_record.canonical_bytes();

    let decoded = Tsp2UntrustedStateRecord::from_bytes(&forged_bytes).unwrap();
    assert_eq!(
        decoded.authenticate_against_finalized_state(authenticated_head, &authenticated_state),
        Err(Tsp2StateRecordError::StateRootMismatch)
    );
    assert_eq!(
        Tsp2StateRecord::decode_for_finalized_state(
            &forged_bytes,
            authenticated_head,
            &authenticated_state,
        ),
        Err(Tsp2StateRecordError::StateRootMismatch)
    );
}
