use super::*;
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead};

fn work_id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn finalized_cut(work_ids: &[Hash384]) -> (DecodedFinalizedHeadRecord, CutCommitment) {
    let chain_id = Hash384([1; 48]);
    let protocol_version = 7;
    let height = 42;
    let previous_cut_id = Hash384([2; 48]);
    let set = ExecutionSet::new(work_ids.to_vec()).unwrap();
    let commitment = CutCommitment::new(
        chain_id,
        protocol_version,
        height,
        height,
        previous_cut_id,
        set.execution_id(chain_id, protocol_version, height, previous_cut_id),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        tenrai_traidag::ParentPrecommitReceipt::not_sampled().id(),
    );
    let mut bytes = [0; FINALIZED_HEAD_RECORD_BYTES];
    bytes[0..48].copy_from_slice(chain_id.as_bytes());
    bytes[48..50].copy_from_slice(&protocol_version.to_be_bytes());
    bytes[50..58].copy_from_slice(&height.to_be_bytes());
    bytes[58..66].copy_from_slice(&commitment.pacing_slot().to_be_bytes());
    bytes[66..114].copy_from_slice(commitment.id().as_bytes());
    bytes[114..162].copy_from_slice(commitment.post_state_root().as_bytes());
    bytes[162..210].copy_from_slice(commitment.validator_set_id().as_bytes());
    bytes[210..258].copy_from_slice(commitment.params_hash().as_bytes());
    (FinalizedHead::decode_record(&bytes).unwrap(), commitment)
}

fn record() -> (
    CutExecutionRecord,
    DecodedFinalizedHeadRecord,
    CutCommitment,
) {
    let work_ids = [work_id(3), work_id(8), work_id(12)];
    let (finalized, cut) = finalized_cut(&work_ids);
    (
        CutExecutionRecord::from_finalized_cut(
            finalized,
            cut,
            work_ids.to_vec(),
            MAX_CUT_EXECUTION_WORK_IDS,
        )
        .unwrap(),
        finalized,
        cut,
    )
}

#[test]
fn record_round_trips_and_binds_the_finalized_cut() {
    let (record, finalized, cut) = record();
    let encoded = record.encode();

    assert_eq!(
        encoded.len(),
        CUT_EXECUTION_RECORD_PREFIX_BYTES + 3 * CUT_EXECUTION_RECORD_WORK_ID_BYTES
    );
    assert_eq!(&encoded[0..2], &CUT_EXECUTION_RECORD_VERSION.to_be_bytes());
    assert_eq!(
        CutExecutionRecord::decode_for_finalized_cut(
            &encoded,
            finalized,
            cut,
            MAX_CUT_EXECUTION_WORK_IDS,
        ),
        Ok(record.clone())
    );
    assert_eq!(
        record.require_finalized_cut(finalized, cut, MAX_CUT_EXECUTION_WORK_IDS),
        Ok(())
    );
    assert_ne!(record.commitment(), Hash384::ZERO);
}

#[test]
fn decoder_rejects_unsorted_and_duplicate_work_ids() {
    let (record, _, _) = record();
    let mut unsorted = record.encode();
    let first = CUT_EXECUTION_RECORD_PREFIX_BYTES;
    let second = first + CUT_EXECUTION_RECORD_WORK_ID_BYTES;
    let left: [u8; CUT_EXECUTION_RECORD_WORK_ID_BYTES] =
        unsorted[first..second].try_into().unwrap();
    let right: [u8; CUT_EXECUTION_RECORD_WORK_ID_BYTES] = unsorted
        [second..second + CUT_EXECUTION_RECORD_WORK_ID_BYTES]
        .try_into()
        .unwrap();
    unsorted[first..second].copy_from_slice(&right);
    unsorted[second..second + CUT_EXECUTION_RECORD_WORK_ID_BYTES].copy_from_slice(&left);
    assert_eq!(
        CutExecutionRecord::decode(&unsorted, MAX_CUT_EXECUTION_WORK_IDS),
        Err(CutExecutionRecordError::NotSorted)
    );

    let mut duplicate = record.encode();
    let first: [u8; CUT_EXECUTION_RECORD_WORK_ID_BYTES] = duplicate
        [CUT_EXECUTION_RECORD_PREFIX_BYTES
            ..CUT_EXECUTION_RECORD_PREFIX_BYTES + CUT_EXECUTION_RECORD_WORK_ID_BYTES]
        .try_into()
        .unwrap();
    duplicate[CUT_EXECUTION_RECORD_PREFIX_BYTES + CUT_EXECUTION_RECORD_WORK_ID_BYTES
        ..CUT_EXECUTION_RECORD_PREFIX_BYTES + 2 * CUT_EXECUTION_RECORD_WORK_ID_BYTES]
        .copy_from_slice(&first);
    assert_eq!(
        CutExecutionRecord::decode(&duplicate, MAX_CUT_EXECUTION_WORK_IDS),
        Err(CutExecutionRecordError::Duplicate)
    );
}

#[test]
fn record_detects_commitment_and_finalized_head_tampering() {
    let (record, finalized, cut) = record();
    let mut root_tampered = record.encode();
    root_tampered[106] ^= 1;
    assert_eq!(
        CutExecutionRecord::decode(&root_tampered, MAX_CUT_EXECUTION_WORK_IDS),
        Err(CutExecutionRecordError::ExecutionRootMismatch)
    );

    let mut execution_tampered = record.encode();
    execution_tampered[58] ^= 1;
    let decoded =
        CutExecutionRecord::decode(&execution_tampered, MAX_CUT_EXECUTION_WORK_IDS).unwrap();
    assert_eq!(
        decoded.require_finalized_cut(finalized, cut, MAX_CUT_EXECUTION_WORK_IDS),
        Err(CutExecutionRecordError::ExecutionIdMismatch)
    );

    let mut cut_tampered = record.encode();
    cut_tampered[10] ^= 1;
    let decoded = CutExecutionRecord::decode(&cut_tampered, MAX_CUT_EXECUTION_WORK_IDS).unwrap();
    assert_eq!(
        decoded.require_finalized_cut(finalized, cut, MAX_CUT_EXECUTION_WORK_IDS),
        Err(CutExecutionRecordError::FinalizedCutMismatch)
    );
}

#[test]
fn decoder_applies_the_active_execution_cap() {
    let (record, finalized, cut) = record();
    let encoded = record.encode();
    assert_eq!(
        CutExecutionRecord::decode(&encoded, 2),
        Err(CutExecutionRecordError::WorkIdLimit {
            count: 3,
            maximum: 2,
        })
    );
    assert_eq!(
        record.require_finalized_cut(finalized, cut, 2),
        Err(CutExecutionRecordError::WorkIdLimit {
            count: 3,
            maximum: 2,
        })
    );
    assert_eq!(
        CutExecutionRecord::decode(&encoded, MAX_CUT_EXECUTION_WORK_IDS + 1),
        Err(CutExecutionRecordError::InvalidWorkIdLimit)
    );
}

#[test]
fn every_network_stores_a_cut_that_executes_its_cap() {
    for network in [
        tenrai_traidag::Network::Mainnet,
        tenrai_traidag::Network::Testnet,
        tenrai_traidag::Network::Testnet100,
        tenrai_traidag::Network::Development,
    ] {
        let work_ids: Vec<_> = (1..=network.params().execution_block_cap)
            .map(|index| {
                let mut bytes = [0; 48];
                bytes[..4].copy_from_slice(&index.to_be_bytes());
                Hash384(bytes)
            })
            .collect();
        let (finalized, cut) = finalized_cut(&work_ids);
        let record = CutExecutionRecord::from_finalized_cut(
            finalized,
            cut,
            work_ids,
            MAX_CUT_EXECUTION_WORK_IDS,
        )
        .unwrap_or_else(|error| panic!("{network:?}: {error}"));
        assert_eq!(
            CutExecutionRecord::decode(&record.encode(), MAX_CUT_EXECUTION_WORK_IDS),
            Ok(record)
        );
    }
}
