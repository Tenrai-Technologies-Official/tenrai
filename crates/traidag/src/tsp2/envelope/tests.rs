use super::*;
use crate::tsp2::{
    Tsp2NoteNullifier, Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput, Tsp2SuiteBinding,
    Tsp2SuiteDescriptor, Tsp2TransferIntentNonce,
};
use tenrai_primitives::Hash384;

const TEST_MAX_PROOF_BYTES: u64 = 64;
const TEST_BELOW_MAX_PROOF_BYTES: u64 = TEST_MAX_PROOF_BYTES - 1;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn binding() -> Tsp2SuiteBinding {
    Tsp2SuiteBinding::new(
        Tsp2SuiteDescriptor::new(
            1,
            4,
            0x0101,
            0x0102,
            0x0103,
            hash(1),
            hash(2),
            hash(3),
            hash(4),
            hash(5),
            hash(6),
        )
        .unwrap(),
    )
    .unwrap()
}

fn capsule(suite_binding_digest: Hash384, marker: u8) -> Tsp2Capsule {
    let mut bytes = [marker; TSP2_CAPSULE_BYTES];
    bytes[..2].copy_from_slice(&super::super::capsule::TSP2_CAPSULE_VERSION.to_be_bytes());
    bytes[2..4].copy_from_slice(&super::super::capsule::TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    bytes[4..52].copy_from_slice(suite_binding_digest.as_bytes());
    Tsp2Capsule::from_canonical_bytes(&bytes).unwrap()
}

fn fixture(proof: Vec<u8>) -> Tsp2ArtifactFrame {
    let chain_id = hash(0x11);
    let suite = binding();
    let capsules = [capsule(suite.digest(), 0xa1), capsule(suite.digest(), 0xb2)];
    let creation_context =
        Tsp2NoteCommitmentContext::from_captured_namespace(chain_id, suite.digest()).unwrap();
    let first_commitment = hash(0x31);
    let second_commitment = hash(0x32);
    let first_digest = capsules[0]
        .digest(Tsp2CapsuleContext::new(creation_context, first_commitment).unwrap())
        .unwrap();
    let second_digest = capsules[1]
        .digest(Tsp2CapsuleContext::new(creation_context, second_commitment).unwrap())
        .unwrap();
    let statement = Tsp2PublicTransferStatement::new(
        chain_id,
        hash(0x12),
        suite,
        hash(0x13),
        4,
        40,
        42,
        9_000,
        Tsp2TransferIntentNonce::from_bytes([0x14; 32]).unwrap(),
        Tsp2PublicTransferAnchor::new(41, hash(0x15), hash(0x16), hash(0x17)).unwrap(),
        [
            Tsp2NoteNullifier::from_hash384(hash(0x21)).unwrap(),
            Tsp2NoteNullifier::from_hash384(hash(0x22)).unwrap(),
        ],
        [
            Tsp2PublicTransferOutput::new(first_commitment, first_digest).unwrap(),
            Tsp2PublicTransferOutput::new(second_commitment, second_digest).unwrap(),
        ],
    )
    .unwrap();
    Tsp2ArtifactFrame::new(statement, capsules, proof, TEST_MAX_PROOF_BYTES).unwrap()
}

#[test]
fn frame_round_trips_with_one_fixed_prefix_and_redacted_debug_output() {
    let frame = fixture(vec![0x5a; 17]);
    let bytes = frame.canonical_bytes();
    assert_eq!(bytes.len(), TSP2_ARTIFACT_FRAME_FIXED_BYTES + 17);
    assert_eq!(frame.canonical_len(), u64::try_from(bytes.len()).unwrap());
    assert_eq!(frame.proof_len(), 17);
    assert_eq!(frame.proof_bytes(), &[0x5a; 17]);
    assert_eq!(
        Tsp2ArtifactFrame::from_canonical_bytes(&bytes, TEST_MAX_PROOF_BYTES)
            .unwrap()
            .canonical_bytes(),
        bytes
    );
    let debug = format!("{frame:?}");
    assert!(debug.contains("proof_bytes: 17"));
    assert!(!debug.contains("5a5a5a"));
}

#[test]
fn frame_rejects_every_truncation_and_all_trailing_bytes() {
    let frame = fixture(vec![0x5a; 17]);
    let bytes = frame.canonical_bytes();
    for length in 0..bytes.len() {
        assert!(
            Tsp2ArtifactFrame::from_canonical_bytes(&bytes[..length], TEST_MAX_PROOF_BYTES)
                .is_err()
        );
    }

    let mut trailing = bytes;
    trailing.push(0);
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&trailing, TEST_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::Decode(
            CanonicalDecodeError::TrailingBytes
        ))
    ));
}

#[test]
fn frame_enforces_the_locally_resolved_proof_cap_and_nonempty_proof() {
    let proof = vec![0x5a; TEST_MAX_PROOF_BYTES as usize];
    let frame = fixture(proof);
    let bytes = frame.canonical_bytes();
    assert!(Tsp2ArtifactFrame::from_canonical_bytes(&bytes, TEST_MAX_PROOF_BYTES).is_ok());
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&bytes, TEST_BELOW_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::ProofLengthExceedsLimit {
            declared: TEST_MAX_PROOF_BYTES,
            maximum: TEST_BELOW_MAX_PROOF_BYTES,
        })
    ));
    assert!(matches!(
        Tsp2ArtifactFrame::new(
            frame.statement(),
            frame.capsules().clone(),
            Vec::new(),
            TEST_MAX_PROOF_BYTES,
        ),
        Err(Tsp2ArtifactFrameError::EmptyProof)
    ));
}

#[test]
fn frame_rejects_an_empty_or_unavailable_declared_proof_before_copying_it() {
    let frame = fixture(vec![0x5a; 17]);
    let proof_length_offset = TSP2_ARTIFACT_FRAME_FIXED_BYTES - 4;

    let mut empty = frame.canonical_bytes();
    empty[proof_length_offset..TSP2_ARTIFACT_FRAME_FIXED_BYTES]
        .copy_from_slice(&0_u32.to_be_bytes());
    empty.truncate(TSP2_ARTIFACT_FRAME_FIXED_BYTES);
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&empty, TEST_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::EmptyProof)
    ));

    // `Decoder::bytes` must reject an incomplete body before allocating it.
    // Use the largest portable declared length that still leaves room
    // for the fixed prefix on this target.
    let unavailable = u32::try_from(usize::MAX.saturating_sub(TSP2_ARTIFACT_FRAME_FIXED_BYTES))
        .unwrap_or(u32::MAX);
    let mut short = frame.canonical_bytes();
    short[proof_length_offset..TSP2_ARTIFACT_FRAME_FIXED_BYTES]
        .copy_from_slice(&unavailable.to_be_bytes());
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&short, u64::from(unavailable)),
        Err(Tsp2ArtifactFrameError::Decode(
            CanonicalDecodeError::UnexpectedEof
        ))
    ));
}

#[test]
fn frame_rejects_invalid_or_misbound_output_capsules() {
    let frame = fixture(vec![0x5a; 17]);
    let bytes = frame.canonical_bytes();
    let capsule_offset = 2 + TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES;

    let mut swapped = bytes.clone();
    for index in 0..TSP2_CAPSULE_BYTES {
        swapped.swap(
            capsule_offset + index,
            capsule_offset + TSP2_CAPSULE_BYTES + index,
        );
    }
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&swapped, TEST_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::CapsuleDigestMismatch { output_index: 0 })
    ));

    let mut mutated = bytes.clone();
    mutated[capsule_offset + 60] ^= 1;
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&mutated, TEST_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::CapsuleDigestMismatch { output_index: 0 })
    ));

    let mut malformed = bytes;
    malformed[capsule_offset + 2..capsule_offset + 4].copy_from_slice(&2_u16.to_be_bytes());
    assert!(matches!(
        Tsp2ArtifactFrame::from_canonical_bytes(&malformed, TEST_MAX_PROOF_BYTES),
        Err(Tsp2ArtifactFrameError::InvalidCapsule { output_index: 0 })
    ));
}
