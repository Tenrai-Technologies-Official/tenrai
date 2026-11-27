use super::*;
use crate::hash::sha384::private_bytes;
use circuit_common::N_RESERVED;
use stwo::core::fields::qm31::QM31;

fn fixture() -> (
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
    [u8; TSP2_NOTE_OPENING_BYTES],
) {
    let chain_id = std::array::from_fn(|index| 0x22_u8.wrapping_add(index as u8));
    let creation = std::array::from_fn(|index| 0xb1_u8.wrapping_sub(index as u8));
    let mut opening =
        std::array::from_fn(|index| 0x61_u8.wrapping_add((index as u8).wrapping_mul(13)));
    opening[TSP2_NOTE_OPENING_CHAIN_ID_OFFSET
        ..TSP2_NOTE_OPENING_CHAIN_ID_OFFSET + TSP2_NOTE_OPENING_CHAIN_ID_BYTES]
        .copy_from_slice(&chain_id);
    (chain_id, creation, opening)
}

#[test]
fn host_note_commitment_binds_recipient_and_blinding() {
    let (chain_id, creation, mut opening) = fixture();
    let original = note_commitment_reference(&chain_id, &creation, &opening);
    assert_eq!(
        original,
        [
            0xdf, 0x8f, 0xe1, 0x1f, 0xec, 0xc2, 0x2f, 0x47, 0xbc, 0xd4, 0x9b, 0xd5, 0x89, 0x95,
            0xca, 0xf3, 0x94, 0xce, 0x20, 0x5c, 0xd4, 0xfe, 0xe3, 0xb6, 0x8f, 0x9f, 0x36, 0xd9,
            0xbd, 0xe8, 0x11, 0xdb, 0x46, 0x0b, 0x18, 0xf0, 0x8d, 0x46, 0xc7, 0xc8, 0x04, 0x95,
            0xfb, 0x39, 0x04, 0x0b, 0x43, 0x01,
        ],
        "independent SHA-384 KAT pins the fixed TSP-2 note-commitment grammar"
    );
    opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET + 7] ^= 1;
    assert_ne!(
        original,
        note_commitment_reference(&chain_id, &creation, &opening),
        "recipient-record binding must affect the output note commitment"
    );
    opening[TSP2_NOTE_OPENING_RECIPIENT_RECORD_DIGEST_OFFSET + 7] ^= 1;
    opening[TSP2_NOTE_OPENING_BLINDING_OFFSET + 31] ^= 1;
    assert_ne!(
        original,
        note_commitment_reference(&chain_id, &creation, &opening),
        "blinding must affect the output note commitment"
    );
}

#[test]
#[ignore = "candidate-only: materializes a complete generic SHA-384 note-opening circuit"]
fn relation_rejects_zero_blinding_even_with_matching_commitment() {
    let (chain_id, creation, mut opening) = fixture();
    opening[TSP2_NOTE_OPENING_BLINDING_OFFSET
        ..TSP2_NOTE_OPENING_BLINDING_OFFSET + TSP2_NOTE_OPENING_BLINDING_BYTES]
        .fill(0);
    let commitment = note_commitment_reference(&chain_id, &creation, &opening);
    let mut context = Context::<QM31>::new(N_RESERVED);
    let chain_wires = private_bytes(&mut context, &chain_id).try_into().unwrap();
    let creation_wires = private_bytes(&mut context, &creation).try_into().unwrap();
    let opening_wires = private_bytes(&mut context, &opening).try_into().unwrap();
    let commitment_wires = private_bytes(&mut context, &commitment).try_into().unwrap();
    constrain_output_note_opening(
        &mut context,
        &chain_wires,
        &creation_wires,
        &opening_wires,
        &commitment_wires,
    );
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(!context.finalize(false).is_circuit_valid());
}

#[test]
#[ignore = "candidate-only: materializes a complete generic SHA-384 note-opening circuit"]
fn relation_rejects_zero_note_id_even_with_matching_commitment() {
    let (chain_id, creation, mut opening) = fixture();
    opening[TSP2_NOTE_OPENING_NOTE_ID_OFFSET
        ..TSP2_NOTE_OPENING_NOTE_ID_OFFSET + TSP2_NOTE_OPENING_NOTE_ID_BYTES]
        .fill(0);
    // Recompute the matching hash: the rejection must come from the TSP-2
    // note-ID grammar, not a stale claimed commitment.
    let commitment = note_commitment_reference(&chain_id, &creation, &opening);
    let mut context = Context::<QM31>::new(N_RESERVED);
    let chain_wires = private_bytes(&mut context, &chain_id).try_into().unwrap();
    let creation_wires = private_bytes(&mut context, &creation).try_into().unwrap();
    let opening_wires = private_bytes(&mut context, &opening).try_into().unwrap();
    let commitment_wires = private_bytes(&mut context, &commitment).try_into().unwrap();
    constrain_output_note_opening(
        &mut context,
        &chain_wires,
        &creation_wires,
        &opening_wires,
        &commitment_wires,
    );
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(!context.finalize(false).is_circuit_valid());
}
