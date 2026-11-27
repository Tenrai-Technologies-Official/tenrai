use super::*;
use crate::tsp2::{Tsp2SuiteBinding, Tsp2SuiteDescriptor};

const RESOURCE_SCHEDULE_DIGEST_OFFSET: usize = 2 + 2 + (3 * 48);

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

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(hash(marker)).unwrap()
}

fn resource_schedule_digest() -> Hash384 {
    hash(0x0f)
}

fn statement() -> Tsp2PublicTransferStatement {
    Tsp2PublicTransferStatement::new(
        hash(0x11),
        hash(0x12),
        binding(),
        resource_schedule_digest(),
        4,
        40,
        42,
        9_000,
        Tsp2TransferIntentNonce::from_bytes([0x13; 32]).unwrap(),
        Tsp2PublicTransferAnchor::new(41, hash(0x14), hash(0x15), hash(0x16)).unwrap(),
        [nullifier(0x17), nullifier(0x18)],
        [
            Tsp2PublicTransferOutput::new(hash(0x19), hash(0x1a)).unwrap(),
            Tsp2PublicTransferOutput::new(hash(0x1b), hash(0x1c)).unwrap(),
        ],
    )
    .unwrap()
}

fn core_lab_statement_vector() -> Tsp2PublicTransferStatement {
    fn patterned<const N: usize>(seed: u8) -> [u8; N] {
        std::array::from_fn(|index| seed.wrapping_add(u8::try_from(index).unwrap()))
    }
    let patterned_hash = |seed| Hash384(patterned::<48>(seed));
    let valid_from = 0x0102_0304_0506_0708_u64;
    Tsp2PublicTransferStatement::from_parts(
        patterned_hash(0x01),
        patterned_hash(0x31),
        patterned_hash(0x61),
        patterned_hash(0x91),
        0x0204,
        valid_from,
        valid_from + 11,
        u128::from_be_bytes(patterned::<16>(0xa1)),
        Tsp2TransferIntentNonce::from_bytes(patterned::<32>(0xb1)).unwrap(),
        Tsp2PublicTransferAnchor::new(
            valid_from + 3,
            patterned_hash(0xc1),
            patterned_hash(0xd1),
            patterned_hash(0xe1),
        )
        .unwrap(),
        [
            Tsp2NoteNullifier::from_hash384(patterned_hash(0x01)).unwrap(),
            Tsp2NoteNullifier::from_hash384(patterned_hash(0x81)).unwrap(),
        ],
        [
            Tsp2PublicTransferOutput::new(patterned_hash(0x21), patterned_hash(0x41)).unwrap(),
            Tsp2PublicTransferOutput::new(patterned_hash(0x51), patterned_hash(0x71)).unwrap(),
        ],
    )
    .unwrap()
}

#[test]
fn tsp2_export_core_public_statement_vector() {
    let statement = core_lab_statement_vector();
    let bytes = statement.canonical_bytes();
    let statement_hex = hex::encode(bytes);
    let digest_hex = statement.digest().to_hex();
    println!("TSP2_CORE_PUBLIC_STATEMENT={statement_hex}");
    println!("TSP2_CORE_PUBLIC_STATEMENT_DIGEST={digest_hex}");
    assert_eq!(
        statement_hex,
        include_str!("../../../../../protocol/test-vectors/tsp2-core-public-statement.hex").trim(),
    );
    assert_eq!(
        digest_hex,
        include_str!("../../../../../protocol/test-vectors/tsp2-core-public-statement-digest.hex")
            .trim(),
    );
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&bytes).unwrap(),
        statement,
    );
}

#[test]
fn canonical_round_trip_keeps_only_local_fields() {
    let statement = statement();
    let bytes = statement.canonical_bytes();
    assert_eq!(bytes.len(), TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES);
    assert_eq!(u16::from_be_bytes([bytes[0], bytes[1]]), 3);
    assert_eq!(statement.version(), TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION);
    assert_eq!(statement.suite_binding_digest(), binding().digest());
    assert_eq!(
        statement.resource_schedule_digest(),
        resource_schedule_digest()
    );
    assert_eq!(statement.output_at(0), Some(statement.outputs()[0]));
    assert_eq!(statement.output_at(2), None);
    assert_eq!(statement.anchor().cut_id(), hash(0x14));
    assert_eq!(statement.anchor().state_root(), hash(0x15));
    assert_eq!(statement.anchor().private_state_root(), hash(0x16));
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&bytes).unwrap(),
        statement
    );
}

#[test]
fn descriptor_has_a_stable_historic_anchor_execution_split_fingerprint() {
    assert_eq!(
        tsp2_public_transfer_statement_descriptor_digest().to_hex(),
        "68905d2ebdc47423cbe2cad9a4d0420a00e01eada1cfca0b4538649a781d14446cb162adf43f883eda154bed0fb1f037"
    );
}

#[test]
fn digest_is_the_complete_transaction_identity() {
    let first = statement();
    let mut bytes = first.canonical_bytes();
    *bytes.last_mut().unwrap() ^= 1;
    let second = Tsp2PublicTransferStatement::from_canonical_bytes(&bytes).unwrap();
    assert_ne!(first.digest(), second.digest());
    assert_eq!(first.intent_id().unwrap(), second.intent_id().unwrap());
}

#[test]
fn resource_schedule_digest_is_nonzero_and_bound_by_the_statement_digest() {
    let first = statement();
    let changed_schedule = Tsp2PublicTransferStatement::new(
        first.chain_id(),
        first.rules_hash(),
        binding(),
        hash(0x2f),
        first.protocol_version(),
        first.valid_from_height(),
        first.valid_until_height(),
        first.public_fee_atoms(),
        first.intent_nonce(),
        first.anchor(),
        first.nullifiers(),
        first.outputs(),
    )
    .unwrap();
    assert_ne!(
        first.resource_schedule_digest(),
        changed_schedule.resource_schedule_digest()
    );
    assert_ne!(first.digest(), changed_schedule.digest());

    let mut zero_schedule = first.canonical_bytes();
    zero_schedule[RESOURCE_SCHEDULE_DIGEST_OFFSET..RESOURCE_SCHEDULE_DIGEST_OFFSET + 48].fill(0);
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&zero_schedule),
        Err(Tsp2PublicTransferStatementError::ZeroResourceScheduleDigest)
    );
}

#[test]
fn intent_identity_ignores_anchor_and_outputs_but_binds_nonce() {
    let first = statement();
    let changed_anchor = Tsp2PublicTransferStatement::new(
        first.chain_id(),
        first.rules_hash(),
        binding(),
        first.resource_schedule_digest(),
        first.protocol_version(),
        first.valid_from_height(),
        first.valid_until_height(),
        first.public_fee_atoms(),
        first.intent_nonce(),
        Tsp2PublicTransferAnchor::new(41, hash(0x21), hash(0x22), hash(0x23)).unwrap(),
        first.nullifiers(),
        first.outputs(),
    )
    .unwrap();
    assert_eq!(
        first.intent_id().unwrap(),
        changed_anchor.intent_id().unwrap()
    );
    assert_ne!(first.digest(), changed_anchor.digest());

    let changed_nonce = Tsp2PublicTransferStatement::new(
        first.chain_id(),
        first.rules_hash(),
        binding(),
        first.resource_schedule_digest(),
        first.protocol_version(),
        first.valid_from_height(),
        first.valid_until_height(),
        first.public_fee_atoms(),
        Tsp2TransferIntentNonce::from_bytes([0x42; 32]).unwrap(),
        first.anchor(),
        first.nullifiers(),
        first.outputs(),
    )
    .unwrap();
    assert_ne!(
        first.intent_id().unwrap(),
        changed_nonce.intent_id().unwrap()
    );
}

#[test]
fn execution_height_is_checked_separately_from_the_historical_anchor() {
    let statement = statement();

    assert_eq!(statement.require_execution_height(42), Ok(()));
    assert_eq!(
        statement.require_execution_height(40),
        Err(
            Tsp2PublicTransferStatementError::ExecutionBeforeAdmissionAnchor {
                execution_height: 40,
                first_execution_height: 42,
            }
        )
    );
    assert_eq!(
        statement.require_execution_height(41),
        Err(
            Tsp2PublicTransferStatementError::ExecutionBeforeAdmissionAnchor {
                execution_height: 41,
                first_execution_height: 42,
            }
        )
    );
    assert_eq!(
        statement.require_execution_height(43),
        Err(
            Tsp2PublicTransferStatementError::ExecutionHeightOutsideValidityInterval {
                execution_height: 43,
                valid_from_height: 40,
                valid_until_height: 42,
            }
        )
    );
}

#[test]
fn statement_must_leave_at_least_one_candidate_cut_after_its_anchor() {
    let valid = statement();
    assert_eq!(
        Tsp2PublicTransferStatement::new(
            valid.chain_id(),
            valid.rules_hash(),
            binding(),
            valid.resource_schedule_digest(),
            valid.protocol_version(),
            40,
            valid.anchor().height(),
            valid.public_fee_atoms(),
            valid.intent_nonce(),
            valid.anchor(),
            valid.nullifiers(),
            valid.outputs(),
        ),
        Err(
            Tsp2PublicTransferStatementError::NoExecutableCandidateHeight {
                valid_until_height: valid.anchor().height(),
                first_execution_height: valid.anchor().height() + 1,
            }
        )
    );
}

#[test]
fn delayed_execution_is_bounded_by_the_anchor_retention_horizon() {
    let valid = statement();
    let delayed = Tsp2PublicTransferStatement::new(
        valid.chain_id(),
        valid.rules_hash(),
        binding(),
        valid.resource_schedule_digest(),
        valid.protocol_version(),
        valid.anchor().height() + 3,
        valid.anchor().height() + 4,
        valid.public_fee_atoms(),
        valid.intent_nonce(),
        valid.anchor(),
        valid.nullifiers(),
        valid.outputs(),
    )
    .unwrap();
    assert_eq!(
        delayed.require_execution_height(valid.anchor().height() + 1),
        Err(
            Tsp2PublicTransferStatementError::ExecutionHeightOutsideValidityInterval {
                execution_height: valid.anchor().height() + 1,
                valid_from_height: valid.anchor().height() + 3,
                valid_until_height: valid.anchor().height() + 4,
            }
        )
    );
    assert_eq!(
        delayed.require_execution_height(valid.anchor().height() + 3),
        Ok(())
    );

    let far_future = valid
        .anchor()
        .height()
        .checked_add(MAX_TRANSACTION_VALIDITY_CUTS + 1)
        .unwrap();
    assert_eq!(
        Tsp2PublicTransferStatement::new(
            valid.chain_id(),
            valid.rules_hash(),
            binding(),
            valid.resource_schedule_digest(),
            valid.protocol_version(),
            far_future,
            far_future,
            valid.public_fee_atoms(),
            valid.intent_nonce(),
            valid.anchor(),
            valid.nullifiers(),
            valid.outputs(),
        ),
        Err(
            Tsp2PublicTransferStatementError::ExecutionHorizonExceedsRetention {
                anchor_height: valid.anchor().height(),
                valid_until_height: far_future,
            }
        )
    );
}

#[test]
fn maximum_anchor_height_cannot_wrap_to_an_execution_height() {
    let valid = statement();
    assert_eq!(
        Tsp2PublicTransferStatement::new(
            valid.chain_id(),
            valid.rules_hash(),
            binding(),
            valid.resource_schedule_digest(),
            valid.protocol_version(),
            u64::MAX,
            u64::MAX,
            valid.public_fee_atoms(),
            valid.intent_nonce(),
            Tsp2PublicTransferAnchor::new(u64::MAX, hash(0x51), hash(0x52), hash(0x53),).unwrap(),
            valid.nullifiers(),
            valid.outputs(),
        ),
        Err(Tsp2PublicTransferStatementError::AnchorHeightCannotAdvance)
    );
}

#[test]
fn decoder_rejects_another_layout_and_noncanonical_values() {
    let statement = statement();
    let bytes = statement.canonical_bytes();
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(
            &bytes[..TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES - 1],
        ),
        Err(Tsp2PublicTransferStatementError::WrongLength)
    );
    let mut wrong_version = bytes;
    wrong_version[..2].copy_from_slice(&1_u16.to_be_bytes());
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&wrong_version),
        Err(Tsp2PublicTransferStatementError::UnsupportedVersion(1))
    );
    let mut other_version = bytes;
    other_version[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&other_version),
        Err(Tsp2PublicTransferStatementError::UnsupportedVersion(2))
    );
    let mut zero_nonce = bytes;
    zero_nonce[228..260].fill(0);
    assert_eq!(
        Tsp2PublicTransferStatement::from_canonical_bytes(&zero_nonce),
        Err(Tsp2PublicTransferStatementError::Identity(
            Tsp2TransferIdentityError::ZeroIntentNonce
        ))
    );
}

#[test]
fn rejects_duplicate_output_capsule_digests_before_proof_work() {
    let valid = statement();
    assert_eq!(
        Tsp2PublicTransferStatement::new(
            valid.chain_id(),
            valid.rules_hash(),
            binding(),
            valid.resource_schedule_digest(),
            valid.protocol_version(),
            valid.valid_from_height(),
            valid.valid_until_height(),
            valid.public_fee_atoms(),
            valid.intent_nonce(),
            valid.anchor(),
            valid.nullifiers(),
            [
                Tsp2PublicTransferOutput::new(hash(0x41), hash(0x42)).unwrap(),
                Tsp2PublicTransferOutput::new(hash(0x43), hash(0x42)).unwrap(),
            ],
        ),
        Err(Tsp2PublicTransferStatementError::DuplicateOutputCapsuleDigest)
    );
}
