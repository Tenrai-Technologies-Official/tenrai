use super::*;
use crate::tsp2::Tsp2OwnerAuthorizationCommitment;
use rand_core::{CryptoRng, Error as RngError, RngCore};
use tenrai_auth::MlKem768KeyPair;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn record(marker: u8) -> Tsp2RecipientRecord {
    let mut key = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    key[2] = marker;
    Tsp2RecipientRecord::new(
        key,
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([marker.wrapping_add(1); 48]))
            .unwrap(),
    )
    .unwrap()
}

fn set_candidate(prefix: &mut [u8; SAMPLE_NTT_PREFIX_BYTES], index: usize, value: u16) {
    assert!(index < SAMPLE_NTT_PREFIX_BYTES / 3 * 2 && value <= 4095);
    let offset = (index / 2) * 3;
    if index.is_multiple_of(2) {
        prefix[offset] = value as u8;
        prefix[offset + 1] = (prefix[offset + 1] & 0xf0) | ((value >> 8) as u8);
    } else {
        prefix[offset + 1] = (prefix[offset + 1] & 0x0f) | ((value as u8 & 0x0f) << 4);
        prefix[offset + 2] = (value >> 4) as u8;
    }
}

#[test]
fn sample_ntt_bound_checks_both_candidates_and_exact_threshold() {
    let mut prefix = [0xff; SAMPLE_NTT_PREFIX_BYTES];
    for index in 0..255 {
        set_candidate(&mut prefix, index, 3328);
    }
    assert!(!sample_ntt_prefix_sufficient(&prefix));
    // Candidate 255 is the second 12-bit value in its 3-byte group.
    set_candidate(&mut prefix, 255, 3329);
    assert!(!sample_ntt_prefix_sufficient(&prefix));
    set_candidate(&mut prefix, 255, 3328);
    assert!(sample_ntt_prefix_sufficient(&prefix));

    // With the second value rejected, the next group's first value is
    // the 256th accepted candidate instead.
    set_candidate(&mut prefix, 255, 3329);
    set_candidate(&mut prefix, 256, 3328);
    assert!(sample_ntt_prefix_sufficient(&prefix));
    set_candidate(&mut prefix, 256, 3329);
    assert!(!sample_ntt_prefix_sufficient(&prefix));
}

#[test]
fn matrix_prefix_rule_checks_every_pair_and_rejects_any_insufficient_entry() {
    let rho = [0x5a; ML_KEM_RHO_BYTES];
    let pairs: Vec<_> = (0..ML_KEM_MATRIX_SIZE)
        .flat_map(|row| (0..ML_KEM_MATRIX_SIZE).map(move |column| (row, column)))
        .collect();
    let mut seen = Vec::new();
    assert!(matrix_prefixes_sufficient(&rho, |input, row, column| {
        assert_eq!(input, &rho);
        seen.push((row, column));
        [0; SAMPLE_NTT_PREFIX_BYTES]
    }));
    assert_eq!(seen, pairs);

    for (index, &bad) in pairs.iter().enumerate() {
        let mut seen = Vec::new();
        assert!(!matrix_prefixes_sufficient(&rho, |input, row, column| {
            assert_eq!(input, &rho);
            seen.push((row, column));
            if (row, column) == bad {
                [0xff; SAMPLE_NTT_PREFIX_BYTES]
            } else {
                [0; SAMPLE_NTT_PREFIX_BYTES]
            }
        }));
        assert_eq!(seen, pairs[..=index]);
    }
}

#[test]
fn matrix_prefix_matches_independent_shake128_vector() {
    let rho = std::array::from_fn(|index| index as u8);
    let prefix = matrix_xof_prefix(&rho, 1, 2);
    // Python hashlib.shake_128(bytes(range(32)) + bytes([1, 2])).digest(32).
    assert_eq!(
        &prefix[..32],
        &[
            0x02, 0xae, 0x66, 0x24, 0xd5, 0xce, 0x84, 0xcc, 0x59, 0x21, 0xc1, 0xfb, 0x93, 0x36,
            0x91, 0xfa, 0x17, 0x0c, 0x0a, 0x22, 0xdc, 0x76, 0x34, 0x3c, 0xcc, 0xfd, 0xcb, 0x53,
            0xc6, 0x60, 0x23, 0x4b,
        ]
    );
    assert_ne!(prefix, matrix_xof_prefix(&rho, 2, 1));
}

/// Deterministic test RNG; its output must never be used as production randomness.
struct FixedTestRng;
impl RngCore for FixedTestRng {
    fn next_u32(&mut self) -> u32 {
        0x0707_0707
    }
    fn next_u64(&mut self) -> u64 {
        0x0707_0707_0707_0707
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(7);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for FixedTestRng {}

#[test]
fn generated_recipient_key_passes_registration_and_replay() {
    let key_pair = MlKem768KeyPair::generate(&mut FixedTestRng);
    let record = Tsp2RecipientRecord::new(
        key_pair.public_key().to_bytes(),
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([7; 48])).unwrap(),
    )
    .unwrap();
    assert!(ensure_recipient_sampler_eligible(&record).is_ok());
    let initial = Tsp2RecipientRegistryBundle::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let update = initial
        .stage_registration(&store, owner(7), record.clone())
        .unwrap();
    let expected = initial.apply(&update).unwrap();
    let applied = initial.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(applied, expected);
    assert_eq!(applied.get(&store, owner(7)), Ok(Some(record)));
}

#[test]
fn registration_advances_exactly_one_index_entry_and_one_record_log_leaf() {
    let initial = Tsp2RecipientRegistryBundle::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let update = initial
        .stage_registration(&store, owner(1), record(11))
        .unwrap();
    assert_eq!(update.base_root(), initial.root());
    let registered = initial.apply_to_memory_store(&mut store, &update).unwrap();
    assert_eq!(update.successor_root(), registered.root());
    assert_eq!(registered.state().record_log_state().next_record_index(), 1);
    let witness = registered.membership_witness(0).unwrap();
    assert_eq!(witness.owner(), owner(1));
    assert_eq!(witness.record(), &record(11));
    assert!(
        witness
            .verify_against_state(registered.state().record_log_state())
            .is_ok()
    );
    assert!(matches!(
        registered.stage_registration(&store, owner(1), record(12)),
        Err(Tsp2RecipientRegistryBundleError::Registry(
            Tsp2RecipientRegistryError::OwnerAlreadyRegistered
        ))
    ));
}

#[test]
fn canonical_state_requires_the_exact_nested_record_log_grammar() {
    let initial = Tsp2RecipientRegistryBundle::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let update = initial
        .stage_registration(&store, owner(1), record(11))
        .unwrap();
    let registered = initial.apply_to_memory_store(&mut store, &update).unwrap();
    let state = registered.state();
    let bytes = state.canonical_bytes();
    assert_eq!(
        Tsp2RecipientRegistryBundleState::from_canonical_bytes(&bytes),
        Ok(state)
    );

    let mut another_descriptor = bytes;
    another_descriptor[2] ^= 1;
    assert_eq!(
        Tsp2RecipientRegistryBundleState::from_canonical_bytes(&another_descriptor),
        Err(Tsp2RecipientRegistryBundleError::CanonicalStateDescriptorMismatch)
    );

    let mut another_log_descriptor = bytes;
    another_log_descriptor[STATE_HEADER_BYTES + 2] ^= 1;
    assert_eq!(
        Tsp2RecipientRegistryBundleState::from_canonical_bytes(&another_log_descriptor),
        Err(Tsp2RecipientRegistryBundleError::RecordLog(
            Tsp2RecipientRecordLogError::CanonicalStateDescriptorMismatch
        ))
    );
}

#[test]
fn update_cannot_pair_a_valid_index_transition_with_another_log() {
    let initial = Tsp2RecipientRegistryBundle::empty();
    let store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let mut update = initial
        .stage_registration(&store, owner(1), record(11))
        .unwrap();
    update.successor_log.append(owner(2), record(12)).unwrap();
    assert_eq!(
        initial.apply(&update),
        Err(Tsp2RecipientRegistryBundleError::AtomicLogMismatch)
    );
}

#[test]
fn rejected_replay_leaves_index_and_record_log_unchanged() {
    let initial = Tsp2RecipientRegistryBundle::empty();
    let mut store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let root_before = initial.root();
    let mut update = initial
        .stage_registration(&store, owner(1), record(11))
        .unwrap();
    update.record = record(12);
    assert_eq!(
        initial.apply_to_memory_store(&mut store, &update),
        Err(Tsp2RecipientRegistryBundleError::AtomicLogMismatch)
    );
    assert_eq!(initial.root(), root_before);
    assert_eq!(initial.get(&store, owner(1)), Ok(None));
    assert_eq!(initial.state().record_log_state().next_record_index(), 0);
}

#[test]
fn update_cannot_pair_another_owner_index_transition_with_the_staged_log() {
    let initial = Tsp2RecipientRegistryBundle::empty();
    let store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let mut update = initial
        .stage_registration(&store, owner(1), record(11))
        .unwrap();
    let unrelated = initial
        .stage_registration(&store, owner(2), record(12))
        .unwrap();
    update.index_update = unrelated.index_update;
    assert_eq!(
        initial.apply(&update),
        Err(Tsp2RecipientRegistryBundleError::SuccessorBundleMismatch)
    );
}
