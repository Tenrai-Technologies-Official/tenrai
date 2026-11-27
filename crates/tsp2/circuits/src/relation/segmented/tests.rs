struct GateSpillDirectory(std::path::PathBuf);

impl GateSpillDirectory {
    fn create() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let parent = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tsp2-gate-spill");
        std::fs::create_dir_all(&parent).expect("create full-topology gate spill parent directory");
        let path = parent.join(format!("run-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).expect("create full-topology gate spill directory");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for GateSpillDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StaticPreprocessingDirectory(std::path::PathBuf);

impl StaticPreprocessingDirectory {
    fn root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tsp2-static-preprocessing")
            .join("segmented-v4-2in-2out-cache-r4")
    }

    fn historical_v2_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tsp2-static-preprocessing")
            .join("segmented-v4-2in-2out-v2")
    }

    fn create() -> Self {
        let parent = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tsp2-static-preprocessing");
        std::fs::create_dir_all(&parent)
            .expect("create persistent static-preprocessing parent directory");
        let path = Self::root();
        assert!(
            !path.exists(),
            "the persistent full-relation preprocessing cache already exists at {}; remove it \
                 only after recording its measured results",
            path.display()
        );
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

fn current_full_static_preprocessing_identity() -> Result<
    &'static MeasuredStaticPreprocessingIdentity,
    circuit_common::preprocessed::PersistentPreprocessedCacheError,
> {
    let identity = CURRENT_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY
        .as_ref()
        .ok_or(
            circuit_common::preprocessed::PersistentPreprocessedCacheError::InvalidFormat(
                "the current full topology has no measured trusted preprocessing identity",
            ),
        )?;
    checked_full_static_preprocessing_identity(identity)
}

fn checked_full_static_preprocessing_identity(
    identity: &MeasuredStaticPreprocessingIdentity,
) -> Result<
    &MeasuredStaticPreprocessingIdentity,
    circuit_common::preprocessed::PersistentPreprocessedCacheError,
> {
    if identity.cache_revision != FULL_RELATION_STATIC_PREPROCESSING_CACHE_REVISION
        || CURRENT_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY.as_ref() != Some(identity)
    {
        return Err(
            circuit_common::preprocessed::PersistentPreprocessedCacheError::InvalidFormat(
                "the current full topology has no measured trusted preprocessing identity",
            ),
        );
    }
    Ok(identity)
}

fn reopen_historical_v2_static_preprocessing_reference() -> Result<
    PersistentPreprocessedCircuit,
    circuit_common::preprocessed::PersistentPreprocessedCacheError,
> {
    PersistentPreprocessedCircuit::open_verified(
        StaticPreprocessingDirectory::historical_v2_root(),
        &historical_v2_full_static_preprocessing_cache_binding(),
        &LAST_MEASURED_FULL_STATIC_PREPROCESSING_IDENTITY.content_digest,
    )
}

fn reopen_published_full_static_preprocessing_cache() -> PersistentPreprocessedCircuit {
    let identity = current_full_static_preprocessing_identity()
        .expect("require a measured identity for the current full cache revision");
    PersistentPreprocessedCircuit::open_verified(
        StaticPreprocessingDirectory::root(),
        &full_relation_static_preprocessing_cache_binding(),
        &identity.content_digest,
    )
    .expect("reopen the trusted full static-preprocessing cache without rebuilding topology")
}

fn directory_file_bytes(path: &std::path::Path) -> u64 {
    std::fs::read_dir(path)
        .expect("read persistent static-preprocessing directory")
        .map(|entry| entry.expect("read persistent static-preprocessing entry"))
        .map(|entry| {
            let metadata = entry
                .metadata()
                .expect("read persistent static-preprocessing entry metadata");
            if metadata.is_dir() {
                directory_file_bytes(&entry.path())
            } else {
                metadata.len()
            }
        })
        .sum()
}

use chacha20poly1305::aead::{Aead, KeyInit, Payload};

mod fixtures;
use fixtures::*;
mod profile;
use profile::*;
mod proofs;

use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_prover::prover::{BaseColumnPool, SimdBackend};
use circuit_verifier::circuit_claim::CircuitClaim;
use libcrux_ml_kem::mlkem768;
use stwo::tracing::SpanAccumulator;
use tracing_subscriber::layer::SubscriberExt;

use crate::balance::nominal_fri_config;
use crate::capsule::witness::{
    TSP2_CAPSULE_CREATION_SUITE_OFFSET, TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES,
    TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET, TSP2_CAPSULE_NONCE_BYTES, TSP2_CAPSULE_NONCE_OFFSET,
    TSP2_CAPSULE_SEALED_OPENING_OFFSET, capsule_aad_reference, capsule_aead_key_reference,
    capsule_context_reference,
};
use crate::relation::full::{
    output_capsule_digest_reference, output_note_commitment_reference, output_note_id_reference,
    public_inputs_reference, transfer_intent_reference,
};

use super::*;
use crate::hash::sha384::{domain_hash_reference, note_membership_root_reference};
use crate::hash::shake256::{
    DirectShakeEnvelope, DirectVerifierIdentity, Shake256384MerkleChannel, encode_envelope,
    verify_direct_proof,
};
use crate::proof_profile::{GenericCircuitBlindingSeed, Tsp2ProofProfileV1};
use crate::relation::anchor::{
    recipient_record_branch_reference, recipient_record_digest_reference,
    recipient_record_leaf_reference, recipient_record_membership_root_reference,
    state_extension_root_reference,
};
use crate::relation::source_leaf::{
    core_recovery_vector_sources_and_anchor, core_two_recipient_recovery_vector_sources_and_anchor,
};
use crate::tests::memory_profile::TestMemoryProfile;

const KEY_SEEDS: [[u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE]; 2] = [
    [0x46; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE],
    [0x83; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE],
];
const ENCAPSULATION_SEEDS: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2] = [
    [0x49; ML_KEM768_ENCAPSULATION_SEED_BYTES],
    [0x87; ML_KEM768_ENCAPSULATION_SEED_BYTES],
];
// Recipient-only test keys; production secrets must be generated and
// held by the recipients, independently of the sender.
const RECIPIENT_SPEND_SECRETS: [[u8; 32]; 2] = [[0x61; 32], [0x92; 32]];

fn collect_static_preprocessing_phase_metrics<T>(operation: impl FnOnce() -> T) -> (T, String) {
    let accumulator = SpanAccumulator::default();
    let subscriber = tracing_subscriber::Registry::default().with(accumulator.clone());
    let dispatch = tracing::Dispatch::new(subscriber);
    let result = tracing::dispatcher::with_default(&dispatch, operation);
    (result, accumulator.export_csv())
}

fn fresh_blinding_for(boundary: &FullRelationDirectPublicBoundary) -> GenericCircuitBlindingSeed {
    GenericCircuitBlindingSeed::fresh(&Tsp2ProofProfileV1::generic(), boundary.statement_digest())
        .expect("the qualification-only assignment requires fresh operating-system entropy")
}

fn recipient_owner_commitment(
    record: &RecipientMembershipWitness,
    secret: &[u8; 32],
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        b"TRAI_TSP2_OWNER_AUTHORIZATION_COMMITMENT_V1",
        &[
            &1_u16.to_be_bytes(),
            secret,
            &record.owner_spend_lock,
            &record.ml_kem768_public_key,
        ],
    )
}

/// Rebuild the four adjacent record paths after replacing output keys.
fn rebuild_recipient_paths(relation: &mut FullRelationWitness) {
    let source = relation.anchor.source_recipients;
    let (first_source, second_source) = if source[0].record_index == 0 {
        (source[0], source[1])
    } else {
        (source[1], source[0])
    };
    let mut records = [
        first_source,
        second_source,
        relation.anchor.output_recipients[0],
        relation.anchor.output_recipients[1],
    ];
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.record_index, index as u64);
    }
    let leaves = records.map(|record| recipient_record_leaf_reference(&record));
    let first_parent = recipient_record_branch_reference(1, leaves[0], leaves[1]);
    let second_parent = recipient_record_branch_reference(1, leaves[2], leaves[3]);
    records[0].siblings[0] = leaves[1];
    records[1].siblings[0] = leaves[0];
    records[2].siblings[0] = leaves[3];
    records[3].siblings[0] = leaves[2];
    records[0].siblings[1] = second_parent;
    records[1].siblings[1] = second_parent;
    records[2].siblings[1] = first_parent;
    records[3].siblings[1] = first_parent;
    let root = recipient_record_membership_root_reference(&records[0]);
    assert!(
        records
            .iter()
            .all(|record| recipient_record_membership_root_reference(record) == root)
    );
    for recipient in &mut relation.anchor.source_recipients {
        *recipient = records[recipient.record_index as usize];
    }
    relation.anchor.output_recipients = [records[2], records[3]];
    let note_root = note_membership_root_reference(relation.sources[0].membership);
    assert_eq!(
        note_root,
        note_membership_root_reference(relation.sources[1].membership)
    );
    relation.statement.historic_anchor.private_state_root =
        state_extension_root_reference(note_root, root, &relation.anchor);
}

fn fixture() -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let relation = qualification_fixture();
    let boundary = boundary_from_relation(relation);
    (
        SegmentedFullRelationWitness {
            relation,
            note_input_link_blindings: [[0x11; 32], [0x31; 32]],
            recipient_input_link_blindings: [[0x51; 32], [0x71; 32]],
            output_recipient_input_link_blindings: [[0xb3; 32], [0xd3; 32]],
            output_recipient_continuation_blindings: [
                continuation_blindings(0xb7),
                continuation_blindings(0xd7),
            ],
            // The existing fixture contains synthetic
            // capsules rather than genuine ML-KEM/AEAD encryptions.
            output_encapsulation_seeds: [[0; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
            output_capsule_contexts: [[0; SHA384_DIGEST_BYTES]; 2],
        },
        boundary,
    )
}

/// Deterministic secrets are test data only. These capsules are produced
/// by independent libcrux and RustCrypto implementations, not our AIR.
fn encrypted_fixture() -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let (mut witness, _) = fixture();
    for (index, seed) in KEY_SEEDS.iter().enumerate() {
        let key_pair = mlkem768::generate_key_pair(*seed);
        let recipient = &mut witness.relation.anchor.output_recipients[index];
        recipient.ml_kem768_public_key = *key_pair.pk();
        // Match the registry's ML-DSA-65 lock encoding. This fixture still
        // simulates a registry root; it does not authenticate a registration.
        recipient.owner_spend_lock[0] = 1;
        recipient.owner_authorization_commitment =
            recipient_owner_commitment(recipient, &RECIPIENT_SPEND_SECRETS[index]);
        witness.relation.outputs[index].owner_authorization_commitment =
            recipient.owner_authorization_commitment;
        witness.relation.outputs[index].recipient_record_digest =
            recipient_record_digest_reference(recipient);
    }
    rebuild_recipient_paths(&mut witness.relation);

    encrypt_output_capsules(&mut witness);
    let boundary = boundary_from_relation(witness.relation);
    (witness, boundary)
}

/// Test-only construction of both ciphertexts, independently of the AIR.
fn encrypt_output_capsules(witness: &mut SegmentedFullRelationWitness) {
    encrypt_output_capsules_with_seeds(witness, ENCAPSULATION_SEEDS);
}

/// Test-only construction of both ciphertexts from caller-selected,
/// fixed-width ML-KEM encapsulation seeds. This is solely fixture
/// parameterization: it recomputes the complete capsule/boundary inputs
/// with the existing reference helpers and does not alter the relation.
fn encrypt_output_capsules_with_seeds(
    witness: &mut SegmentedFullRelationWitness,
    encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
) {
    let nonces = std::array::from_fn(|index| [0x29_u8 + index as u8; TSP2_CAPSULE_NONCE_BYTES]);
    super::witness::seal_outputs(witness, encapsulation_seeds, nonces)
        .expect("the test capsules seal");
}

/// Full transfer fixture whose two inputs were opened from retained core
/// capsules and whose source and output paths share the core registry.
/// Its root is test data, not a locally authenticated finalized anchor.
fn core_encrypted_fixture() -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let (sources, anchor, chain_id, expected_private_state_root) =
        core_recovery_vector_sources_and_anchor();
    let recipient = sources[0].recipient_membership;
    core_encrypted_fixture_with_recipients(
        sources,
        anchor,
        chain_id,
        expected_private_state_root,
        [recipient; 2],
    )
}

/// Core fixture with a distinct registered receiver and sender change.
/// The two registry paths share the same synthetic core TSP-2 state root.
pub(super) fn core_two_recipient_encrypted_fixture() -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let (sources, anchor, chain_id, expected_private_state_root, receiver) =
        core_two_recipient_recovery_vector_sources_and_anchor();
    let sender = sources[0].recipient_membership;
    core_encrypted_fixture_with_recipients(
        sources,
        anchor,
        chain_id,
        expected_private_state_root,
        [receiver, sender],
    )
}

/// Same complete two-recipient fixture with independently selected
/// encapsulation randomness. It produces a distinct valid witness and
/// statement boundary while retaining the fixed 2-in/2-out circuit shape.
fn core_two_recipient_encrypted_fixture_with_encapsulation_seeds(
    encapsulation_seeds: [[u8; ML_KEM768_ENCAPSULATION_SEED_BYTES]; 2],
) -> (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
) {
    let (sources, anchor, chain_id, expected_private_state_root, receiver) =
        core_two_recipient_recovery_vector_sources_and_anchor();
    let sender = sources[0].recipient_membership;
    core_encrypted_fixture_with_recipients_and_encapsulation_seeds(
        sources,
        anchor,
        chain_id,
        expected_private_state_root,
        [receiver, sender],
        encapsulation_seeds,
    )
}

/// Check the AEAD composition used by the segmented relation using its real core-derived receiver
/// fixture and an independently created libcrux/XChaCha20-Poly1305 capsule.
fn core_receiver_capsule_aead_assignment(
    alter_tag: bool,
    alter_encapsulation_seed: bool,
) -> FinalizedContext<QM31> {
    use crate::capsule::aead::constrain_output_capsule_aead_core;
    use crate::capsule::witness::TSP2_CAPSULE_AEAD_TAG_OFFSET;
    use crate::mlkem768::hash_frontend::{
        ML_KEM768_PUBLIC_KEY_BYTES, carry_mlkem768_secret_and_ciphertext,
        constrain_mlkem768_encapsulation_hash_frontend,
    };

    let (mut witness, _) = core_two_recipient_encrypted_fixture();
    if alter_tag {
        witness.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_AEAD_TAG_OFFSET] ^= 1;
    }
    if alter_encapsulation_seed {
        witness.output_encapsulation_seeds[0][0] ^= 1;
    }

    let relation = &witness.relation;
    let output = relation.outputs[0];
    let commitment = output_note_commitment_reference(
        relation.statement.chain_id,
        relation.statement.suite_binding_digest,
        output,
    );
    // Recalculate the public capsule digest after the tag mutation. This
    // avoids rejecting the test solely because of an old digest; the
    // AEAD tag itself must be checked against the authenticated bytes.
    let digest = output_capsule_digest_reference(
        relation.statement.chain_id,
        relation.statement.suite_binding_digest,
        commitment,
        output,
    );
    let opening = output_opening(relation, 0);
    let public_key = relation.anchor.output_recipients[0].ml_kem768_public_key;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let chain: [Byte; SHA384_DIGEST_BYTES] =
        private_bytes(&mut context, &relation.statement.chain_id)
            .try_into()
            .unwrap();
    let capsule: [Byte; TSP2_CAPSULE_BYTES] = private_bytes(&mut context, &output.capsule_bytes)
        .try_into()
        .unwrap();
    let opening: [Byte; TSP2_NOTE_OPENING_BYTES] =
        private_bytes(&mut context, &opening).try_into().unwrap();
    let commitment: [Byte; SHA384_DIGEST_BYTES] =
        private_bytes(&mut context, &commitment).try_into().unwrap();
    let digest: [Byte; SHA384_DIGEST_BYTES] =
        private_bytes(&mut context, &digest).try_into().unwrap();
    let capsule_context: [Byte; SHA384_DIGEST_BYTES] =
        private_bytes(&mut context, &witness.output_capsule_contexts[0])
            .try_into()
            .unwrap();
    let key: [Byte; ML_KEM768_PUBLIC_KEY_BYTES] =
        private_bytes(&mut context, &public_key).try_into().unwrap();
    let seed: [Byte; ML_KEM768_ENCAPSULATION_SEED_BYTES] =
        private_bytes(&mut context, &witness.output_encapsulation_seeds[0])
            .try_into()
            .unwrap();
    let ciphertext: [Byte; TSP2_CAPSULE_KEM_CIPHERTEXT_BYTES] = capsule
        [TSP2_CAPSULE_KEM_CIPHERTEXT_OFFSET..TSP2_CAPSULE_NONCE_OFFSET]
        .try_into()
        .unwrap();
    let hashes = constrain_mlkem768_encapsulation_hash_frontend(&mut context, &key, &seed);
    let shared = carry_mlkem768_secret_and_ciphertext(&mut context, &hashes, &ciphertext);
    constrain_output_capsule_aead_core(
        &mut context,
        &chain,
        &capsule,
        &opening,
        &commitment,
        &digest,
        &capsule_context,
        &shared,
    );
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

/// The composed capsule uses large fixed arrays during circuit building.
fn core_receiver_capsule_aead_is_valid(alter_tag: bool, alter_encapsulation_seed: bool) -> bool {
    std::thread::Builder::new()
        .name("tsp2-capsule-test".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            core_receiver_capsule_aead_assignment(alter_tag, alter_encapsulation_seed)
                .is_circuit_valid()
        })
        .expect("start capsule circuit test worker")
        .join()
        .expect("capsule circuit test worker panicked")
}

#[test]
#[ignore = "candidate-only composed capsule circuit has unqualified RAM and time costs"]
fn core_receiver_capsule_aead_accepts_real_encryption() {
    assert!(core_receiver_capsule_aead_is_valid(false, false));
}

#[test]
#[ignore = "candidate-only composed capsule circuit has unqualified RAM and time costs"]
fn core_receiver_capsule_aead_rejects_changed_tag_with_fresh_capsule_digest() {
    assert!(!core_receiver_capsule_aead_is_valid(true, false));
}

#[test]
#[ignore = "candidate-only composed capsule circuit has unqualified RAM and time costs"]
fn core_receiver_capsule_aead_rejects_changed_encapsulation_seed() {
    assert!(!core_receiver_capsule_aead_is_valid(false, true));
}

use super::witness::output_opening;
use crate::relation::full::qualification_fixture;

mod e2e;
