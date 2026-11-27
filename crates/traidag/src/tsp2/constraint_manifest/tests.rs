use super::*;

#[test]
fn fixed_manifest_is_deterministic_and_self_validating() {
    let manifest = Tsp2TransferConstraintManifest::canonical();
    let first = manifest.canonical_bytes();
    let second = manifest.canonical_bytes();
    assert_eq!(first, second);
    assert_eq!(first.len(), TSP2_TRANSFER_CONSTRAINT_MANIFEST_BYTES);
    let binding_start = 2 + 1 + 1;
    let binding = |index: usize| {
        let start = binding_start + (index * HASH384_BYTES);
        &first[start..start + HASH384_BYTES]
    };
    let expected_binding_ids = [
        Tsp2ConstraintDescriptorBindingId::Manifest,
        Tsp2ConstraintDescriptorBindingId::TransferRelation,
        Tsp2ConstraintDescriptorBindingId::PublicStatement,
        Tsp2ConstraintDescriptorBindingId::VerifierInstance,
        Tsp2ConstraintDescriptorBindingId::NoteOpening,
        Tsp2ConstraintDescriptorBindingId::Capsule,
        Tsp2ConstraintDescriptorBindingId::RecipientRecordLog,
        Tsp2ConstraintDescriptorBindingId::RecipientRegistry,
        Tsp2ConstraintDescriptorBindingId::NoteTree,
        Tsp2ConstraintDescriptorBindingId::PermanentNullifierSet,
        Tsp2ConstraintDescriptorBindingId::ResourceSchedule,
        Tsp2ConstraintDescriptorBindingId::StateExtension,
        Tsp2ConstraintDescriptorBindingId::PrivateNoteLog,
        Tsp2ConstraintDescriptorBindingId::SuiteBinding,
        Tsp2ConstraintDescriptorBindingId::TransferIdentity,
        Tsp2ConstraintDescriptorBindingId::OwnerAuthorizationPrimitive,
        Tsp2ConstraintDescriptorBindingId::NullifierDerivationPrimitive,
    ];
    let bindings = descriptor_bindings();
    assert_eq!(
        bindings.len(),
        TSP2_TRANSFER_CONSTRAINT_DESCRIPTOR_BINDING_COUNT
    );
    assert_eq!(bindings.map(|binding| binding.id), expected_binding_ids);
    for (index, binding_entry) in bindings.into_iter().enumerate() {
        assert_eq!(binding_entry.id as usize, index);
        assert_eq!(binding(index), binding_entry.digest.as_bytes());
    }
    assert_eq!(binding(8), tsp2_note_tree_descriptor_digest().as_bytes());
    assert_eq!(
        binding(9),
        tsp2_nullifier_set_descriptor_digest().as_bytes()
    );
    assert_eq!(
        binding(10),
        tsp2_resource_schedule_descriptor_digest().as_bytes()
    );
    assert_eq!(
        binding(11),
        tsp2_state_extension_descriptor_digest().as_bytes()
    );
    assert_eq!(
        binding(15),
        tsp2_owner_authorization_primitive_descriptor_digest().as_bytes()
    );
    assert_eq!(
        binding(16),
        tsp2_nullifier_derivation_primitive_descriptor_digest().as_bytes()
    );
    assert_eq!(COMPONENTS.len(), TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT);
    assert_eq!(COMPONENTS[0].id, Tsp2ConstraintComponentId::PublicStatement);
    assert_eq!(
        COMPONENTS[TSP2_TRANSFER_CONSTRAINT_COMPONENT_COUNT - 1].id,
        Tsp2ConstraintComponentId::ExecutionAndAtomicInstall
    );
    assert_eq!(
        manifest.digest(),
        Tsp2TransferConstraintManifest::canonical().digest()
    );
    assert_eq!(
        Tsp2TransferConstraintManifest::validate_canonical_bytes(&first),
        Ok(())
    );
}

#[test]
fn tampering_a_binding_or_component_fails_closed() {
    let mut binding_tamper = Tsp2TransferConstraintManifest::canonical().canonical_bytes();
    // The first descriptor digest begins immediately after version and
    // fixed 2x2 shape bytes.
    binding_tamper[4] ^= 1;
    assert_eq!(
        Tsp2TransferConstraintManifest::validate_canonical_bytes(&binding_tamper),
        Err(Tsp2TransferConstraintManifestError::NonCanonical)
    );

    let mut component_tamper = Tsp2TransferConstraintManifest::canonical().canonical_bytes();
    let component_offset =
        2 + 1 + 1 + (TSP2_TRANSFER_CONSTRAINT_DESCRIPTOR_BINDING_COUNT * HASH384_BYTES) + 1;
    component_tamper[component_offset + 2] ^= 1;
    assert_eq!(
        Tsp2TransferConstraintManifest::validate_canonical_bytes(&component_tamper),
        Err(Tsp2TransferConstraintManifestError::NonCanonical)
    );

    assert_eq!(
        Tsp2TransferConstraintManifest::validate_canonical_bytes(
            &component_tamper[..component_tamper.len() - 1]
        ),
        Err(Tsp2TransferConstraintManifestError::Length)
    );
}
