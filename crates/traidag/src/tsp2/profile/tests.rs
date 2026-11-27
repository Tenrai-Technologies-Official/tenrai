use super::*;

#[test]
fn the_fee_components_add_up_to_the_fee() {
    let profile = Tsp2Profile::release();
    let components = profile.fee_components();
    let total: u128 = components.iter().map(|component| component.fee_atoms).sum();
    assert_eq!(total, profile.transfer_fee_atoms());
    let proof = components
        .iter()
        .find(|component| component.resource == "proof_bytes")
        .unwrap();
    assert_eq!(proof.units, profile.max_proof_bytes());
}
use crate::tsp2::Tsp2ConsensusParams;

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

/// The suite of the release with one identifier or digest replaced: `field` 0 to 9 names the
/// argument of `Tsp2SuiteDescriptor::new` after its version.
fn suite_with(field: usize) -> Tsp2SuiteDescriptor {
    let release = release_suite();
    let mut ids = [
        STATE_SCHEMA_VERSION,
        NOTE_SUITE_ID,
        CAPSULE_SUITE_ID,
        PROOF_PROFILE_ID,
    ];
    if field < 4 {
        ids[field] += 1;
    }
    let mut digests = [
        tsp2_note_opening_descriptor_digest(),
        sha384_domain_hash(
            OWNER_AUTHORIZATION_DESCRIPTOR_DOMAIN,
            &[TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN],
        ),
        tsp2_recipient_registry_bundle_descriptor_digest(),
        tsp2_capsule_descriptor_digest(),
        tsp2_verifier_keys_digest(),
        release.cross_language_vector_manifest_digest(),
    ];
    if field >= 4 {
        digests[field - 4] = hash(0xa0 + field as u8);
    }
    Tsp2SuiteDescriptor::new(
        SUITE_VERSION,
        ids[0],
        ids[1],
        ids[2],
        ids[3],
        digests[0],
        digests[1],
        digests[2],
        digests[3],
        digests[4],
        digests[5],
    )
    .unwrap()
}

/// The schedule of the release with one rule changed.
fn schedule_with(field: usize) -> Tsp2ResourceSchedule {
    let release = release_schedule();
    let mut minimum_note = release.minimum_note_value_atoms();
    let mut minimum_fee = release.minimum_fee_per_mass_atoms();
    let mut weights = [1; 8];
    match field {
        0 => minimum_note += 1,
        1 => minimum_fee += 1,
        weight => weights[weight - 2] = 2,
    }
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        release.transfer_limits(),
        release.cut_limits(),
        minimum_note,
        Tsp2MassRules::new(
            weights[0], weights[1], weights[2], weights[3], weights[4], weights[5], weights[6],
            weights[7],
        )
        .unwrap(),
        minimum_fee,
    )
    .unwrap()
}

/// The parameter hash of a rule set takes the profile digest, which takes the suite, the
/// schedule and the verifier key: every one of them, changed alone, changes the hash, and no two
/// of these profiles share it.
#[test]
fn every_part_of_the_profile_changes_the_parameter_hash() {
    let release = Tsp2Profile::release();
    let mut profiles = vec![release];
    profiles.extend((0..10).map(|field| Tsp2Profile {
        suite: suite_with(field),
        ..release
    }));
    profiles.extend((0..10).map(|field| Tsp2Profile {
        schedule: schedule_with(field),
        ..release
    }));
    profiles.push(Tsp2Profile {
        verifier_keys_digest: hash(0x5c),
        ..release
    });
    let mut hashes: Vec<Hash384> = profiles
        .iter()
        .map(|profile| Tsp2ConsensusParams::private(*profile).digest())
        .collect();
    hashes.push(Tsp2ConsensusParams::disabled().digest());
    let count = hashes.len();
    hashes.sort_unstable();
    hashes.dedup();
    assert_eq!(hashes.len(), count, "two profiles share a parameter hash");
}

#[test]
fn the_release_profile_is_stable_and_binds_its_verifiers() {
    let profile = Tsp2Profile::release();
    assert_eq!(profile, Tsp2Profile::release());
    assert_eq!(profile.verifier_keys_digest(), tsp2_verifier_keys_digest());
    assert_eq!(
        profile.suite().circuit_public_instance_digest(),
        tsp2_verifier_keys_digest()
    );
    profile.suite_binding();
    assert_eq!(
        Tsp2ResourceSchedule::from_canonical_bytes(&profile.schedule_bytes()).unwrap(),
        profile.schedule()
    );
    assert_eq!(profile.digest(), Tsp2Profile::release().digest());
}

#[test]
fn a_transfer_with_the_largest_proof_fits_and_pays_its_fee() {
    let profile = Tsp2Profile::release();
    assert!(tenrai_tsp2_verifier::LARGEST_MEASURED_PROOF_BYTES <= profile.max_proof_bytes());
    let fee = profile.transfer_fee_atoms();
    assert_eq!(fee % 10, 0, "the fee is the mass times the multiplier");
    assert!(fee > 2 * u128::from(profile.max_wire_bytes()));
    assert_eq!(profile.minimum_fee_per_mass_atoms(), 1);
}
