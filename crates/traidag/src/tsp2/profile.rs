//! The TSP-2 profile of a rule set. A chain runs it from the height of the upgrade that names it;
//! only development chains can schedule that upgrade.

use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_tsp2_verifier::{Tsp2Circuit, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS};

use super::{
    Tsp2SuiteBinding, Tsp2SuiteDescriptor,
    capsule::{TSP2_CAPSULE_BYTES, tsp2_capsule_descriptor_digest},
    envelope::TSP2_ARTIFACT_FRAME_FIXED_BYTES,
    note_opening::tsp2_note_opening_descriptor_digest,
    owner_authorization::TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
    private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES,
    recipient_registry_bundle::tsp2_recipient_registry_bundle_descriptor_digest,
    relation::tsp2_transfer_relation_descriptor_digest,
    resource::{
        TSP2_RESOURCE_SCHEDULE_BYTES, TSP2_RESOURCE_SCHEDULE_VERSION, Tsp2MassRules,
        Tsp2ResourceSchedule, Tsp2ResourceUsage,
    },
    statement::tsp2_public_transfer_statement_descriptor_digest,
    tsp2_note_tree_descriptor_digest, tsp2_nullifier_set_descriptor_digest,
};

const PROFILE_DOMAIN: &[u8] = b"TRAI_TSP2_V4_PROFILE_V1";
const OWNER_AUTHORIZATION_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_V4_OWNER_AUTHORIZATION_SUITE_V1";
const VECTOR_MANIFEST_DOMAIN: &[u8] = b"TRAI_TSP2_V4_VECTOR_MANIFEST_V1";
const VERIFIER_KEYS_DOMAIN: &[u8] = b"TRAI_TSP2_VERIFIER_KEYS_V1";

/// The commitment to the pinned verifier key of every circuit, in the order of [`Tsp2Circuit::ALL`].
pub fn tsp2_verifier_keys_digest() -> Hash384 {
    let digests = Tsp2Circuit::ALL.map(Tsp2Circuit::pinned_key_digest);
    let parts: Vec<&[u8]> = digests.iter().map(|digest| digest.as_slice()).collect();
    sha384_domain_hash(VERIFIER_KEYS_DOMAIN, &parts)
}

const SUITE_VERSION: u16 = 1;
const STATE_SCHEMA_VERSION: u16 = 4;
const NOTE_SUITE_ID: u16 = 0x0401;
const CAPSULE_SUITE_ID: u16 = 0x0402;
const PROOF_PROFILE_ID: u16 = 0x0403;

/// The largest proof a transfer may carry, with room above the largest proof the pinned Q1
/// circuits produce.
pub const TSP2_MAX_PROOF_BYTES: u64 = 1_100_000;
/// How many private transfers one cut executes at most.
pub const TSP2_MAX_TRANSFERS_PER_CUT: u64 = 4;
/// How many recipient registrations one cut executes at most.
pub const TSP2_MAX_REGISTRATIONS_PER_CUT: u64 = 16;
/// The smallest value of a private note, in atoms.
pub const TSP2_MINIMUM_NOTE_VALUE_ATOMS: u128 = 100_000;
const MINIMUM_FEE_PER_MASS_ATOMS: u128 = tenrai_primitives::params::consensus::MIN_FEE_PER_MASS;

const NOTES_PER_TRANSFER: u64 = 2;
const NULLIFIERS_PER_TRANSFER: u64 = 2;

/// The private-transfer rules of one rule set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2Profile {
    suite: Tsp2SuiteDescriptor,
    schedule: Tsp2ResourceSchedule,
    verifier_keys_digest: Hash384,
}

impl Tsp2Profile {
    /// The profile of this release.
    pub fn release() -> Self {
        Self {
            suite: release_suite(),
            schedule: release_schedule(),
            verifier_keys_digest: tsp2_verifier_keys_digest(),
        }
    }

    pub const fn suite(self) -> Tsp2SuiteDescriptor {
        self.suite
    }

    /// The release schedule and keys under the suite of a test fixture.
    #[cfg(test)]
    pub(crate) const fn with_suite(self, suite: Tsp2SuiteDescriptor) -> Self {
        Self { suite, ..self }
    }

    pub(crate) fn suite_binding(self) -> Tsp2SuiteBinding {
        Tsp2SuiteBinding::new(self.suite).expect("the release suite binds")
    }

    pub(crate) const fn schedule(self) -> Tsp2ResourceSchedule {
        self.schedule
    }

    /// The canonical schedule bytes a wallet builds its transfers with.
    pub fn schedule_bytes(self) -> [u8; TSP2_RESOURCE_SCHEDULE_BYTES] {
        self.schedule.canonical_bytes()
    }

    pub fn schedule_digest(self) -> Hash384 {
        self.schedule.digest()
    }

    /// The commitment to the pinned keys of all circuits ([`tsp2_verifier_keys_digest`]).
    pub const fn verifier_keys_digest(self) -> Hash384 {
        self.verifier_keys_digest
    }

    pub const fn minimum_note_value_atoms(self) -> u128 {
        self.schedule.minimum_note_value_atoms()
    }

    pub const fn minimum_fee_per_mass_atoms(self) -> u128 {
        self.schedule.minimum_fee_per_mass_atoms()
    }

    /// The fee of a transfer with the largest allowed proof; wallets pay it, so a transfer never
    /// depends on the size its proof turns out to have.
    pub fn transfer_fee_atoms(self) -> u128 {
        self.schedule
            .quote_transfer_fee(self.schedule.transfer_limits())
            .expect("the release schedule quotes its own limits")
            .private_fee_atoms()
    }

    /// What each resource of a statement at the schedule's limits adds to
    /// [`Self::transfer_fee_atoms`]; the parts add up to it.
    pub fn fee_components(self) -> [Tsp2FeeComponent; 8] {
        let parts = self
            .schedule
            .fee_components(self.schedule.transfer_limits());
        std::array::from_fn(|index| Tsp2FeeComponent {
            resource: FEE_RESOURCES[index],
            units: parts[index].0,
            mass_per_unit: parts[index].1,
            fee_atoms: parts[index].2,
        })
    }

    pub const fn max_proof_bytes(self) -> u64 {
        self.schedule.transfer_limits().proof_bytes()
    }

    pub const fn max_wire_bytes(self) -> u64 {
        self.schedule.transfer_limits().wire_bytes()
    }

    /// The commitment the rule set's parameter hash takes.
    pub fn digest(self) -> Hash384 {
        sha384_domain_hash(
            PROFILE_DOMAIN,
            &[
                self.suite.digest().as_bytes(),
                self.schedule.digest().as_bytes(),
                self.verifier_keys_digest.as_bytes(),
                super::registration_funding::tsp2_registration_funding_rules_digest().as_bytes(),
            ],
        )
    }
}

fn release_suite() -> Tsp2SuiteDescriptor {
    Tsp2SuiteDescriptor::new(
        SUITE_VERSION,
        STATE_SCHEMA_VERSION,
        NOTE_SUITE_ID,
        CAPSULE_SUITE_ID,
        PROOF_PROFILE_ID,
        tsp2_note_opening_descriptor_digest(),
        sha384_domain_hash(
            OWNER_AUTHORIZATION_DESCRIPTOR_DOMAIN,
            &[TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN],
        ),
        tsp2_recipient_registry_bundle_descriptor_digest(),
        tsp2_capsule_descriptor_digest(),
        tsp2_verifier_keys_digest(),
        sha384_domain_hash(
            VECTOR_MANIFEST_DOMAIN,
            &[
                tsp2_public_transfer_statement_descriptor_digest().as_bytes(),
                tsp2_transfer_relation_descriptor_digest().as_bytes(),
                tsp2_note_tree_descriptor_digest().as_bytes(),
                tsp2_nullifier_set_descriptor_digest().as_bytes(),
            ],
        ),
    )
    .expect("the release suite is well formed")
}

/// The resources of a private statement in the order of the schedule.
const FEE_RESOURCES: [&str; 8] = [
    "wire_bytes",
    "proof_bytes",
    "verifier_work",
    "scratch_kib",
    "queue_bytes",
    "note_appends",
    "nullifiers",
    "recovery_bytes",
];

/// One resource of a private statement at the schedule's limits: how much the mass counts of
/// it, its mass per unit, and the part of the fee it causes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2FeeComponent {
    pub resource: &'static str,
    pub units: u64,
    pub mass_per_unit: u64,
    pub fee_atoms: u128,
}

fn release_schedule() -> Tsp2ResourceSchedule {
    let frame = TSP2_ARTIFACT_FRAME_FIXED_BYTES as u64 + TSP2_MAX_PROOF_BYTES;
    let recovery =
        NOTES_PER_TRANSFER * (TSP2_CAPSULE_BYTES + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES) as u64;
    let transfer = Tsp2ResourceUsage::new(
        frame,
        TSP2_MAX_PROOF_BYTES,
        VERIFIER_WORK_UNITS,
        VERIFIER_SCRATCH_BYTES,
        frame,
        NOTES_PER_TRANSFER,
        NULLIFIERS_PER_TRANSFER,
        recovery,
    );
    let per_cut = TSP2_MAX_TRANSFERS_PER_CUT;
    let cut = Tsp2ResourceUsage::new(
        per_cut * frame,
        per_cut * TSP2_MAX_PROOF_BYTES,
        per_cut * VERIFIER_WORK_UNITS,
        per_cut * VERIFIER_SCRATCH_BYTES,
        per_cut * frame,
        per_cut * NOTES_PER_TRANSFER,
        per_cut * NULLIFIERS_PER_TRANSFER,
        per_cut * recovery,
    );
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        transfer,
        cut,
        TSP2_MINIMUM_NOTE_VALUE_ATOMS,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).expect("the mass weights are not zero"),
        MINIMUM_FEE_PER_MASS_ATOMS,
    )
    .expect("the release schedule is well formed")
}

#[cfg(test)]
mod tests;
