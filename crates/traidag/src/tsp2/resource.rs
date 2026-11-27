//! The resource and economics grammar of a private transfer.

#[cfg(test)]
use std::sync::OnceLock;

#[cfg(test)]
use super::{capsule::TSP2_CAPSULE_BYTES, private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

mod schedule;
pub(crate) use schedule::*;

/// Canonical format version for an TSP-2 resource schedule.
pub(crate) const TSP2_RESOURCE_SCHEDULE_VERSION: u16 = 3;

/// The private-fee multiplier committed by the TSP-2 schedule grammar.
pub const TSP2_PRIVATE_FEE_MULTIPLIER: u128 = 10;

/// The private-fee share burned by the TSP-2 schedule grammar.
pub const TSP2_PRIVATE_FEE_BURN_DENOMINATOR: u128 = 2;

/// Domain for the immutable TSP-2 resource-schedule grammar descriptor.
#[cfg(test)]
pub(crate) const TSP2_RESOURCE_SCHEDULE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_RESOURCE_SCHEDULE_DESCRIPTOR_V3";

/// Domain for one concrete TSP-2 resource-schedule commitment.
pub(crate) const TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_RESOURCE_SCHEDULE_DIGEST_V3";

/// Fixed descriptor for the TSP-2 resource and economics grammar.
#[cfg(test)]
pub(crate) const TSP2_RESOURCE_SCHEDULE_DESCRIPTOR: &[u8] = b"TSP2-V4-RESOURCE-SCHEDULE-DESCRIPTOR\x00\
descriptor_version:u16be=3\x00\
schedule_version:u16be=3\x00\
limits:transfer_and_cut_each=(wire_bytes,proof_bytes,verifier_work,scratch_bytes,queue_bytes,note_appends,nullifiers,recovery_bytes):8*u64be\x00\
invariants:each_limit>0+transfer<=cut+proof_bytes<=wire_bytes+queue_bytes>=wire_bytes\x00\
recovery_bytes:per_note=(raw_capsule_bytes:1420+canonical_note_log_entry_bytes:202);tree_branch_overhead=note_appends\x00\
minimum_note_value_atoms:u128be>0\x00\
mass:wire_byte,proof_byte,verifier_work,scratch_byte,queue_byte,note_append,nullifier,recovery_byte:8*u64be>0\x00\
fee:logical_mass*minimum_fee_per_mass_atoms*u128(10)\x00\
burn:per_effective_envelope_fee=floor(effective_envelope_fee_atoms/2)\x00\
fee_settlement:canonical_statement_order;burn=sum(floor(each_effective_envelope_fee/2));distributable=sum(each_effective_envelope_fee-burn);not=floor(batch_total/2)\x00\
fee_scope:private_statements_only;transparent_fee_rules_unchanged\x00\
canonical_bytes:u16be+16*u64be+u128be+8*u64be+u128be=226\x00\
activation:rules_with_private_transfers\x00";

/// Width of the fixed TSP-2 resource-schedule encoding.
pub(crate) const TSP2_RESOURCE_SCHEDULE_BYTES: usize = 2 + (16 * 8) + 16 + (8 * 8) + 16;

const RESOURCE_LIMIT_FIELD_COUNT: usize = 8;

/// Returns the stable fingerprint of the TSP-2 resource-schedule grammar.
#[cfg(test)]
pub(crate) fn tsp2_resource_schedule_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_RESOURCE_SCHEDULE_DESCRIPTOR_DOMAIN,
            &[TSP2_RESOURCE_SCHEDULE_DESCRIPTOR],
        )
    })
}

/// Canonical resource counters for one transfer or an entire cut. Charge bytes for
/// wire, proof, scratch, queue and recovery. Count note appends and nullifiers.
/// Recovery bytes include both the capsule and its note-log record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2ResourceUsage {
    wire_bytes: u64,
    proof_bytes: u64,
    verifier_work: u64,
    scratch_bytes: u64,
    queue_bytes: u64,
    note_appends: u64,
    nullifiers: u64,
    recovery_bytes: u64,
}

impl Tsp2ResourceUsage {
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        wire_bytes: u64,
        proof_bytes: u64,
        verifier_work: u64,
        scratch_bytes: u64,
        queue_bytes: u64,
        note_appends: u64,
        nullifiers: u64,
        recovery_bytes: u64,
    ) -> Self {
        Self {
            wire_bytes,
            proof_bytes,
            verifier_work,
            scratch_bytes,
            queue_bytes,
            note_appends,
            nullifiers,
            recovery_bytes,
        }
    }

    pub(crate) const fn wire_bytes(self) -> u64 {
        self.wire_bytes
    }

    pub(crate) const fn proof_bytes(self) -> u64 {
        self.proof_bytes
    }

    #[cfg(test)]
    pub(crate) const fn verifier_work(self) -> u64 {
        self.verifier_work
    }

    #[cfg(test)]
    pub(crate) const fn scratch_bytes(self) -> u64 {
        self.scratch_bytes
    }

    #[cfg(test)]
    pub(crate) const fn queue_bytes(self) -> u64 {
        self.queue_bytes
    }

    pub(crate) const fn note_appends(self) -> u64 {
        self.note_appends
    }

    pub(crate) const fn nullifiers(self) -> u64 {
        self.nullifiers
    }

    pub(crate) const fn recovery_bytes(self) -> u64 {
        self.recovery_bytes
    }

    fn values(self) -> [u64; RESOURCE_LIMIT_FIELD_COUNT] {
        [
            self.wire_bytes,
            self.proof_bytes,
            self.verifier_work,
            self.scratch_bytes,
            self.queue_bytes,
            self.note_appends,
            self.nullifiers,
            self.recovery_bytes,
        ]
    }

    /// Adds two canonical resource vectors without wrapping any counter.
    pub(crate) fn checked_add(self, other: Self) -> Result<Self, Tsp2ResourceScheduleError> {
        Ok(Self {
            wire_bytes: self
                .wire_bytes
                .checked_add(other.wire_bytes)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            proof_bytes: self
                .proof_bytes
                .checked_add(other.proof_bytes)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            verifier_work: self
                .verifier_work
                .checked_add(other.verifier_work)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            scratch_bytes: self
                .scratch_bytes
                .checked_add(other.scratch_bytes)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            queue_bytes: self
                .queue_bytes
                .checked_add(other.queue_bytes)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            note_appends: self
                .note_appends
                .checked_add(other.note_appends)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            nullifiers: self
                .nullifiers
                .checked_add(other.nullifiers)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            recovery_bytes: self
                .recovery_bytes
                .checked_add(other.recovery_bytes)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
        })
    }
}

/// Positive per-unit mass weights for the TSP-2 private resource vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2MassRules {
    wire_byte_mass: u64,
    proof_byte_mass: u64,
    verifier_work_mass: u64,
    scratch_byte_mass: u64,
    queue_byte_mass: u64,
    note_append_mass: u64,
    nullifier_mass: u64,
    recovery_byte_mass: u64,
}

impl Tsp2MassRules {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        wire_byte_mass: u64,
        proof_byte_mass: u64,
        verifier_work_mass: u64,
        scratch_byte_mass: u64,
        queue_byte_mass: u64,
        note_append_mass: u64,
        nullifier_mass: u64,
        recovery_byte_mass: u64,
    ) -> Result<Self, Tsp2ResourceScheduleError> {
        let rules = Self {
            wire_byte_mass,
            proof_byte_mass,
            verifier_work_mass,
            scratch_byte_mass,
            queue_byte_mass,
            note_append_mass,
            nullifier_mass,
            recovery_byte_mass,
        };
        rules.validate()?;
        Ok(rules)
    }

    fn validate(self) -> Result<(), Tsp2ResourceScheduleError> {
        for (resource, weight) in self.names_and_values() {
            if weight == 0 {
                return Err(Tsp2ResourceScheduleError::ZeroMassWeight { resource });
            }
        }
        Ok(())
    }

    fn values(self) -> [u64; RESOURCE_LIMIT_FIELD_COUNT] {
        [
            self.wire_byte_mass,
            self.proof_byte_mass,
            self.verifier_work_mass,
            self.scratch_byte_mass,
            self.queue_byte_mass,
            self.note_append_mass,
            self.nullifier_mass,
            self.recovery_byte_mass,
        ]
    }

    fn names_and_values(self) -> [(&'static str, u64); RESOURCE_LIMIT_FIELD_COUNT] {
        [
            ("wire byte", self.wire_byte_mass),
            ("proof byte", self.proof_byte_mass),
            ("verifier work", self.verifier_work_mass),
            ("scratch byte", self.scratch_byte_mass),
            ("queue byte", self.queue_byte_mass),
            ("note append", self.note_append_mass),
            ("nullifier", self.nullifier_mass),
            ("recovery byte", self.recovery_byte_mass),
        ]
    }
}

/// Fixed-ratio allocation for one effective TSP-2 envelope fee.
///
/// The effective amount is the public fee bound into one accepted envelope. Aggregates must add
/// independently rounded envelope allocations; applying the floor to a batch total has different
/// semantics for odd fees. This helper never settles, burns, or distributes funds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2FeeDistribution {
    total_fee_atoms: u128,
    burned_fee_atoms: u128,
    distributable_fee_atoms: u128,
}

impl Tsp2FeeDistribution {
    /// Splits one effective envelope fee with the fixed floor-half burn rule.
    pub(crate) const fn from_effective_envelope_fee_atoms(effective_fee_atoms: u128) -> Self {
        let burned_fee_atoms = effective_fee_atoms / TSP2_PRIVATE_FEE_BURN_DENOMINATOR;
        let distributable_fee_atoms = effective_fee_atoms - burned_fee_atoms;
        Self {
            total_fee_atoms: effective_fee_atoms,
            burned_fee_atoms,
            distributable_fee_atoms,
        }
    }

    #[cfg(test)]
    pub(crate) const fn total_fee_atoms(self) -> u128 {
        self.total_fee_atoms
    }

    pub(crate) const fn burned_fee_atoms(self) -> u128 {
        self.burned_fee_atoms
    }

    pub(crate) const fn distributable_fee_atoms(self) -> u128 {
        self.distributable_fee_atoms
    }

    /// Aggregates independently rounded effective envelope fees in their
    /// already-canonical statement order without wrapping any atom counter.
    pub(crate) fn checked_aggregate_ordered_effective_envelope_fees(
        ordered_effective_fee_atoms: impl IntoIterator<Item = u128>,
    ) -> Result<Self, Tsp2ResourceScheduleError> {
        let mut aggregate = Self {
            total_fee_atoms: 0,
            burned_fee_atoms: 0,
            distributable_fee_atoms: 0,
        };
        for effective_fee_atoms in ordered_effective_fee_atoms {
            aggregate = aggregate
                .checked_add(Self::from_effective_envelope_fee_atoms(effective_fee_atoms))?;
        }
        Ok(aggregate)
    }

    fn checked_add(self, next: Self) -> Result<Self, Tsp2ResourceScheduleError> {
        Ok(Self {
            total_fee_atoms: self
                .total_fee_atoms
                .checked_add(next.total_fee_atoms)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            burned_fee_atoms: self
                .burned_fee_atoms
                .checked_add(next.burned_fee_atoms)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
            distributable_fee_atoms: self
                .distributable_fee_atoms
                .checked_add(next.distributable_fee_atoms)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?,
        })
    }
}

/// Deterministic TSP-2 private-transfer fee allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2FeeQuote {
    logical_mass: u128,
    unmultiplied_fee_atoms: u128,
    private_fee_atoms: u128,
    burned_fee_atoms: u128,
    distributable_fee_atoms: u128,
}

impl Tsp2FeeQuote {
    #[cfg(test)]
    pub(crate) const fn logical_mass(self) -> u128 {
        self.logical_mass
    }

    #[cfg(test)]
    pub(crate) const fn unmultiplied_fee_atoms(self) -> u128 {
        self.unmultiplied_fee_atoms
    }

    pub(crate) const fn private_fee_atoms(self) -> u128 {
        self.private_fee_atoms
    }

    #[cfg(test)]
    pub(crate) const fn burned_fee_atoms(self) -> u128 {
        self.burned_fee_atoms
    }

    #[cfg(test)]
    pub(crate) const fn distributable_fee_atoms(self) -> u128 {
        self.distributable_fee_atoms
    }
}

/// Position of the scratch bytes in the resource vector.
const SCRATCH_BYTES_FIELD: usize = 3;

/// A fully explicit, fixed-width TSP-2 private resource/economics schedule.
///
/// It is a contract.  constructing one has
/// no effect on an active consensus profile, state root, queue, or fee split.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2ResourceSchedule {
    version: u16,
    transfer_limits: Tsp2ResourceUsage,
    cut_limits: Tsp2ResourceUsage,
    minimum_note_value_atoms: u128,
    mass_rules: Tsp2MassRules,
    minimum_fee_per_mass_atoms: u128,
}

#[cfg(test)]
mod tests;
