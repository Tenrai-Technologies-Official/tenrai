use super::{ConsensusProfile, ConsensusProfileError, REGISTRATION_WINDOW_VERSION};
use crate::daa::{
    AdmissionCapacityProfile, AdmissionQueueLimits, MaximumSingleBlock, OperatingWorkProfile,
    RegistrationBatchLimits,
};
use crate::{
    CapacityProfileError, CommitteeLimits, EmissionError, EmissionPolicy, ExecutionIdentity,
    ExecutionLimits, ExecutionRules, FeeRules, GENESIS_PROTOCOL_VERSION, LedgerRules,
    LedgerRulesError, Network, QueueLimits, Target, TenQProfile, TransactionLimits,
    TransactionMassRules, WorkBodyLimits, WorkMassRules,
};
use tenrai_primitives::{
    Hash384,
    params::{
        consensus::{self, ConsensusParams},
        rule_set::RuleSetParameters,
    },
};

/// Largest transaction mass available in one public work block.
pub const fn maximum_transaction_mass() -> u64 {
    consensus::WORK_PAYLOAD_MASS - consensus::WORK_BASE_BODY_MASS
}

/// Network identity fields supplied by the genesis manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkIdentity {
    pub chain_id: Hash384,
    pub work_profile_id: Hash384,
    pub registration_profile_id: Hash384,
    pub controller_segment_id: Hash384,
    pub initial_target: Target,
    pub pow_limit: Target,
}

pub fn operating_work(network: Network) -> OperatingWorkProfile {
    OperatingWorkProfile::from_params(network.params())
}

/// Bytes, mass and authorizations one cut may register and execute: the registration cap in full
/// blocks, twice a cut's nominal work on the public networks, so bursts and backlogs drain.
pub fn batch_limits(operating_work: OperatingWorkProfile) -> (u64, u64, u32) {
    let blocks = operating_work.registration_block_cap();
    (
        u64::from(blocks) * consensus::WORK_BODY_BYTES as u64,
        u64::from(blocks) * consensus::WORK_PAYLOAD_MASS,
        blocks * consensus::WORK_AUTHORIZATIONS,
    )
}

pub fn emission(network: Network) -> Result<EmissionPolicy, EmissionError> {
    EmissionPolicy::from_rule_set(
        network.params().cuts_per_day(),
        network.rule_set_parameters(),
    )
}

/// Pinned for public networks, a starting point for development.
pub fn committee(network: Network) -> CommitteeLimits {
    committee_for(network.params())
}

fn committee_for(params: ConsensusParams) -> CommitteeLimits {
    CommitteeLimits {
        max_active_validators: params.max_active_validators,
        required_coverage_bps: consensus::REQUIRED_COVERAGE_BPS,
    }
}

pub fn tenq(network: Network) -> TenQProfile {
    tenq_for(network.params())
}

fn tenq_for(params: ConsensusParams) -> TenQProfile {
    if params.full_tenq_dataset {
        TenQProfile::Production2GiB
    } else {
        TenQProfile::Test
    }
}

pub fn ledger() -> Result<LedgerRules, LedgerRulesError> {
    LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: consensus::MAX_WIRE_BYTES,
            max_inputs: consensus::MAX_INPUTS,
            max_outputs: consensus::MAX_OUTPUTS,
            max_operation_bytes: consensus::MAX_OPERATION_BYTES,
            max_witnesses: consensus::MAX_WITNESSES,
            max_signature_checks: consensus::MAX_SIGNATURE_CHECKS,
        },
        TransactionMassRules {
            wire_byte_mass: consensus::WIRE_BYTE_MASS,
            input_mass: consensus::INPUT_MASS,
            output_mass: consensus::OUTPUT_MASS,
            witness_mass: consensus::WITNESS_MASS,
            operation_byte_mass: consensus::OPERATION_BYTE_MASS,
            payload_byte_mass: consensus::PAYLOAD_BYTE_MASS,
        },
        FeeRules {
            minimum_fee_per_mass: consensus::MIN_FEE_PER_MASS,
        },
    )
}

/// Transaction capacity stays a parameter so tests can probe the envelope.
pub fn execution_rules(
    network: Network,
    chain_id: Hash384,
    work_profile_id: Hash384,
    max_transactions: u32,
) -> Result<ExecutionRules, ConsensusProfileError> {
    execution_rules_for(
        network,
        chain_id,
        work_profile_id,
        max_transactions,
        network.params(),
        GENESIS_PROTOCOL_VERSION,
    )
}

fn execution_rules_for(
    network: Network,
    chain_id: Hash384,
    work_profile_id: Hash384,
    max_transactions: u32,
    params: ConsensusParams,
    protocol_version: u16,
) -> Result<ExecutionRules, ConsensusProfileError> {
    let ledger = ledger()?;
    Ok(ExecutionRules::new(
        ExecutionIdentity::new(
            network,
            chain_id,
            protocol_version,
            tenq_for(params),
            work_profile_id,
        ),
        ledger,
        WorkBodyLimits {
            max_body_bytes: consensus::WORK_BODY_BYTES,
            max_transactions,
            max_authorizations: max_transactions,
            max_transparent_payload_bytes: consensus::MAX_TRANSPARENT_PAYLOAD_BYTES,
            transaction_limits: ledger.transaction_limits(),
        },
        WorkMassRules {
            base_body_mass: consensus::WORK_BASE_BODY_MASS,
            parent_mass: consensus::WORK_PARENT_MASS,
            max_payload_mass: consensus::WORK_PAYLOAD_MASS,
            transaction: ledger.mass_rules(),
        },
    )?)
}

pub fn admission(
    registration_profile_id: Hash384,
    operating_work: OperatingWorkProfile,
) -> Result<AdmissionCapacityProfile, CapacityProfileError> {
    let (encoded_bytes, logical_mass, authorizations) = batch_limits(operating_work);
    AdmissionCapacityProfile::new(
        registration_profile_id,
        RegistrationBatchLimits {
            blocks: operating_work.registration_block_cap(),
            encoded_bytes,
            logical_mass,
            authorizations,
        },
        AdmissionQueueLimits {
            blocks: consensus::ADMISSION_QUEUE_BLOCKS,
            encoded_bytes: consensus::ADMISSION_QUEUE_BYTES,
        },
        MaximumSingleBlock {
            encoded_bytes: consensus::WORK_BODY_BYTES as u64,
            logical_mass: consensus::WORK_PAYLOAD_MASS,
            authorizations: consensus::WORK_AUTHORIZATIONS,
        },
    )
}

pub fn queue_limits(admission: AdmissionCapacityProfile) -> QueueLimits {
    QueueLimits {
        max_entries: admission.queue_limits().blocks,
        max_encoded_bytes: admission.queue_limits().encoded_bytes,
    }
}

pub fn execution_limits(operating_work: OperatingWorkProfile) -> ExecutionLimits {
    let (max_encoded_bytes, max_logical_mass, max_authorizations) = batch_limits(operating_work);
    ExecutionLimits {
        max_blocks: operating_work.execution_block_cap(),
        max_encoded_bytes,
        max_logical_mass,
        max_authorizations,
    }
}

impl ConsensusProfile {
    pub fn for_network(
        network: Network,
        identity: NetworkIdentity,
    ) -> Result<Self, ConsensusProfileError> {
        Self::with_committee(network, identity, committee(network))
    }

    /// Public networks pin their committee, so only development may differ.
    pub fn with_committee(
        network: Network,
        identity: NetworkIdentity,
        committee: CommitteeLimits,
    ) -> Result<Self, ConsensusProfileError> {
        Self::genesis_with(network, identity, committee, network.params())
    }

    /// The genesis rules of `network` under `params`: its own set, or one a development chain's
    /// manifest names.
    pub fn genesis_with(
        network: Network,
        identity: NetworkIdentity,
        committee: CommitteeLimits,
        params: ConsensusParams,
    ) -> Result<Self, ConsensusProfileError> {
        Self::rule_set(
            network,
            identity,
            params,
            network.rule_set_parameters(),
            GENESIS_PROTOCOL_VERSION,
            committee,
        )
    }

    /// The rules of `network` under one of its known parameter sets, for genesis or an upgrade.
    pub fn rule_set(
        network: Network,
        identity: NetworkIdentity,
        params: ConsensusParams,
        rule_set: RuleSetParameters,
        protocol_version: u16,
        committee: CommitteeLimits,
    ) -> Result<Self, ConsensusProfileError> {
        Self::assemble(
            network,
            identity,
            params,
            OperatingWorkProfile::from_params(params),
            rule_set,
            protocol_version,
            committee,
        )
    }

    /// Test chains only: the genesis rules of `network` with days of `cuts_per_day` cuts. Epochs,
    /// emission steps, unbonding and stake pools all count in days, so they shorten together.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_committee_and_day_for_test(
        network: Network,
        identity: NetworkIdentity,
        committee: CommitteeLimits,
        cuts_per_day: u64,
    ) -> Result<Self, ConsensusProfileError> {
        Self::genesis_with_day_for_test(
            network,
            identity,
            committee,
            network.params(),
            cuts_per_day,
        )
    }

    /// Test chains only: [`Self::genesis_with`] on days of `cuts_per_day` cuts.
    #[cfg(any(test, feature = "test-support"))]
    pub fn genesis_with_day_for_test(
        network: Network,
        identity: NetworkIdentity,
        committee: CommitteeLimits,
        params: ConsensusParams,
        cuts_per_day: u64,
    ) -> Result<Self, ConsensusProfileError> {
        Self::assemble(
            network,
            identity,
            params,
            OperatingWorkProfile::from_params(params)
                .with_accounting_interval_for_test(cuts_per_day),
            network.rule_set_parameters(),
            GENESIS_PROTOCOL_VERSION,
            committee,
        )
    }

    /// Test chains only: the rules an upgrade takes over with, on days of `cuts_per_day` cuts.
    #[cfg(any(test, feature = "test-support"))]
    pub fn upgrade_with_day_for_test(
        network: Network,
        identity: NetworkIdentity,
        params: ConsensusParams,
        rule_set: RuleSetParameters,
        protocol_version: u16,
        cuts_per_day: u64,
    ) -> Result<Self, ConsensusProfileError> {
        Self::assemble(
            network,
            identity,
            params,
            OperatingWorkProfile::from_params(params)
                .with_accounting_interval_for_test(cuts_per_day),
            rule_set,
            protocol_version,
            committee_for(params),
        )
    }

    fn assemble(
        network: Network,
        identity: NetworkIdentity,
        params: ConsensusParams,
        operating_work: OperatingWorkProfile,
        rule_set: RuleSetParameters,
        protocol_version: u16,
        committee: CommitteeLimits,
    ) -> Result<Self, ConsensusProfileError> {
        // Genesis fixes whether private transfers are active on a public network.
        if params.private_transfers
            && network != Network::Development
            && !network.params().private_transfers
        {
            return Err(ConsensusProfileError::Tsp2ActivationUnavailable);
        }
        let admission = admission(identity.registration_profile_id, operating_work)?;
        let profile = Self::new_with_rule_set(
            execution_rules_for(
                network,
                identity.chain_id,
                identity.work_profile_id,
                consensus::WORK_TRANSACTIONS,
                params,
                protocol_version,
            )?,
            operating_work,
            operating_work.daa_parameters(identity.initial_target, identity.pow_limit)?,
            admission,
            queue_limits(admission),
            execution_limits(operating_work),
            committee,
            EmissionPolicy::from_rule_set(operating_work.accounting_interval_cuts(), rule_set)?,
            rule_set,
            REGISTRATION_WINDOW_VERSION,
            identity.controller_segment_id,
        )?;
        Ok(if params.private_transfers {
            profile.with_private_transfers()
        } else {
            profile
        })
    }

    /// The rules an upgrade of `network` takes over with: one of its known parameter sets and the
    /// committee size that set pins.
    pub fn upgrade_for(
        network: Network,
        identity: NetworkIdentity,
        params: ConsensusParams,
        rule_set: RuleSetParameters,
        protocol_version: u16,
    ) -> Result<Self, ConsensusProfileError> {
        Self::rule_set(
            network,
            identity,
            params,
            rule_set,
            protocol_version,
            committee_for(params),
        )
    }
}

#[cfg(test)]
mod tests;
