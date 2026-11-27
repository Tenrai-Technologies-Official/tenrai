use super::*;
use crate::{
    EmissionPolicyConfig, Network, PaymentRules, RegistrationBatchLimits, StakeExecutionContext,
    Target,
};

mod bindings;
use bindings::*;
mod budgets;

impl ProfileParts {
    fn build(self) -> Result<ConsensusProfile, ConsensusProfileError> {
        ConsensusProfile::new_with_stake_admission(
            self.execution_rules,
            self.operating_work,
            self.daa,
            self.admission,
            self.queue,
            self.execution,
            self.committee,
            self.emission,
            self.stake_admission,
            self.registration_window_version,
            self.controller_segment_id,
        )
    }
}

fn execution_rules(network: Network, work_profile_id: Hash384) -> ExecutionRules {
    execution_rules_with_transaction_capacity(
        network,
        work_profile_id,
        consensus::WORK_TRANSACTIONS,
    )
}

fn execution_rules_with_transaction_capacity(
    network: Network,
    work_profile_id: Hash384,
    max_transactions: u32,
) -> ExecutionRules {
    canonical::execution_rules(network, Hash384([1; 48]), work_profile_id, max_transactions)
        .unwrap()
}
