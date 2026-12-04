use super::{
    engine::CutEngine,
    mempool::{
        TemplateLease, TemplateRequest, TemplateSlot, TemplateSlotContext, template_scheduling,
    },
};
use serde::{Deserialize, Serialize};
use tenrai_primitives::{AuthProfile, Hash384, SpendLock, sha384_domain_hash};
use tenrai_traidag::{
    FinalizedAnchorDescriptor, RewardLock, TENQ_ALGORITHM_ID, TENQ_SPEC_REVISION,
};
use tenrai_traidag_storage::FinalizedStateStoreError;
use thiserror::Error;

pub const MINING_JOB_DOMAIN: &[u8] = b"TRAI_MINING_JOB_V1";

/// Everything a miner needs to build a header; only the nonce is left open.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkTemplate {
    pub job_id: String,
    pub chain_id: String,
    pub pow_algorithm_id: u8,
    pub spec_revision: u32,
    pub work_ref: String,
    pub target: String,
    pub registration_height: u64,
    pub registration_window_end: u64,
    pub parents_root: String,
    pub payload_root: String,
    pub payload_length: u32,
    pub payload_mass: u64,
    pub reward_lock: String,
    pub body_hex: String,
}

pub(crate) struct PreparedWorkTemplate {
    anchor: FinalizedAnchorDescriptor,
    chain_id: Hash384,
    payout: SpendLock,
    reward_lock: RewardLock,
    lease: TemplateLease,
}

impl PreparedWorkTemplate {
    pub(crate) fn encode(self) -> WorkTemplate {
        let Self {
            anchor,
            chain_id,
            payout,
            reward_lock,
            lease,
        } = self;
        let body = lease.body;
        let payload_root = body.payload_root();
        let encoded = body.encode();
        WorkTemplate {
            job_id: hex::encode(
                job_id(anchor.work_ref(), payload_root, payout, lease.issue).as_bytes(),
            ),
            chain_id: hex::encode(chain_id.as_bytes()),
            pow_algorithm_id: TENQ_ALGORITHM_ID,
            spec_revision: TENQ_SPEC_REVISION,
            work_ref: hex::encode(anchor.work_ref().as_bytes()),
            target: hex::encode(anchor.daa_target().to_be_bytes()),
            registration_height: anchor.finalized_height().saturating_add(1),
            registration_window_end: anchor
                .finalized_height()
                .saturating_add(anchor.registration_window_heights()),
            parents_root: hex::encode(body.parents_root().as_bytes()),
            payload_root: hex::encode(payload_root.as_bytes()),
            payload_length: u32::try_from(encoded.len()).unwrap_or(u32::MAX),
            payload_mass: lease.payload_mass,
            reward_lock: hex::encode(reward_lock.as_bytes()),
            body_hex: hex::encode(encoded),
        }
    }
}

#[derive(Debug, Error)]
pub enum MiningError {
    #[error("no finalized anchor is open for work registration yet")]
    NoAnchor,
    #[error("mining rewards require a direct or threshold payout lock")]
    PayoutLock,
    #[error("finalized-state access is busy")]
    Busy,
    #[error(transparent)]
    State(FinalizedStateStoreError),
    #[error(transparent)]
    Body(#[from] tenrai_traidag::WorkBodyError),
    #[error(transparent)]
    Mass(#[from] tenrai_traidag::WorkMassError),
    #[error(transparent)]
    Mempool(#[from] super::mempool::MempoolError),
}

/// Binds a local template issue to its immutable work contents.
pub fn job_id(
    work_ref: Hash384,
    payload_root: Hash384,
    reward_lock: SpendLock,
    issue: u64,
) -> Hash384 {
    sha384_domain_hash(
        MINING_JOB_DOMAIN,
        &[
            work_ref.as_bytes(),
            payload_root.as_bytes(),
            reward_lock.as_bytes(),
            &issue.to_be_bytes(),
        ],
    )
}

impl CutEngine {
    /// Builds the next work template against the anchor this node last opened.
    pub fn work_template(
        &self,
        payout: SpendLock,
        max_transactions: usize,
    ) -> Result<WorkTemplate, MiningError> {
        self.prepare_work_template(payout, max_transactions)
            .map(PreparedWorkTemplate::encode)
    }

    pub(crate) fn prepare_work_template(
        &self,
        payout: SpendLock,
        max_transactions: usize,
    ) -> Result<PreparedWorkTemplate, MiningError> {
        payout.validate().map_err(|_| MiningError::PayoutLock)?;
        if payout.auth_profile() == AuthProfile::NativeV1 {
            return Err(MiningError::PayoutLock);
        }
        let reward_lock =
            RewardLock::from_bytes(*payout.as_bytes()).map_err(|_| MiningError::PayoutLock)?;
        let anchor = self.work_anchor().ok_or(MiningError::NoAnchor)?;
        // Work mined on an anchor follows the rules of the cut after it.
        let profile = self
            .chain()
            .rules()
            .at(anchor.finalized_height().saturating_add(1));
        let rules = profile.execution_rules();
        let limit = max_transactions.min(rules.work_body().max_transactions as usize);
        let slot = if limit == 0 || self.mempool().is_empty() {
            None
        } else {
            self.template_slot()?
        };
        let parents = self.tips.parents(
            anchor.finalized_height().saturating_add(1),
            anchor.registration_window_heights(),
        );
        let scheduling = template_scheduling(profile.operating_work())?;
        let lease = self.mempool().lease_template_for_anchor(
            TemplateRequest {
                parents: &parents,
                limit,
                body_limits: rules.work_body(),
                mass_rules: rules.work_mass(),
                scheduling,
                held_transactions: self.pool().held_transaction_ids(),
                slot,
            },
            anchor.work_ref(),
        )?;
        Ok(PreparedWorkTemplate {
            anchor,
            chain_id: rules.chain_id(),
            payout,
            reward_lock,
            lease,
        })
    }
}

impl CutEngine {
    /// This node's validator seat in the committee after the anchor at `height`, which decides
    /// the waiting transactions its templates take first; none when it does not validate.
    fn template_slot(&self) -> Result<Option<TemplateSlot>, MiningError> {
        let (anchor, epoch_state_root) = self.mining_anchor().ok_or(MiningError::NoAnchor)?;
        let height = anchor
            .finalized_height()
            .checked_add(1)
            .ok_or(MiningError::State(
                FinalizedStateStoreError::SuccessorHeightOverflow,
            ))?;
        let chain = self.chain();
        let rules = chain.rules();
        let context = TemplateSlotContext {
            epoch_state_root,
            successor_epoch: rules
                .at(height)
                .epoch_rules()
                .epoch_at_finalized_height(height),
            rules: rules.id_at(height),
        };
        self.mempool()
            .template_slot(context, |member| -> Result<_, FinalizedStateStoreError> {
                let view = chain.store().try_finalized_state(chain.genesis(), rules)?;
                if view.head().height() != anchor.finalized_height()
                    || view.head().cut_id() != anchor.cut_id()
                    || view.state().epoch_state_root() != epoch_state_root
                {
                    return Err(FinalizedStateStoreError::Busy);
                }
                let committee = view.successor_committee()?;
                let validators = committee.active();
                Ok(validators
                    .iter()
                    .position(|validator| validator.consensus_public_key == *member)
                    .and_then(|index| TemplateSlot::new(index, validators.len())))
            })
            .map_err(|error| match error {
                FinalizedStateStoreError::Busy => MiningError::Busy,
                error => MiningError::State(error),
            })
    }
}

#[cfg(test)]
#[path = "tests/execution/mining.rs"]
mod tests;
