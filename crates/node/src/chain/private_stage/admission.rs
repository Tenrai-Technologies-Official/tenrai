//! Capture, physical verification, finalized-state recheck and a short reservation commit.
use super::*;
use crate::chain::bootstrap::ChainStore;
use tenrai_traidag::FinalizedHead;
use tenrai_traidag::tsp2::private_pool::Tsp2PreparedPoolItem;

mod check;
#[cfg(test)]
pub(super) mod tests;
mod verify;

#[derive(Clone, Copy, Debug)]
pub(crate) enum PrivateAdmissionClass {
    Registration,
    Transfer,
    Enter,
    Exit,
}
impl PrivateAdmissionClass {
    pub(crate) fn of(id: Tsp2ItemId) -> Self {
        match id {
            Tsp2ItemId::Registration(_) => Self::Registration,
            Tsp2ItemId::Statement(id) => match id.class {
                Tsp2StatementClass::Transfer => Self::Transfer,
                Tsp2StatementClass::Enter => Self::Enter,
                Tsp2StatementClass::Exit => Self::Exit,
            },
        }
    }
}

pub(crate) struct PrivateAdmissionContext {
    chain: ChainStore,
    stage: PrivateStage,
    captured: FinalizedHead,
    profile: Tsp2Profile,
    pub(super) payments: PaymentRules,
    height: u64,
}

/// Only the out-of-lock current-state check constructs this token.
pub(crate) struct CheckedPrivateAdmission {
    stage: PrivateStage,
    head: FinalizedHead,
    item: Tsp2PreparedPoolItem,
    named: bool,
}

impl PrivateStage {
    fn admission_head(&self) -> FinalizedHead {
        *self
            .head
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl CutEngine {
    /// A constant-size capture. No database or verifier is accessed while its caller holds the
    /// shared engine read guard; the chain handle and immutable profile outlive that guard.
    pub(crate) fn private_admission_context(
        &self,
    ) -> Result<PrivateAdmissionContext, CutEngineError> {
        let captured = self.private.admission_head();
        let height = captured
            .height()
            .checked_add(1)
            .ok_or_else(|| refused("private admission height overflow"))?;
        let profile = self.chain().rules().at(height);
        let private = profile
            .tsp2_parameters()
            .private_profile()
            .ok_or(CutEngineError::PrivateInactive)?;
        Ok(PrivateAdmissionContext {
            chain: self.chain().clone(),
            stage: self.private.clone(),
            captured,
            profile: private,
            payments: PaymentRules::from_execution_rules(profile.execution_rules()),
            height,
        })
    }

    /// No database, cryptography or proof parsing is allowed in this final critical section.
    pub(crate) fn commit_private_admission(
        &self,
        checked: CheckedPrivateAdmission,
    ) -> Result<Tsp2ItemId, CutEngineError> {
        if !Arc::ptr_eq(&self.private.pool, &checked.stage.pool)
            || self.private.admission_head() != checked.head
        {
            return Err(CutEngineError::PrivateAdmissionBusy);
        }
        let next = checked
            .head
            .height()
            .checked_add(1)
            .ok_or(CutEngineError::PrivateAdmissionBusy)?;
        let due = checked.named
            && self
                .private
                .wanted_at(checked.item.id())
                .is_some_and(|at| at <= next);
        let Some(mut pool) = self.private.try_lock() else {
            return Err(CutEngineError::PrivateAdmissionBusy);
        };
        let id = pool.commit_prepared(checked.item, due)?;
        drop(pool);
        self.private.received(id);
        Ok(id)
    }

    /// Direct owned-engine callers use the same verification boundary. Shared-engine ingress
    /// must capture this context, drop its engine guard, verify, then reacquire only to commit.
    pub(super) fn admit_private_direct(
        &self,
        class: PrivateAdmissionClass,
        expected: Option<Tsp2ItemId>,
        bytes: &[u8],
    ) -> Result<Tsp2ItemId, CutEngineError> {
        let context = self.private_admission_context()?;
        let checked = context.verify(class, expected, bytes)?;
        self.commit_private_admission(checked)
    }

    pub(crate) fn admit_private_item_separated(
        &self,
        id: Tsp2ItemId,
        bytes: &[u8],
    ) -> PrivateItemAdmission {
        let ahead = self
            .private
            .wanted_at(id)
            .is_some_and(|at| at > self.private.admission_head().height().saturating_add(1));
        classify_item(
            self.admit_private_direct(PrivateAdmissionClass::of(id), Some(id), bytes),
            ahead,
        )
    }
}

fn malformed(error: impl ToString) -> CutEngineError {
    Tsp2PoolError::Artifact(Tsp2ArtifactError::Malformed(error.to_string())).into()
}

pub(crate) fn classify_item(
    result: Result<Tsp2ItemId, CutEngineError>,
    ahead: bool,
) -> PrivateItemAdmission {
    match result {
        Ok(_) => PrivateItemAdmission::Admitted,
        Err(CutEngineError::PrivateAdmissionBusy) => {
            if ahead {
                PrivateItemAdmission::Early
            } else {
                PrivateItemAdmission::Busy
            }
        }
        Err(CutEngineError::PrivatePool(
            Tsp2PoolError::Artifact(
                Tsp2ArtifactError::Malformed(_)
                | Tsp2ArtifactError::Proof(_)
                | Tsp2ArtifactError::Capsules(_),
            )
            | Tsp2PoolError::Verification(_)
            | Tsp2PoolError::Registration(_),
        )) => PrivateItemAdmission::Invalid,
        Err(_) if ahead => PrivateItemAdmission::Early,
        Err(_) => PrivateItemAdmission::Ignored,
    }
}

impl PrivateAdmissionContext {
    pub(crate) fn ahead(&self, id: Tsp2ItemId) -> bool {
        self.stage.wanted_at(id).is_some_and(|at| at > self.height)
    }
    fn require_current_head(&self) -> Result<(), CutEngineError> {
        if self.stage.admission_head() != self.captured {
            return Err(CutEngineError::PrivateAdmissionBusy);
        }
        Ok(())
    }
    fn anchor(
        &self,
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
    ) -> Result<Tsp2ChainState, CutEngineError> {
        self.chain
            .store()
            .tsp2_anchor_state(
                self.chain.genesis(),
                self.chain.rules(),
                FinalizedStateLocator::new(height, cut_id, state_root),
            )?
            .ok_or_else(|| refused("the anchor has no retained private state"))
    }
}
