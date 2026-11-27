//! Exact original-frame identity and authenticated statement execution. No prover runs here.
use super::super::*;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution;
use tenrai_traidag::tsp2::{
    chain::Tsp2ParsedArtifact,
    class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
    profile::Tsp2Profile,
};
use tenrai_traidag::{RuleSchedule, TrustedGenesisFinalityBundle};
fn refused(error: impl ToString) -> ServiceError {
    ServiceError::Document(error.to_string())
}
impl Service {
    /// Parses exactly one canonical chain/rules-bound frame. This checks its identity and ENTER
    /// funding binding, not ZK validity; execution still requires the genuine quorum capability.
    pub fn private_statement_identity(
        bytes: &[u8],
        rules: RuleSchedule,
    ) -> Result<(Tsp2StatementId, u64, u64, Vec<tenrai_wire::OutPoint>), ServiceError> {
        let profile = Tsp2Profile::release();
        if bytes.is_empty() || bytes.len() > 2 * 1024 * 1024 {
            return Err(refused("private statement frame is oversized"));
        }
        let mut parsed = Vec::with_capacity(3);
        let active = |height| {
            rules
                .at(height)
                .tsp2_parameters()
                .private_profile()
                .is_some()
        };
        if let Ok(frame) = Tsp2ParsedArtifact::parse(bytes, profile)
            && frame.chain_id() == rules.chain_id()
            && frame.rules() == rules.id_at(frame.anchor_height())
            && active(frame.anchor_height())
        {
            parsed.push((
                Tsp2StatementId {
                    class: Tsp2StatementClass::Transfer,
                    digest: frame.statement_digest(),
                },
                frame.valid_from_height(),
                frame.valid_until_height(),
                Vec::new(),
            ));
        }
        if let Ok(frame) = Tsp2EnterFrame::from_canonical_bytes(
            bytes,
            profile.max_proof_bytes(),
            rules
                .genesis()
                .execution_rules()
                .ledger()
                .transaction_limits(),
        ) {
            let prefix = frame.statement().prefix();
            if prefix.chain_id == rules.chain_id()
                && prefix.rules() == rules.id_at(prefix.anchor.height())
                && active(prefix.anchor.height())
                && let Ok(inputs) =
                    frame.bound_inputs(tenrai_traidag::PaymentRules::from_execution_rules(
                        rules.at(prefix.anchor.height()).execution_rules(),
                    ))
            {
                parsed.push((
                    Tsp2StatementId {
                        class: Tsp2StatementClass::Enter,
                        digest: frame.statement().digest(),
                    },
                    prefix.valid_from_height,
                    prefix.valid_until_height,
                    inputs.to_vec(),
                ));
            }
        }
        if let Ok(frame) = Tsp2ExitFrame::from_canonical_bytes(bytes, profile.max_proof_bytes()) {
            let prefix = frame.statement().prefix();
            if prefix.chain_id == rules.chain_id()
                && prefix.rules() == rules.id_at(prefix.anchor.height())
                && active(prefix.anchor.height())
            {
                parsed.push((
                    Tsp2StatementId {
                        class: Tsp2StatementClass::Exit,
                        digest: frame.statement().digest(),
                    },
                    prefix.valid_from_height,
                    prefix.valid_until_height,
                    Vec::new(),
                ));
            }
        }
        if parsed.len() != 1 {
            return Err(refused(
                "the original frame does not identify one canonical private statement of this chain",
            ));
        }
        parsed
            .pop()
            .ok_or_else(|| refused("private statement identity is missing"))
    }
}

pub struct StatementExecutionVerifier {
    items: super::item_execution::PrivateItemExecutionVerifier,
}
impl StatementExecutionVerifier {
    pub fn new(trust: TrustedGenesisFinalityBundle) -> Result<Self, ServiceError> {
        Ok(Self {
            items: super::item_execution::PrivateItemExecutionVerifier::new(trust)?,
        })
    }
    pub async fn poll(
        &mut self,
        service: &Service,
        frame: &[u8],
    ) -> Result<Option<Tsp2VerifiedItemExecution>, ServiceError> {
        self.poll_with_budget(
            service,
            frame,
            &mut super::super::FinalityPollBudget::default(),
        )
        .await
    }
    /// HTTP status only selects a candidate height. The complete original frame's class/digest,
    /// signed validity, real finality proof and ordered private execution commitment must agree.
    pub async fn poll_with_budget(
        &mut self,
        service: &Service,
        frame: &[u8],
        budget: &mut super::super::FinalityPollBudget,
    ) -> Result<Option<Tsp2VerifiedItemExecution>, ServiceError> {
        let (expected, from, until, _) =
            Service::private_statement_identity(frame, self.items.rules())?;
        let status = budget
            .run(service.private_statement(expected.digest))
            .await?;
        let class = match expected.class {
            Tsp2StatementClass::Transfer => "transfer",
            Tsp2StatementClass::Enter => "enter",
            Tsp2StatementClass::Exit => "exit",
        };
        if status.digest.hash() != expected.digest || status.class != class {
            return Err(refused("private status names another statement"));
        }
        let Some(height) = status.height else {
            return Ok(None);
        };
        if !(from..=until).contains(&height) {
            return Err(refused(
                "private execution locator is outside signed validity",
            ));
        }
        self.items
            .poll(service, Tsp2ItemId::Statement(expected), height, budget)
            .await
    }
}
