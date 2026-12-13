//! Shared genuine cut-QC and ordered private-batch authentication.
use super::super::*;
use tenrai_client_api::{CutView, PrivateCutItems};
use tenrai_traidag::tsp2::cut_items::{
    Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId,
};
use tenrai_traidag::tsp2::wallet::{Tsp2VerifiedItemExecution, tsp2_verify_item_execution};
use tenrai_traidag::{
    CertifiedSnapshotBridge, CertifiedSnapshotBridgeLimits, FinalityTracker,
    TrustedGenesisFinalityBundle,
};
const MAX_FINALITY_BYTES: usize = 3 << 20;
fn refused(e: impl ToString) -> ServiceError {
    ServiceError::Document(e.to_string())
}
fn proof_bytes(text: &str) -> Result<Vec<u8>, ServiceError> {
    if text.is_empty()
        || text.len() > 2 * MAX_FINALITY_BYTES
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(refused("finality evidence is oversized"));
    }
    hex::decode(text).map_err(refused)
}
pub(super) struct PrivateItemExecutionVerifier {
    finality: FinalityTracker,
    trust: TrustedGenesisFinalityBundle,
    pending: Option<(Tsp2ItemId, u64)>,
}
impl PrivateItemExecutionVerifier {
    pub fn new(trust: TrustedGenesisFinalityBundle) -> Result<Self, ServiceError> {
        Ok(Self {
            finality: FinalityTracker::from_trust_root(trust).map_err(refused)?,
            trust,
            pending: None,
        })
    }
    pub fn from_public(public: &super::super::public_settlement::PublicSendVerifier) -> Self {
        let (finality, trust) = public.tracker_and_trust();
        Self {
            finality,
            trust,
            pending: None,
        }
    }
    pub fn rules(&self) -> tenrai_traidag::RuleSchedule {
        self.trust.rules()
    }
    pub fn trust(&self) -> TrustedGenesisFinalityBundle {
        self.trust
    }
    pub async fn poll(
        &mut self,
        service: &Service,
        expected: Tsp2ItemId,
        height: u64,
        budget: &mut super::super::FinalityPollBudget,
    ) -> Result<Option<Tsp2VerifiedItemExecution>, ServiceError> {
        if let Some(pending) = self.pending {
            if pending != (expected, height) {
                return Err(refused(
                    "a private execution poll changed its exact item or finalized locator",
                ));
            }
        } else {
            if self.finality.anchor().head().height() >= height {
                self.finality = FinalityTracker::from_trust_root(self.trust).map_err(refused)?;
            }
            self.pending = Some((expected, height));
        }
        let finality = &mut self.finality;
        let bridge_limits = CertifiedSnapshotBridgeLimits::new(
            tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
            MAX_FINALITY_BYTES,
        )
        .map_err(refused)?;
        while finality.needs_bridge_for(height).map_err(refused)? {
            if !budget.take_bridge() {
                return Ok(None);
            }
            let source = finality.anchor().head();
            let answer = budget
                .run(service.finality_bridge(&source.encode()))
                .await?;
            if answer.source_height != source.height() || answer.target_height >= height {
                return Err(refused(
                    "the registration bridge names another source or overshoots its cut",
                ));
            }
            let bytes = proof_bytes(&answer.bytes)?;
            let bridge = CertifiedSnapshotBridge::decode(finality.rules(), &bytes, bridge_limits)
                .map_err(refused)?;
            let target = bridge
                .links()
                .last()
                .ok_or_else(|| refused("the registration bridge is empty"))?
                .target();
            if bridge.source_state() != finality.anchor().state()
                || target.commitment().height() != answer.target_height
                || bridge
                    .encode(finality.rules(), bridge_limits)
                    .map_err(refused)?
                    != bytes
            {
                return Err(refused(
                    "the registration bridge metadata differs from its canonical proof",
                ));
            }
            let reached = finality.advance(&bytes).map_err(refused)?;
            if reached <= source.height() || reached >= height {
                return Err(refused("the registration bridge does not progress"));
            }
        }
        let proof = budget.run(service.finalized_cut_proof(height)).await?;
        if proof.height != height {
            return Err(refused("the registration cut proof names another height"));
        }
        let cut: CutView = budget
            .run(service.get(&format!("/v1/cuts/{height}"), &[]))
            .await?;
        let items: PrivateCutItems = budget
            .run(service.get(&format!("/v1/private/cuts/{height}"), &[]))
            .await?;
        if cut.cut.height != height || items.height != height {
            return Err(refused(
                "the registration execution data names another height",
            ));
        }
        let registrations = items
            .registrations
            .into_iter()
            .map(|id| id.hash())
            .collect();
        let statements = items
            .statements
            .into_iter()
            .map(|row| {
                let class = match row.class.as_str() {
                    "transfer" => Tsp2StatementClass::Transfer,
                    "enter" => Tsp2StatementClass::Enter,
                    "exit" => Tsp2StatementClass::Exit,
                    _ => {
                        return Err(refused(
                            "the registration execution includes an unknown statement class",
                        ));
                    }
                };
                Ok(Tsp2StatementId {
                    class,
                    digest: row.digest.hash(),
                })
            })
            .collect::<Result<Vec<_>, ServiceError>>()?;
        let items = Tsp2CutItems::new(registrations, statements).map_err(refused)?;
        let work = cut
            .executed_blocks
            .into_iter()
            .map(|id| id.hash())
            .collect();
        let verified = tsp2_verify_item_execution(
            *finality,
            expected,
            height,
            &proof_bytes(&proof.proof)?,
            work,
            &items,
        )
        .map_err(refused)?;
        let head = verified.head();
        if cut.protocol_version != head.protocol_version()
            || cut.cut.cut_id.hash() != head.cut_id()
            || cut.cut.state_root.hash() != head.state_root()
            || cut.cut.validator_set_id.hash() != head.validator_set_id()
        {
            return Err(refused(
                "the registration execution view is not the certified cut",
            ));
        }
        Ok(Some(verified))
    }
}
