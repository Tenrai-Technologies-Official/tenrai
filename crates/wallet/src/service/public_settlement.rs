//! Ordinary sends settle only against certified state, never advisory transaction status.
use super::{FinalityPollBudget, Service, ServiceError};
use crate::Sent;
use tenrai_client_api::{
    ApiVersion, FinalizedCut, FinalizedUtxoProofRequest, Hash384Hex, OutPointDto,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CertifiedSnapshotBridge, CertifiedSnapshotBridgeLimits, FinalityTracker, FinalizedHead,
    TrustedGenesisFinalityBundle, UtxoRecord, UtxoSource,
};

const MAX_PROOF_BYTES: usize = 1 << 20;
const PRESENCE_PAGE: usize = tenrai_client_api::MAX_UTXO_MEMBERSHIP_PROOFS;
/// Maximum concurrent presence requests.
const PRESENCE_PAGES_IN_FLIGHT: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicClosureOutcome {
    Finalized {
        height: u64,
    },
    ExpiredUnused,
    /// Its signed validity is closed, but current state cannot identify the historical spender.
    Unknown,
}

/// A capability bound to the exact local artifact. Persist its closed receipt before releasing holds.
#[derive(Clone, Debug)]
pub struct VerifiedPublicClosure {
    sent: Sent,
    outcome: PublicClosureOutcome,
    head: FinalizedHead,
}
impl VerifiedPublicClosure {
    /// Registration success additionally binds the complete frame to its certified private batch.
    pub(crate) fn registration(
        sent: &Sent,
        receipt: tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution,
    ) -> Result<Self, crate::OutboxError> {
        let frame = sent
            .registration_frame()?
            .ok_or(crate::OutboxError::Prepared)?;
        let head = receipt.head();
        if receipt.item() != tenrai_traidag::tsp2::cut_items::Tsp2ItemId::Registration(frame.id())
            || head.chain_id() != sent.chain_id
            || !(frame.funding().body().valid_from_height()..=sent.valid_until)
                .contains(&head.height())
        {
            return Err(crate::OutboxError::Prepared);
        }
        Ok(capability(
            sent,
            head,
            PublicClosureOutcome::Finalized {
                height: head.height(),
            },
        ))
    }
    pub fn sent(&self) -> &Sent {
        &self.sent
    }
    pub const fn outcome(&self) -> PublicClosureOutcome {
        self.outcome
    }
    pub const fn head(&self) -> FinalizedHead {
        self.head
    }
}

/// Created only after both contradictory heads passed genuine quorum verification at one height.
#[derive(Clone, Debug)]
pub struct VerifiedPublicConflict {
    chain: Hash384,
    genesis: Hash384,
    accepted: FinalizedHead,
    conflicting: FinalizedHead,
}
impl VerifiedPublicConflict {
    pub const fn chain_id(&self) -> Hash384 {
        self.chain
    }
    pub const fn genesis_id(&self) -> Hash384 {
        self.genesis
    }
    pub const fn accepted(&self) -> FinalizedHead {
        self.accepted
    }
    pub const fn conflicting(&self) -> FinalizedHead {
        self.conflicting
    }
}
#[derive(Clone, Copy, Debug)]
pub struct VerifiedPublicHead {
    head: FinalizedHead,
}
impl VerifiedPublicHead {
    pub const fn head(self) -> FinalizedHead {
        self.head
    }
}

/// Constant-size verified bridge progress survives polls without retaining historical transactions.
pub struct PublicSendVerifier {
    tracker: FinalityTracker,
    trust: TrustedGenesisFinalityBundle,
    chain: Hash384,
    verified: Option<FinalizedHead>,
    registration_verified: Option<FinalizedHead>,
    halted: bool,
    conflict: Option<VerifiedPublicConflict>,
}
impl PublicSendVerifier {
    pub fn new(trust: TrustedGenesisFinalityBundle) -> Result<Self, ServiceError> {
        Ok(Self {
            tracker: FinalityTracker::from_trust_root(trust).map_err(refused)?,
            trust,
            chain: trust.rules().chain_id(),
            verified: None,
            registration_verified: None,
            halted: false,
            conflict: None,
        })
    }

    /// Reuse only a tracker whose opaque certified anchor belongs to this exact trust root.
    pub fn from_finality(
        trust: TrustedGenesisFinalityBundle,
        tracker: FinalityTracker,
    ) -> Result<Self, ServiceError> {
        if tracker.rules() != trust.rules()
            || tracker.anchor().genesis_id() != trust.descriptor().genesis_id()
        {
            return Err(refused(
                "the verified tracker belongs to another trusted Genesis",
            ));
        }
        let mut result = Self::new(trust)?;
        result.tracker = tracker;
        result.verified = Some(tracker.anchor().head());
        Ok(result)
    }
    pub(crate) fn registration_trust(
        &self,
        trust: TrustedGenesisFinalityBundle,
    ) -> Result<(), ServiceError> {
        if self.halted
            || trust.rules() != self.trust.rules()
            || trust.descriptor().genesis_id() != self.trust.descriptor().genesis_id()
        {
            return Err(refused(
                "registration execution belongs to another trusted Genesis or halted verifier",
            ));
        }
        Ok(())
    }
    pub(crate) fn registration_closure(
        &mut self,
        sent: &Sent,
        receipt: tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution,
        trust: TrustedGenesisFinalityBundle,
    ) -> Result<VerifiedPublicClosure, ServiceError> {
        self.registration_trust(trust)?;
        let closure = VerifiedPublicClosure::registration(sent, receipt).map_err(refused)?;
        let head = receipt.head();
        self.observe_known_head(head)?;
        if self
            .registration_verified
            .is_none_or(|previous| previous.height() <= head.height())
        {
            self.registration_verified = Some(head);
        }
        Ok(closure)
    }

    fn observe_known_head(&mut self, head: FinalizedHead) -> Result<(), ServiceError> {
        let conflict = [self.verified, self.registration_verified]
            .into_iter()
            .flatten()
            .find(|known| known.height() == head.height() && *known != head);
        if let Some(accepted) = conflict {
            self.halted = true;
            self.conflict = Some(VerifiedPublicConflict {
                chain: self.chain,
                genesis: self.trust.descriptor().genesis_id(),
                accepted,
                conflicting: head,
            });
            return Err(refused(
                "the node returned conflicting certified heads at one height",
            ));
        }
        Ok(())
    }

    /// The height is only a locator. Every returned capability requires a locally checked quorum.
    /// A bounded bridge batch may return None; call again with this verifier to continue its progress.
    pub async fn closure(
        &mut self,
        service: &Service,
        sent: &Sent,
        height: u64,
    ) -> Result<Option<VerifiedPublicClosure>, ServiceError> {
        if sent.registration_frame().map_err(refused)?.is_none() {
            sent.public_transaction().map_err(refused)?;
        }
        if sent.chain_id != self.chain
            || service
                .trust
                .as_ref()
                .is_none_or(|trust| trust.chain_id != self.chain)
        {
            return Err(refused(
                "public settlement belongs to another chain or an unpinned service",
            ));
        }
        let mut budget = FinalityPollBudget::default();
        let Some(head) = self.head_with_budget(service, height, &mut budget).await? else {
            return Ok(None);
        };
        self.closure_at_with_budget(service, sent, head, &mut budget)
            .await
    }

    pub fn verified_height(&self) -> Option<u64> {
        self.verified.map(FinalizedHead::height)
    }
    /// Public facts at one opaque certified root; absence is authenticated, never historical failure.
    pub async fn presence_at_with_budget(
        &self,
        service: &Service,
        head: VerifiedPublicHead,
        outpoints: &[OutPointDto],
        budget: &mut FinalityPollBudget,
    ) -> Result<Vec<Option<UtxoRecord>>, ServiceError> {
        if self.halted
            || self.verified != Some(head.head)
            || head.head.chain_id() != self.chain
            || service
                .trust
                .as_ref()
                .is_none_or(|trust| trust.chain_id != self.chain)
        {
            return Err(refused(
                "presence root is not this verifier's exact certified head",
            ));
        }
        if outpoints.is_empty()
            || outpoints.len() > PRESENCE_PAGE
            || outpoints.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(refused(
                "presence coverage must contain one to eight unique sorted outpoints",
            ));
        }
        let anchor = FinalizedCut {
            height: head.head.height(),
            cut_id: Hash384Hex::new(head.head.cut_id()),
            state_root: Hash384Hex::new(head.head.state_root()),
            validator_set_id: Hash384Hex::new(head.head.validator_set_id()),
        };
        budget
            .run(service.finalized_utxo_presence(&request(anchor, outpoints.to_vec())))
            .await
    }
    pub fn conflict(&self) -> Option<&VerifiedPublicConflict> {
        self.conflict.as_ref()
    }
    /// The anchor this verifier reached, to keep under the wallet's own authenticated encryption
    /// and to start the next session from.
    pub fn finality(&self) -> FinalityTracker {
        self.tracker
    }

    pub(crate) fn tracker_and_trust(&self) -> (FinalityTracker, TrustedGenesisFinalityBundle) {
        (self.tracker, self.trust)
    }
    /// Authenticate once per poll, then reuse only this opaque exact head for bounded coverage.
    pub async fn head_with_budget(
        &mut self,
        service: &Service,
        height: u64,
        budget: &mut FinalityPollBudget,
    ) -> Result<Option<VerifiedPublicHead>, ServiceError> {
        Ok(self
            .authenticate_head(service, height, budget)
            .await?
            .map(|head| VerifiedPublicHead { head }))
    }
    pub async fn closure_at_with_budget(
        &self,
        service: &Service,
        sent: &Sent,
        verified: VerifiedPublicHead,
        budget: &mut FinalityPollBudget,
    ) -> Result<Option<VerifiedPublicClosure>, ServiceError> {
        let head = verified.head;
        if self.halted
            || self.verified != Some(head)
            || head.chain_id() != self.chain
            || service
                .trust
                .as_ref()
                .is_none_or(|trust| trust.chain_id != self.chain)
        {
            return Err(refused(
                "the batch head is not this verifier's exact certified root",
            ));
        }
        let registration = sent.registration_frame().map_err(refused)?;
        let wire = match &registration {
            Some(frame) => frame.funding().clone(),
            None => sent.public_transaction().map_err(refused)?,
        };
        if sent.chain_id != self.chain {
            return Err(refused("public artifact belongs to another chain"));
        }
        let anchor = FinalizedCut {
            height: head.height(),
            cut_id: Hash384Hex::new(head.cut_id()),
            state_root: Hash384Hex::new(head.state_root()),
            validator_set_id: Hash384Hex::new(head.validator_set_id()),
        };
        // A funding change output does not identify which complete registration frame executed.
        let outputs = if registration.is_some() {
            &[][..]
        } else {
            wire.body().outputs()
        };
        for (page, outputs) in outputs.chunks(PRESENCE_PAGE).enumerate() {
            let points = outputs
                .iter()
                .enumerate()
                .map(|(index, _)| OutPointDto {
                    transaction_id: Hash384Hex::new(sent.transaction_id),
                    output_index: u32::try_from(page * PRESENCE_PAGE + index)
                        .expect("bounded wire outputs"),
                })
                .collect();
            let records = budget
                .run(service.finalized_utxo_presence(&request(anchor, points)))
                .await?;
            for (offset, (output, record)) in outputs.iter().zip(records).enumerate() {
                let point = tenrai_wire::OutPoint {
                    transaction_id: sent.transaction_id,
                    output_index: u32::try_from(page * PRESENCE_PAGE + offset)
                        .expect("bounded wire outputs"),
                };
                if let Some(record) = record {
                    check_output(&wire, point, output, record)?;
                    return Ok(Some(capability(
                        sent,
                        head,
                        PublicClosureOutcome::Finalized {
                            height: record.created_finalized_height(),
                        },
                    )));
                }
            }
        }
        if head.height() <= wire.body().valid_until_height() {
            return Ok(None);
        }
        let mut points = wire.body().inputs().to_vec();
        points.sort_unstable();
        if points.is_empty() || points.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(refused("the public artifact has no unique input coverage"));
        }
        let mut coverage = Vec::with_capacity(points.len());
        for page in points.chunks(PRESENCE_PAGE) {
            let requested = page
                .iter()
                .map(|point| OutPointDto {
                    transaction_id: Hash384Hex::new(point.transaction_id),
                    output_index: point.output_index,
                })
                .collect();
            let records = budget
                .run(service.finalized_utxo_presence(&request(anchor, requested)))
                .await?;
            coverage.extend(page.iter().copied().zip(records));
        }
        Ok(closed_inputs(&wire, head, &coverage)?.map(|outcome| capability(sent, head, outcome)))
    }
    /// Checks several sends at one certified head. Read the first outputs, then any remaining
    /// outputs, then inputs of expired sends. An unavailable page fails the batch.
    pub async fn closures_at_with_budget(
        &self,
        service: &Service,
        sends: &[Sent],
        verified: VerifiedPublicHead,
        budget: &mut FinalityPollBudget,
    ) -> Result<Vec<Result<Option<VerifiedPublicClosure>, ServiceError>>, ServiceError> {
        let head = verified.head;
        if self.halted
            || self.verified != Some(head)
            || head.chain_id() != self.chain
            || service
                .trust
                .as_ref()
                .is_none_or(|trust| trust.chain_id != self.chain)
        {
            return Err(refused(
                "the batch head is not this verifier's exact certified root",
            ));
        }
        let anchor = FinalizedCut {
            height: head.height(),
            cut_id: Hash384Hex::new(head.cut_id()),
            state_root: Hash384Hex::new(head.state_root()),
            validator_set_id: Hash384Hex::new(head.validator_set_id()),
        };
        let mut judged = Vec::with_capacity(sends.len());
        let mut wires = Vec::with_capacity(sends.len());
        for sent in sends {
            match self.batch_wire(sent) {
                Ok(wire) => {
                    wires.push(Some(wire));
                    judged.push(None);
                }
                Err(error) => {
                    wires.push(None);
                    judged.push(Some(Err(error)));
                }
            }
        }
        // Read output zero first and preserve output order when choosing a proof.
        let mut asked = vec![0_usize; sends.len()];
        loop {
            let mut rounds = vec![0..0; sends.len()];
            let mut wanted = std::collections::BTreeSet::new();
            for (index, entry) in wires.iter().enumerate() {
                let Some((wire, true)) = entry else {
                    continue;
                };
                let total = wire.body().outputs().len();
                if judged[index].is_some() || asked[index] >= total {
                    continue;
                }
                let end = if asked[index] == 0 { 1 } else { total };
                rounds[index] = asked[index]..end;
                for output_index in asked[index]..end {
                    wanted.insert(tenrai_wire::OutPoint {
                        transaction_id: sends[index].transaction_id,
                        output_index: u32::try_from(output_index).expect("bounded wire outputs"),
                    });
                }
                asked[index] = end;
            }
            if wanted.is_empty() {
                break;
            }
            let found = presence_pages(service, anchor, &wanted, budget).await?;
            for (index, entry) in wires.iter().enumerate() {
                let Some((wire, _)) = entry else {
                    continue;
                };
                for output_index in rounds[index].clone() {
                    let point = tenrai_wire::OutPoint {
                        transaction_id: sends[index].transaction_id,
                        output_index: u32::try_from(output_index).expect("bounded wire outputs"),
                    };
                    let Some(Some(record)) = found.get(&point).cloned() else {
                        continue;
                    };
                    let output = &wire.body().outputs()[output_index];
                    judged[index] = Some(check_output(wire, point, output, record).map(|()| {
                        Some(capability(
                            &sends[index],
                            head,
                            PublicClosureOutcome::Finalized {
                                height: record.created_finalized_height(),
                            },
                        ))
                    }));
                    break;
                }
            }
        }
        // Sends without a proven output stay open until expiry, then need input coverage.
        let mut wanted = std::collections::BTreeSet::new();
        for (index, entry) in wires.iter().enumerate() {
            let Some((wire, _)) = entry else {
                continue;
            };
            if judged[index].is_some() {
                continue;
            }
            if head.height() <= wire.body().valid_until_height() {
                judged[index] = Some(Ok(None));
                continue;
            }
            let mut points = wire.body().inputs().to_vec();
            points.sort_unstable();
            if points.is_empty() || points.windows(2).any(|pair| pair[0] == pair[1]) {
                judged[index] = Some(Err(refused(
                    "the public artifact has no unique input coverage",
                )));
                continue;
            }
            wanted.extend(points);
        }
        let found = if wanted.is_empty() {
            std::collections::BTreeMap::new()
        } else {
            presence_pages(service, anchor, &wanted, budget).await?
        };
        for (index, entry) in wires.iter().enumerate() {
            let Some((wire, _)) = entry else {
                continue;
            };
            if judged[index].is_some() {
                continue;
            }
            let mut points = wire.body().inputs().to_vec();
            points.sort_unstable();
            let coverage = points
                .into_iter()
                .filter_map(|point| found.get(&point).map(|record| (point, *record)))
                .collect::<Vec<_>>();
            judged[index] =
                Some(closed_inputs(wire, head, &coverage).map(|outcome| {
                    outcome.map(|outcome| capability(&sends[index], head, outcome))
                }));
        }
        Ok(judged
            .into_iter()
            .map(|result| result.unwrap_or(Ok(None)))
            .collect())
    }
    /// A send's signed transaction, and whether its outputs identify it: a registration frame's
    /// funding change does not.
    fn batch_wire(
        &self,
        sent: &Sent,
    ) -> Result<(tenrai_wire::WireTransaction, bool), ServiceError> {
        let registration = sent.registration_frame().map_err(refused)?;
        let wire = match &registration {
            Some(frame) => frame.funding().clone(),
            None => sent.public_transaction().map_err(refused)?,
        };
        if sent.chain_id != self.chain {
            return Err(refused("public artifact belongs to another chain"));
        }
        Ok((wire, registration.is_none()))
    }

    async fn authenticate_head(
        &mut self,
        service: &Service,
        height: u64,
        budget: &mut FinalityPollBudget,
    ) -> Result<Option<FinalizedHead>, ServiceError> {
        if self.halted {
            return Err(refused(
                "public finality is halted after conflicting genuine certificates",
            ));
        }
        if self.verified.is_some_and(|head| height < head.height())
            || height < self.tracker.anchor().head().height()
        {
            return Err(refused(
                "the public settlement locator regresses behind certified progress",
            ));
        }
        let limits = CertifiedSnapshotBridgeLimits::new(
            tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
            MAX_PROOF_BYTES,
        )
        .map_err(refused)?;
        // As many bridges as the poll's time allows: each one moves the anchor on, and the
        // anchor is kept, so the next poll goes on from it.
        loop {
            if !self.tracker.needs_bridge_for(height).map_err(refused)? {
                break;
            }
            if !budget.take_bridge() {
                return Ok(None);
            }
            let source = self.tracker.anchor();
            let answer = budget
                .run(service.finality_bridge(&source.head().encode()))
                .await?;
            if answer.source_height != source.head().height() || answer.target_height >= height {
                return Err(refused(
                    "the settlement bridge names another source or overshoots",
                ));
            }
            let bytes = bounded_hex(&answer.bytes)?;
            let bridge = CertifiedSnapshotBridge::decode(self.tracker.rules(), &bytes, limits)
                .map_err(refused)?;
            let target = bridge
                .links()
                .last()
                .ok_or_else(|| refused("empty settlement bridge"))?
                .target();
            if bridge.source_state() != source.state()
                || target.commitment().height() != answer.target_height
                || bridge
                    .encode(self.tracker.rules(), limits)
                    .map_err(refused)?
                    != bytes
            {
                return Err(refused("settlement bridge metadata differs from its proof"));
            }
            let reached = self.tracker.advance(&bytes).map_err(refused)?;
            if reached <= source.head().height() || reached >= height {
                return Err(refused("settlement bridge did not progress"));
            }
        }
        if self.tracker.needs_bridge_for(height).map_err(refused)? {
            return Ok(None);
        }
        let head = if height == self.tracker.anchor().head().height() {
            self.tracker.anchor().head()
        } else {
            let answer = budget.run(service.finalized_cut_proof(height)).await?;
            if answer.height != height {
                return Err(refused("the settlement proof names another cut"));
            }
            self.tracker
                .verify_cut(&bounded_hex(&answer.proof)?)
                .map_err(refused)?
                .head()
        };
        if head.height() != height || head.chain_id() != self.chain {
            return Err(refused("the settlement certificate names another head"));
        }
        self.observe_known_head(head)?;
        self.verified = Some(head);
        Ok(Some(head))
    }
}

fn check_output(
    wire: &tenrai_wire::WireTransaction,
    point: tenrai_wire::OutPoint,
    expected: &tenrai_wire::TxOutput,
    record: UtxoRecord,
) -> Result<(), ServiceError> {
    if record.outpoint() != point
        || record.amount() != expected.amount
        || record.lock() != expected.lock
        || record.source() != UtxoSource::Regular
        || !(wire.body().valid_from_height()..=wire.body().valid_until_height())
            .contains(&record.created_finalized_height())
    {
        return Err(refused(
            "the certified output does not match the exact signed payment",
        ));
    }
    Ok(())
}
fn closed_inputs(
    wire: &tenrai_wire::WireTransaction,
    head: FinalizedHead,
    coverage: &[(tenrai_wire::OutPoint, Option<UtxoRecord>)],
) -> Result<Option<PublicClosureOutcome>, ServiceError> {
    if head.height() <= wire.body().valid_until_height() {
        return Ok(None);
    }
    let mut expected = wire.body().inputs().to_vec();
    expected.sort_unstable();
    if expected.is_empty()
        || coverage.len() != expected.len()
        || expected.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(refused("incomplete or duplicate settlement input coverage"));
    }
    for ((point, record), expected) in coverage.iter().zip(expected) {
        if *point != expected
            || record.is_some_and(|record| {
                record.outpoint() != expected || record.created_finalized_height() > head.height()
            })
        {
            return Err(refused(
                "settlement coverage names another input or a future record",
            ));
        }
    }
    Ok(Some(
        if coverage.iter().any(|(_, record)| record.is_none()) {
            PublicClosureOutcome::Unknown
        } else {
            PublicClosureOutcome::ExpiredUnused
        },
    ))
}
fn capability(
    sent: &Sent,
    head: FinalizedHead,
    outcome: PublicClosureOutcome,
) -> VerifiedPublicClosure {
    VerifiedPublicClosure {
        sent: sent.clone(),
        head,
        outcome,
    }
}
/// The certified presence of each wanted outpoint at `anchor`, asked in sorted pages of at most eight.
async fn presence_pages(
    service: &Service,
    anchor: FinalizedCut,
    wanted: &std::collections::BTreeSet<tenrai_wire::OutPoint>,
    budget: &mut FinalityPollBudget,
) -> Result<std::collections::BTreeMap<tenrai_wire::OutPoint, Option<UtxoRecord>>, ServiceError> {
    use futures_util::StreamExt;
    let mut queued = wanted
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .chunks(PRESENCE_PAGE)
        .map(<[tenrai_wire::OutPoint]>::to_vec)
        .collect::<Vec<_>>()
        .into_iter();
    // All requests share the same deadline.
    let budget = &*budget;
    let mut waiting = futures_util::stream::FuturesOrdered::new();
    let mut found = std::collections::BTreeMap::new();
    loop {
        while waiting.len() < PRESENCE_PAGES_IN_FLIGHT {
            let Some(page) = queued.next() else {
                break;
            };
            let requested = page
                .iter()
                .map(|point| OutPointDto {
                    transaction_id: Hash384Hex::new(point.transaction_id),
                    output_index: point.output_index,
                })
                .collect();
            waiting.push_back(async move {
                let records = budget
                    .run(service.finalized_utxo_presence(&request(anchor, requested)))
                    .await;
                (page, records)
            });
        }
        let Some((page, records)) = waiting.next().await else {
            break;
        };
        let records = records?;
        if records.len() != page.len() {
            return Err(refused("the presence answer does not cover the asked page"));
        }
        found.extend(page.iter().copied().zip(records));
    }
    Ok(found)
}
fn request(anchor: FinalizedCut, outpoints: Vec<OutPointDto>) -> FinalizedUtxoProofRequest {
    FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor,
        outpoints,
    }
}
fn refused(error: impl ToString) -> ServiceError {
    ServiceError::Document(error.to_string())
}
fn bounded_hex(text: &str) -> Result<Vec<u8>, ServiceError> {
    if text.is_empty()
        || text.len() > 2 * MAX_PROOF_BYTES
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(refused("noncanonical or oversized settlement evidence"));
    }
    hex::decode(text).map_err(refused)
}

#[cfg(test)]
mod tests;
