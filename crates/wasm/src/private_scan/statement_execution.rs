//! Exact private execution receipts, authenticated by the scan's existing finality trust root.

use std::fmt;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, SeqAccess, Visitor},
};
use tenrai_client_api::{
    ApiVersion, FinalityBridge, FinalizedCut, FinalizedCutProofAnswer, Hash384Hex,
};
#[cfg(test)]
use tenrai_primitives::Hash384;
use tenrai_primitives::params::consensus::MAX_EXECUTION_BLOCK_CAP;
use tenrai_traidag::{
    CertifiedSnapshotBridge, CertifiedSnapshotBridgeLimits, FinalityTracker, FinalizedHead,
    tsp2::{
        chain::Tsp2ParsedArtifact,
        class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
        cut_items::{Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
        profile::{TSP2_MAX_REGISTRATIONS_PER_CUT, TSP2_MAX_TRANSFERS_PER_CUT, Tsp2Profile},
    },
};

use tenrai_traidag::tsp2::wallet::tsp2_verify_item_execution;
#[cfg(test)]
use tenrai_traidag::{ExecutionSet, FinalizedCutProof, tsp2::chain::private_execution_id};

use super::PrivateScan;
use crate::{error::ApiError, text::parse_json};

// At 64 members, a link is at most 682,131 bytes with both ML-DSA quorums,
// committee endpoints and the epoch-state proof. JSON stays below 1.4 MB.
// A cut proof is smaller. Fetch one link at a time to bound response size.
mod registration;

const MAX_FINALITY_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_FINALITY_BYTES: usize = 1024 * 1024;
const MAX_CUT_JSON_BYTES: usize = 1024 * 1024;
const MAX_ITEMS_JSON_BYTES: usize = 256 * 1024;
const MAX_SAFE_JS_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_FRAME_HEX_BYTES: usize = 4 * 1024 * 1024;

fn refused(reason: &str) -> ApiError {
    ApiError::PrivateScan(reason.to_owned())
}

/// A bounded vector checks the count while deserializing, before an untrusted array can grow it.
struct BoundedVec<T, const N: usize>(Vec<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for BoundedVec<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedVisitor<T, const N: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for BoundedVisitor<T, N> {
            type Value = BoundedVec<T, N>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "at most {N} entries")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                if sequence.size_hint().is_some_and(|count| count > N) {
                    return Err(de::Error::custom("too many entries"));
                }
                let mut entries = Vec::new();
                while let Some(entry) = sequence.next_element()? {
                    if entries.len() == N {
                        return Err(de::Error::custom("too many entries"));
                    }
                    entries.push(entry);
                }
                Ok(BoundedVec(entries))
            }
        }
        deserializer.deserialize_seq(BoundedVisitor::<T, N>(std::marker::PhantomData))
    }
}

// Skip allocations for display-only arrays.
// The certificate below authenticates the whole cut and state.
#[derive(Deserialize)]
struct ExecutionCut {
    api_version: ApiVersion,
    cut: FinalizedCut,
    protocol_version: u16,
    executed_blocks: BoundedVec<Hash384Hex, { MAX_EXECUTION_BLOCK_CAP as usize }>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementRow {
    class: String,
    digest: Hash384Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionItems {
    api_version: ApiVersion,
    height: u64,
    registrations: BoundedVec<Hash384Hex, { TSP2_MAX_REGISTRATIONS_PER_CUT as usize }>,
    statements: BoundedVec<StatementRow, { TSP2_MAX_TRANSFERS_PER_CUT as usize }>,
}

fn statement_class(value: &str) -> Result<Tsp2StatementClass, ApiError> {
    match value {
        "transfer" => Ok(Tsp2StatementClass::Transfer),
        "enter" => Ok(Tsp2StatementClass::Enter),
        "exit" => Ok(Tsp2StatementClass::Exit),
        _ => Err(refused(
            "only transfer, enter and exit execution can be proven",
        )),
    }
}

fn bounded_hex(value: &str) -> Result<Vec<u8>, ApiError> {
    if value.len() > MAX_FINALITY_BYTES * 2 {
        return Err(ApiError::RequestTooLarge);
    }
    hex::decode(value).map_err(|_| refused("the finality proof is not hexadecimal"))
}

/// Canonical class-specific parsing is enough here: the certified execution authenticates the
/// digest, so this path must not run the ZK prover or verifier again.
struct FrameIdentity {
    id: Tsp2StatementId,
    valid_from: u64,
    valid_until: u64,
    inputs: Vec<tenrai_wire::OutPoint>,
    nullifiers: Vec<tenrai_traidag::tsp2::Tsp2NoteNullifier>,
    output_commitments: Vec<Hash384Hex>,
}

fn frame_identity(
    frame_hex: &str,
    rules: tenrai_traidag::RuleSchedule,
) -> Result<FrameIdentity, ApiError> {
    if frame_hex.is_empty() || frame_hex.len() > MAX_FRAME_HEX_BYTES {
        return Err(ApiError::RequestTooLarge);
    }
    let bytes = hex::decode(frame_hex).map_err(|_| ApiError::Field("frame"))?;
    let profile = Tsp2Profile::release();
    let mut identities = Vec::with_capacity(3);
    if let Ok(frame) = Tsp2ParsedArtifact::parse(&bytes, profile)
        && frame.chain_id() == rules.chain_id()
        && frame.rules() == rules.id_at(frame.anchor_height())
        && rules
            .at(frame.anchor_height())
            .tsp2_parameters()
            .private_profile()
            .is_some()
    {
        identities.push(FrameIdentity {
            id: Tsp2StatementId {
                class: Tsp2StatementClass::Transfer,
                digest: frame.statement_digest(),
            },
            valid_from: frame.valid_from_height(),
            valid_until: frame.valid_until_height(),
            inputs: Vec::new(),
            nullifiers: frame.nullifiers().to_vec(),
            output_commitments: frame
                .outputs()
                .iter()
                .map(|(commitment, _)| (*commitment).into())
                .collect(),
        });
    }
    // The native class codecs reject all other statement shapes, capsule mismatches, oversized
    // proofs, noncanonical transaction bodies and trailing bytes.
    if let Ok(frame) = Tsp2EnterFrame::from_canonical_bytes(
        &bytes,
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
            && rules
                .at(prefix.anchor.height())
                .tsp2_parameters()
                .private_profile()
                .is_some()
            && let Ok(inputs) =
                frame.bound_inputs(tenrai_traidag::PaymentRules::from_execution_rules(
                    rules.at(prefix.anchor.height()).execution_rules(),
                ))
        {
            identities.push(FrameIdentity {
                id: Tsp2StatementId {
                    class: Tsp2StatementClass::Enter,
                    digest: frame.statement().digest(),
                },
                valid_from: prefix.valid_from_height,
                valid_until: prefix.valid_until_height,
                inputs: inputs.to_vec(),
                nullifiers: Vec::new(),
                output_commitments: frame
                    .statement()
                    .outputs()
                    .iter()
                    .map(|output| output.note_commitment().into())
                    .collect(),
            });
        }
    }
    if let Ok(frame) = Tsp2ExitFrame::from_canonical_bytes(&bytes, profile.max_proof_bytes()) {
        let prefix = frame.statement().prefix();
        if prefix.chain_id == rules.chain_id()
            && prefix.rules() == rules.id_at(prefix.anchor.height())
            && rules
                .at(prefix.anchor.height())
                .tsp2_parameters()
                .private_profile()
                .is_some()
        {
            identities.push(FrameIdentity {
                id: Tsp2StatementId {
                    class: Tsp2StatementClass::Exit,
                    digest: frame.statement().digest(),
                },
                valid_from: prefix.valid_from_height,
                valid_until: prefix.valid_until_height,
                inputs: Vec::new(),
                nullifiers: frame.statement().nullifiers().to_vec(),
                output_commitments: Vec::new(),
            });
        }
    }
    if identities.len() != 1 {
        return Err(refused(
            "the original frame does not identify one canonical statement of this chain",
        ));
    }
    let identity = identities.pop().ok_or(ApiError::Response)?;
    if identity.valid_from > MAX_SAFE_JS_INTEGER || identity.valid_until > MAX_SAFE_JS_INTEGER {
        return Err(refused(
            "the statement validity is not safely representable",
        ));
    }
    Ok(identity)
}

#[derive(Serialize)]
struct FrameInputJson {
    transaction_id: Hash384Hex,
    output_index: u32,
}

#[derive(Serialize)]
struct FrameIdentityJson {
    digest: Hash384Hex,
    class: &'static str,
    output_commitments: Vec<Hash384Hex>,
    valid_from_height: u64,
    valid_until_height: u64,
    inputs: Vec<FrameInputJson>,
}

fn class_name(class: Tsp2StatementClass) -> &'static str {
    match class {
        Tsp2StatementClass::Transfer => "transfer",
        Tsp2StatementClass::Enter => "enter",
        Tsp2StatementClass::Exit => "exit",
    }
}

pub(super) fn bounded_bridge(
    answer: &str,
    finality: FinalityTracker,
    maximum_height: u64,
) -> Result<Vec<u8>, ApiError> {
    let served: FinalityBridge = parse_json(answer, MAX_FINALITY_JSON_BYTES)?;
    let source = finality.anchor().head();
    if served.source_height != source.height() || served.target_height > maximum_height {
        return Err(refused(
            "the bridge belongs to another verification context",
        ));
    }
    let bytes = bounded_hex(&served.bytes)?;
    let limits = CertifiedSnapshotBridgeLimits::new(
        tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
        MAX_FINALITY_BYTES,
    )
    .map_err(|_| ApiError::Response)?;
    let bridge = CertifiedSnapshotBridge::decode(finality.rules(), &bytes, limits)
        .map_err(|error| refused(&error.to_string()))?;
    let target = bridge
        .links()
        .last()
        .ok_or_else(|| refused("the bridge is empty"))?
        .target();
    if bridge.source_state() != finality.anchor().state()
        || target.commitment().height() != served.target_height
        || bridge
            .encode(finality.rules(), limits)
            .map_err(|error| refused(&error.to_string()))?
            != bytes
    {
        return Err(refused(
            "the bridge metadata does not match its canonical proof",
        ));
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
pub(super) struct StatementContext {
    checkpoint: FinalizedHead,
    height: u64,
    finality: FinalityTracker,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ProofRequest {
    Bridge { after: String, max_links: u32 },
    Ready,
}

#[derive(Serialize)]
struct VerifiedHeadJson {
    network: String,
    chain_id: String,
    protocol_version: u16,
    params_hash: String,
    finalized: FinalizedCut,
}

#[derive(Serialize)]
struct ExecutionReceipt<'a> {
    digest: &'a str,
    class: &'a str,
    height: u64,
    cut_id: String,
}

impl StatementContext {
    fn needs_bridge(&self) -> Result<bool, ApiError> {
        self.finality
            .needs_bridge_for(self.height)
            .map_err(|error| refused(&error.to_string()))
    }

    fn take_bridge(&mut self, answer: &str) -> Result<(), ApiError> {
        if !self.needs_bridge()? {
            return Err(refused("no statement bridge is requested"));
        }
        let source = self.finality.anchor().head();
        let bytes = bounded_bridge(answer, self.finality, self.height.saturating_sub(1))?;
        // A failure leaves the context at the exact prior anchor. advance verifies both genuine
        // quorums and the committee membership, including every source/target tuple.
        let mut next = self.finality;
        let reached = next
            .advance(&bytes)
            .map_err(|error| refused(&error.to_string()))?;
        if reached <= source.height() || reached >= self.height {
            return Err(refused(
                "the bridge does not progress towards this statement",
            ));
        }
        self.finality = next;
        Ok(())
    }

    #[cfg(test)]
    fn verify(
        &self,
        digest: &str,
        class: &str,
        proof: &str,
        view: &str,
        items: &str,
    ) -> Result<String, ApiError> {
        self.verify_observed(digest, class, proof, view, items, |_| Ok(()))
    }

    fn verify_observed(
        &self,
        digest_text: &str,
        class_text: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
        observe: impl FnOnce(FinalizedHead) -> Result<(), ApiError>,
    ) -> Result<String, ApiError> {
        if self.needs_bridge()? {
            return Err(refused("the statement still needs a certified bridge"));
        }
        let expected = Tsp2StatementId {
            class: statement_class(class_text)?,
            digest: Hash384Hex::parse(digest_text)
                .map_err(|_| ApiError::Field("digest"))?
                .hash(),
        };
        self.verify_item(
            Tsp2ItemId::Statement(expected),
            digest_text,
            class_text,
            proof_answer,
            cut_view,
            private_items,
            observe,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_item(
        &self,
        expected: Tsp2ItemId,
        digest_text: &str,
        class_text: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
        observe: impl FnOnce(FinalizedHead) -> Result<(), ApiError>,
    ) -> Result<String, ApiError> {
        let served: FinalizedCutProofAnswer = parse_json(proof_answer, MAX_FINALITY_JSON_BYTES)?;
        if served.height != self.height {
            return Err(refused("the proof belongs to another execution height"));
        }
        let cut: ExecutionCut = parse_json(cut_view, MAX_CUT_JSON_BYTES)?;
        let items: ExecutionItems = parse_json(private_items, MAX_ITEMS_JSON_BYTES)?;
        if cut.cut.height != self.height || items.height != self.height {
            return Err(refused("the execution data belongs to another height"));
        }
        let _ = (cut.api_version, items.api_version);
        let registrations = items
            .registrations
            .0
            .into_iter()
            .map(|id| id.hash())
            .collect();
        let statements = items
            .statements
            .0
            .into_iter()
            .map(|row| {
                Ok(Tsp2StatementId {
                    class: statement_class(&row.class)?,
                    digest: row.digest.hash(),
                })
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        let items = Tsp2CutItems::new(registrations, statements)
            .map_err(|error| refused(&error.to_string()))?;
        let work_ids = cut
            .executed_blocks
            .0
            .into_iter()
            .map(|id| id.hash())
            .collect();
        let verified = tsp2_verify_item_execution(
            self.finality,
            expected,
            self.height,
            &bounded_hex(&served.proof)?,
            work_ids,
            &items,
        )
        .map_err(|error| refused(&error.to_string()))?;
        let head = verified.head();
        if head.chain_id() != self.checkpoint.chain_id()
            || head.height() > self.checkpoint.height()
            || cut.protocol_version != head.protocol_version()
            || cut.cut.cut_id.hash() != head.cut_id()
            || cut.cut.state_root.hash() != head.state_root()
            || cut.cut.validator_set_id.hash() != head.validator_set_id()
        {
            return Err(refused(
                "the execution data does not match the certified cut",
            ));
        }
        observe(head)?;
        serde_json::to_string(&ExecutionReceipt {
            digest: digest_text,
            class: class_text,
            height: self.height,
            cut_id: hex::encode(head.cut_id().as_bytes()),
        })
        .map_err(|_| ApiError::Response)
    }
}

impl PrivateScan {
    pub(crate) fn statement_frame_info(&self, frame_hex: &str) -> Result<String, ApiError> {
        let frame = frame_identity(frame_hex, self.state.finality().rules())?;
        serde_json::to_string(&FrameIdentityJson {
            digest: frame.id.digest.into(),
            class: class_name(frame.id.class),
            output_commitments: frame.output_commitments,
            valid_from_height: frame.valid_from,
            valid_until_height: frame.valid_until,
            inputs: frame
                .inputs
                .into_iter()
                .map(|input| FrameInputJson {
                    transaction_id: input.transaction_id.into(),
                    output_index: input.output_index,
                })
                .collect(),
        })
        .map_err(|_| ApiError::Response)
    }

    pub(crate) fn statement_sources_unspent(
        &self,
        frame_hex: &str,
        sources: &str,
    ) -> Result<bool, ApiError> {
        let head = self.completed_head()?;
        let frame = frame_identity(frame_hex, self.state.finality().rules())?;
        let sources: BoundedVec<u64, 2> = parse_json(sources, 256)?;
        if frame.id.class == Tsp2StatementClass::Enter
            || head.height() <= frame.valid_until
            || sources.0.is_empty()
            || sources.0.len() != frame.nullifiers.len()
        {
            return Ok(false);
        }
        Ok(self.state.notes().unspent_sources_match(
            self.account.account(),
            &sources.0,
            &frame.nullifiers,
        ))
    }

    fn completed_head(&self) -> Result<FinalizedHead, ApiError> {
        self.shared_not_halted()?;
        let anchor = self.verified_anchor()?;
        let head = anchor.finalized_head();
        if head.height() != self.state.checked_height() || head.height() > MAX_SAFE_JS_INTEGER {
            return Err(refused(
                "the refresh has no safely representable verified head",
            ));
        }
        Ok(head)
    }

    pub(crate) fn verified_head(&self) -> Result<String, ApiError> {
        let head = self.completed_head()?;
        serde_json::to_string(&VerifiedHeadJson {
            network: self.state.finality().rules().network().as_str().to_owned(),
            chain_id: hex::encode(head.chain_id().as_bytes()),
            protocol_version: head.protocol_version(),
            params_hash: hex::encode(head.params_hash().as_bytes()),
            finalized: FinalizedCut {
                height: head.height(),
                cut_id: Hash384Hex::from(head.cut_id()),
                state_root: Hash384Hex::from(head.state_root()),
                validator_set_id: Hash384Hex::from(head.validator_set_id()),
            },
        })
        .map_err(|_| ApiError::Response)
    }

    pub(crate) fn statement_proof_request(&mut self, height: u64) -> Result<String, ApiError> {
        let checkpoint = self.completed_head()?;
        self.execution_proof_request(height, checkpoint)
    }

    fn execution_proof_request(
        &mut self,
        height: u64,
        checkpoint: FinalizedHead,
    ) -> Result<String, ApiError> {
        if height == 0 || height > checkpoint.height() {
            return Err(refused(
                "the statement height is outside the verified history",
            ));
        }
        if self
            .statement_context
            .is_none_or(|context| context.height != height || context.checkpoint != checkpoint)
        {
            let current = *self.state.finality();
            let finality = if height <= current.anchor().head().height() {
                FinalityTracker::from_trust_root(self.trust_root)
                    .map_err(|error| refused(&error.to_string()))?
            } else {
                current
            };
            self.statement_context = Some(StatementContext {
                checkpoint,
                height,
                finality,
            });
        }
        let context = self.statement_context.as_ref().ok_or(ApiError::Response)?;
        let request = if context.needs_bridge()? {
            ProofRequest::Bridge {
                after: hex::encode(context.finality.anchor().head().encode()),
                max_links: tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
            }
        } else {
            ProofRequest::Ready
        };
        serde_json::to_string(&request).map_err(|_| ApiError::Response)
    }

    pub(crate) fn take_statement_bridge(&mut self, answer: &str) -> Result<(), ApiError> {
        let checkpoint = self.completed_head()?;
        self.take_execution_bridge(answer, checkpoint)
    }

    fn take_execution_bridge(
        &mut self,
        answer: &str,
        checkpoint: FinalizedHead,
    ) -> Result<(), ApiError> {
        let context = self
            .statement_context
            .as_mut()
            .ok_or_else(|| refused("no statement proof was requested"))?;
        if context.checkpoint != checkpoint {
            return Err(refused("the statement context is stale"));
        }
        context.take_bridge(answer)?;
        let head = context.finality.anchor().head();
        self.observe_shared(head)
    }

    pub(crate) fn verify_statement_execution(
        &self,
        frame_hex: &str,
        digest: &str,
        class: &str,
        proof_answer: &str,
        cut_view: &str,
        private_items: &str,
    ) -> Result<String, ApiError> {
        let checkpoint = self.completed_head()?;
        let context = self
            .statement_context
            .as_ref()
            .ok_or_else(|| refused("no statement proof was requested"))?;
        if context.checkpoint != checkpoint {
            return Err(refused("the statement context is stale"));
        }
        let identity = frame_identity(frame_hex, self.state.finality().rules())?;
        if identity.id.class != statement_class(class)?
            || identity.id.digest
                != Hash384Hex::parse(digest)
                    .map_err(|_| ApiError::Field("digest"))?
                    .hash()
        {
            return Err(refused(
                "the original frame does not match the expected statement class and digest",
            ));
        }
        if context.height < identity.valid_from || context.height > identity.valid_until {
            return Err(refused(
                "the certified height lies outside the original frame's validity",
            ));
        }
        context.verify_observed(
            digest,
            class,
            proof_answer,
            cut_view,
            private_items,
            |head| self.observe_shared(head),
        )
    }
}

#[cfg(test)]
mod tests;
