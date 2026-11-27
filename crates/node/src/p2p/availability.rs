use super::mailbox::{ByteMailbox, MailboxError, Queued};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    AVAILABILITY_VOTE_BYTES, AvailabilityBatchLimits, AvailabilityProposal,
    AvailabilityProposalError, AvailabilityReceipt, AvailabilityReceiptError, AvailabilityVote,
    AvailabilityVoteError, ConsensusProfile, RuleSchedule,
};
use thiserror::Error;
use tokio::sync::mpsc;

pub(crate) const MAX_AVAILABILITY_FRAME_BYTES: usize = 2 * 1024 * 1024;

const AVAILABILITY_MESSAGE_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_MESSAGE_V1";
const AVAILABILITY_PROPOSAL_KEY_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_GOSSIP_PROPOSAL_KEY_V1";
const AVAILABILITY_VOTE_KEY_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_GOSSIP_VOTE_KEY_V1";
const AVAILABILITY_RECEIPT_KEY_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_GOSSIP_RECEIPT_KEY_V1";

const AVAILABILITY_OUTBOX_ITEMS: usize = 64;
const AVAILABILITY_RATE_WINDOW_MILLIS: u64 = 60_000;
const AVAILABILITY_SEEN_WINDOW_MILLIS: u64 = 5 * AVAILABILITY_RATE_WINDOW_MILLIS;
const AVAILABILITY_MESSAGES_PER_CUT_PER_PEER: u64 = 4;
const AVAILABILITY_MESSAGES_PER_VALIDATOR_PER_CUT: u64 = 2;
const AVAILABILITY_RATE_HEADROOM: u64 = 2;
const AVAILABILITY_INBOX_BACKLOG_CUTS: u64 = 2;
const MIN_AVAILABILITY_INBOUND_MESSAGES_PER_WINDOW: u16 = 64;
const MAX_AVAILABILITY_INBOUND_MESSAGES_PER_WINDOW: u16 = 512;
const MIN_AVAILABILITY_SEEN_MESSAGES: usize = 2_048;
const MAX_AVAILABILITY_SEEN_MESSAGES: usize = 131_072;
const MIN_AVAILABILITY_INBOX_ITEMS: usize = 128;
const MAX_AVAILABILITY_INBOX_ITEMS: usize = 1_024;
const MIN_AVAILABILITY_INBOX_BYTES: usize = 4 * 1024 * 1024;
const MAX_AVAILABILITY_INBOX_BYTES: usize = 32 * 1024 * 1024;
const MIN_AVAILABILITY_OUTBOX_BYTES: usize = 4 * 1024 * 1024;
const MAX_AVAILABILITY_OUTBOX_BYTES: usize = 32 * 1024 * 1024;

/// Bounded traffic allowances for availability certification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AvailabilityTrafficLimits {
    inbound_messages_per_window: u16,
    seen_messages: usize,
    inbox_items: usize,
    inbox_bytes: usize,
    outbox_items: usize,
    outbox_bytes: usize,
}

impl AvailabilityTrafficLimits {
    /// Allowances that hold under every rule set of the chain.
    fn for_rules(rules: RuleSchedule, max_frame_bytes: usize) -> Self {
        rules
            .profiles()
            .map(|profile| Self::for_profile(profile, max_frame_bytes))
            .reduce(|first, second| Self {
                inbound_messages_per_window: first
                    .inbound_messages_per_window
                    .max(second.inbound_messages_per_window),
                seen_messages: first.seen_messages.max(second.seen_messages),
                inbox_items: first.inbox_items.max(second.inbox_items),
                inbox_bytes: first.inbox_bytes.max(second.inbox_bytes),
                outbox_items: first.outbox_items.max(second.outbox_items),
                outbox_bytes: first.outbox_bytes.max(second.outbox_bytes),
            })
            .expect("a schedule has its genesis rules")
    }

    fn for_profile(profile: ConsensusProfile, max_frame_bytes: usize) -> Self {
        let cadence =
            u64::from(profile.operating_work().rate().target_cut_interval_millis()).max(1);
        let validators = u64::from(profile.committee_limits().max_active_validators);
        let cuts_per_rate_window = cuts_in(AVAILABILITY_RATE_WINDOW_MILLIS, cadence);
        let cuts_per_seen_window = cuts_in(AVAILABILITY_SEEN_WINDOW_MILLIS, cadence);

        let inbound_messages_per_window = bounded_u16(
            cuts_per_rate_window
                .saturating_mul(AVAILABILITY_MESSAGES_PER_CUT_PER_PEER)
                .saturating_mul(AVAILABILITY_RATE_HEADROOM),
            MIN_AVAILABILITY_INBOUND_MESSAGES_PER_WINDOW,
            MAX_AVAILABILITY_INBOUND_MESSAGES_PER_WINDOW,
        );
        let seen_messages = bounded_usize(
            cuts_per_seen_window
                .saturating_mul(
                    validators
                        .saturating_mul(AVAILABILITY_MESSAGES_PER_VALIDATOR_PER_CUT)
                        .saturating_add(2),
                )
                .saturating_mul(AVAILABILITY_RATE_HEADROOM),
            MIN_AVAILABILITY_SEEN_MESSAGES,
            MAX_AVAILABILITY_SEEN_MESSAGES,
        );
        let inbox_items = bounded_usize(
            validators
                .saturating_mul(AVAILABILITY_MESSAGES_PER_CUT_PER_PEER)
                .saturating_mul(AVAILABILITY_INBOX_BACKLOG_CUTS),
            MIN_AVAILABILITY_INBOX_ITEMS,
            MAX_AVAILABILITY_INBOX_ITEMS,
        );
        let inbox_bytes = inbox_items
            .saturating_mul(max_frame_bytes)
            .clamp(MIN_AVAILABILITY_INBOX_BYTES, MAX_AVAILABILITY_INBOX_BYTES);
        let outbox_items = AVAILABILITY_OUTBOX_ITEMS.min(inbox_items);
        let outbox_bytes = outbox_items
            .saturating_mul(max_frame_bytes)
            .clamp(MIN_AVAILABILITY_OUTBOX_BYTES, MAX_AVAILABILITY_OUTBOX_BYTES);

        Self {
            inbound_messages_per_window,
            seen_messages,
            inbox_items,
            inbox_bytes,
            outbox_items,
            outbox_bytes,
        }
    }

    pub(crate) const fn inbound_messages_per_window(self) -> u16 {
        self.inbound_messages_per_window
    }

    pub(crate) const fn seen_messages(self) -> usize {
        self.seen_messages
    }

    pub(crate) const fn inbox_items(self) -> usize {
        self.inbox_items
    }

    pub(crate) const fn inbox_bytes(self) -> usize {
        self.inbox_bytes
    }

    pub(crate) const fn outbox_items(self) -> usize {
        self.outbox_items
    }

    pub(crate) const fn outbox_bytes(self) -> usize {
        self.outbox_bytes
    }
}

fn cuts_in(window_millis: u64, cadence_millis: u64) -> u64 {
    window_millis.saturating_add(cadence_millis.saturating_sub(1)) / cadence_millis
}

fn bounded_u16(value: u64, minimum: u16, maximum: u16) -> u16 {
    u16::try_from(value)
        .unwrap_or(maximum)
        .clamp(minimum, maximum)
}

fn bounded_usize(value: u64, minimum: usize, maximum: usize) -> usize {
    usize::try_from(value)
        .unwrap_or(maximum)
        .clamp(minimum, maximum)
}

/// Profile-derived decoding limits for availability certification traffic.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AvailabilityWireLimits {
    batch: AvailabilityBatchLimits,
    traffic: AvailabilityTrafficLimits,
    max_proposal_bytes: usize,
    max_receipt_bytes: usize,
    max_signers: u32,
    rules: RuleSchedule,
}

impl AvailabilityWireLimits {
    /// Sized for every rule set of the chain; a message is checked against the rules of the
    /// height it is for.
    pub(crate) fn for_rules(rules: RuleSchedule) -> Self {
        let batch = rules.widest().availability_batch_limits();
        let max_signers = rules.widest_committee_limits().max_active_validators;
        let max_proposal_bytes = usize::try_from(
            AvailabilityProposal::max_encoded_bytes(batch)
                .expect("validated consensus profiles bound availability proposals"),
        )
        .expect("validated consensus profiles fit local frame lengths");
        let max_receipt_bytes = usize::try_from(
            AvailabilityReceipt::max_encoded_bytes(batch, max_signers)
                .expect("validated consensus profiles bound availability receipts"),
        )
        .expect("validated consensus profiles fit local frame lengths");
        let max_frame_bytes = max_proposal_bytes
            .max(max_receipt_bytes)
            .max(AVAILABILITY_VOTE_BYTES)
            .checked_add(1)
            .expect("validated consensus profiles fit local frame lengths")
            .min(MAX_AVAILABILITY_FRAME_BYTES);
        Self {
            batch,
            traffic: AvailabilityTrafficLimits::for_rules(rules, max_frame_bytes),
            max_proposal_bytes,
            max_receipt_bytes,
            max_signers,
            rules,
        }
    }

    pub(crate) fn max_frame_bytes(self) -> usize {
        self.max_proposal_bytes
            .max(self.max_receipt_bytes)
            .max(AVAILABILITY_VOTE_BYTES)
            .saturating_add(1)
            .min(MAX_AVAILABILITY_FRAME_BYTES)
    }

    pub(super) fn frame_limit(self, tag: u8) -> Option<usize> {
        let payload = match tag {
            1 => self.max_proposal_bytes,
            2 => AVAILABILITY_VOTE_BYTES,
            3 => self.max_receipt_bytes,
            _ => return None,
        };
        payload.checked_add(1)
    }

    pub(crate) const fn traffic(self) -> AvailabilityTrafficLimits {
        self.traffic
    }
}

/// Canonical availability objects carried on the authenticated validator lane.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AvailabilityMessage {
    Proposal(AvailabilityProposal),
    Vote(AvailabilityVote),
    Receipt(Box<AvailabilityReceipt>),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum AvailabilityMessageError {
    #[error("availability frame exceeds its profile bound")]
    FrameLimit,
    #[error("availability message tag is invalid")]
    Tag,
    #[error("availability message uses another chain")]
    Chain,
    #[error("availability message uses another protocol version")]
    Protocol,
    #[error("availability message uses another parameter profile")]
    Parameters,
    #[error("availability proposal is invalid: {0}")]
    Proposal(#[from] AvailabilityProposalError),
    #[error("availability vote is invalid: {0}")]
    Vote(#[from] AvailabilityVoteError),
    #[error("availability receipt is invalid: {0}")]
    Receipt(#[from] AvailabilityReceiptError),
}

impl AvailabilityMessage {
    pub(crate) fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityWireLimits,
    ) -> Result<Self, AvailabilityMessageError> {
        if bytes.is_empty() || bytes.len() > limits.max_frame_bytes() {
            return Err(AvailabilityMessageError::FrameLimit);
        }
        let (tag, payload) = bytes
            .split_first()
            .expect("the empty availability frame was rejected above");
        let message = match tag {
            1 => {
                if payload.len() > limits.max_proposal_bytes {
                    return Err(AvailabilityMessageError::FrameLimit);
                }
                Self::Proposal(AvailabilityProposal::from_bytes(payload, limits.batch)?)
            }
            2 => Self::Vote(AvailabilityVote::from_bytes(payload)?),
            3 => {
                if payload.len() > limits.max_receipt_bytes {
                    return Err(AvailabilityMessageError::FrameLimit);
                }
                Self::Receipt(Box::new(AvailabilityReceipt::from_bytes(
                    payload,
                    limits.batch,
                    limits.max_signers,
                )?))
            }
            _ => return Err(AvailabilityMessageError::Tag),
        };
        message.validate_context(limits)?;
        Ok(message)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::Proposal(proposal) => {
                let payload = proposal.encode();
                bytes.reserve(1 + payload.len());
                bytes.push(1);
                bytes.extend_from_slice(&payload);
            }
            Self::Vote(vote) => {
                bytes.reserve(1 + AVAILABILITY_VOTE_BYTES);
                bytes.push(2);
                bytes.extend_from_slice(&vote.encode());
            }
            Self::Receipt(receipt) => {
                let payload = receipt.encode();
                bytes.reserve(1 + payload.len());
                bytes.push(3);
                bytes.extend_from_slice(&payload);
            }
        }
        bytes
    }

    /// Rechecks locally produced data against the active availability profile.
    pub(crate) fn validated_encoded_len(
        &self,
        limits: AvailabilityWireLimits,
    ) -> Result<usize, AvailabilityMessageError> {
        let encoded = self.encode();
        Self::from_bytes(&encoded, limits)?;
        Ok(encoded.len())
    }

    pub(crate) fn id(&self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(AVAILABILITY_MESSAGE_DOMAIN, &[&bytes])
    }

    /// The height whose availability round the message belongs to.
    pub(crate) fn target_height(&self) -> u64 {
        match self {
            Self::Proposal(proposal) => proposal.outcome().context().target_height(),
            Self::Vote(vote) => vote.body().target_height(),
            Self::Receipt(receipt) => receipt.outcome().context().target_height(),
        }
    }

    /// The view of a proposal or vote; a receipt counts at its height in any view.
    pub(crate) fn view(&self) -> Option<u64> {
        match self {
            Self::Proposal(proposal) => Some(proposal.view()),
            Self::Vote(vote) => Some(vote.body().view()),
            Self::Receipt(_) => None,
        }
    }

    /// Identifies the logical message independently of ML-DSA randomness.
    pub(crate) fn semantic_id(&self) -> Hash384 {
        match self {
            Self::Proposal(proposal) => availability_proposal_semantic_id(proposal),
            Self::Vote(vote) => availability_vote_semantic_id(vote),
            Self::Receipt(receipt) => {
                let proposal_id = availability_proposal_semantic_id(receipt.proposal());
                sha384_domain_hash(AVAILABILITY_RECEIPT_KEY_DOMAIN, &[proposal_id.as_bytes()])
            }
        }
    }

    fn validate_context(
        &self,
        limits: AvailabilityWireLimits,
    ) -> Result<(), AvailabilityMessageError> {
        let (chain_id, protocol_version, params_hash, height) = match self {
            Self::Proposal(proposal) => {
                let context = proposal.outcome().context();
                (
                    context.chain_id(),
                    context.protocol_version(),
                    context.params_hash(),
                    context.target_height(),
                )
            }
            Self::Vote(vote) => {
                let body = vote.body();
                (
                    body.chain_id(),
                    body.protocol_version(),
                    body.params_hash(),
                    body.target_height(),
                )
            }
            Self::Receipt(receipt) => {
                let context = receipt.outcome().context();
                (
                    context.chain_id(),
                    context.protocol_version(),
                    context.params_hash(),
                    context.target_height(),
                )
            }
        };
        if chain_id != limits.rules.chain_id() {
            return Err(AvailabilityMessageError::Chain);
        }
        let expected = limits.rules.id_at(height);
        if protocol_version != expected.protocol_version {
            return Err(AvailabilityMessageError::Protocol);
        }
        if params_hash != expected.params_hash {
            return Err(AvailabilityMessageError::Parameters);
        }
        Ok(())
    }
}

/// Deduplicates leader proposals without depending on ML-DSA randomness.
pub(crate) fn availability_proposal_semantic_id(proposal: &AvailabilityProposal) -> Hash384 {
    let body = proposal.body().encode();
    let proposer = proposal.proposer_index().to_be_bytes();
    sha384_domain_hash(AVAILABILITY_PROPOSAL_KEY_DOMAIN, &[&body, &proposer])
}

/// Deduplicates availability votes without depending on ML-DSA randomness.
pub(crate) fn availability_vote_semantic_id(vote: &AvailabilityVote) -> Hash384 {
    let body = vote.body().encode();
    let signer = vote.signer_index().to_be_bytes();
    sha384_domain_hash(AVAILABILITY_VOTE_KEY_DOMAIN, &[&body, &signer])
}

/// Opaque local ingress handle for availability certification.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct AvailabilityIngressTicket(u64);

impl AvailabilityIngressTicket {
    pub(crate) const fn from_sequence(sequence: u64) -> Self {
        Self(sequence)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AvailabilityIngressDisposition {
    AcceptedForLocalProcessing,
    /// Buffered for a future context; its signature has not been verified yet.
    HeldForLocalProcessing,
    IgnoredInactive,
    /// For a height this node has already finalized.
    Late,
    /// The local round cannot retain this message yet; the sender may retry it later.
    Ahead,
    Rejected,
}

/// Local availability result for one ingress handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AvailabilityIngressResult {
    ticket: AvailabilityIngressTicket,
    disposition: AvailabilityIngressDisposition,
}

impl AvailabilityIngressResult {
    pub(crate) const fn new(
        ticket: AvailabilityIngressTicket,
        disposition: AvailabilityIngressDisposition,
    ) -> Self {
        Self {
            ticket,
            disposition,
        }
    }

    pub(crate) const fn ticket(self) -> AvailabilityIngressTicket {
        self.ticket
    }

    pub(crate) const fn disposition(self) -> AvailabilityIngressDisposition {
        self.disposition
    }
}

/// Whom local availability traffic is for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AvailabilityRecipients {
    /// Every member, as proposals and votes are.
    Committee,
    /// These members only, by committee index.
    Members(Vec<u32>),
}

/// Local availability traffic on its way to the validator overlay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AvailabilityOutbound {
    pub(crate) message: AvailabilityMessage,
    pub(crate) to: AvailabilityRecipients,
}

impl AvailabilityOutbound {
    pub(crate) fn committee(message: AvailabilityMessage) -> Self {
        Self {
            message,
            to: AvailabilityRecipients::Committee,
        }
    }

    pub(crate) fn members(message: AvailabilityMessage, members: Vec<u32>) -> Self {
        Self {
            message,
            to: AvailabilityRecipients::Members(members),
        }
    }
}

/// A bounded message from a node-authenticated validator peer.
#[derive(Clone, Debug)]
pub(crate) struct AvailabilityEvent {
    pub(crate) ticket: AvailabilityIngressTicket,
    pub(crate) message: AvailabilityMessage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AvailabilityChannelError {
    Unavailable,
    Full,
    Invalid,
}

impl From<MailboxError> for AvailabilityChannelError {
    fn from(error: MailboxError) -> Self {
        match error {
            MailboxError::Unavailable => Self::Unavailable,
            MailboxError::Full => Self::Full,
        }
    }
}

/// Bounded handoff between the validator overlay and availability certification.
#[derive(Clone)]
pub(crate) struct AvailabilityChannels {
    limits: AvailabilityWireLimits,
    inbound: ByteMailbox<AvailabilityEvent>,
    outbound: ByteMailbox<AvailabilityOutbound>,
    ingress_results: ByteMailbox<AvailabilityIngressResult>,
}

pub(crate) type AvailabilityInbox = mpsc::Receiver<Queued<AvailabilityEvent>>;
pub(crate) type AvailabilityOutbox = mpsc::Receiver<Queued<AvailabilityOutbound>>;
pub(crate) type AvailabilityIngressResultInbox = mpsc::Receiver<Queued<AvailabilityIngressResult>>;

impl AvailabilityChannels {
    pub(crate) fn new(limits: AvailabilityWireLimits) -> Self {
        let traffic = limits.traffic();
        debug_assert!(traffic.inbound_messages_per_window() > 0);
        debug_assert!(traffic.seen_messages() > 0);
        Self {
            limits,
            inbound: ByteMailbox::new(traffic.inbox_items(), traffic.inbox_bytes(), false),
            outbound: ByteMailbox::new(traffic.outbox_items(), traffic.outbox_bytes(), true),
            ingress_results: ByteMailbox::new(
                traffic.inbox_items(),
                traffic
                    .inbox_items()
                    .saturating_mul(std::mem::size_of::<AvailabilityIngressResult>()),
                true,
            ),
        }
    }

    pub(crate) fn take_inbox(&self) -> Option<AvailabilityInbox> {
        self.inbound.take_receiver()
    }

    pub(crate) fn take_outbox(&self) -> Option<AvailabilityOutbox> {
        self.outbound.take_receiver()
    }

    pub(crate) fn take_ingress_results(&self) -> Option<AvailabilityIngressResultInbox> {
        self.ingress_results.take_receiver()
    }

    pub(crate) fn try_send_inbound(
        &self,
        event: AvailabilityEvent,
    ) -> Result<(), AvailabilityChannelError> {
        let bytes = event
            .message
            .validated_encoded_len(self.limits)
            .map_err(|_| AvailabilityChannelError::Invalid)?;
        self.inbound.try_send(event, bytes).map_err(Into::into)
    }

    pub(crate) fn try_send_outbound(
        &self,
        outbound: AvailabilityOutbound,
    ) -> Result<(), AvailabilityChannelError> {
        let bytes = outbound
            .message
            .validated_encoded_len(self.limits)
            .map_err(|_| AvailabilityChannelError::Invalid)?;
        self.outbound.try_send(outbound, bytes).map_err(Into::into)
    }

    pub(crate) fn try_send_ingress_result(
        &self,
        result: AvailabilityIngressResult,
    ) -> Result<(), AvailabilityChannelError> {
        let _ = result.ticket();
        let _ = result.disposition();
        self.ingress_results
            .try_send(result, std::mem::size_of::<AvailabilityIngressResult>())
            .map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "tests/consensus/availability.rs"]
mod tests;
