use super::mailbox::{ByteMailbox, MailboxError, Queued};
use tenrai_auth::ML_DSA65_SIGNATURE_BYTES;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    Certificate, ConsensusProfile, IncomingHandoffProof, IncomingHandoffProofCodecError,
    ProposalEnvelope, ProposalEnvelopeError, ProposalEnvelopeLimits, RuleSchedule, VOTE_BODY_BYTES,
    VOTE_BYTES, Vote, VoteError, VotePhase,
};
use thiserror::Error;
use tokio::sync::mpsc;

pub(crate) const MAX_CONSENSUS_FRAME_BYTES: usize = 4 * 1024 * 1024;

const CONSENSUS_MESSAGE_DOMAIN: &[u8] = b"TRAI_CONSENSUS_MESSAGE_V1";
const CONSENSUS_VOTE_KEY_DOMAIN: &[u8] = b"TRAI_CONSENSUS_GOSSIP_VOTE_KEY_V1";
const CONSENSUS_OUTBOX_ITEMS: usize = 128;
const CONSENSUS_OUTBOX_BYTES: usize = 8 * 1024 * 1024;

const CONSENSUS_RATE_WINDOW_MILLIS: u64 = 60_000;
const CONSENSUS_SEEN_WINDOW_MILLIS: u64 = 5 * CONSENSUS_RATE_WINDOW_MILLIS;
const VOTE_PHASES_PER_CUT: u64 = 2;
const MAX_HONEST_MESSAGES_PER_CUT_PER_PEER: u64 = 4;
const INBOUND_RATE_HEADROOM: u64 = 2;
const MIN_INBOUND_MESSAGES_PER_WINDOW: u16 = 64;
const MAX_INBOUND_MESSAGES_PER_WINDOW: u16 = 384;
const MIN_SEEN_MESSAGES: usize = 2_048;
const MAX_SEEN_MESSAGES: usize = 131_072;
const INBOX_BACKLOG_CUTS: u64 = 2;
const MIN_INBOX_ITEMS: usize = 128;
const MAX_INBOX_ITEMS: usize = 1_024;
const MIN_INBOX_BYTES: usize = 8 * 1024 * 1024;
const MAX_INBOX_BYTES: usize = 16 * 1024 * 1024;

/// Bounded local traffic allowances derived from the consensus profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConsensusTrafficLimits {
    inbound_messages_per_window: u16,
    seen_messages: usize,
    inbox_items: usize,
    inbox_bytes: usize,
}

impl ConsensusTrafficLimits {
    /// Allowances that hold under every rule set of the chain.
    pub(crate) fn for_rules(rules: RuleSchedule) -> Self {
        rules
            .profiles()
            .map(Self::for_profile)
            .reduce(|first, second| Self {
                inbound_messages_per_window: first
                    .inbound_messages_per_window
                    .max(second.inbound_messages_per_window),
                seen_messages: first.seen_messages.max(second.seen_messages),
                inbox_items: first.inbox_items.max(second.inbox_items),
                inbox_bytes: first.inbox_bytes.max(second.inbox_bytes),
            })
            .expect("a schedule has its genesis rules")
    }

    fn for_profile(profile: ConsensusProfile) -> Self {
        let cadence =
            u64::from(profile.operating_work().rate().target_cut_interval_millis()).max(1);
        let validators = u64::from(profile.committee_limits().max_active_validators);
        let cuts_per_rate_window = cuts_in(CONSENSUS_RATE_WINDOW_MILLIS, cadence);
        let cuts_per_seen_window = cuts_in(CONSENSUS_SEEN_WINDOW_MILLIS, cadence);

        // A validator can issue two votes and, when selected, a proposal and certificate.
        let inbound_messages_per_window = bounded_u16(
            cuts_per_rate_window
                .saturating_mul(MAX_HONEST_MESSAGES_PER_CUT_PER_PEER)
                .saturating_mul(INBOUND_RATE_HEADROOM),
            MIN_INBOUND_MESSAGES_PER_WINDOW,
            MAX_INBOUND_MESSAGES_PER_WINDOW,
        );
        let seen_messages = bounded_usize(
            cuts_per_seen_window
                .saturating_mul(
                    validators
                        .saturating_mul(VOTE_PHASES_PER_CUT)
                        .saturating_add(2),
                )
                .saturating_mul(INBOUND_RATE_HEADROOM),
            MIN_SEEN_MESSAGES,
            MAX_SEEN_MESSAGES,
        );
        let inbox_items = rounded_item_limit(
            validators
                .saturating_mul(VOTE_PHASES_PER_CUT)
                .saturating_add(2)
                .saturating_mul(INBOX_BACKLOG_CUTS),
        );
        let inbox_bytes = inbox_items
            .saturating_mul(VOTE_BYTES)
            .saturating_mul(4)
            .clamp(MIN_INBOX_BYTES, MAX_INBOX_BYTES);

        Self {
            inbound_messages_per_window,
            seen_messages,
            inbox_items,
            inbox_bytes,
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

fn rounded_item_limit(value: u64) -> usize {
    let bounded = bounded_usize(value, MIN_INBOX_ITEMS, MAX_INBOX_ITEMS);
    bounded
        .checked_next_power_of_two()
        .unwrap_or(MAX_INBOX_ITEMS)
        .clamp(MIN_INBOX_ITEMS, MAX_INBOX_ITEMS)
}

/// Canonical consensus objects carried on the authenticated consensus lane.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConsensusMessage {
    Proposal(Box<ProposalEnvelope>),
    Vote(Vote),
    Certificate(Certificate),
    HandoffVote(Vote),
    HandoffCertificate(IncomingHandoffProof),
}

/// Decoding limits for the consensus lane, sized for every rule set of the chain. A message is
/// checked against the rules of the height it is for.
#[derive(Clone, Copy)]
pub(crate) struct ConsensusWireLimits {
    proposal: ProposalEnvelopeLimits,
    traffic: ConsensusTrafficLimits,
    max_certificate_bytes: usize,
    max_handoff_proof_bytes: usize,
    max_signers: u32,
    rules: RuleSchedule,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum ConsensusMessageError {
    #[error("consensus frame exceeds its profile bound")]
    FrameLimit,
    #[error("consensus message tag is invalid")]
    Tag,
    #[error("consensus message uses another chain")]
    Chain,
    #[error("consensus message uses another protocol version than its height")]
    Protocol,
    #[error("proposal uses other parameters than its height")]
    Parameters,
    #[error("proposal and cut commitment use different consensus contexts")]
    ProposalContext,
    #[error("proposal envelope is invalid: {0}")]
    Proposal(#[from] ProposalEnvelopeError),
    #[error("vote is invalid: {0}")]
    Vote(#[from] VoteError),
    #[error("certificate is invalid: {0}")]
    Certificate(#[from] tenrai_traidag::CertificateError),
    #[error("handoff certificate is invalid: {0}")]
    HandoffCertificate(#[from] IncomingHandoffProofCodecError),
    #[error("handoff vote does not use the handoff phase")]
    HandoffVotePhase,
    #[error("ordinary consensus traffic cannot use the handoff vote phase")]
    OrdinaryVotePhase,
    #[error("handoff certificate does not match its descriptor")]
    HandoffCertificateContext,
}

impl ConsensusWireLimits {
    pub(crate) fn for_rules(rules: RuleSchedule) -> Self {
        let proposal = ProposalEnvelopeLimits::for_rules(rules)
            .expect("validated consensus profiles have bounded proposal limits");
        let traffic = ConsensusTrafficLimits::for_rules(rules);
        let max_signers = rules.widest_committee_limits().max_active_validators;
        let signature_bytes = usize::try_from(max_signers)
            .expect("validator limits fit usize")
            .checked_mul(4 + ML_DSA65_SIGNATURE_BYTES)
            .expect("validator limits keep certificate sizes bounded");
        let max_certificate_bytes = VOTE_BODY_BYTES
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(signature_bytes))
            .expect("validator limits keep certificate sizes bounded");
        let max_handoff_proof_bytes = tenrai_traidag::INCOMING_HANDOFF_PROOF_PREFIX_BYTES
            .checked_add(max_certificate_bytes)
            .expect("validator limits keep handoff proof sizes bounded")
            .min(tenrai_traidag::MAX_INCOMING_HANDOFF_PROOF_BYTES);
        Self {
            proposal,
            traffic,
            max_certificate_bytes,
            max_handoff_proof_bytes,
            max_signers,
            rules,
        }
    }

    pub(crate) fn max_frame_bytes(self) -> usize {
        self.max_proposal_bytes()
            .max(self.max_certificate_bytes)
            .max(self.max_handoff_proof_bytes)
            .max(VOTE_BYTES)
            .checked_add(1)
            .expect("consensus frame bound fits usize")
            .min(MAX_CONSENSUS_FRAME_BYTES)
    }

    fn max_proposal_bytes(self) -> usize {
        self.proposal
            .max_encoded_bytes()
            .expect("validated consensus profiles have bounded proposal limits")
    }

    pub(super) fn frame_limit(self, tag: u8) -> Option<usize> {
        let payload = match tag {
            1 => self.max_proposal_bytes(),
            2 | 5 => VOTE_BYTES,
            3 => self.max_certificate_bytes,
            6 => self.max_handoff_proof_bytes,
            _ => return None,
        };
        payload.checked_add(1)
    }

    pub(crate) const fn traffic(self) -> ConsensusTrafficLimits {
        self.traffic
    }
}

impl ConsensusMessage {
    /// Kind, height and view, for logs.
    pub(crate) fn position(&self) -> (&'static str, u64, u64) {
        match self {
            Self::Proposal(envelope) => {
                let body = envelope.proposal().body();
                ("proposal", body.height(), body.view())
            }
            Self::Vote(vote) | Self::HandoffVote(vote) => {
                let body = vote.body();
                let kind = match body.phase() {
                    VotePhase::Prevote => "prevote",
                    VotePhase::Precommit => "precommit",
                    _ => "handoff vote",
                };
                (kind, body.height(), body.view())
            }
            Self::Certificate(certificate) => {
                let body = certificate.body();
                ("certificate", body.height(), body.view())
            }
            Self::HandoffCertificate(_) => ("handoff certificate", 0, 0),
        }
    }

    pub(crate) fn from_bytes(
        bytes: &[u8],
        limits: ConsensusWireLimits,
    ) -> Result<Self, ConsensusMessageError> {
        if bytes.is_empty() || bytes.len() > limits.max_frame_bytes() {
            return Err(ConsensusMessageError::FrameLimit);
        }
        let (tag, payload) = bytes
            .split_first()
            .expect("the empty frame was rejected above");
        let message = match tag {
            1 => {
                if payload.len() > limits.max_proposal_bytes() {
                    return Err(ConsensusMessageError::FrameLimit);
                }
                Self::Proposal(Box::new(ProposalEnvelope::from_bytes(
                    payload,
                    limits.proposal,
                )?))
            }
            2 => {
                let vote = Vote::from_bytes(payload)?;
                if vote.body().phase() == VotePhase::Handoff {
                    return Err(ConsensusMessageError::OrdinaryVotePhase);
                }
                Self::Vote(vote)
            }
            3 => {
                if payload.len() > limits.max_certificate_bytes {
                    return Err(ConsensusMessageError::FrameLimit);
                }
                let certificate = Certificate::from_bytes(payload, limits.max_signers)?;
                if certificate.body().phase() == VotePhase::Handoff {
                    return Err(ConsensusMessageError::OrdinaryVotePhase);
                }
                Self::Certificate(certificate)
            }
            5 => {
                let vote = Vote::from_bytes(payload)?;
                if vote.body().phase() != VotePhase::Handoff {
                    return Err(ConsensusMessageError::HandoffVotePhase);
                }
                Self::HandoffVote(vote)
            }
            6 => {
                if payload.len() > limits.max_handoff_proof_bytes {
                    return Err(ConsensusMessageError::FrameLimit);
                }
                let proof = IncomingHandoffProof::from_bytes(payload)?;
                if proof.certificate().signatures().len()
                    > usize::try_from(limits.max_signers).expect("profile signer limit fits usize")
                {
                    return Err(ConsensusMessageError::FrameLimit);
                }
                Self::HandoffCertificate(proof)
            }
            _ => return Err(ConsensusMessageError::Tag),
        };
        message.validate_context(limits)?;
        Ok(message)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, ConsensusMessageError> {
        let mut bytes = Vec::new();
        match self {
            Self::Proposal(proposal) => {
                let payload = proposal.encode()?;
                bytes.reserve(1 + payload.len());
                bytes.push(1);
                bytes.extend_from_slice(&payload);
            }
            Self::Vote(vote) => {
                bytes.reserve(1 + VOTE_BYTES);
                bytes.push(2);
                bytes.extend_from_slice(&vote.encode());
            }
            Self::Certificate(certificate) => {
                let payload = certificate.encode();
                bytes.reserve(1 + payload.len());
                bytes.push(3);
                bytes.extend_from_slice(&payload);
            }
            Self::HandoffVote(vote) => {
                bytes.reserve(1 + VOTE_BYTES);
                bytes.push(5);
                bytes.extend_from_slice(&vote.encode());
            }
            Self::HandoffCertificate(proof) => {
                let payload = proof.encode()?;
                bytes.reserve(1 + payload.len());
                bytes.push(6);
                bytes.extend_from_slice(&payload);
            }
        }
        Ok(bytes)
    }

    pub(crate) fn encoded_len(&self) -> Result<usize, ConsensusMessageError> {
        Ok(self.encode()?.len())
    }

    /// Rechecks locally produced data against the active wire profile.
    pub(crate) fn validated_encoded_len(
        &self,
        limits: ConsensusWireLimits,
    ) -> Result<usize, ConsensusMessageError> {
        let encoded = self.encode()?;
        Self::from_bytes(&encoded, limits)?;
        Ok(encoded.len())
    }

    pub(crate) fn id(&self) -> Result<Hash384, ConsensusMessageError> {
        let bytes = self.encode()?;
        Ok(sha384_domain_hash(CONSENSUS_MESSAGE_DOMAIN, &[&bytes]))
    }

    fn validate_context(&self, limits: ConsensusWireLimits) -> Result<(), ConsensusMessageError> {
        let (chain_id, protocol_version, height) = match self {
            Self::Proposal(envelope) => {
                let proposal = envelope.proposal().body();
                let commitment = envelope.candidate().commitment();
                if proposal.chain_id() != commitment.chain_id()
                    || proposal.protocol_version() != commitment.protocol_version()
                    || proposal.validator_set_id() != commitment.validator_set_id()
                {
                    return Err(ConsensusMessageError::ProposalContext);
                }
                if commitment.params_hash() != limits.rules.id_at(commitment.height()).params_hash {
                    return Err(ConsensusMessageError::Parameters);
                }
                (
                    proposal.chain_id(),
                    proposal.protocol_version(),
                    commitment.height(),
                )
            }
            Self::Vote(vote) => {
                let body = vote.body();
                if body.phase() == VotePhase::Handoff {
                    return Err(ConsensusMessageError::OrdinaryVotePhase);
                }
                (body.chain_id(), body.protocol_version(), body.height())
            }
            Self::Certificate(certificate) => {
                let body = certificate.body();
                if body.phase() == VotePhase::Handoff {
                    return Err(ConsensusMessageError::OrdinaryVotePhase);
                }
                (body.chain_id(), body.protocol_version(), body.height())
            }
            Self::HandoffVote(vote) => {
                let body = vote.body();
                if body.phase() != VotePhase::Handoff {
                    return Err(ConsensusMessageError::HandoffVotePhase);
                }
                (body.chain_id(), body.protocol_version(), body.height())
            }
            Self::HandoffCertificate(proof) => {
                validate_handoff_certificate(proof)?;
                let descriptor = proof.descriptor();
                let height = descriptor
                    .first_incoming_height()
                    .map_err(|_| ConsensusMessageError::HandoffCertificateContext)?;
                if descriptor.incoming_params_hash() != limits.rules.id_at(height).params_hash {
                    return Err(ConsensusMessageError::Parameters);
                }
                (descriptor.chain_id(), descriptor.protocol_version(), height)
            }
        };
        if chain_id != limits.rules.chain_id() {
            return Err(ConsensusMessageError::Chain);
        }
        if protocol_version != limits.rules.id_at(height).protocol_version {
            return Err(ConsensusMessageError::Protocol);
        }
        Ok(())
    }
}

pub(crate) fn vote_semantic_id(vote: &Vote) -> Hash384 {
    let body = vote.body().encode();
    let signer = vote.signer_index().to_be_bytes();
    sha384_domain_hash(CONSENSUS_VOTE_KEY_DOMAIN, &[&body, &signer])
}

fn validate_handoff_certificate(proof: &IncomingHandoffProof) -> Result<(), ConsensusMessageError> {
    let descriptor = proof.descriptor();
    let body = proof.certificate().body();
    let first_height = descriptor
        .first_incoming_height()
        .map_err(|_| ConsensusMessageError::HandoffCertificateContext)?;
    if body.chain_id() != descriptor.chain_id()
        || body.protocol_version() != descriptor.protocol_version()
        || body.validator_set_id() != descriptor.incoming_validator_set_id()
        || body.height() != first_height
        || body.view() != 0
        || body.phase() != VotePhase::Handoff
        || body.value_digest() != descriptor.digest()
    {
        return Err(ConsensusMessageError::HandoffCertificateContext);
    }
    Ok(())
}

/// Opaque local ingress handle.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ConsensusIngressTicket(u64);

impl ConsensusIngressTicket {
    pub(crate) const fn from_sequence(sequence: u64) -> Self {
        Self(sequence)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConsensusIngressDisposition {
    AcceptedForLocalProcessing,
    IgnoredInactive,
    /// For a height this node has already finalized.
    Late,
    /// Valid progress the local round cannot retain yet; the sender may retry it later.
    Ahead,
    Rejected,
    Interrupted,
}

/// Local finality result for one ingress handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConsensusIngressResult {
    ticket: ConsensusIngressTicket,
    disposition: ConsensusIngressDisposition,
}

impl ConsensusIngressResult {
    pub(crate) const fn new(
        ticket: ConsensusIngressTicket,
        disposition: ConsensusIngressDisposition,
    ) -> Self {
        Self {
            ticket,
            disposition,
        }
    }

    pub(crate) const fn ticket(self) -> ConsensusIngressTicket {
        self.ticket
    }

    pub(crate) const fn disposition(self) -> ConsensusIngressDisposition {
        self.disposition
    }
}

/// A message from a node-authenticated peer.
#[derive(Clone, Debug)]
pub(crate) struct ConsensusEvent {
    pub(crate) ticket: ConsensusIngressTicket,
    pub(crate) message: ConsensusMessage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConsensusChannelError {
    Unavailable,
    Full,
    Invalid,
}

/// Bounded handoff between the swarm and the local finality service.
#[derive(Clone)]
pub(crate) struct ConsensusChannels {
    limits: ConsensusWireLimits,
    inbound: ByteMailbox<ConsensusEvent>,
    outbound: ByteMailbox<ConsensusMessage>,
    ingress_results: ByteMailbox<ConsensusIngressResult>,
}

pub(crate) type ConsensusInbox = mpsc::Receiver<Queued<ConsensusEvent>>;
pub(crate) type ConsensusOutbox = mpsc::Receiver<Queued<ConsensusMessage>>;
pub(crate) type ConsensusIngressResultInbox = mpsc::Receiver<Queued<ConsensusIngressResult>>;

impl ConsensusChannels {
    pub(crate) fn new(limits: ConsensusWireLimits) -> Self {
        let traffic = limits.traffic();
        Self {
            limits,
            // A finality service must attach before remote traffic is admitted.
            inbound: ByteMailbox::new(traffic.inbox_items(), traffic.inbox_bytes(), false),
            // Local output can be produced while the validator overlay is starting.
            outbound: ByteMailbox::new(CONSENSUS_OUTBOX_ITEMS, CONSENSUS_OUTBOX_BYTES, true),
            // The consensus transport owns this local-only result path.
            ingress_results: ByteMailbox::new(
                traffic.inbox_items(),
                traffic
                    .inbox_items()
                    .saturating_mul(std::mem::size_of::<ConsensusIngressResult>()),
                true,
            ),
        }
    }

    pub(crate) fn take_inbox(&self) -> Option<ConsensusInbox> {
        self.inbound.take_receiver()
    }

    pub(crate) fn take_outbox(&self) -> Option<ConsensusOutbox> {
        self.outbound.take_receiver()
    }

    pub(crate) fn take_ingress_results(&self) -> Option<ConsensusIngressResultInbox> {
        self.ingress_results.take_receiver()
    }

    pub(crate) fn try_send_inbound(
        &self,
        event: ConsensusEvent,
    ) -> Result<(), ConsensusChannelError> {
        let bytes = event
            .message
            .encoded_len()
            .map_err(|_| ConsensusChannelError::Invalid)?;
        self.inbound.try_send(event, bytes).map_err(Into::into)
    }

    pub(crate) fn try_send_outbound(
        &self,
        message: ConsensusMessage,
    ) -> Result<(), ConsensusChannelError> {
        let bytes = message
            .validated_encoded_len(self.limits)
            .map_err(|_| ConsensusChannelError::Invalid)?;
        self.outbound.try_send(message, bytes).map_err(Into::into)
    }

    pub(crate) fn try_send_ingress_result(
        &self,
        result: ConsensusIngressResult,
    ) -> Result<(), ConsensusChannelError> {
        self.ingress_results
            .try_send(result, std::mem::size_of::<ConsensusIngressResult>())
            .map_err(Into::into)
    }
}

impl From<MailboxError> for ConsensusChannelError {
    fn from(error: MailboxError) -> Self {
        match error {
            MailboxError::Unavailable => Self::Unavailable,
            MailboxError::Full => Self::Full,
        }
    }
}

#[cfg(test)]
#[path = "tests/consensus/messages.rs"]
mod tests;
