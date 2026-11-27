use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityDescriptor, AvailabilityOutcome,
    AvailabilityOutcomeContext, AvailabilityVoteBody, AvailabilityVotePhase,
};

fn limits() -> AvailabilityWireLimits {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    AvailabilityWireLimits::for_rules(rules)
}

/// The identity a message for target height 11 carries.
fn named(limits: AvailabilityWireLimits) -> (Hash384, u16, Hash384) {
    let rules = limits.rules.id_at(11);
    (
        limits.rules.chain_id(),
        rules.protocol_version,
        rules.params_hash,
    )
}

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn descriptor(block: u8) -> AvailabilityDescriptor {
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(block).as_bytes());
    bytes[48..96].copy_from_slice(hash(block.wrapping_add(20)).as_bytes());
    bytes[96..104].copy_from_slice(&7_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(block.wrapping_add(40)).as_bytes());
    bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&200_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    AvailabilityDescriptor::from_bytes(&bytes).unwrap()
}

fn outcome(limits: AvailabilityWireLimits) -> AvailabilityOutcome {
    outcome_named(limits, named(limits))
}

fn outcome_named(
    limits: AvailabilityWireLimits,
    (chain_id, protocol_version, params_hash): (Hash384, u16, Hash384),
) -> AvailabilityOutcome {
    AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            chain_id,
            protocol_version,
            params_hash,
            10,
            hash(3),
            hash(4),
            hash(5),
            hash(6),
            11,
        ),
        vec![descriptor(12)],
        limits.batch,
    )
    .unwrap()
}

fn proposal(limits: AvailabilityWireLimits, randomness: u8) -> AvailabilityProposal {
    proposal_of(outcome(limits), randomness)
}

fn proposal_of(outcome: AvailabilityOutcome, randomness: u8) -> AvailabilityProposal {
    AvailabilityProposal::sign(
        outcome,
        2,
        0,
        &MlDsa65KeygenSeed::from_bytes([0x53; 32]),
        [randomness; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

#[test]
fn proposal_frames_are_profile_bound_and_canonical() {
    let limits = limits();
    let message = AvailabilityMessage::Proposal(proposal(limits, 1));
    let encoded = message.encode();

    assert_eq!(
        AvailabilityMessage::from_bytes(&encoded, limits),
        Ok(message)
    );
    assert!(limits.max_frame_bytes() <= MAX_AVAILABILITY_FRAME_BYTES);
    assert_eq!(
        AvailabilityMessage::from_bytes(&[3], limits),
        Err(AvailabilityMessageError::Receipt(
            AvailabilityReceiptError::NonCanonicalEncoding
        ))
    );
}

#[test]
fn bare_outcomes_are_not_availability_messages() {
    let limits = limits();
    let mut bytes = vec![1];
    bytes.extend_from_slice(&outcome(limits).encode());

    assert!(AvailabilityMessage::from_bytes(&bytes, limits).is_err());
}

#[test]
fn availability_frames_reject_foreign_contexts() {
    let limits = limits();
    let (mut chain_id, protocol_version, params_hash) = named(limits);
    chain_id.0[0] ^= 1;
    let foreign = outcome_named(limits, (chain_id, protocol_version, params_hash));
    let message = AvailabilityMessage::Proposal(proposal_of(foreign, 1));

    assert_eq!(
        AvailabilityMessage::from_bytes(&message.encode(), limits),
        Err(AvailabilityMessageError::Chain)
    );
}

#[test]
fn semantic_vote_identity_ignores_mldsa_randomness() {
    let limits = limits();
    let key = MlDsa65KeygenSeed::from_bytes([0x52; 32]);
    let (chain_id, protocol_version, params_hash) = named(limits);
    let body = AvailabilityVoteBody::new(
        chain_id,
        protocol_version,
        params_hash,
        hash(8),
        10,
        hash(3),
        hash(4),
        11,
        2,
        AvailabilityVotePhase::Prevote,
        outcome(limits).id(),
    );
    let first =
        AvailabilityVote::sign(body, 3, &key, [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let second =
        AvailabilityVote::sign(body, 3, &key, [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();

    assert_ne!(first.encode(), second.encode());
    assert_eq!(
        availability_vote_semantic_id(&first),
        availability_vote_semantic_id(&second)
    );
    let first_message = AvailabilityMessage::Vote(first);
    let second_message = AvailabilityMessage::Vote(second);
    assert_eq!(first_message.semantic_id(), second_message.semantic_id());
    assert_ne!(first_message.id(), second_message.id());
}

#[test]
fn semantic_proposal_identity_ignores_mldsa_randomness() {
    let limits = limits();
    let first = AvailabilityMessage::Proposal(proposal(limits, 1));
    let second = AvailabilityMessage::Proposal(proposal(limits, 2));

    assert_ne!(first.id(), second.id());
    assert_eq!(first.semantic_id(), second.semantic_id());
}

#[tokio::test]
async fn availability_channels_have_independent_bounded_mailboxes() {
    let limits = limits();
    let channels = AvailabilityChannels::new(limits);
    let message = AvailabilityMessage::Proposal(proposal(limits, 1));
    let (chain_id, protocol_version, mut params_hash) = named(limits);
    params_hash.0[0] ^= 1;
    let foreign = outcome_named(limits, (chain_id, protocol_version, params_hash));
    assert_eq!(
        channels.try_send_outbound(AvailabilityOutbound::committee(
            AvailabilityMessage::Proposal(proposal_of(foreign, 1))
        )),
        Err(AvailabilityChannelError::Invalid)
    );
    let event = AvailabilityEvent {
        ticket: AvailabilityIngressTicket::from_sequence(7),
        message: message.clone(),
    };

    assert_eq!(
        channels.try_send_inbound(event.clone()),
        Err(AvailabilityChannelError::Unavailable)
    );

    let mut inbox = channels.take_inbox().unwrap();
    channels.try_send_inbound(event).unwrap();
    assert_eq!(inbox.recv().await.unwrap().into_inner().message, message);

    let mut outbox = channels.take_outbox().unwrap();
    let outbound = AvailabilityOutbound::members(message, vec![2]);
    channels.try_send_outbound(outbound.clone()).unwrap();
    assert_eq!(outbox.recv().await.unwrap().into_inner(), outbound);
}

#[tokio::test]
async fn availability_ingress_results_do_not_share_the_consensus_result_queue() {
    let channels = AvailabilityChannels::new(limits());
    let mut results = channels.take_ingress_results().unwrap();
    let expected = AvailabilityIngressResult::new(
        AvailabilityIngressTicket::from_sequence(7),
        AvailabilityIngressDisposition::AcceptedForLocalProcessing,
    );

    channels.try_send_ingress_result(expected).unwrap();
    assert_eq!(results.recv().await.unwrap().into_inner(), expected);
}
