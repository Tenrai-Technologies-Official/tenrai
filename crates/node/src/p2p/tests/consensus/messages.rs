use super::*;

fn limits() -> ConsensusWireLimits {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    ConsensusWireLimits::for_rules(rules)
}

fn version(limits: ConsensusWireLimits) -> u16 {
    limits.rules.id_at(0).protocol_version
}

fn vote_at(chain_id: Hash384, protocol_version: u16, height: u64) -> ConsensusMessage {
    let body = tenrai_traidag::VoteBody::new(
        chain_id,
        protocol_version,
        Hash384::ZERO,
        height,
        0,
        tenrai_traidag::VotePhase::Prevote,
        Hash384::ZERO,
    );
    let mut encoded = Vec::with_capacity(1 + VOTE_BYTES);
    encoded.push(2);
    encoded.extend_from_slice(&body.encode());
    encoded.resize(1 + VOTE_BYTES, 0);
    ConsensusMessage::Vote(Vote::from_bytes(&encoded[1..]).expect("test vote is canonical"))
}

#[test]
fn a_vote_carries_the_protocol_version_of_its_height() {
    let (rules, _) = crate::chain::engine::tests::manifest_with_upgrade(40)
        .build()
        .unwrap();
    let limits = ConsensusWireLimits::for_rules(rules);
    let chain = rules.chain_id();
    let before_upgrade = rules.id_at(39).protocol_version;
    let after_upgrade = rules.id_at(40).protocol_version;
    assert_ne!(before_upgrade, after_upgrade);

    assert!(
        vote_at(chain, before_upgrade, 39)
            .validated_encoded_len(limits)
            .is_ok()
    );
    assert!(
        vote_at(chain, after_upgrade, 40)
            .validated_encoded_len(limits)
            .is_ok()
    );
    assert_eq!(
        vote_at(chain, after_upgrade, 39).validated_encoded_len(limits),
        Err(ConsensusMessageError::Protocol)
    );
    assert_eq!(
        vote_at(chain, before_upgrade, 40).validated_encoded_len(limits),
        Err(ConsensusMessageError::Protocol)
    );
}

fn foreign_vote(limits: ConsensusWireLimits) -> ConsensusMessage {
    let mut foreign_chain = limits.rules.chain_id();
    foreign_chain.0[0] ^= 1;
    let body = tenrai_traidag::VoteBody::new(
        foreign_chain,
        version(limits),
        Hash384::ZERO,
        0,
        0,
        tenrai_traidag::VotePhase::Prevote,
        Hash384::ZERO,
    );
    let mut encoded = Vec::with_capacity(1 + VOTE_BYTES);
    encoded.push(2);
    encoded.extend_from_slice(&body.encode());
    encoded.resize(1 + VOTE_BYTES, 0);
    ConsensusMessage::Vote(Vote::from_bytes(&encoded[1..]).expect("test vote is canonical"))
}

#[test]
fn wire_messages_are_bound_to_the_selected_chain() {
    let limits = limits();
    let foreign = foreign_vote(limits);

    assert_eq!(
        foreign.validated_encoded_len(limits),
        Err(ConsensusMessageError::Chain)
    );
}

#[test]
fn local_outbox_rejects_a_message_outside_its_profile() {
    let limits = limits();
    let channels = ConsensusChannels::new(limits);

    assert_eq!(
        channels.try_send_outbound(foreign_vote(limits)),
        Err(ConsensusChannelError::Invalid)
    );
}

#[test]
fn profile_frame_bound_is_never_larger_than_the_transport_cap() {
    assert!(limits().max_frame_bytes() <= MAX_CONSENSUS_FRAME_BYTES);
}

#[test]
fn semantic_vote_identity_ignores_mldsa_signature_randomness() {
    use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

    let limits = limits();
    let seed = MlDsa65KeygenSeed::from_bytes([0x52; 32]);
    let body = tenrai_traidag::VoteBody::new(
        limits.rules.chain_id(),
        version(limits),
        Hash384([0x31; 48]),
        9,
        4,
        tenrai_traidag::VotePhase::Prevote,
        Hash384([0x77; 48]),
    );
    let first = Vote::sign(body, 3, &seed, [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    let second = Vote::sign(body, 3, &seed, [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();

    assert_ne!(first.encode(), second.encode());
    assert_eq!(vote_semantic_id(&first), vote_semantic_id(&second));
}

#[test]
fn handoff_frames_reject_retired_proposals_and_malformed_phase_and_profile_bound_violations() {
    let limits = limits();
    assert_eq!(
        ConsensusMessage::from_bytes(&[4], limits),
        Err(ConsensusMessageError::Tag)
    );

    let body = tenrai_traidag::VoteBody::new(
        limits.rules.chain_id(),
        version(limits),
        Hash384::ZERO,
        0,
        0,
        tenrai_traidag::VotePhase::Prevote,
        Hash384::ZERO,
    );
    let mut wrong_phase = Vec::with_capacity(1 + VOTE_BYTES);
    wrong_phase.push(5);
    wrong_phase.extend_from_slice(&body.encode());
    wrong_phase.resize(1 + VOTE_BYTES, 0);
    assert_eq!(
        ConsensusMessage::from_bytes(&wrong_phase, limits),
        Err(ConsensusMessageError::HandoffVotePhase)
    );

    let oversized = vec![6; limits.max_handoff_proof_bytes + 2];
    assert_eq!(
        ConsensusMessage::from_bytes(&oversized, limits),
        Err(ConsensusMessageError::FrameLimit)
    );
}

#[tokio::test]
async fn ingress_results_use_a_separate_local_mailbox() {
    let channels = ConsensusChannels::new(limits());
    let mut results = channels.take_ingress_results().unwrap();
    let ticket = ConsensusIngressTicket::from_sequence(7);
    let expected = ConsensusIngressResult::new(
        ticket,
        ConsensusIngressDisposition::AcceptedForLocalProcessing,
    );

    channels.try_send_ingress_result(expected).unwrap();

    let received = results.recv().await.unwrap().into_inner();
    assert_eq!(received.ticket(), ticket);
    assert_eq!(
        received.disposition(),
        ConsensusIngressDisposition::AcceptedForLocalProcessing
    );
}
