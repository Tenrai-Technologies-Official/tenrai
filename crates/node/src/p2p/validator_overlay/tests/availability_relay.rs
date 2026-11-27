use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityDescriptor, AvailabilityOutcome,
    AvailabilityOutcomeContext, AvailabilityProposal,
};

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn rules() -> RuleSchedule {
    crate::chain::engine::tests::manifest().build().unwrap().0
}

fn message(rules: RuleSchedule, block: u8) -> AvailabilityMessage {
    message_with_randomness(rules, block, 1)
}

fn message_with_randomness(rules: RuleSchedule, block: u8, randomness: u8) -> AvailabilityMessage {
    let named = rules.id_at(11);
    let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
    bytes[0..48].copy_from_slice(hash(block).as_bytes());
    bytes[48..96].copy_from_slice(hash(block.wrapping_add(20)).as_bytes());
    bytes[96..104].copy_from_slice(&7_u64.to_be_bytes());
    bytes[104..152].copy_from_slice(hash(block.wrapping_add(40)).as_bytes());
    bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&100_u64.to_be_bytes());
    bytes[168..176].copy_from_slice(&200_u64.to_be_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
    let descriptor = AvailabilityDescriptor::from_bytes(&bytes).unwrap();
    AvailabilityMessage::Proposal(
        AvailabilityProposal::sign(
            AvailabilityOutcome::new(
                AvailabilityOutcomeContext::new(
                    rules.chain_id(),
                    named.protocol_version,
                    named.params_hash,
                    10,
                    hash(3),
                    hash(4),
                    hash(5),
                    hash(6),
                    11,
                ),
                vec![descriptor],
                rules.at(11).availability_batch_limits(),
            )
            .unwrap(),
            2,
            0,
            &MlDsa65KeygenSeed::from_bytes([0x61; 32]),
            [randomness; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    )
}

#[test]
fn only_local_acceptance_creates_a_semantic_dedup_entry() {
    let rules = rules();
    let message = message(rules, 12);
    let peer = PeerId::random();
    let now = Instant::now();
    let mut relay = AvailabilityRelay::new(rules);

    assert!(matches!(
        relay.admit_inbound(peer, &message, 1, now),
        InboundAdmission::New
    ));
    let ticket = relay.reserve_ingress(peer, 7, &message, now).unwrap();
    assert!(matches!(
        relay.admit_inbound(peer, &message, 1, now),
        InboundAdmission::Known
    ));

    let rejected = AvailabilityIngressResult::new(ticket, AvailabilityIngressDisposition::Rejected);
    assert!(!relay.handle_ingress_result(rejected, now).unwrap().accepted);
    assert!(matches!(
        relay.admit_inbound(peer, &message, 1, now),
        InboundAdmission::New
    ));

    let ticket = relay.reserve_ingress(peer, 7, &message, now).unwrap();
    let accepted = AvailabilityIngressResult::new(
        ticket,
        AvailabilityIngressDisposition::AcceptedForLocalProcessing,
    );
    assert!(relay.handle_ingress_result(accepted, now).unwrap().accepted);
    assert!(matches!(
        relay.admit_inbound(peer, &message, 1, now),
        InboundAdmission::Known
    ));
}

#[test]
fn an_unverified_early_forgery_cannot_hide_the_genuine_availability_signature() {
    use tenrai_traidag::{ActiveCommittee, ActiveValidator, CommitteeLimits};
    let rules = rules();
    let named = rules.id_at(11);
    let signer = MlDsa65KeygenSeed::from_bytes([0x61; 32]);
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        named.protocol_version,
        1,
        vec![ActiveValidator {
            validator_id: hash(9),
            consensus_public_key: signer.public_key().to_bytes(),
            endpoint: crate::chain::engine::tests::validator_endpoint(1),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 1,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let outcome = AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            rules.chain_id(),
            named.protocol_version,
            named.params_hash,
            10,
            hash(3),
            hash(4),
            hash(5),
            committee.validator_set_id(),
            11,
        ),
        Vec::new(),
        rules.at(11).availability_batch_limits(),
    )
    .unwrap();
    let genuine = AvailabilityProposal::sign(
        outcome.clone(),
        2,
        0,
        &signer,
        [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let forged = AvailabilityProposal::sign(
        outcome,
        2,
        0,
        &MlDsa65KeygenSeed::from_bytes([0x62; 32]),
        [1; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    genuine.verify_member_signature(&committee).unwrap();
    assert!(forged.verify_member_signature(&committee).is_err());
    let genuine = AvailabilityMessage::Proposal(genuine);
    let forged = AvailabilityMessage::Proposal(forged);
    assert_ne!(genuine.id(), forged.id());
    assert_eq!(genuine.semantic_id(), forged.semantic_id());
    let peer = PeerId::random();
    let now = Instant::now();
    let mut relay = AvailabilityRelay::new(rules);
    let ticket = relay.reserve_ingress(peer, 7, &forged, now).unwrap();
    let held = AvailabilityIngressResult::new(
        ticket,
        AvailabilityIngressDisposition::HeldForLocalProcessing,
    );
    assert!(!relay.handle_ingress_result(held, now).unwrap().accepted);
    assert!(relay.pending_raw.is_empty());
    assert!(matches!(
        relay.admit_inbound(peer, &genuine, 1, now),
        InboundAdmission::New
    ));
    let ticket = relay.reserve_ingress(peer, 7, &genuine, now).unwrap();
    let accepted = AvailabilityIngressResult::new(
        ticket,
        AvailabilityIngressDisposition::AcceptedForLocalProcessing,
    );
    assert!(relay.handle_ingress_result(accepted, now).unwrap().accepted);
    assert!(matches!(
        relay.admit_inbound(peer, &genuine, 1, now),
        InboundAdmission::Known
    ));

    let destination_peer = PeerId::random();
    relay.attach_forwarding(destination_peer);
    relay.keep_for_forwarding(&forged, Some(0), Some(1), now);
    relay.refill_forwarded(
        &[destination_peer],
        now,
        |_, _, _| true,
        |message| super::super::super::forwarding::availability_signed(message, &committee),
    );
    assert!(
        relay.next_outbound(destination_peer, now).is_none(),
        "a forged frame is never forwarded"
    );
    relay.keep_for_forwarding(&genuine, Some(0), Some(1), now);
    relay.refill_forwarded(
        &[destination_peer],
        now,
        |_, _, _| true,
        |message| super::super::super::forwarding::availability_signed(message, &committee),
    );
    let queued = relay.next_outbound(destination_peer, now).unwrap();
    assert_eq!(
        queued.message.encode(),
        genuine.encode(),
        "the forged first raw frame cannot occupy the genuine variant's forwarding entry"
    );
    relay.acknowledge(destination_peer, queued);
}

#[test]
fn actual_early_worker_results_do_not_promote_forged_or_unverified_semantic_ids() {
    use crate::chain::engine::{
        EngineLock,
        tests::{directory, engine, seats},
    };
    use crate::p2p::availability::AvailabilityEvent;
    use crate::p2p::host::NodeHost;
    use crate::{FinalityConfig, attach_finality_service};
    let path = directory("availability-early-worker-semantic-promotion");
    let engine = engine(&path);
    let rules = engine.chain().rules();
    let view = engine
        .chain()
        .store()
        .finalized_state(engine.chain().genesis(), rules)
        .unwrap();
    let head = view.head();
    let committee = view.successor_committee().unwrap();
    let named = rules.id_at(head.height() + 1);
    let outcome = AvailabilityOutcome::new(
        AvailabilityOutcomeContext::new(
            head.chain_id(),
            named.protocol_version,
            named.params_hash,
            head.height(),
            head.cut_id(),
            head.state_root(),
            view.state().availability_queue_root(),
            committee.validator_set_id(),
            head.height() + 1,
        ),
        Vec::new(),
        rules.at(head.height() + 1).availability_batch_limits(),
    )
    .unwrap();
    let genuine = AvailabilityProposal::sign(
        outcome.clone(),
        1,
        0,
        &seats()[0].seed,
        [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let forged = AvailabilityProposal::sign(
        outcome,
        1,
        0,
        &MlDsa65KeygenSeed::from_bytes([0xef; 32]),
        [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    genuine.verify_member_signature(&committee).unwrap();
    assert!(forged.verify_member_signature(&committee).is_err());
    let genuine = AvailabilityMessage::Proposal(genuine);
    let forged = AvailabilityMessage::Proposal(forged);
    assert_eq!(genuine.semantic_id(), forged.semantic_id());
    let node = NodeHost::new(Arc::new(EngineLock::new(engine)));
    let mut service = attach_finality_service(
        node.clone(),
        seats().remove(0),
        FinalityConfig::for_rules(rules).unwrap(),
    )
    .unwrap();
    let mut results = node.take_availability_ingress_results().unwrap();
    let mut relay = AvailabilityRelay::new(rules);
    let peer = PeerId::random();
    let now = Instant::now();
    // The bounded early queue deduplicates exact raw repeats without treating their
    // signature-independent identities as verified. All repeats occupy one early slot.
    for message in std::iter::repeat_n(forged.clone(), 129).chain([genuine.clone()]) {
        let ticket = relay.reserve_ingress(peer, 7, &message, now).unwrap();
        service
            .availability_ingress_for_test(AvailabilityEvent { ticket, message })
            .unwrap();
        let result = results.try_recv().unwrap().into_inner();
        assert_eq!(
            result.disposition(),
            AvailabilityIngressDisposition::HeldForLocalProcessing
        );
        assert!(!relay.handle_ingress_result(result, now).unwrap().accepted);
    }
    assert!(matches!(
        relay.admit_inbound(peer, &genuine, 1, now),
        InboundAdmission::New
    ));
    service
        .replay_early_availability_after_nil_quorum_for_test()
        .unwrap();
    let ticket = relay.reserve_ingress(peer, 7, &genuine, now).unwrap();
    service
        .availability_ingress_for_test(AvailabilityEvent {
            ticket,
            message: genuine.clone(),
        })
        .unwrap();
    let result = results.try_recv().unwrap().into_inner();
    assert_eq!(
        result.disposition(),
        AvailabilityIngressDisposition::AcceptedForLocalProcessing
    );
    assert!(relay.handle_ingress_result(result, now).unwrap().accepted);
    assert!(matches!(
        relay.admit_inbound(peer, &genuine, 1, now),
        InboundAdmission::Known
    ));
    drop(results);
    drop(service);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn local_messages_replay_to_authenticated_peers() {
    let rules = rules();
    let message = message(rules, 12);
    let peer = PeerId::random();
    let now = Instant::now();
    let mut relay = AvailabilityRelay::new(rules);

    assert!(relay.retain_local(message.clone(), now));
    relay.authenticated(peer);
    relay.refill_replays(&[peer], now);
    let queued = relay.next_outbound(peer, now).unwrap();
    assert_eq!(*queued.message, message);
    relay.acknowledge(peer, queued);
}

#[test]
fn randomized_proposals_deduplicate_only_after_validation() {
    let rules = rules();
    let first = message_with_randomness(rules, 12, 1);
    let second = message_with_randomness(rules, 12, 2);
    let peer = PeerId::random();
    let now = Instant::now();
    let mut relay = AvailabilityRelay::new(rules);

    assert_ne!(first.id(), second.id());
    assert_eq!(first.semantic_id(), second.semantic_id());
    assert!(matches!(
        relay.admit_inbound(peer, &first, 1, now),
        InboundAdmission::New
    ));
    let ticket = relay.reserve_ingress(peer, 7, &first, now).unwrap();
    assert!(matches!(
        relay.admit_inbound(peer, &second, 1, now),
        InboundAdmission::New
    ));
    let accepted = AvailabilityIngressResult::new(
        ticket,
        AvailabilityIngressDisposition::AcceptedForLocalProcessing,
    );
    assert!(relay.handle_ingress_result(accepted, now).unwrap().accepted);
    assert!(matches!(
        relay.admit_inbound(peer, &second, 1, now),
        InboundAdmission::Known
    ));
}

#[test]
fn pending_ingress_obeys_its_byte_cap_and_releases_every_reservation() {
    let rules = rules();
    let first = message(rules, 12);
    let second = message(rules, 13);
    let peer = PeerId::random();
    let now = Instant::now();
    let mut relay = AvailabilityRelay::new(rules);
    let message_bytes = first.validated_encoded_len(relay.wire).unwrap();

    relay.pending_ingress_bytes = relay.limits.inbox_bytes();
    assert!(relay.reserve_ingress(peer, 7, &first, now).is_none());
    relay.pending_ingress_bytes = usize::MAX;
    assert!(relay.reserve_ingress(peer, 7, &first, now).is_none());
    relay.pending_ingress_bytes = 0;

    let ticket = relay.reserve_ingress(peer, 7, &first, now).unwrap();
    assert_eq!(relay.pending_ingress_bytes, message_bytes);

    relay.cancel_ingress(ticket);
    assert_eq!(relay.pending_ingress_bytes, 0);
    assert!(relay.pending_raw.is_empty());

    let ticket = relay.reserve_ingress(peer, 7, &second, now).unwrap();
    let rejected = AvailabilityIngressResult::new(ticket, AvailabilityIngressDisposition::Rejected);
    assert!(relay.handle_ingress_result(rejected, now).is_some());
    assert_eq!(relay.pending_ingress_bytes, 0);
    assert!(relay.pending_raw.is_empty());

    relay.reserve_ingress(peer, 7, &first, now).unwrap();
    relay.expire(now + relay.ingress_result_ttl);
    assert_eq!(relay.pending_ingress_bytes, 0);
    assert!(relay.pending_ingress.is_empty());
    assert!(relay.pending_raw.is_empty());

    relay.reserve_ingress(peer, 7, &second, now).unwrap();
    relay.remove_peer(peer);
    assert_eq!(relay.pending_ingress_bytes, 0);
    assert!(relay.pending_ingress.is_empty());
    assert!(relay.pending_raw.is_empty());

    relay.reserve_ingress(peer, 7, &first, now).unwrap();
    relay.reset_for_authority_change();
    assert_eq!(relay.pending_ingress_bytes, 0);
    assert!(relay.pending_ingress.is_empty());
    assert!(relay.pending_raw.is_empty());
}
