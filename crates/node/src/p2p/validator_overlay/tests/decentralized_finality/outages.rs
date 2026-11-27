use super::*;

/// Runs only when selected: two of four seats wait out a long quorum outage on the production
/// timers. A view ends only on a quorum of its votes, so neither seat may leave its first view,
/// and the availability slot a signer reserved there stays durably reserved until the quorum is
/// back. This complements, rather than replaces, the short quorum-loss gate.
#[test]
#[ignore = "acceptance: a long quorum outage over real TCP on the default timers; about ten minutes"]
fn four_independent_validators_hold_their_first_view_through_a_long_quorum_outage() {
    use tenrai_traidag::{AvailabilityOutcomeContext, AvailabilityVotePhase, RoundContext};
    use tenrai_traidag_storage::{
        AvailabilityProposalIntentSlot, AvailabilitySignerSafetyStoreError,
        AvailabilityVoteIntentSlot,
    };

    fn context(chain: &ChainStore) -> AvailabilityOutcomeContext {
        let rules = chain.rules();
        let state = chain
            .store()
            .finalized_state(chain.genesis(), rules)
            .unwrap();
        let head = state.head();
        let target = head.height().checked_add(1).unwrap();
        let target_rules = rules.id_at(target);
        AvailabilityOutcomeContext::new(
            head.chain_id(),
            target_rules.protocol_version,
            target_rules.params_hash,
            head.height(),
            head.cut_id(),
            head.state_root(),
            state.state().availability_queue_root(),
            state.successor_committee().unwrap().validator_set_id(),
            target,
        )
    }

    fn vote_slot(context: AvailabilityOutcomeContext, view: u64) -> AvailabilityVoteIntentSlot {
        AvailabilityVoteIntentSlot::new(
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.predecessor_availability_queue_root(),
            context.target_height(),
            view,
            AvailabilityVotePhase::Precommit,
        )
    }

    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let fixture = Fixture::new();
        // Both returning seats have run against these same DBs. Alone, each can persist its initial
        // recovery state but cannot manufacture any successor certificate.
        for index in [2, 3] {
            let running = fixture.start(index);
            let chain = running.node.chain_store().unwrap();
            let bound = context(&chain);
            let round_context = RoundContext::new(bound.chain_id(), bound.protocol_version(), bound.target_height());
            let started = Instant::now();
            loop {
                running.healthy();
                assert_eq!(running.node.head().unwrap().height(), 0);
                if chain.store().round_recovery(index as u32, round_context).unwrap().is_some() {
                    chain.store().sync_logged().unwrap();
                    break;
                }
                assert!(started.elapsed() < PHASE_TIMEOUT, "the isolated returning seat did not checkpoint");
                sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(running.stop().await, 0);
        }

        let mut nodes = (0..MEMBERS).map(|index| (index < 2).then(|| fixture.start(index))).collect::<Vec<_>>();
        let chains = (0..2).map(|index| nodes[index].as_ref().unwrap().node.chain_store().unwrap()).collect::<Vec<_>>();
        let bound = context(&chains[0]);
        assert_eq!(context(&chains[1]), bound);
        assert_eq!(bound.target_height(), 1);
        let rules = chains[0].rules();
        let selected_rules = rules.id_at(bound.target_height());
        let limits = FinalityConfig::for_rules(rules).unwrap().round_limits();
        assert_eq!(limits.retained_views(), 32, "the acceptance gate must use default retention");
        let round_context = RoundContext::new(bound.chain_id(), bound.protocol_version(), bound.target_height());
        let started = Instant::now();
        let outage = Duration::from_secs(300);
        // signer, view, record kind, semantic ID; never create an intent through a helper.
        let mut observed: Option<(usize, u64, &'static str, Hash384)> = None;
        let mut next_progress = 0_u64;
        loop {
            let mut views = Vec::new();
            for index in 0..2 {
                let running = nodes[index].as_ref().unwrap();
                running.healthy();
                assert_eq!(running.node.head().unwrap().height(), 0, "two seats fabricated a successor during quorum loss");
                let Some(recovery) = chains[index].store().round_recovery(index as u32, round_context).unwrap() else { continue };
                assert!(recovery.locked().is_none() && recovery.valid().is_none(), "two genesis seats manufactured a quorum lock");
                assert_eq!(recovery.view(), 0, "seat {index} left its first view without a quorum");
                if observed.is_none() {
                    for old_view in 0..=recovery.view().min(8) {
                        let proposal = chains[index].store().availability_proposal_intent(selected_rules,
                            index as u32, AvailabilityProposalIntentSlot::from_context(bound, old_view));
                        match proposal {
                            Ok(Some(intent)) => {
                                observed = Some((index, old_view, "proposal", intent.payload_id()));
                                break;
                            }
                            Ok(None) | Err(AvailabilitySignerSafetyStoreError::StaleView) => {}
                            Err(error) => panic!("cannot inspect the actual proposal intent: {error}"),
                        }
                        match chains[index].store().availability_vote_intent(selected_rules,
                            index as u32, vote_slot(bound, old_view)) {
                            Ok(Some(body)) => {
                                observed = Some((index, old_view, "vote", body.outcome_id()));
                                break;
                            }
                            Ok(None) | Err(AvailabilitySignerSafetyStoreError::StaleView) => {}
                            Err(error) => panic!("cannot inspect the actual vote intent: {error}"),
                        }
                    }
                }
                views.push(json!({"node":index,"view":recovery.view()}));
            }
            assert!(observed.is_some() || started.elapsed() < PHASE_TIMEOUT,
                "no production availability signer reserved an early slot");
            // The reserved slot keeps its value, so no seat can sign another one in it.
            if let Some((signer, view, kind, id)) = observed {
                let reserved = match kind {
                    "proposal" => chains[signer].store().availability_proposal_intent(selected_rules,
                        signer as u32, AvailabilityProposalIntentSlot::from_context(bound, view)).unwrap()
                        .map(|intent| intent.payload_id()),
                    "vote" => chains[signer].store().availability_vote_intent(selected_rules,
                        signer as u32, vote_slot(bound, view)).unwrap().map(|body| body.outcome_id()),
                    _ => unreachable!(),
                };
                assert_eq!(reserved, Some(id), "the {kind} slot reserved in view {view} did not stay durable");
            }
            if started.elapsed().as_secs() >= next_progress {
                println!("availability-outage progress {}", json!({"elapsed_seconds":started.elapsed().as_secs(),
                    "stored_round_views":views,"observed":observed.map(|(node,view,kind,id)|json!({"node":node,"view":view,"kind":kind,"id":id.to_hex()}))}));
                next_progress = started.elapsed().as_secs()+30;
            }
            if observed.is_some() && views.len() == 2 && started.elapsed() >= outage {
                for chain in &chains { chain.store().sync_logged().unwrap(); }
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
        let outage_elapsed_seconds = started.elapsed().as_secs();
        println!("availability-outage held {}", json!({"elapsed_seconds":outage_elapsed_seconds,
            "views":"both seats stayed in view 0 without a quorum",
            "observed":observed.map(|(node,view,kind,id)|json!({"node":node,"view":view,"kind":kind,"id":id.to_hex()}))}));

        // Reopen the third seat's original database and key.
        // The quorum is back and must end the outage within the 120-second bound.
        nodes[2] = Some(fixture.start(2));
        let restored = checkpoint(&nodes, &[0,1,2], 4, &fixture.committee).await;
        nodes[3] = Some(fixture.start(3));
        let final_height = max_height(&nodes)+4;
        let converged = checkpoint(&nodes, &[0,1,2,3], final_height, &fixture.committee).await;
        for running in nodes.iter().flatten() {
            assert!(running.node.network_status().peers.iter().any(|peer| peer.authenticated));
        }
        println!("availability-outage PASS {}", json!({"independent_signers":MEMBERS,"keys_per_engine":1,
            "retained_views":limits.retained_views(),"outage_elapsed_seconds":outage_elapsed_seconds,
            "third_seat_restarted_same_db":true,"recovery_timeout_seconds":PHASE_TIMEOUT.as_secs(),
            "restored":restored,"converged":converged,"data_dirs":fixture.paths}));
        drop(chains);
        for running in nodes.iter_mut().filter_map(Option::take) { running.stop().await; }
    });
}

/// The shortest day the stake payouts fit into, so a new member comes in after a few of them.
pub(super) const JOIN_DAY_CUTS: u64 = crate::chain::snapshot_bridge_tests::DAY_CUTS;

pub(super) const JOIN_TIMEOUT: Duration = Duration::from_secs(3_900);

/// The registration of a new validator, paid from `input` of `amount`.
pub(super) fn registration_of(
    node: &NodeHost,
    owner: &MlDsa65KeygenSeed,
    consensus: &MlDsa65KeygenSeed,
    endpoint: tenrai_traidag::ValidatorOverlayEndpoint,
    (input, amount): (OutPoint, u128),
    bond: u128,
) -> WireTransaction {
    let shared = node.shared_engine();
    let engine = shared.read().unwrap();
    let from = engine.chain().finalized_head().unwrap().height() + 1;
    let rules = engine.chain().rules().at(from).execution_rules();
    let limits = rules.ledger().transaction_limits();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let build = |change: u128| {
        let operation = NativeOperation::Register {
            consensus_public_key: consensus.public_key().to_bytes(),
            endpoint: endpoint.clone(),
            owner_lock: lock,
            reward_lock: lock,
            self_bond_amount: bond,
            commission_bps: 100,
        };
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            operation.transaction_type(),
            from,
            from + 64,
            vec![input],
            vec![TxOutput {
                amount: change,
                lock,
            }],
            Some(operation),
            limits,
        )
        .unwrap();
        let spend = owner
            .sign(
                body.spend_message(0, amount, lock).unwrap().as_bytes(),
                SPEND_CONTEXT,
                [0x71; 32],
            )
            .unwrap();
        let authority = owner
            .sign(
                body.operation_authorization_message(0).as_bytes(),
                OPERATION_CONTEXT,
                [0x72; 32],
            )
            .unwrap();
        let possession = consensus
            .sign(
                body.proof_of_possession_message().as_bytes(),
                POSSESSION_CONTEXT,
                [0x73; 32],
            )
            .unwrap();
        WireTransaction::new(
            body,
            vec![
                Witness::inline(owner.public_key().to_bytes(), spend.to_bytes()),
                Witness::inline(owner.public_key().to_bytes(), authority.to_bytes()),
                Witness::inline(consensus.public_key().to_bytes(), possession.to_bytes()),
            ],
            limits,
        )
        .unwrap()
    };
    let probe = build(amount - bond - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    build(amount - bond - fee)
}

/// Mines a block with what the pool of `node` holds.
pub(super) fn mine_the_pool(node: &NodeHost) -> usize {
    let shared = node.shared_engine();
    let payout = SpendLock::key_mldsa65([0x93; 40]).unwrap();
    let (template, rules, anchor) = {
        let engine = shared.read().unwrap();
        let template = engine.work_template(payout, 8).unwrap();
        let rules = engine
            .chain()
            .rules()
            .at(template.registration_height)
            .execution_rules();
        (template, rules, engine.work_anchor().unwrap())
    };
    let leased =
        WorkBody::from_bytes(&hex::decode(&template.body_hex).unwrap(), rules.work_body()).unwrap();
    for nonce in 0_u32..1 << 20 {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            leased.parents_root(),
            leased.payload_root(),
            leased.encode().len() as u32,
            rules.work_mass().payload_mass(&leased).unwrap(),
            RewardLock::from_bytes(*payout.as_bytes()).unwrap(),
            bytes,
            tag_extranonce("four-validators", [0x94; 32]).unwrap(),
        )
        .unwrap();
        match node.submit_live_work(header, leased.clone()) {
            Ok(_) => return leased.transactions().len(),
            Err(HostError::Engine(crate::chain::engine::CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::Registration(_),
            ))) => {}
            Err(HostError::Work(crate::chain::work_pool::WorkPoolError::Registration(_))) => {}
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no real PoW found within the fixture's bounded probe");
}

/// Where `key` signs in the committee of the head, once it is a member.
pub(super) fn signer_index_of(node: &NodeHost, key: &[u8]) -> Option<u32> {
    let shared = node.shared_engine();
    let engine = shared.read().unwrap();
    let committee = engine.successor_committee().ok()?;
    committee
        .active()
        .iter()
        .position(|member| member.consensus_public_key.as_slice() == key)
        .map(|index| index as u32)
}
