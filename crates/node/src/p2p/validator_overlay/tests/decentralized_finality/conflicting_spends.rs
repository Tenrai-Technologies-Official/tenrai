//! Controlled local arrival orders over independent authenticated TCP validators.
use super::*;
use crate::chain::fees::assert_value_conserved;
use crate::chain::follow::RawWorkPayload;
use crate::chain::restart_tests::signed_payment_to;
use tenrai_traidag::{EmissionState, UtxoMap};
use tenrai_traidag_storage::{FinalizedTransactionOutcome, FinalizedTransactionRecord};

#[path = "conflicting_spends_wan.rs"]
mod wan;

const FUNDING: u128 = 1_000_000_000;

fn funded_fixture() -> (Fixture, MlDsa65KeygenSeed, OutPoint) {
    let mut fixture = Fixture::with_weights(&[4, 3, 3]);
    let owner = MlDsa65KeygenSeed::from_bytes([0x6b; 32]);
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let treasury = fixture
        .manifest
        .allocations
        .iter_mut()
        .max_by_key(|a| a.amount)
        .unwrap();
    treasury.amount = treasury.amount.checked_sub(FUNDING).unwrap();
    fixture.manifest.allocations.push(ManifestAllocation {
        address: Address::from_mldsa65_public_key(owner.public_key().as_bytes())
            .to_text(AddressNetwork::Development),
        amount: FUNDING,
    });
    let (rules, genesis) = fixture.manifest.build().unwrap();
    fixture.committee = genesis.bundle().committee(rules.genesis()).unwrap();
    let allocations = GenesisAllocationManifest::new(
        rules.genesis().emission(),
        fixture
            .manifest
            .allocations
            .iter()
            .map(|a| {
                GenesisAllocation::new(
                    Address::parse_for_network(&a.address, AddressNetwork::Development)
                        .unwrap()
                        .lock(),
                    a.amount,
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap();
    let index = allocations
        .allocations()
        .iter()
        .position(|a| a.lock == lock)
        .unwrap();
    (fixture, owner, allocations.outpoint(index).unwrap())
}

/// Stop only the producers, letting the real public network finish any certified in-flight cut.
async fn quiesce(nodes: &mut [Option<Running>]) -> u64 {
    for running in nodes.iter_mut().flatten() {
        running.finality.as_ref().unwrap().abort();
    }
    for running in nodes.iter_mut().flatten() {
        if let Some(task) = running.finality.take() {
            let _ = task.await;
        }
    }
    let deadline = Instant::now() + PHASE_TIMEOUT;
    let mut previous = None;
    let mut unchanged_since = Instant::now();
    loop {
        let height = max_height(nodes);
        if previous != Some(height) {
            previous = Some(height);
            unchanged_since = Instant::now();
        }
        if nodes
            .iter()
            .flatten()
            .all(|r| r.node.head().unwrap().height() == height)
            && unchanged_since.elapsed() >= Duration::from_millis(500)
        {
            return height;
        }
        assert!(
            Instant::now() < deadline,
            "certified in-flight cuts did not converge"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

fn mine(node: &NodeHost, body: WorkBody, reward: u8) -> RawWorkPayload {
    let (rules, anchor) = {
        let engine = node.shared_engine();
        let engine = engine.read().unwrap();
        (
            engine
                .chain()
                .rules()
                .at(engine.work_anchor().unwrap().finalized_height() + 1)
                .execution_rules(),
            engine.work_anchor().unwrap(),
        )
    };
    for nonce in 0_u32..4_096 {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([reward; 40]).unwrap(),
            bytes,
            [0; 32],
        )
        .unwrap();
        match node.submit_live_work(header.clone(), body.clone()) {
            Ok(Acceptance::Accepted) => return RawWorkPayload { header, body },
            Err(HostError::Engine(crate::chain::engine::CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::Registration(_),
            )))
            | Err(HostError::Work(crate::chain::work_pool::WorkPoolError::Registration(_))) => {}
            other => panic!("real work admission failed: {other:?}"),
        }
    }
    panic!("no valid work within the development PoW probe budget");
}

fn outcomes(
    node: &NodeHost,
    transactions: &[WireTransaction; 2],
) -> [FinalizedTransactionRecord; 2] {
    let chain = node.chain_store().unwrap();
    transactions.each_ref().map(|tx| {
        chain
            .store()
            .finalized_transaction_location(tx.transaction_id())
            .unwrap()
            .unwrap()
    })
}

fn spent_once(node: &NodeHost, input: OutPoint, transactions: &[WireTransaction; 2]) {
    let chain = node.chain_store().unwrap();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    let reader = view.state_nodes();
    assert!(utxos.get(&reader, input).unwrap().is_none());
    let records = outcomes(node, transactions);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.outcome() == FinalizedTransactionOutcome::Applied)
            .count(),
        1
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.outcome() == FinalizedTransactionOutcome::Conflict)
            .count(),
        1
    );
    for (tx, record) in transactions.iter().zip(records) {
        let coin = utxos
            .get(
                &reader,
                OutPoint {
                    transaction_id: tx.transaction_id(),
                    output_index: 0,
                },
            )
            .unwrap();
        if record.outcome() == FinalizedTransactionOutcome::Applied {
            assert_eq!(coin.unwrap().amount(), tx.body().outputs()[0].amount);
            assert_eq!(record.fee_atoms(), FUNDING - tx.body().outputs()[0].amount);
        } else {
            assert!(coin.is_none(), "a conflicting payment created an output");
            assert_eq!(record.fee_atoms(), 0, "a conflicting payment charged a fee");
        }
    }
    assert_value_conserved(&view);
}

/// Sum both halves from actual durable records, subtracting only the scheduled stake subsidy.
fn fee_once(
    node: &NodeHost,
    through: u64,
    blocks: &[Hash384; 3],
    transactions: &[WireTransaction; 2],
    expected: u128,
) {
    let chain = node.chain_store().unwrap();
    let claims = blocks.map(|block| {
        chain
            .store()
            .paid_work_reward(block)
            .unwrap()
            .unwrap()
            .reward()
            .fee_claim
    });
    assert_eq!(claims.iter().filter(|amount| **amount != 0).count(), 1);
    let paid_by = blocks[claims.iter().position(|amount| *amount != 0).unwrap()];
    let applied = outcomes(node, transactions)
        .into_iter()
        .find(|record| record.outcome() == FinalizedTransactionOutcome::Applied)
        .unwrap();
    assert_eq!(
        applied.location().work_id(),
        paid_by,
        "only the exact block that applied the payment may claim its work fee"
    );
    let mut schedule = EmissionState::new(chain.rules().genesis().emission()).unwrap();
    let mut stake_fees = 0_u128;
    for height in 1..=through {
        let scheduled = schedule.next_cut_reward().unwrap();
        assert_eq!(scheduled.height, height);
        let income = chain
            .store()
            .cut_summary(height)
            .unwrap()
            .unwrap()
            .stake_rewards();
        stake_fees = stake_fees
            .checked_add(income.checked_sub(scheduled.scheduled_stake_atoms).unwrap())
            .unwrap();
    }
    assert_eq!(
        claims.iter().sum::<u128>() + stake_fees,
        expected,
        "one collected fee across work and stake"
    );
}

#[test]
#[ignore = "acceptance: three independent TCP validators, conflicting signed payments and restart"]
fn three_tcp_validators_apply_conflicting_arrivals_and_replays_once() {
    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let (fixture, owner, input) = funded_fixture();
        let mut nodes = (0..3).map(|i| Some(fixture.start(i))).collect::<Vec<_>>();
        checkpoint(&nodes, &[0, 1, 2], 2, &fixture.committee).await;
        let anchor_height = quiesce(&mut nodes).await;
        for running in &mut nodes {
            assert_eq!(running.take().unwrap().stop().await, anchor_height);
        }
        let mut hosts = Vec::with_capacity(3);
        for index in 0..3 {
            hosts.push(fixture.reopen_after_stop(index).await);
        }
        let transactions = {
            let shared = hosts[0].shared_engine();
            let engine = shared.read().unwrap();
            [0x51, 0x52].map(|marker| {
                signed_payment_to(
                    &engine,
                    input,
                    FUNDING,
                    &owner,
                    anchor_height + 1,
                    SpendLock::key_mldsa65([marker; 40]).unwrap(),
                )
            })
        };
        assert_ne!(
            transactions[0].transaction_id(),
            transactions[1].transaction_id()
        );
        assert_eq!(
            transactions[0].body().inputs(),
            transactions[1].body().inputs()
        );
        let expected_fee = FUNDING - transactions[0].body().outputs()[0].amount;
        assert_eq!(
            FUNDING - transactions[1].body().outputs()[0].amount,
            expected_fee
        );
        let bodies = transactions.each_ref().map(|tx| {
            WorkBody::new(
                ParentSet::new(Vec::new()).unwrap(),
                vec![tx.clone()],
                fixture
                    .manifest
                    .build()
                    .unwrap()
                    .0
                    .genesis()
                    .execution_rules()
                    .work_body(),
            )
            .unwrap()
        });
        // With transports stopped, these production submissions have deterministic opposite
        // local arrival orders. No clock value becomes part of the consensus decision.
        let started = Instant::now();
        let first = mine(&hosts[0], bodies[0].clone(), 0x61);
        let rival = mine(&hosts[1], bodies[1].clone(), 0x62);
        let copy = mine(&hosts[2], bodies[0].clone(), 0x63);
        sleep(Duration::from_millis(75)).await;
        assert_eq!(
            hosts[0]
                .submit_live_work(rival.header.clone(), rival.body.clone())
                .unwrap(),
            Acceptance::Accepted
        );
        sleep(Duration::from_millis(75)).await;
        assert_eq!(
            hosts[1]
                .submit_live_work(first.header.clone(), first.body.clone())
                .unwrap(),
            Acceptance::Accepted
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
        let blocks = [&first, &rival, &copy].map(|work| work.header.block_id());
        assert_eq!(
            blocks
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        assert_eq!(
            first.body, copy.body,
            "the duplicate payload has distinct work headers"
        );
        assert!(
            hosts[2]
                .shared_engine()
                .read()
                .unwrap()
                .pool()
                .get(blocks[0])
                .is_none()
        );
        assert!(
            hosts[2]
                .shared_engine()
                .read()
                .unwrap()
                .pool()
                .get(blocks[1])
                .is_none()
        );
        for (index, host) in hosts.into_iter().enumerate() {
            let rules = host.chain_store().unwrap().rules();
            nodes[index] = Some(fixture.run_on(index, host, rules));
        }
        let connected = Instant::now() + PHASE_TIMEOUT;
        while !nodes.iter().flatten().all(|running| {
            running
                .node
                .network_status()
                .peers
                .iter()
                .any(|peer| peer.authenticated)
        }) {
            for running in nodes.iter().flatten() {
                running.healthy();
            }
            assert!(
                Instant::now() < connected,
                "the real public transports did not authenticate"
            );
            sleep(Duration::from_millis(50)).await;
        }
        // A first admission after subscriptions are live also announces the duplicate work.
        // It may already have arrived or even settled through a real peer.
        let first_node = &nodes[0].as_ref().unwrap().node;
        if first_node
            .chain_store()
            .unwrap()
            .store()
            .paid_work_reward(blocks[2])
            .unwrap()
            .is_none()
        {
            assert!(matches!(
                first_node.submit_live_work(copy.header.clone(), copy.body.clone()),
                Ok(Acceptance::Accepted | Acceptance::Known)
                    | Err(HostError::Engine(
                        crate::chain::engine::CutEngineError::Pool(
                            crate::chain::work_pool::WorkPoolError::Duplicate,
                        )
                    ))
                    | Err(HostError::Work(
                        crate::chain::work_pool::WorkPoolError::Duplicate
                    ))
            ));
        }
        // The third validator fetches missing bodies over TCP; the actual services certify
        // execution. Check the coins before waiting for the separate work-reward maturity.
        let execution_deadline = Instant::now() + PHASE_TIMEOUT;
        loop {
            for running in nodes.iter().flatten() {
                running.healthy();
            }
            if nodes.iter().flatten().all(|running| {
                let chain = running.node.chain_store().unwrap();
                transactions.iter().all(|tx| {
                    chain
                        .store()
                        .finalized_transaction_location(tx.transaction_id())
                        .unwrap()
                        .is_some()
                })
            }) {
                break;
            }
            assert!(
                Instant::now() < execution_deadline,
                "the conflicting work payloads did not execute on all validators"
            );
            sleep(Duration::from_millis(100)).await;
        }
        for running in nodes.iter().flatten() {
            spent_once(&running.node, input, &transactions);
        }

        // Work fees become spendable only after the protocol registration window closes.
        let rate = fixture
            .manifest
            .build()
            .unwrap()
            .0
            .at(anchor_height + 1)
            .operating_work()
            .rate();
        let window_millis = u64::from(rate.target_cut_interval_millis())
            .checked_mul(tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS)
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(window_millis) + PHASE_TIMEOUT;
        loop {
            for running in nodes.iter().flatten() {
                running.healthy();
            }
            if nodes.iter().flatten().all(|running| {
                let chain = running.node.chain_store().unwrap();
                blocks
                    .iter()
                    .all(|block| chain.store().paid_work_reward(*block).unwrap().is_some())
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the three genuine work blocks did not settle"
            );
            sleep(Duration::from_millis(100)).await;
        }
        let settled_height = max_height(&nodes);
        checkpoint(&nodes, &[0, 1, 2], settled_height, &fixture.committee).await;
        let expected_outcomes = outcomes(&nodes[0].as_ref().unwrap().node, &transactions);
        for running in nodes.iter().flatten() {
            spent_once(&running.node, input, &transactions);
            fee_once(
                &running.node,
                settled_height,
                &blocks,
                &transactions,
                expected_fee,
            );
            assert_eq!(outcomes(&running.node, &transactions), expected_outcomes);
            assert!(
                running
                    .node
                    .network_status()
                    .peers
                    .iter()
                    .any(|peer| peer.authenticated)
            );
        }
        let before_restart = quiesce(&mut nodes).await;
        let stable = nodes[2].as_ref().unwrap().node.head().unwrap();
        let old_cut = nodes[0]
            .as_ref()
            .unwrap()
            .node
            .cuts_from(settled_height, 1)
            .unwrap()
            .remove(0);
        for running in nodes.iter().flatten() {
            for work in [&first, &rival, &copy] {
                assert!(!matches!(
                    running
                        .node
                        .submit_live_work(work.header.clone(), work.body.clone()),
                    Ok(Acceptance::Accepted)
                ));
            }
            assert_eq!(
                running.node.submit_cut(old_cut.clone()).unwrap(),
                Acceptance::Known
            );
            assert_eq!(
                running.node.head().unwrap(),
                stable,
                "late replay changed the finalized head"
            );
            spent_once(&running.node, input, &transactions);
            fee_once(
                &running.node,
                before_restart,
                &blocks,
                &transactions,
                expected_fee,
            );
            assert_eq!(outcomes(&running.node, &transactions), expected_outcomes);
        }
        for running in &mut nodes {
            running.take().unwrap().stop().await;
        }
        let reopened = fixture.reopen_after_stop(2).await;
        assert_eq!(
            reopened.head().unwrap(),
            stable,
            "same-DB restart changed a committed root"
        );
        spent_once(&reopened, input, &transactions);
        fee_once(
            &reopened,
            before_restart,
            &blocks,
            &transactions,
            expected_fee,
        );
        assert_eq!(outcomes(&reopened, &transactions), expected_outcomes);
        drop(reopened);
        nodes.clear();
        for index in 0..3 {
            let host = fixture.reopen_after_stop(index).await;
            let rules = host.chain_store().unwrap().rules();
            nodes.push(Some(fixture.run_on(index, host, rules)));
        }
        checkpoint(&nodes, &[0, 1, 2], before_restart + 2, &fixture.committee).await;
        for running in nodes.iter().flatten() {
            spent_once(&running.node, input, &transactions);
            fee_once(
                &running.node,
                before_restart + 2,
                &blocks,
                &transactions,
                expected_fee,
            );
            assert_eq!(outcomes(&running.node, &transactions), expected_outcomes);
        }
        for running in &mut nodes {
            running.take().unwrap().stop().await;
        }
        for path in &fixture.paths {
            let _ = std::fs::remove_dir_all(path);
        }
        println!(
            "conflicting-arrivals PASS {}",
            json!({
                "independent_signers": 3, "weights": [400000, 300000, 300000],
                "controlled_local_delay_ms": 150, "worldwide_wan_emulated": false,
                "distinct_work_blocks": 3, "effective_payments": 1,
                "fee_atoms": expected_fee.to_string(), "same_db_restart": true,
            })
        );
    });
}

impl Fixture {
    /// Task abort simulates process shutdown but does not cancel a started blocking worker.
    /// Reopen only through the normal exclusive-lock API once its real last owner has drained.
    async fn reopen_after_stop(&self, index: usize) -> NodeHost {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match ChainStore::open_with_storage_mode(
                &self.paths[index],
                &self.manifest,
                self.storage,
            ) {
                Ok(chain) => return self.host_from_chain(index, chain),
                Err(crate::chain::bootstrap::ChainStoreError::SnapshotSlot(
                    crate::chain::snapshot_slot::SnapshotSlotError::DataDirectoryBusy,
                )) if Instant::now() < deadline => sleep(Duration::from_millis(10)).await,
                Err(error) => {
                    panic!("same-directory restart failed after physical drain: {error:?}")
                }
            }
        }
    }
}

#[test]
fn a_cancelled_physical_worker_keeps_the_directory_locked_until_real_reopen() {
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let fixture = Fixture::with_weights(&[4, 3, 3]);
        let node = fixture.host(0);
        let held = node.chain_store().unwrap();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let caller = tokio::spawn(async move {
            tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                wait.recv().unwrap();
                drop(held);
            })
            .await
            .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        drop(node);
        assert!(matches!(
            ChainStore::open_with_storage_mode(
                &fixture.paths[0],
                &fixture.manifest,
                fixture.storage
            ),
            Err(crate::chain::bootstrap::ChainStoreError::SnapshotSlot(
                crate::chain::snapshot_slot::SnapshotSlotError::DataDirectoryBusy,
            ))
        ));
        let releasing = tokio::spawn(async move {
            sleep(Duration::from_millis(25)).await;
            release.send(()).unwrap();
        });
        let reopened = fixture.reopen_after_stop(0).await;
        releasing.await.unwrap();
        assert_eq!(reopened.head().unwrap().height(), 0);
        drop(reopened);
        for path in &fixture.paths {
            std::fs::remove_dir_all(path).unwrap();
        }
    });
}
