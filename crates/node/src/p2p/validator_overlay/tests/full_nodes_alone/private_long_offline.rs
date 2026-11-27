//! A real old Full or Pruned database recovers after every provider lost raw AND query history.
//! Three independent TCP validators keep signing; the offline node is not a quorum member.
//! The configured query horizon is two short fixture days, not the default seven-day horizon.

use super::*;
use crate::chain::private_stage::PrivateAdmissionClass;
use crate::chain::private_tests::{
    STATEMENT_ACCOUNTS, account, allocation_outpoint, balanced, fund_registration_sponsors,
    proven_enter_of, proven_exit, proven_transfer, proven_transfer_of, registration, scanned,
    start_private_with, statement_notes,
};
use crate::p2p::resync_tests::{finished, peer_entry, reach, stop};
use crate::p2p::snapshot_start_tests::SYNCED;
use crate::p2p::snapshot_start_tests::listening;
use std::path::Path;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;
use tenrai_traidag::tsp2::{chain::Tsp2ParsedArtifact, profile::Tsp2Profile};
use tenrai_traidag::{FinalizedHead, UtxoMap, UtxoRecord, work_reward_outpoint};
use tenrai_traidag_storage::{Tsp2NoteRowRecord, Tsp2RecordRowRecord};

#[path = "private_long_offline/network.rs"]
mod network;
#[path = "private_long_offline/private.rs"]
mod private;
#[path = "private_long_offline/recovery.rs"]
mod recovery;
#[path = "private_long_offline/relaunch_tests.rs"]
mod relaunch_tests;
use network::*;
use private::*;
use recovery::*;

const QUERY_DAYS: u16 = 2;
const FUNDING: u128 = 10_000_000_000;
/// The old node holds an epoch end already, so preserving its bridge path is not genesis-only.
const LEAVE_AFTER: u64 = JOIN_DAY_CUTS + 16;
const OFFLINE_CUTS: u64 = 5 * JOIN_DAY_CUTS;
const LONG_RUN: Duration = Duration::from_secs(6 * 3_900);
const PHASE: Duration = Duration::from_secs(300);
const LIVE_AFTER: u64 = 8;

fn fixture() -> (Fixture, MlDsa65KeygenSeed, OutPoint) {
    funded(Fixture::with_members(3))
}

fn fixture_in(phases: &mut Phases) -> (Fixture, MlDsa65KeygenSeed, OutPoint) {
    let funded = funded(Fixture::in_phases(3, phases));
    let (_, genesis) = funded.0.manifest.build().unwrap();
    phases.same_genesis(genesis.descriptor().genesis_id());
    funded
}

fn funded(mut fixture: Fixture) -> (Fixture, MlDsa65KeygenSeed, OutPoint) {
    fixture.manifest.cuts_per_day = Some(JOIN_DAY_CUTS);
    let owner = MlDsa65KeygenSeed::from_bytes([0x6c; 32]);
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let treasury = fixture
        .manifest
        .allocations
        .iter_mut()
        .max_by_key(|entry| entry.amount)
        .unwrap();
    treasury.amount = treasury.amount.checked_sub(FUNDING).unwrap();
    fixture.manifest.allocations.push(ManifestAllocation {
        address: Address::new(lock).to_text(AddressNetwork::Development),
        amount: FUNDING,
    });
    // Add the ENTER coin before the bounded sponsor bank fills remaining allocation capacity.
    start_private_with(&mut fixture.manifest, true);
    // Refresh the public sponsor bank after the final genesis allocation commitment changed.
    fund_registration_sponsors(&mut fixture.manifest);
    let input = allocation_outpoint(&fixture.manifest, lock);
    let (rules, genesis) = fixture.manifest.build().unwrap();
    fixture.committee = genesis.bundle().committee(rules.genesis()).unwrap();
    assert_eq!(fixture.committee.active().len(), 3);
    test_roots::trust(genesis.descriptor().genesis_id());
    fixture.storage = StorageConfig::full(QUERY_DAYS).unwrap();
    assert_eq!(fixture.storage.body_history_days(), Some(1));
    for (config, path) in fixture.public_configs.iter_mut().zip(&fixture.paths) {
        config.serve_snapshot_packages(path.join("snapshots"));
    }
    (fixture, owner, input)
}

#[test]
#[ignore = "acceptance: 3 independent TCP validators, >2560 offline cuts, real production proofs and physically retired raw/query history; phases of at most 45 minutes"]
fn an_existing_full_node_recovers_private_money_from_pruned_after_all_providers_forget_its_history()
{
    acceptance(ClientKind::Full, SourceKind::Pruned);
}

#[test]
#[ignore = "acceptance: 3 independent TCP validators, >2560 offline cuts, real production proofs, Full-only selected snapshot source; phases of at most 45 minutes"]
fn an_existing_full_node_recovers_private_money_from_full_after_all_providers_forget_its_history() {
    acceptance(ClientKind::Full, SourceKind::Full);
}

#[test]
#[ignore = "acceptance: stale Pruned client, selected Pruned source, real production proofs; one-phase continuation with an external 3600 s wall guard"]
fn an_existing_pruned_node_recovers_private_money_from_pruned_after_all_providers_forget_its_history()
 {
    acceptance(ClientKind::Pruned, SourceKind::Pruned);
}

#[test]
#[ignore = "acceptance: stale Pruned client, selected Full source, real production proofs; one-phase continuation with an external 3600 s wall guard"]
fn an_existing_pruned_node_recovers_private_money_from_full_after_all_providers_forget_its_history()
{
    acceptance(ClientKind::Pruned, SourceKind::Full);
}

#[derive(Clone, Copy, Debug)]
enum ClientKind {
    Full,
    Pruned,
}

impl ClientKind {
    fn storage(self) -> StorageConfig {
        match self {
            Self::Full => StorageConfig::full(QUERY_DAYS).unwrap(),
            Self::Pruned => StorageConfig::pruned(QUERY_DAYS).unwrap(),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Full => "existing-full",
            Self::Pruned => "existing-pruned",
        }
    }

    fn common(self) -> &'static str {
        match self {
            Self::Full => "private-long-offline",
            Self::Pruned => "private-long-offline-pruned-client",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SourceKind {
    Full,
    Pruned,
}

/// Each client mode shares phases between source branches, then each takes its own copy.
fn acceptance(client: ClientKind, source: SourceKind) {
    let _exclusive = exclusive();
    trace();
    let name = match (client, source) {
        (ClientKind::Full, SourceKind::Full) => "private-long-offline-full",
        (ClientKind::Full, SourceKind::Pruned) => "private-long-offline-pruned",
        (ClientKind::Pruned, SourceKind::Full) => "private-long-offline-pruned-client-from-full",
        (ClientKind::Pruned, SourceKind::Pruned) => {
            "private-long-offline-pruned-client-from-pruned"
        }
    };
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            in_phases_from(client.common(), "back", name, |phases| {
                runtime().block_on(phase(phases, client, source))
            })
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn phase(phases: &mut Phases, client: ClientKind, source: SourceKind) {
    let (fixture, owner, input) = fixture_in(phases);
    match phases.stage().as_str() {
        "start" => leaves(phases, &fixture, client, owner, input).await,
        "away" => {
            let network = Network::start(phases, &fixture).await;
            away(phases, network).await
        }
        "back" => back(phases, &fixture, client, source).await,
        stage => panic!("the long offline test has no phase {stage}"),
    }
}

async fn leaves(
    phases: &mut Phases,
    fixture: &Fixture,
    client: ClientKind,
    owner: MlDsa65KeygenSeed,
    input: OutPoint,
) {
    let mut nodes = (0..3)
        .map(|index| Some(fixture.start(index)))
        .collect::<Vec<_>>();
    wait_height(&nodes, 3, Instant::now() + PHASE).await;
    let pruned = Follower::start(
        fixture,
        phases.path("pruned-provider"),
        phases.address("pruned-provider"),
        StorageConfig::pruned(2).unwrap(),
        true,
    )
    .await;
    let mut old = Follower::start(
        fixture,
        phases.path(client.label()),
        phases.address(client.label()),
        client.storage(),
        false,
    )
    .await;
    let mut retentions = nodes
        .iter()
        .flatten()
        .map(|running| Retention::start(&running.node, fixture.storage))
        .collect::<Vec<_>>();
    retentions.push(Retention::start(pruned.node(), pruned.storage));

    pause(&mut nodes).await;
    let mut items = Vec::new();
    for entropy in STATEMENT_ACCOUNTS {
        let bytes = {
            let shared = nodes[0].as_ref().unwrap().node.shared_engine();
            let engine = shared.read().unwrap();
            registration(&engine, entropy).1
        };
        let id = submit(
            &nodes[0].as_ref().unwrap().node,
            PrivateAdmissionClass::Registration,
            bytes,
        )
        .await;
        items.push(Tsp2ItemId::Registration(id));
    }
    resume(fixture, &mut nodes).await;
    wait_items(&nodes, &items).await;

    pause(&mut nodes).await;
    let entered = proof(&nodes[0].as_ref().unwrap().node, move |engine| {
        proven_enter_of(engine, input, &owner, FUNDING)
    })
    .await;
    let id = submit(
        &nodes[0].as_ref().unwrap().node,
        PrivateAdmissionClass::Enter,
        entered,
    )
    .await;
    items.push(statement(Tsp2StatementClass::Enter, id));
    resume(fixture, &mut nodes).await;
    wait_items(&nodes, &items).await;
    pause(&mut nodes).await;
    let transferred = proof(&nodes[0].as_ref().unwrap().node, proven_transfer).await;
    let id = submit(
        &nodes[0].as_ref().unwrap().node,
        PrivateAdmissionClass::Transfer,
        transferred,
    )
    .await;
    items.push(statement(Tsp2StatementClass::Transfer, id));
    let block = submit_one_work(&nodes[0].as_ref().unwrap().node);
    let raw = nodes[0]
        .as_ref()
        .unwrap()
        .node
        .work(block)
        .unwrap()
        .unwrap();
    resume(fixture, &mut nodes).await;
    wait_items(&nodes, &items).await;

    // This is the same previously synchronized database which later needs replacement.
    wait_height(&nodes, LEAVE_AFTER, Instant::now() + LONG_RUN).await;
    let left_at = pause(&mut nodes).await;
    old.at(left_at).await;
    pruned.at(left_at).await;
    genuine_three_qc(&nodes, left_at);
    let before = capture(old.node());
    assert_eq!(before.rows.0.len(), 2);
    assert_eq!(before.rows.1.len(), 4);
    assert_eq!(before.rows.2.len(), 2);
    assert_eq!(
        before.holdings.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![1, 1]
    );
    assert!(
        old.node()
            .chain_store()
            .unwrap()
            .recovery_snapshot_anchor()
            .is_none()
    );
    let mining_reward =
        reward(old.node(), block).expect("the genuine mined reward matured before the node left");
    assert!(mining_reward.amount() > 0);
    let old_head = old.node().head().unwrap();
    assert_eq!(old_head.height(), left_at);
    old.stop().await;
    phases.set("away", left_at);
    phases.set("items", items_value(&items));
    phases.set("block", block.to_hex());
    phases.set("raw header", hex::encode(raw.header.encode()));
    phases.set("raw body", hex::encode(raw.body.encode()));
    phases.set("before rows", rows_text(&before.rows));
    phases.set("before holdings", holdings_value(&before.holdings));
    phases.set("reward", format!("{:?}", Some(mining_reward)));
    phases.set("old head", format!("{old_head:?}"));
    resume(fixture, &mut nodes).await;
    away(phases, Network::of(nodes, pruned, retentions)).await;
}

async fn away(phases: &mut Phases, mut network: Network) {
    let away = phases.number("away");
    let target = away.checked_add(OFFLINE_CUTS).unwrap();
    let (from, waiting) = (max_height(&network.nodes), Instant::now());
    if !wait_height_until(&network.nodes, target, phases.deadline()).await {
        let height = pause(&mut network.nodes).await;
        assert!(
            (height - from) as f64 >= waiting.elapsed().as_secs_f64() / 10.0,
            "the chain went only from {from} to {height} in {} s",
            waiting.elapsed().as_secs()
        );
        network.pruned.at(height).await;
        network.stop().await;
        phases.next("away");
        return;
    }
    let fixed = pause(&mut network.nodes).await;
    network.pruned.at(fixed).await;
    assert!(fixed > away + MAX_TRANSACTION_VALIDITY_CUTS);
    genuine_three_qc(&network.nodes, fixed);
    let providers = network.providers();
    let block = Hash384::from_hex(phases.text("block")).unwrap();
    wait_retired(&providers, away, &items_of(phases), block).await;
    for provider in &providers {
        let after = capture(provider);
        assert_eq!(
            rows_text(&after.rows),
            phases.text("before rows"),
            "all recovery records, capsules and permanent spends survive raw/query pruning"
        );
        assert_eq!(
            holdings_value(&after.holdings),
            *phases.value("before holdings")
        );
        assert_eq!(
            format!("{:?}", reward(provider, block)),
            phases.text("reward")
        );
    }
    drop(providers);
    network.stop().await;
    phases.next("back");
}

async fn back(phases: &mut Phases, fixture: &Fixture, client: ClientKind, source_kind: SourceKind) {
    let away = phases.number("away");
    let block = Hash384::from_hex(phases.text("block")).unwrap();
    let before_rows = phases.text("before rows").to_owned();
    let before_holdings = holdings_of(phases.value("before holdings"));
    let mining_reward = phases.text("reward").to_owned();
    let mut network = Network::start(phases, fixture).await;
    let fixed = pause(&mut network.nodes).await;
    network.pruned.at(fixed).await;
    assert!(fixed > away + MAX_TRANSACTION_VALIDITY_CUTS);
    genuine_three_qc(&network.nodes, fixed);
    let providers = network.providers();
    wait_retired(&providers, away, &items_of(phases), block).await;

    // Pin one Full or Pruned provider per run.
    // Both recover the existing validator directory in place.
    let mut old = Follower::stopped(
        phases.path(client.label()),
        &phases.address(client.label()),
        client.storage(),
    );
    old.reopen(fixture).await;
    let old_head = old.node().head().unwrap();
    assert_eq!(format!("{old_head:?}"), phases.text("old head"));
    assert_eq!(rows_text(&capture(old.node()).rows), before_rows);
    let selected = match source_kind {
        SourceKind::Full => fixture.public_peers()[0].clone(),
        SourceKind::Pruned => network.pruned.peer.clone(),
    };
    old.handoff(fixture, &selected, old_head).await;
    old.at(fixed).await;
    assert_eq!(rows_text(&capture(old.node()).rows), before_rows);
    assert_eq!(capture(old.node()).holdings, before_holdings);
    assert_eq!(finished(old.node()).roots, finished(&providers[0]).roots);
    assert_eq!(format!("{:?}", reward(old.node(), block)), mining_reward);
    assert_eq!(
        old.node().chain_store().unwrap().storage_config().mode,
        client.storage().mode
    );

    // Prove a fresh statement from the previously spent note openings.
    let bad = proof(old.node(), |engine| proven_transfer_of(engine, [0, 1])).await;
    assert_fresh_spent(old.node(), &bad, fixed);
    let exit = proof(old.node(), proven_exit).await;
    let exit_output = expected_exit(&exit, fixed, before_holdings[1][0].1);
    let exit_digest = submit(
        &network.nodes[0].as_ref().unwrap().node,
        PrivateAdmissionClass::Exit,
        exit.clone(),
    )
    .await;
    resume(fixture, &mut network.nodes).await;
    let exit_item = statement(Tsp2StatementClass::Exit, exit_digest);
    wait_items(&network.nodes, &[exit_item]).await;
    let live = max_height(&network.nodes).checked_add(LIVE_AFTER).unwrap();
    wait_height(&network.nodes, live, Instant::now() + PHASE).await;
    let final_head = pause(&mut network.nodes).await;
    old.at(final_head).await;
    network.pruned.at(final_head).await;
    genuine_three_qc(&network.nodes, final_head);
    let terminal = capture(old.node());
    assert_eq!(
        terminal.holdings.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![1, 0]
    );
    assert_eq!(terminal.holdings[0], before_holdings[0]);
    assert_eq!(terminal.rows.2.len(), 3);
    let transparent_exit =
        utxo(old.node(), exit_output.0).expect("the recovered private coin exited exactly once");
    assert_eq!(
        (transparent_exit.amount(), transparent_exit.lock()),
        (exit_output.1, exit_output.2)
    );
    for provider in &providers {
        assert_eq!(capture(provider).rows, terminal.rows);
        assert_eq!(finished(provider).head, finished(old.node()).head);
        assert_eq!(finished(provider).roots, finished(old.node()).roots);
    }
    assert!(
        old.node()
            .shared_engine()
            .read()
            .unwrap()
            .admit_private_exit(&exit)
            .is_err()
    );
    old.stop().await;
    old.reopen(fixture).await;
    assert_eq!(old.node().head().unwrap().height(), final_head);
    assert_eq!(capture(old.node()).rows, terminal.rows);
    assert_eq!(capture(old.node()).holdings, terminal.holdings);
    assert_fresh_spent(old.node(), &bad, fixed);
    let (header, body) = raw_work(phases, old.node());
    assert!(old.node().submit_live_work(header, body).is_err());
    assert_eq!(format!("{:?}", reward(old.node(), block)), mining_reward);
    assert_eq!(utxo(old.node(), exit_output.0), Some(transparent_exit));
    assert!(
        old.node()
            .shared_engine()
            .read()
            .unwrap()
            .admit_private_exit(&exit)
            .is_err()
    );
    old.follow(&fixture.public_peers()[0]);
    resume(fixture, &mut network.nodes).await;
    let requested_restart = final_head.checked_add(LIVE_AFTER).unwrap();
    wait_height(&network.nodes, requested_restart, Instant::now() + PHASE).await;
    let after_restart = pause(&mut network.nodes).await;
    old.at(after_restart).await;
    network.pruned.at(after_restart).await;
    genuine_three_qc(&network.nodes, after_restart);
    assert_eq!(capture(old.node()).holdings, terminal.holdings);
    assert_eq!(capture(old.node()).rows, terminal.rows);
    for provider in &providers {
        assert_eq!(finished(provider).head, finished(old.node()).head);
        assert_eq!(finished(provider).roots, finished(old.node()).roots);
        assert_eq!(capture(provider).rows, terminal.rows);
        assert_eq!(utxo(provider, exit_output.0), Some(transparent_exit));
        assert_eq!(format!("{:?}", reward(provider, block)), mining_reward);
    }
    println!(
        "private-long-offline PASS away={away} resumed={fixed} client={client:?} source={source_kind:?} query_days={QUERY_DAYS} raw_full_days=1 raw_pruned_days=2 live_restart={after_restart}"
    );
    drop(providers);
    old.stop().await;
    network.stop().await;
    phases.next("done");
}
