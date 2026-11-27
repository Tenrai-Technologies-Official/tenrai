//! A network with no archive at all, the way mainnet starts: full nodes alone validate, and their
//! old history goes as a full node's does. New nodes of every kind still join, a validator that
//! was away longer than anyone keeps history goes on with its key, and three validators, none of
//! which may be missing, come back after a restart.

use super::*;
use crate::StorageConfig;
use crate::StorageMode;
use crate::chain::signer_handover::{finish_signing_handover, note_signing_handover};
use crate::chain::snapshot_limits::retention_limits;
use crate::p2p::bootstrap_client::test_roots;
use crate::p2p::snapshot_start_tests::{opened, options, sync};
use crate::p2p::swarm_socket_tests::{exclusive, runtime, trace};
use tenrai_traidag_storage::{PruningPolicy, RetentionLimits};

/// A day of history, of a day as short as the stake payouts let it be.
fn one_day() -> StorageConfig {
    StorageConfig::full(1).unwrap()
}

fn archive() -> StorageConfig {
    StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    }
}

/// What the retention service of a node does, in the short days of these chains.
fn retention_of(chain: ChainStore, storage: StorageConfig) -> JoinHandle<()> {
    chain.store().require_retention_provider().unwrap();
    tokio::spawn(async move {
        let Some(days) = storage.prune_days() else {
            return;
        };
        let policy =
            PruningPolicy::new(days, u32::try_from(86_400_000 / JOIN_DAY_CUTS).unwrap()).unwrap();
        let limits = RetentionLimits {
            keep_private_rows: storage.keeps_private_rows(),
            compact_history_days: storage.prune_days(),
            ..retention_limits().unwrap()
        };
        loop {
            sleep(Duration::from_secs(5)).await;
            let chain = chain.clone();
            tokio::task::spawn_blocking(move || {
                loop {
                    let outcome = chain
                        .store()
                        .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
                        .unwrap();
                    if outcome.deferred() || !outcome.pruning_pending() {
                        return;
                    }
                }
            })
            .await
            .unwrap();
        }
    })
}

/// The retention of a node that stops holds its store open, so it goes first.
async fn ended(retention: JoinHandle<()>) {
    retention.abort();
    let _ = retention.await;
}

/// Members on one day of history that serve their packages, each with its retention.
fn full_members(members: usize) -> (Fixture, Vec<JoinHandle<()>>) {
    let mut fixture = Fixture::with_members(members);
    fixture.manifest.cuts_per_day = Some(JOIN_DAY_CUTS);
    fixture.storage = one_day();
    let (rules, genesis) = fixture.manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    fixture.committee = genesis.bundle().committee(rules.genesis()).unwrap();
    for (config, path) in fixture.public_configs.iter_mut().zip(&fixture.paths) {
        config.serve_snapshot_packages(path.join("snapshots"));
    }
    (fixture, Vec::new())
}

async fn until_floor_passes(node: &NodeHost, height: u64, deadline: Instant) -> u64 {
    loop {
        let floor = node
            .chain_store()
            .unwrap()
            .storage_status()
            .unwrap()
            .body_history_floor;
        if floor > height {
            return floor;
        }
        assert!(
            Instant::now() < deadline,
            "the floor stayed at {floor}, below {height}"
        );
        sleep(Duration::from_secs(2)).await;
    }
}

/// The validator id of the genesis member at `index`.
fn member_id(index: usize) -> Hash384 {
    Hash384([index as u8 + 1; 48])
}

/// The first epoch whose committee the genesis member at `index` may sit in again.
fn jailed_until(chain: &ChainStore, index: usize) -> u64 {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let reader = view.state_nodes();
    let state = view.state();
    tenrai_traidag::PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .unwrap()
    .validator(&reader, member_id(index))
    .unwrap()
    .expect("a genesis member")
    .jailed_until_epoch()
}

/// The committee of `epoch` that the finalized state of `chain` holds.
fn committee_of(chain: &ChainStore, epoch: u64) -> ActiveCommittee {
    chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .committee_for_epoch(epoch)
        .unwrap()
}

/// Whether the genesis member at `index` sits in the committee of `epoch`.
fn sits_in(chain: &ChainStore, epoch: u64, index: usize) -> bool {
    committee_of(chain, epoch)
        .active()
        .iter()
        .any(|member| member.validator_id == member_id(index))
}

/// A fresh node of `storage` starts from these members, with no node anywhere that holds it all.
async fn joins(
    fixture: &Fixture,
    nodes: &[Option<Running>],
    label: &str,
    storage: StorageConfig,
) -> (NodeHost, JoinHandle<()>, PathBuf) {
    let (rules, genesis) = fixture.manifest.build().unwrap();
    let client = directory(label);
    let peers = fixture.public_peers();
    let deadline = Instant::now() + JOIN_TIMEOUT;
    let started = loop {
        assert!(
            Instant::now() < deadline,
            "{label}: no package within the time"
        );
        match crate::try_start_compiled_mainnet_peer_bootstrap(
            &client,
            rules,
            genesis.clone(),
            storage,
            peers.clone(),
            options(),
        )
        .await
        {
            Ok(Some(started)) => break started,
            Ok(None) | Err(_) => sleep(Duration::from_secs(5)).await,
        }
    };
    let node = NodeHost::new(started.into_parts().0);
    let chain = node.chain_store().unwrap();
    let snapshot = chain
        .recovery_snapshot_anchor()
        .expect("it started from a package");
    assert_eq!(
        chain.storage_status().unwrap().body_history_floor,
        snapshot.height() + 1
    );
    assert!(
        !chain.storage_status().unwrap().archive_capable,
        "{label} declares what it lacks"
    );
    let syncing = sync(&node, &client, &peers[0]);
    let target = max_height(nodes);
    let deadline = Instant::now() + JOIN_TIMEOUT;
    while node.head().unwrap().height() < target {
        assert!(Instant::now() < deadline, "{label} never reached {target}");
        sleep(Duration::from_millis(200)).await;
    }
    println!(
        "{label} joined at {} and follows at {target}",
        snapshot.height()
    );
    (node, syncing, client)
}

/// Full nodes that keep a day of history carry the network with no archive anywhere: when no node
/// holds the first days any more, new nodes of every kind join from them. A validator away longer
/// than anyone keeps history finds that out by itself, takes a snapshot and goes on with its key.
/// Away for a whole epoch, it missed its attendance, so it follows the chain through its jail while
/// the others sign.
#[test]
#[ignore = "acceptance: four validators on real short days and a new node of each kind; an hour or more"]
fn full_nodes_alone_carry_the_network_and_a_validator_comes_back_after_they_let_go_of_its_height() {
    let _exclusive = exclusive();
    trace();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(four_full_members)
        .unwrap()
        .join()
        .unwrap();
}

fn four_full_members() {
    runtime().block_on(async {
        let (fixture, _) = full_members(4);
        let mut nodes: Vec<_> = (0..4).map(|index| Some(fixture.start(index))).collect();
        let mut retentions: Vec<_> = nodes
            .iter()
            .flatten()
            .map(|running| retention_of(running.node.chain_store().unwrap(), one_day()))
            .collect();

        let deadline = Instant::now() + JOIN_TIMEOUT;
        while max_height(&nodes) < 8 {
            assert!(Instant::now() < deadline, "the chain does not start");
            sleep(Duration::from_millis(200)).await;
        }
        ended(retentions.remove(3)).await;
        let away = nodes[3].take().unwrap().stop().await;
        println!("member 3 goes away at height {away}");

        // Advance until all providers have retired the history it needs.
        let deadline = Instant::now() + 3 * JOIN_TIMEOUT;
        let floor = until_floor_passes(&nodes[0].as_ref().unwrap().node, away + 1, deadline).await;
        println!("the members hold history from {floor}, past {away}");

        // New nodes of every kind join with no archive anywhere.
        let mut joined = Vec::new();
        for (label, storage) in [
            ("alone-new-full", one_day()),
            ("alone-new-pruned", StorageConfig::pruned(1).unwrap()),
            ("alone-new-archive", archive()),
        ] {
            joined.push(joins(&fixture, &nodes, label, storage).await);
        }

        let manifest = &fixture.manifest;
        let storage = one_day();
        let path = &fixture.paths[3];
        let node = opened(path, manifest, storage).await;
        let chain = node.chain_store().unwrap();
        let key = seat(3).seed.public_key();
        assert_eq!(chain.finalized_head().unwrap().height(), away);
        let mut notices = node.subscribe_history_recovery();
        let peers: Vec<_> = fixture.public_peers().into_iter().take(3).collect();
        let syncing = sync(&node, path, &peers[0]);
        tokio::time::timeout(Duration::from_secs(180), notices.recv())
            .await
            .expect("the validator notices that no peer can bring it forward")
            .unwrap();
        syncing.abort();
        let _ = syncing.await;
        note_signing_handover(&chain, path, key.as_bytes()).unwrap();
        drop((node, chain));

        let (rules, genesis) = manifest.build().unwrap();
        let replaced = loop {
            match crate::try_start_history_handoff_peer_bootstrap(
                path,
                rules,
                genesis.clone(),
                storage,
                peers.clone(),
                options(),
            )
            .await
            {
                Ok(Some(replaced)) => break replaced,
                Ok(None) | Err(_) => sleep(Duration::from_secs(5)).await,
            }
        };
        let engine = replaced.into_parts().0;
        let chain = engine.read().unwrap().chain().clone();
        let snapshot = chain.recovery_snapshot_anchor().expect("it took a package");
        assert!(snapshot.height() > away + 16);
        finish_signing_handover(&chain, path, key.as_bytes()).unwrap();
        println!(
            "member 3 goes on from the package of {} with its key",
            snapshot.height()
        );
        nodes[3] = Some(fixture.run_on(3, NodeHost::new(engine), rules));
        retentions.push(retention_of(chain.clone(), one_day()));

        // A validator that misses an epoch can still follow the chain during jail.
        // The next committee was selected before that epoch closed.
        // On return, the validator can still sign in that committee.
        // Jail excludes it from subsequent committees.
        let back = max_height(&nodes);
        let epochs = rules.at(back + 1).epoch_rules();
        let epoch = epochs.epoch_at_finalized_height(back);
        let members = nodes[0].as_ref().unwrap().node.chain_store().unwrap();
        let jail_ends = jailed_until(&members, 3);
        assert!(
            jail_ends > epoch,
            "member 3 sits in the committee of epoch {epoch} again"
        );
        let mut out = epoch + u64::from(sits_in(&members, epoch, 3));
        let mut from = epochs.epoch_start_height(out).unwrap().max(back + 1);
        if from + 8 > epochs.epoch_start_height(out + 1).unwrap() {
            out += 1;
            from = epochs.epoch_start_height(out).unwrap();
        }
        assert!(
            out < jail_ends,
            "the jail of member 3 ends before epoch {out}"
        );
        let until = from + 7;
        let returned = &nodes[3].as_ref().unwrap().node;
        let deadline = Instant::now() + JOIN_TIMEOUT;
        while returned.head().unwrap().height() < until {
            assert!(
                Instant::now() < deadline,
                "member 3 stopped following at {}",
                returned.head().unwrap().height()
            );
            nodes[3].as_ref().unwrap().healthy();
            sleep(Duration::from_millis(200)).await;
        }
        let committee = committee_of(&members, out);
        let jailed = member_id(3);
        assert!(
            committee
                .active()
                .iter()
                .all(|member| member.validator_id != jailed),
            "member 3 sits in the committee of epoch {out}, jailed until epoch {jail_ends}"
        );
        for height in from..=until {
            let cut = returned.cuts_from(height, 1).unwrap().remove(0);
            assert_eq!(
                cut.certificate.body().validator_set_id(),
                committee.validator_set_id(),
                "the cut at {height} is certified by the committee of epoch {out}"
            );
            let signers: Vec<Hash384> = cut
                .certificate
                .signatures()
                .iter()
                .map(|signature| committee.active()[signature.signer_index as usize].validator_id)
                .collect();
            assert!(
                !signers.contains(&jailed),
                "a jailed member signed the cut at {height}"
            );
        }
        println!(
            "member 3 follows with its key from {back} to {until}, out of the committee of epoch \
             {out}, jailed until epoch {jail_ends}"
        );

        // All storage roles must finish on the same chain.
        for (node, syncing, _) in &joined {
            let deadline = Instant::now() + JOIN_TIMEOUT;
            while node.head().unwrap().height() < until {
                assert!(Instant::now() < deadline, "a new node fell behind");
                sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(
                node.cuts_from(until, 1).unwrap().remove(0).candidate.id(),
                returned
                    .cuts_from(until, 1)
                    .unwrap()
                    .remove(0)
                    .candidate
                    .id(),
            );
            syncing.abort();
        }
        for retention in retentions {
            retention.abort();
        }
        for running in nodes.iter_mut().filter_map(Option::take) {
            running.stop().await;
        }
    });
}

/// Three validators of equal stake need each other: one that restarts stops the chain until it is
/// back, and then it goes on, while new nodes still join from what they hold.
#[test]
#[ignore = "acceptance: three validators on real short days; an hour or more"]
fn three_full_nodes_alone_stop_for_a_restart_and_go_on() {
    let _exclusive = exclusive();
    trace();
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(three_full_members)
        .unwrap()
        .join()
        .unwrap();
}

fn three_full_members() {
    runtime().block_on(async {
        let (fixture, _) = full_members(3);
        let mut nodes: Vec<_> = (0..3).map(|index| Some(fixture.start(index))).collect();
        let mut retentions: Vec<_> = nodes
            .iter()
            .flatten()
            .map(|running| retention_of(running.node.chain_store().unwrap(), one_day()))
            .collect();
        let deadline = Instant::now() + 3 * JOIN_TIMEOUT;
        let floor = until_floor_passes(&nodes[0].as_ref().unwrap().node, 8, deadline).await;
        println!("the members hold history from {floor}");

        let mut joined = Vec::new();
        for (label, storage) in [
            ("three-new-full", one_day()),
            ("three-new-pruned", StorageConfig::pruned(1).unwrap()),
            ("three-new-archive", archive()),
        ] {
            joined.push(joins(&fixture, &nodes, label, storage).await);
        }

        // One member stops: the chain has to wait for it, and nothing is lost.
        ended(retentions.remove(1)).await;
        let stopped_at = nodes[1].take().unwrap().stop().await;
        sleep(PHASE_TIMEOUT / 4).await;
        let waited = max_height(&nodes);
        assert!(
            waited <= stopped_at + 2,
            "no quorum without it: {waited} after {stopped_at}"
        );
        println!("the chain waits at {waited} for the member that stopped at {stopped_at}");
        nodes[1] = Some(fixture.start(1));
        let until = waited + 8;
        let deadline = Instant::now() + JOIN_TIMEOUT;
        while max_height(&nodes) < until {
            assert!(
                Instant::now() < deadline,
                "the chain never went on after {waited}"
            );
            sleep(Duration::from_millis(200)).await;
        }
        println!("the chain goes on past {until}");
        for (node, syncing, _) in &joined {
            let deadline = Instant::now() + JOIN_TIMEOUT;
            while node.head().unwrap().height() < until {
                assert!(Instant::now() < deadline, "a new node fell behind");
                sleep(Duration::from_millis(100)).await;
            }
            syncing.abort();
        }
        for retention in retentions {
            retention.abort();
        }
        for running in nodes.iter_mut().filter_map(Option::take) {
            running.stop().await;
        }
    });
}

#[path = "full_nodes_alone/private_long_offline.rs"]
mod private_long_offline;
