//! Replay recipient registrations from the tail of a newer snapshot.
//! Cover uninterrupted replay, restart, an already staged cut and busy replies.

use super::*;
use crate::p2p::bootstrap_open::GONE_BEFORE_THE_TAIL;
use crate::p2p::swarm::PRIVATE_ITEMS_BEFORE_BUSY;

/// Cuts the provider runs past its newest package, each with registrations, as the C9 load does.
const BEHIND: u64 = 24;
const REGISTRATIONS_A_CUT: u8 = 4;
/// Longer than the stall dump needs for its first two dumps.
const STALLED: Duration = Duration::from_secs(150);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    /// One start does it all.
    OneStart,
    /// The start stops before the tail; a second start takes it from there.
    StagedFirst,
    /// After the start, the next cut's staging begun as `install_cut` begins it, and nothing more.
    InjectedStage,
    /// The package ends an epoch after which every cut registered recipients; the provider serves
    /// the tail's first private item request and answers the rest busy until the start ended.
    TailBrokeOff,
}

/// Registers `REGISTRATIONS_A_CUT` recipients in each of the next `cuts` cuts.
fn register_in_each_cut(engine: &mut CutEngine, cuts: u64) {
    let mut entropy = 0x80_u8;
    for _ in 0..cuts {
        for _ in 0..REGISTRATIONS_A_CUT {
            entropy = entropy.wrapping_add(1);
            let (_, signed) = registration(engine, [entropy; 32]);
            engine.admit_private_registration(&signed).unwrap();
        }
        engine.advance().unwrap();
    }
    assert_eq!(engine.private_pool_counts().1, 0, "every registration ran");
}

/// The provider of `provider`, run on past its newest package.
fn moved_on(manifest: &GenesisManifest) -> PathBuf {
    let provider = provider(manifest, ExitRuns::Live);
    let mut engine = open(&provider, manifest);
    register_in_each_cut(&mut engine, BEHIND);
    drop(engine);
    provider
}

/// The provider of `provider`, grown to its next epoch end with that end's bridge and package,
/// then run on with registrations in every cut, so the tail of a node starting there takes items.
fn ended_then_registered(manifest: &GenesisManifest) -> PathBuf {
    let provider = provider(manifest, ExitRuns::Live);
    let mut engine = open(&provider, manifest);
    let end = *epoch_ends(engine.chain(), HEIGHT + DAY_CUTS)
        .last()
        .unwrap();
    grow(&mut engine, end);
    let chain = engine.chain();
    store_bridge(chain, end);
    export_snapshot_package(
        chain,
        chain.finalized_head().unwrap(),
        &provider.join(PACKAGES),
        &|| false,
    )
    .unwrap()
    .expect("the epoch end gets a package");
    register_in_each_cut(&mut engine, BEHIND);
    drop(engine);
    provider
}

/// Serves every private item request again when the start is over, however it ended.
struct ServesAgain;

impl Drop for ServesAgain {
    fn drop(&mut self) {
        *PRIVATE_ITEMS_BEFORE_BUSY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// Starts a fresh full node from the provider's newest package and follows it to its head.
fn start_behind(manifest: &GenesisManifest, label: &str, case: Case) -> Result<(), String> {
    let provider = match case {
        Case::TailBrokeOff => ended_then_registered(manifest),
        _ => moved_on(manifest),
    };
    let client = directory(label);
    let storage = StorageConfig::default();
    let result = runtime().block_on(async {
        let (listen, dial) = endpoints();
        let peer = peer_entry(&provider, &dial);
        let source = Arc::new(EngineLock::new(
            CutEngine::new(ChainStore::open(&provider, manifest).unwrap(), seats()).unwrap(),
        ));
        let host = NodeHost::new(source.clone());
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(provider.join(PACKAGES));
        let (serving, dir) = (host.clone(), provider.clone());
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(serving, dir, settings).await;
        });
        listening(&listen).await;
        if case == Case::StagedFirst {
            GONE_BEFORE_THE_TAIL.lock().unwrap().push(client.clone());
            let (rules, genesis) = manifest.build().unwrap();
            let first = try_start_compiled_mainnet_peer_bootstrap(
                &client,
                rules,
                genesis,
                storage,
                vec![peer.clone()],
                options(),
            )
            .await;
            assert!(first.is_err(), "the first start stops before the tail");
        }
        let busy = (case == Case::TailBrokeOff).then(|| {
            *PRIVATE_ITEMS_BEFORE_BUSY.lock().unwrap() = Some((peer.peer_id, 1));
            ServesAgain
        });
        let (rules, genesis) = manifest.build().unwrap();
        let started = try_start_compiled_mainnet_peer_bootstrap(
            &client,
            rules,
            genesis,
            storage,
            vec![peer.clone()],
            options(),
        )
        .await;
        drop(busy);
        let started = started
            .map_err(|error| format!("{label}: the start failed: {error}"))?
            .ok_or_else(|| format!("{label}: the provider served no package"))?;
        let engine = started.into_parts().0;
        let node = NodeHost::new(engine.clone());
        let after_start = node.head().unwrap().height();
        let snapshot = node
            .chain_store()
            .unwrap()
            .recovery_snapshot_anchor()
            .expect("it started from a package")
            .height();
        if case == Case::TailBrokeOff && after_start != snapshot + 1 {
            return Err(format!(
                "{label}: the tail was to install one cut after {snapshot} and break off in the next; it ended at {after_start}"
            ));
        }
        if case == Case::InjectedStage {
            let next = host
                .cuts_from(after_start + 1, 1)
                .unwrap()
                .into_iter()
                .next()
                .expect("the provider holds the next cut");
            let missing = node.missing_work(&next).unwrap();
            eprintln!(
                "{label}: the staging of cut {} begun with {} works missing",
                after_start + 1,
                missing.len()
            );
        }
        let syncing = sync(&node, &client, &peer);
        let until = host.head().unwrap().height();
        let reached = reach(&node, until, STALLED).await;
        let at = node.head().unwrap().height();
        eprintln!(
            "{label}: package {snapshot}, the start ended at {after_start}; the node at {at}, the provider at {until}"
        );
        // The same cut and state as the provider at its head, field by field.
        let (ended, expected) = (finished(&node), finished(&host));
        eprintln!(
            "{label}: node at {} cut {} state {}; provider at {} cut {} state {}",
            ended.head.height(),
            ended.head.cut_id().to_hex(),
            ended.head.state_root().to_hex(),
            expected.head.height(),
            expected.head.cut_id().to_hex(),
            expected.head.state_root().to_hex(),
        );
        let same = reached
            && ended.head.height() == expected.head.height()
            && ended.head.cut_id() == expected.head.cut_id()
            && ended.head.state_root() == expected.head.state_root()
            && ended.head == expected.head
            && ended.roots == expected.roots;
        stop(syncing).await;
        drop((node, engine));
        stop(swarm).await;
        match (reached, same) {
            (true, true) => Ok(()),
            (true, false) => Err(format!("{label}: the node reached {until} with another cut or state")),
            _ => Err(format!(
                "{label}: the start ended at {after_start}, the node stopped at {at}, the provider is at {until}"
            )),
        }
    });
    let _ = std::fs::remove_dir_all(&client);
    let _ = std::fs::remove_dir_all(&provider);
    result
}

fn on_a_node_stack(label: &'static str, case: Case) {
    trace();
    let manifest = manifest();
    let (_, genesis) = manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let result = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || start_behind(&manifest, label, case))
        .unwrap()
        .join()
        .unwrap();
    if let Err(error) = result {
        panic!("{error}");
    }
}

#[test]
#[ignore = "diagnosis of the C9 stall; needs the production prover binary"]
fn c9_in_small_in_one_start() {
    on_a_node_stack("c9-small-one-start", Case::OneStart);
}

#[test]
#[ignore = "diagnosis of the C9 stall; needs the production prover binary"]
fn c9_in_small_staged_then_started() {
    on_a_node_stack("c9-small-staged-first", Case::StagedFirst);
}

#[test]
#[ignore = "diagnosis of the C9 stall; needs the production prover binary"]
fn c9_in_small_after_a_broken_tail() {
    on_a_node_stack("c9-small-broken-tail", Case::InjectedStage);
}

#[test]
#[ignore = "diagnosis of the C9 stall; needs the production prover binary"]
fn c9_in_small_tail_broke_off_busy() {
    on_a_node_stack("c9-small-tail-busy", Case::TailBrokeOff);
}
