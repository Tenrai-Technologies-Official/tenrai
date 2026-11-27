//! Private items between two real swarms: a pooled registration reaches a peer, and a node that
//! follows a cut fetches the items it names, from a pool or from the store of a peer that ran it.

use crate::chain::engine::EngineLock;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::wallet::Tsp2WalletAccount;

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, prepare_signer, seats};
use crate::chain::private_stage::PrivateItemAdmission;
use crate::chain::restart_tests::funded_manifest_with;
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{never_accused, peer_entry, reach, spawn_swarm, stop};
use crate::p2p::swarm::trace;
use crate::p2p::swarm_socket_tests::{Transport, exclusive, identity, listen_addr, runtime};

/// Private transfers start with the cut at this height.
pub(crate) const ACTIVATION: u64 = 3;
const MEET: Duration = Duration::from_secs(60);
const ARRIVE: Duration = Duration::from_secs(20);

pub(crate) fn private_manifest() -> GenesisManifest {
    let mut fixture =
        funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), 10_000_000_000);
    crate::chain::private_tests::start_private(&mut fixture.manifest);
    fixture.manifest
}

pub(crate) fn open(path: &PathBuf, manifest: &GenesisManifest) -> CutEngine {
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let engine = CutEngine::new(ChainStore::open(path, manifest).unwrap(), seats()).unwrap();
    prepare_signer(&engine);
    engine
}

/// Two nodes on one chain, both at the cut that starts private transfers.
fn pair(label: &str) -> (CutEngine, PathBuf, CutEngine, PathBuf) {
    let manifest = private_manifest();
    let (first_path, second_path) = (
        directory(&format!("{label}-a")),
        directory(&format!("{label}-b")),
    );
    let mut first = open(&first_path, &manifest);
    let mut second = open(&second_path, &manifest);
    for _ in 1..=ACTIVATION {
        second
            .apply_certified_cut(first.advance_detailed().unwrap().payload)
            .unwrap();
    }
    (first, first_path, second, second_path)
}

/// The signed registration of the account from `entropy` under the rules of `node`'s head.
pub(crate) fn registration(node: &CutEngine, entropy: u8) -> Vec<u8> {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), 0).unwrap();
    let account = Tsp2WalletAccount::new(keys).unwrap();
    let rules_hash = node.chain().finalized_head().unwrap().params_hash();
    let authorization = account
        .registration(rules_hash, [entropy; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap();
    crate::chain::private_tests::fund_registration(node, authorization, entropy).canonical_bytes()
}

/// Waits from the start of the swarms, so the peers' meeting counts against it as well.
async fn pooled(engine: &Arc<EngineLock<CutEngine>>, registrations: usize) -> bool {
    tokio::time::timeout(MEET, async {
        while engine.read().unwrap().private_pool_counts().1 < registrations {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

/// Both swarms run while `body` does; neither may accuse the other.
fn with_swarms<T>(
    (first, first_path): (NodeHost, &PathBuf),
    (second, second_path): (NodeHost, &PathBuf),
    body: impl std::future::Future<Output = T>,
) -> T {
    let peers = [identity(first_path).peer_id, identity(second_path).peer_id];
    trace::reset();
    let runtime = runtime();
    let result = runtime.block_on(async {
        let first_listen = listen_addr(Transport::Quic);
        let second_listen = listen_addr(Transport::Quic);
        let first_entry = peer_entry(first_path, &first_listen);
        let second_entry = peer_entry(second_path, &second_listen);
        let server = spawn_swarm(
            first,
            first_path.clone(),
            first_listen,
            vec![second_entry],
            "standard",
        );
        let client = spawn_swarm(
            second,
            second_path.clone(),
            second_listen,
            vec![first_entry],
            "standard",
        );
        let result = tokio::time::timeout(MEET + ARRIVE, body).await;
        stop(client).await;
        stop(server).await;
        result.expect("the nodes finished in time")
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    never_accused(&peers);
    result
}

#[test]
fn a_pooled_registration_reaches_a_peer_and_a_cut_that_names_it_runs_there() {
    let _guard = exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let (leader, leader_path, follower, follower_path) = pair("private-relay-pool");
    let peers = [
        identity(&leader_path).peer_id,
        identity(&follower_path).peer_id,
    ];
    let signed = registration(&leader, 0x41);
    leader.admit_private_registration(&signed).unwrap();
    assert_eq!(follower.private_pool_counts().1, 0);

    let leader = Arc::new(EngineLock::new(leader));
    let follower = Arc::new(EngineLock::new(follower));
    let (leader_host, follower_host) = (
        NodeHost::new(Arc::clone(&leader)),
        NodeHost::new(Arc::clone(&follower)),
    );
    let height = with_swarms(
        (leader_host.clone(), &leader_path),
        (follower_host.clone(), &follower_path),
        async {
            assert!(
                pooled(&follower, 1).await,
                "the registration never reached the peer\nleader:\n{}\nfollower:\n{}",
                crate::p2p::resync_tests::story(peers[0]),
                crate::p2p::resync_tests::story(peers[1]),
            );
            let head = leader.write().unwrap().advance().unwrap();
            assert!(
                reach(&follower_host, head.height(), ARRIVE).await,
                "the peer did not follow the cut that names the registration"
            );
            head.height()
        },
    );
    {
        let (leader, follower) = (leader.read().unwrap(), follower.read().unwrap());
        assert_eq!(follower.chain().finalized_head().unwrap().height(), height);
        assert_eq!(
            follower.chain().finalized_head().unwrap(),
            leader.chain().finalized_head().unwrap()
        );
        assert_eq!(
            follower.private_pool_counts().1,
            0,
            "the cut took it out of the pool"
        );
        assert_eq!(
            follower.private_records_from(0, 8).unwrap(),
            leader.private_records_from(0, 8).unwrap()
        );
    }
    drop((leader, follower, leader_host, follower_host));
    let _ = std::fs::remove_dir_all(&leader_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

/// Every answer frees what its fetch held, so a peer gets the whole pool however many fetches that
/// takes: at least seven fetches of up to eight items, one more than the answers a peer may have
/// open at once.
#[test]
fn a_peer_fetches_a_whole_pool_one_answer_after_another() {
    let _guard = exclusive();
    let (leader, leader_path, follower, follower_path) = pair("private-relay-many");
    let count = 56;
    for entropy in 0..count {
        let signed = registration(&leader, 0x80 + entropy);
        leader.admit_private_registration(&signed).unwrap();
    }
    assert_eq!(leader.private_pool_counts().1, usize::from(count));

    let leader = Arc::new(EngineLock::new(leader));
    let follower = Arc::new(EngineLock::new(follower));
    let (leader_host, follower_host) = (
        NodeHost::new(Arc::clone(&leader)),
        NodeHost::new(Arc::clone(&follower)),
    );
    let arrived = with_swarms(
        (leader_host, &leader_path),
        (follower_host, &follower_path),
        pooled(&follower, usize::from(count)),
    );
    let held = follower.read().unwrap().private_pool_counts().1;
    assert!(arrived, "the peer got {held} of {count} registrations");
    drop((leader, follower));
    let _ = std::fs::remove_dir_all(&leader_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

#[test]
fn a_late_node_fetches_the_items_of_a_cut_from_the_store_of_a_peer() {
    let _guard = exclusive();
    let (mut source, source_path, late, late_path) = pair("private-relay-store");
    // These cuts are behind the source when the late node arrives, so no pool holds their items.
    for entropy in [0x51, 0x52, 0x53] {
        let signed = registration(&source, entropy);
        source.admit_private_registration(&signed).unwrap();
        source.advance().unwrap();
    }
    source.advance().unwrap();
    assert_eq!(source.private_pool_counts().1, 0);
    let head = source.chain().finalized_head().unwrap();

    let source = Arc::new(EngineLock::new(source));
    let late = Arc::new(EngineLock::new(late));
    let (source_host, late_host) = (
        NodeHost::new(Arc::clone(&source)),
        NodeHost::new(Arc::clone(&late)),
    );
    let caught_up = with_swarms(
        (source_host, &source_path),
        (late_host.clone(), &late_path),
        reach(&late_host, head.height(), MEET),
    );
    assert!(caught_up, "the late node never caught up");
    {
        let (source, late) = (source.read().unwrap(), late.read().unwrap());
        assert_eq!(late.chain().finalized_head().unwrap(), head);
        assert_eq!(
            late.private_records_from(0, 8).unwrap(),
            source.private_records_from(0, 8).unwrap()
        );
        assert_eq!(late.private_records_from(0, 8).unwrap().len(), 3);
        assert_eq!(
            late.private_pool_counts().1,
            0,
            "it holds no registration it already ran"
        );
    }
    drop((source, late, late_host));
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&late_path);
}

/// A proposer names what a quorum holds and leaves the rest in its pool; with too few members
/// reporting it has only its pool to go by.
#[test]
fn a_proposal_names_the_items_a_quorum_holds() {
    use crate::chain::private_stage::PrivateChoice;

    let (node, node_path, other, other_path) = pair("private-relay-held");
    let (first, second) = (registration(&node, 0x65), registration(&node, 0x66));
    node.admit_private_registration(&first).unwrap();
    node.admit_private_registration(&second).unwrap();
    let id = |signed: &[u8]| {
        crate::chain::private_tests::registration_frame(signed)
            .unwrap()
            .id()
    };
    let (first_id, second_id) = (id(&first), id(&second));
    let names = |choice: PrivateChoice<'_>| {
        let build = node
            .build_receipt_candidate_choosing(
                node.development_transition_proof().unwrap(),
                node.development_availability_receipt().unwrap(),
                choice,
            )
            .unwrap();
        build.private_items().ids().collect::<Vec<_>>()
    };
    let only_first = |candidates: &[Hash384]| {
        assert!(
            candidates.contains(&first_id) && candidates.contains(&second_id),
            "it asks about its whole pool"
        );
        Some(std::collections::BTreeSet::from([first_id]))
    };
    assert_eq!(
        names(PrivateChoice::SelectHeld(&only_first)),
        [Tsp2ItemId::Registration(first_id)]
    );
    let none_held = |_: &[Hash384]| Some(std::collections::BTreeSet::new());
    assert!(names(PrivateChoice::SelectHeld(&none_held)).is_empty());
    let too_few_report = |_: &[Hash384]| None;
    assert_eq!(names(PrivateChoice::SelectHeld(&too_few_report)).len(), 2);
    assert_eq!(names(PrivateChoice::Select).len(), 2);

    drop((node, other));
    let _ = std::fs::remove_dir_all(&node_path);
    let _ = std::fs::remove_dir_all(&other_path);
}

/// Only what a peer did wrong counts against it: never a stale or unwanted item.
#[test]
fn only_a_malformed_or_false_item_counts_against_a_peer() {
    let (mut node, node_path, other, other_path) = pair("private-relay-verdict");
    let signed = registration(&node, 0x61);
    let authorization = crate::chain::private_tests::registration_frame(&signed).unwrap();
    let id = Tsp2ItemId::Registration(authorization.id());

    // Not what it was sent as, malformed, or a signature that fails.
    let another = Tsp2ItemId::Registration(Hash384([9; 48]));
    assert_eq!(
        node.admit_private_item(another, &signed),
        PrivateItemAdmission::Invalid
    );
    assert_eq!(
        node.admit_private_item(id, &signed[1..]),
        PrivateItemAdmission::Invalid
    );
    let mut forged = signed.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let forged_id = crate::chain::private_tests::registration_frame(&forged)
        .unwrap()
        .id();
    assert_eq!(
        node.admit_private_item(Tsp2ItemId::Registration(forged_id), &forged),
        PrivateItemAdmission::Invalid
    );
    for class in [
        Tsp2StatementClass::Transfer,
        Tsp2StatementClass::Enter,
        Tsp2StatementClass::Exit,
    ] {
        let statement = Tsp2ItemId::Statement(Tsp2StatementId {
            class,
            digest: Hash384([9; 48]),
        });
        assert_eq!(
            node.admit_private_item(statement, &[1, 2, 3]),
            PrivateItemAdmission::Invalid
        );
    }

    // The genuine item is admitted; sent again, or after it ran, it is stale.
    assert_eq!(
        node.admit_private_item(id, &signed),
        PrivateItemAdmission::Admitted
    );
    assert_eq!(
        node.admit_private_item(id, &signed),
        PrivateItemAdmission::Ignored
    );
    node.advance().unwrap();
    assert_eq!(
        node.admit_private_item(id, &signed),
        PrivateItemAdmission::Ignored
    );

    // The node serves what it ran.
    assert_eq!(node.private_item(id).unwrap(), Some(signed.clone()));
    assert_eq!(other.private_item(id).unwrap(), None);

    drop((node, other));
    let _ = std::fs::remove_dir_all(&node_path);
    let _ = std::fs::remove_dir_all(&other_path);
}

/// Planning a sync cut also notes the items of the cuts queued after it, each at its height, the
/// nearest first, while none of them is due yet.
#[test]
fn a_planned_sync_cut_brings_the_items_of_the_cuts_after_it_into_the_relay() {
    use crate::p2p::host::SyncCutPlan;
    use tenrai_traidag::tsp2::cut_items::Tsp2CutItems;

    let (mut leader, leader_path, follower, follower_path) = pair("private-relay-plan-ahead");
    let next = leader.advance_detailed().unwrap().payload.announcement();
    let height = next.candidate.commitment().height();
    let id = |entropy: u8| {
        crate::chain::private_tests::registration_frame(&registration(&leader, entropy))
            .unwrap()
            .id()
    };
    let (nearer, farther) = (id(0x74), id(0x75));
    let ahead = [
        (
            Tsp2CutItems::new(vec![farther], Vec::new()).unwrap(),
            height + 2,
        ),
        (
            Tsp2CutItems::new(vec![nearer], Vec::new()).unwrap(),
            height + 1,
        ),
    ];

    let follower = Arc::new(EngineLock::new(follower));
    let host = NodeHost::new(Arc::clone(&follower));
    assert!(matches!(
        host.plan_sync_cut(&next, &ahead, 7).unwrap(),
        SyncCutPlan::Missing(_)
    ));
    let view = follower.read().unwrap().private_relay_view().unwrap();
    assert_eq!(
        view.wanted,
        [
            Tsp2ItemId::Registration(nearer),
            Tsp2ItemId::Registration(farther)
        ]
    );
    assert!(view.due.is_empty(), "the planned cut runs none of them");

    drop((leader, follower, host));
    let _ = std::fs::remove_dir_all(&leader_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

/// A cut further ahead is certified, so what it names is good even where this node's head cannot
/// check it yet; failing here says nothing about the peer that sent it. The nearest cut comes first.
#[test]
fn an_item_of_a_cut_further_ahead_waits_for_that_cut() {
    let (node, node_path, other, other_path) = pair("private-relay-ahead");
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let root = tenrai_auth::WalletRoot::new(&[0x72; 32], "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), 0).unwrap();
    let account = Tsp2WalletAccount::new(keys).unwrap();
    // Signed for rules this node's head does not run.
    let later = account
        .registration(Hash384([0x72; 48]), [3; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap();
    let later = crate::chain::private_tests::fund_registration(&node, later, 0x72);
    let id = Tsp2ItemId::Registration(later.id());
    let bytes = later.canonical_bytes();
    let next = node.chain().finalized_head().unwrap().height() + 1;
    let items =
        tenrai_traidag::tsp2::cut_items::Tsp2CutItems::new(vec![later.id()], Vec::new()).unwrap();
    let refused_when_nothing_names_it = node.admit_private_item(id, &bytes);
    assert_ne!(
        refused_when_nothing_names_it,
        PrivateItemAdmission::Admitted
    );
    assert_ne!(refused_when_nothing_names_it, PrivateItemAdmission::Early);

    assert!(!node.holds_private_items(&items, next + 3));
    let nearer = registration(&node, 0x73);
    let nearer = crate::chain::private_tests::registration_frame(&nearer).unwrap();
    let nearer_items =
        tenrai_traidag::tsp2::cut_items::Tsp2CutItems::new(vec![nearer.id()], Vec::new()).unwrap();
    assert!(!node.holds_private_items(&nearer_items, next));
    let view = node.private_relay_view().unwrap();
    assert_eq!(
        view.wanted,
        [Tsp2ItemId::Registration(nearer.id()), id],
        "the nearest cut first"
    );
    assert_eq!(view.due, [Tsp2ItemId::Registration(nearer.id())]);

    assert_eq!(
        node.admit_private_item(id, &bytes),
        PrivateItemAdmission::Early
    );
    assert_eq!(
        node.private_relay_view().unwrap().wanted.len(),
        2,
        "it still waits for its cut"
    );

    node.want_private_items(&items, next);
    assert_eq!(
        node.admit_private_item(id, &bytes),
        refused_when_nothing_names_it,
        "its cut is due: the full checks count"
    );

    drop((node, other));
    let _ = std::fs::remove_dir_all(&node_path);
    let _ = std::fs::remove_dir_all(&other_path);
}

/// A second signature of one owner's record is unwanted while the pool holds the first. Once a cut
/// names it, it takes the place of the first: another signature must not keep a node from following.
#[test]
fn a_wanted_item_takes_the_place_of_what_conflicts_with_it() {
    let (node, node_path, other, other_path) = pair("private-relay-wanted");
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let root = tenrai_auth::WalletRoot::new(&[0x71; 32], "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), 0).unwrap();
    let account = Tsp2WalletAccount::new(keys).unwrap();
    let rules_hash = node.chain().finalized_head().unwrap().params_hash();
    let sign = |marker: u8| {
        let authorization = account
            .registration(rules_hash, [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap();
        crate::chain::private_tests::fund_registration(&node, authorization, 0x71)
    };
    let (first, second) = (sign(1), sign(2));
    let (first_id, second_id) = (
        Tsp2ItemId::Registration(first.id()),
        Tsp2ItemId::Registration(second.id()),
    );
    assert_ne!(first_id, second_id);

    assert_eq!(
        node.admit_private_item(first_id, &first.canonical_bytes()),
        PrivateItemAdmission::Admitted
    );
    assert_eq!(
        node.admit_private_item(second_id, &second.canonical_bytes()),
        PrivateItemAdmission::Ignored,
        "the pool holds this owner's registration"
    );

    let height = node.chain().finalized_head().unwrap().height() + 1;
    let items =
        tenrai_traidag::tsp2::cut_items::Tsp2CutItems::new(vec![second.id()], Vec::new()).unwrap();
    assert!(!node.holds_private_items(&items, height));
    assert_eq!(node.private_relay_view().unwrap().wanted, [second_id]);
    assert_eq!(
        node.admit_private_item(second_id, &second.canonical_bytes()),
        PrivateItemAdmission::Admitted
    );
    assert!(node.holds_private_items(&items, height));
    assert!(node.private_relay_view().unwrap().wanted.is_empty());
    let inventory = node.private_relay_view().unwrap().inventory;
    assert_eq!(inventory, [second_id], "the first one left the pool");

    drop((node, other));
    let _ = std::fs::remove_dir_all(&node_path);
    let _ = std::fs::remove_dir_all(&other_path);
}

/// A chain without private rules relays nothing and refuses nothing a peer could be blamed for.
#[test]
fn without_private_rules_nothing_is_relayed() {
    let path = directory("private-relay-inactive");
    let manifest =
        funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), 10_000_000_000).manifest;
    let node = open(&path, &manifest);
    assert!(node.private_relay_view().is_none());
    let item = Tsp2ItemId::Registration(Hash384([9; 48]));
    assert_eq!(
        node.admit_private_item(item, &[1, 2, 3]),
        PrivateItemAdmission::Ignored
    );
    assert_eq!(node.private_item(item).unwrap(), None);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
