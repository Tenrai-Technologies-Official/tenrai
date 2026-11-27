use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::CutEngineError;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::TEST_MINER_TAG;
use crate::chain::engine::tests::manifest;
use crate::chain::engine::tests::{
    advance_with_receipt, directory, manifest_with_upgrade, mine_to, prepare_signer,
    receipt_for_current_head, seats,
};
use crate::chain::finality::{FinalityActor, FinalityConfig, FinalityProgress};
use crate::chain::follow::{FollowError, NewerRules};
use crate::chain::restart_tests::{funded_manifest, mine_body, signed_payment_at};
use crate::chain::transaction_status::finalized_status_from_store;
use crate::chain::work_pool::WorkPoolError;
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::host::{Acceptance, HostError, NodeHost, is_peer_misconduct};
use std::path::PathBuf;
use std::sync::Arc;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_client_api::TransactionLifecycle;
use tenrai_primitives::Hash384;
use tenrai_primitives::{SpendLock, params::node::VERIFIED_SIGNATURE_ENTRIES};
use tenrai_traidag::{
    Certificate, FinalizedAnchorDescriptor, ManifestUpgrade, ParentSet, RewardLock, Vote, WorkBody,
    WorkHeader, WorkRegistrationError, tag_extranonce,
};

/// Late enough that blocks, payments and anchors exist on the old rules first.
const UPGRADE: u64 = 6;

fn open(path: &PathBuf, manifest: &GenesisManifest) -> CutEngine {
    tenrai_auth::remember_verified_signatures(VERIFIED_SIGNATURE_ENTRIES).unwrap();
    let engine = CutEngine::new(ChainStore::open(path, manifest).unwrap(), seats()).unwrap();
    prepare_signer(&engine);
    engine
}

/// Every committed root two nodes keep for their head.
fn roots(node: &CutEngine) -> Vec<tenrai_primitives::Hash384> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    vec![
        view.head().cut_id(),
        view.state().root(),
        view.emission_accounting_record().unwrap().commitment(),
        view.settlement_record().unwrap().commitment(),
        view.daa_record().unwrap().commitment(),
    ]
}

#[test]
fn a_chain_and_its_follower_pass_an_upgrade_with_the_same_roots() {
    let manifest = manifest_with_upgrade(UPGRADE);
    let (producer_path, follower_path) = (directory("upgrade-a"), directory("upgrade-b"));
    let mut producer = open(&producer_path, &manifest);
    let mut follower = open(&follower_path, &manifest);
    let rules = producer.chain().rules();
    assert_eq!(
        rules.id_at(UPGRADE - 1).protocol_version,
        tenrai_traidag::GENESIS_PROTOCOL_VERSION
    );
    assert_eq!(
        rules.id_at(UPGRADE).protocol_version,
        tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1
    );

    for height in 1..=UPGRADE + 3 {
        let mined = (height > 1).then(|| mine_to(&mut producer, height, [7; 40], 0));
        let produced = advance_with_receipt(&mut producer);
        assert_eq!(produced.head.height(), height);
        assert_eq!(
            produced.head.rules(),
            rules.id_at(height),
            "height {height}"
        );
        if let Some(block_id) = mined {
            assert!(
                produced
                    .payload
                    .registrations
                    .iter()
                    .any(|work| work.header.block_id() == block_id),
                "the block mined for height {height} registers in its cut"
            );
        }
        let followed = follower.apply_certified_cut(produced.payload).unwrap();
        assert_eq!(followed.head, produced.head);
        assert_eq!(roots(&producer), roots(&follower), "height {height}");
    }

    let chain = producer.chain();
    let daa = chain
        .store()
        .finalized_state(chain.genesis(), rules)
        .unwrap()
        .daa_record()
        .unwrap()
        .state()
        .unwrap();
    assert_eq!(
        daa.controller_segment_id(),
        rules.at(UPGRADE).controller_segment_id(),
        "the difficulty runs in the segment of the new rules"
    );
    assert_ne!(
        rules.at(UPGRADE).controller_segment_id(),
        rules.genesis().controller_segment_id()
    );

    drop((producer, follower));
    let _ = std::fs::remove_dir_all(&producer_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

#[test]
fn an_upgraded_chain_reopens_on_both_sides_of_its_upgrade() {
    let manifest = manifest_with_upgrade(UPGRADE);
    let path = directory("upgrade-reopen");
    let mut node = open(&path, &manifest);
    for height in 1..=UPGRADE + 2 {
        if height > 1 {
            mine_to(&mut node, height, [9; 40], 0);
        }
        let head = advance_with_receipt(&mut node).head;
        if height + 1 >= UPGRADE {
            let before = roots(&node);
            drop(node);
            node = open(&path, &manifest);
            assert_eq!(node.chain().finalized_head().unwrap(), head);
            assert_eq!(roots(&node), before, "reopened at height {height}");
        }
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_payment_signed_under_the_old_rules_executes_after_the_upgrade() {
    let mut fixture = funded_manifest();
    fixture.manifest.upgrades = vec![ManifestUpgrade {
        height: UPGRADE,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development100".into(),
    }];
    let path = directory("upgrade-payment");
    let mut node = open(&path, &fixture.manifest);
    for _ in 1..UPGRADE - 1 {
        node.advance().unwrap();
    }

    let payment = signed_payment_at(&node, fixture.outpoint, fixture.amount, &fixture.owner, 1);
    assert_eq!(
        payment.body().protocol_version(),
        tenrai_traidag::GENESIS_PROTOCOL_VERSION
    );
    let transaction_id = node
        .admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    node.advance().unwrap();
    assert_eq!(node.chain().finalized_head().unwrap().height(), UPGRADE - 1);
    assert!(
        node.mempool().get(transaction_id).is_some(),
        "the pool keeps what the new rules still take"
    );

    let template = node
        .work_template(SpendLock::key_mldsa65([0x95; 40]).unwrap(), 1)
        .unwrap();
    assert_eq!(template.registration_height, UPGRADE);
    let limits = node
        .chain()
        .rules()
        .at(UPGRADE)
        .execution_rules()
        .work_body();
    let body = WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), limits).unwrap();
    mine_body(&mut node, UPGRADE, body);
    node.advance().unwrap();
    node.advance().unwrap();

    let status = finalized_status_from_store(node.chain(), transaction_id)
        .unwrap()
        .expect("the payment finalizes under the new rules");
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert_eq!(status.failure, None);
    assert!(status.finalized_cut.unwrap().height > UPGRADE);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_payment_registered_before_the_upgrade_runs_in_its_first_cut() {
    let mut fixture = funded_manifest();
    fixture.manifest.upgrades = vec![ManifestUpgrade {
        height: UPGRADE,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        params: "development100".into(),
    }];
    let (producer_path, follower_path) = (directory("upgrade-edge-a"), directory("upgrade-edge-b"));
    let mut producer = open(&producer_path, &fixture.manifest);
    let mut follower = open(&follower_path, &fixture.manifest);
    let rules = producer.chain().rules();
    let mut advance = |producer: &mut CutEngine| {
        let produced = advance_with_receipt(producer);
        follower.apply_certified_cut(produced.payload).unwrap();
        assert_eq!(roots(producer), roots(&follower));
        produced.head
    };
    for _ in 1..UPGRADE - 2 {
        advance(&mut producer);
    }

    let payment = signed_payment_at(
        &producer,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        1,
    );
    let transaction_id = producer
        .admit_transaction_bytes(&payment.canonical_bytes())
        .unwrap();
    advance(&mut producer);
    let template = producer
        .work_template(SpendLock::key_mldsa65([0x96; 40]).unwrap(), 1)
        .unwrap();
    assert_eq!(template.registration_height, UPGRADE - 1);
    let limits = rules.at(UPGRADE - 1).execution_rules().work_body();
    let body = WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), limits).unwrap();
    assert_eq!(body.transactions().len(), 1);
    mine_body(&mut producer, UPGRADE - 1, body);
    assert_eq!(
        advance(&mut producer).rules().protocol_version,
        tenrai_traidag::GENESIS_PROTOCOL_VERSION
    );
    assert_eq!(
        advance(&mut producer).rules().protocol_version,
        tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1
    );

    let status = finalized_status_from_store(producer.chain(), transaction_id)
        .unwrap()
        .expect("the cut of the new rules runs the payment");
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert_eq!(status.failure, None);
    assert_eq!(status.finalized_cut.unwrap().height, UPGRADE);
    drop((producer, follower));
    let _ = std::fs::remove_dir_all(&producer_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}

#[test]
fn a_validator_votes_its_way_through_an_upgrade() {
    let path = directory("upgrade-finality");
    let engine = open(&path, &manifest_with_upgrade(UPGRADE));
    let rules = engine.chain().rules();
    let shared = Arc::new(EngineLock::new(engine));
    let config = FinalityConfig::for_rules(rules).unwrap();
    let mut actor = FinalityActor::new(Arc::clone(&shared), seats().remove(0), config).unwrap();

    for height in 1..=UPGRADE + 1 {
        let receipt = receipt_for_current_head(&shared.read().unwrap());
        assert!(actor.supply_availability_receipt(receipt).unwrap());
        let head = (0..8)
            .find_map(|_| match actor.drive().unwrap() {
                FinalityProgress::Finalized(head) => Some(head),
                _ => None,
            })
            .unwrap_or_else(|| panic!("height {height} finalizes"));
        assert_eq!(head.height(), height);
        assert_eq!(head.rules(), rules.id_at(height), "height {height}");
    }
    drop((actor, shared));
    let _ = std::fs::remove_dir_all(&path);
}

fn host(path: &PathBuf, manifest: &GenesisManifest) -> NodeHost {
    NodeHost::new(Arc::new(EngineLock::new(open(path, manifest))))
}

fn newer_rules(error: &HostError) -> Option<NewerRules> {
    match error {
        HostError::Engine(CutEngineError::Follow(FollowError::NewerRules(rules))) => Some(*rules),
        _ => None,
    }
}

#[test]
fn a_node_without_the_upgrade_stops_at_its_height_and_blames_no_peer() {
    let (new_path, old_path) = (directory("upgrade-new"), directory("upgrade-old"));
    let mut producer = open(&new_path, &manifest_with_upgrade(UPGRADE));
    let old = host(&old_path, &manifest());
    for _ in 1..UPGRADE {
        let produced = advance_with_receipt(&mut producer);
        let accepted = old.submit_cut(produced.payload.announcement()).unwrap();
        assert_eq!(accepted, Acceptance::Accepted);
    }

    let upgraded = advance_with_receipt(&mut producer).payload.announcement();
    let stranger = MlDsa65KeygenSeed::from_bytes([0x5a; 32]);
    let mut forged = upgraded.clone();
    forged.certificate = Certificate::from_votes(vec![
        Vote::sign(
            upgraded.certificate.body(),
            0,
            &stranger,
            [0x11; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap(),
    ])
    .unwrap();
    let refused = old.submit_cut(forged).unwrap_err();
    assert_eq!(newer_rules(&refused), None);
    assert!(
        is_peer_misconduct(&refused),
        "a forged certificate is peer misconduct"
    );
    assert_eq!(
        old.update_required(),
        None,
        "nothing but the committee can stop a node"
    );

    let stopped = old.submit_cut(upgraded).unwrap_err();
    let expected = NewerRules {
        height: UPGRADE,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
    };
    assert_eq!(newer_rules(&stopped), Some(expected));
    assert!(!is_peer_misconduct(&stopped));
    assert_eq!(old.update_required(), Some(expected));
    assert_eq!(old.head().unwrap().height(), UPGRADE - 1);

    let later = advance_with_receipt(&mut producer).payload.announcement();
    assert_eq!(
        newer_rules(&old.submit_cut(later).unwrap_err()),
        Some(expected),
        "later cuts are refused without a replay"
    );
    drop((producer, old));
    let _ = std::fs::remove_dir_all(&new_path);
    let _ = std::fs::remove_dir_all(&old_path);
}

#[test]
fn what_peers_announce_is_a_hint_and_another_history_of_rules_is_refused() {
    let (old_path, new_path) = (
        directory("upgrade-hello-old"),
        directory("upgrade-hello-new"),
    );
    let old = host(&old_path, &manifest());
    let new = host(&new_path, &manifest_with_upgrade(UPGRADE));
    let (elsewhere, genesis) = manifest_with_upgrade(UPGRADE + 1).build().unwrap();
    let elsewhere = elsewhere.announcement(genesis.descriptor().genesis_id());

    old.check_peer_rules(old.rules_announcement()).unwrap();
    old.check_peer_rules(new.rules_announcement()).unwrap();
    let announced = NewerRules {
        height: UPGRADE,
        protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
    };
    assert_eq!(old.update_announced(), Some(announced));
    assert_eq!(old.update_required(), None, "a claim does not stop a node");

    new.check_peer_rules(old.rules_announcement()).unwrap();
    assert_eq!(new.update_announced(), None);
    assert!(matches!(
        new.check_peer_rules(elsewhere),
        Err(HostError::ConflictingRules)
    ));
    drop((old, new));
    let _ = std::fs::remove_dir_all(&old_path);
    let _ = std::fs::remove_dir_all(&new_path);
}

/// Mines an empty block on `anchor`, which need not be the newest, for `registration_height`.
fn mine_on(
    engine: &mut CutEngine,
    anchor: FinalizedAnchorDescriptor,
    registration_height: u64,
) -> Result<Hash384, WorkPoolError> {
    let rules = engine
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([0x3d; 40]).unwrap(),
            nonce_bytes,
            tag_extranonce(TEST_MINER_TAG, [0x3d; 32]).unwrap(),
        )
        .unwrap();
        let block_id = header.block_id();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return Ok(block_id),
            Err(WorkPoolError::Registration(WorkRegistrationError::TenQ(_))) => continue,
            Err(error) => return Err(error),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

#[test]
fn work_on_an_anchor_the_upgrade_retired_never_halts_its_cut() {
    let manifest = manifest_with_upgrade(UPGRADE);
    let (producer_path, follower_path) = (directory("upgrade-old-a"), directory("upgrade-old-b"));
    let mut producer = open(&producer_path, &manifest);
    let mut follower = open(&follower_path, &manifest);
    for _ in 1..UPGRADE {
        let produced = advance_with_receipt(&mut producer);
        follower.apply_certified_cut(produced.payload).unwrap();
    }

    let retired = producer
        .pool()
        .anchors()
        .descriptors()
        .find(|anchor| anchor.finalized_height() == UPGRADE - 3)
        .expect("the anchor three cuts back is still open");
    let stale = mine_on(&mut producer, retired, UPGRADE)
        .expect("the pool holds work on an anchor whose window is open");
    let fresh = mine_to(&mut producer, UPGRADE, [7; 40], 0);
    for _ in 0..3 {
        let produced = advance_with_receipt(&mut producer);
        let registered = produced
            .payload
            .registrations
            .iter()
            .map(|work| work.header.block_id())
            .collect::<Vec<_>>();
        if produced.head.height() == UPGRADE {
            assert!(registered.contains(&fresh));
        }
        assert!(
            !registered.contains(&stale),
            "work on an anchor before the upgrade's predecessor registers no more"
        );
        follower.apply_certified_cut(produced.payload).unwrap();
        assert_eq!(roots(&producer), roots(&follower));
    }
    drop((producer, follower));
    let _ = std::fs::remove_dir_all(&producer_path);
    let _ = std::fs::remove_dir_all(&follower_path);
}
