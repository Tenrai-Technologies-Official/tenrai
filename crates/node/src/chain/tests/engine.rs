use super::*;
use crate::chain::follow::RawWorkPayload;
use crate::chain::restart_tests::{funded_manifest, signed_payment_at};
use crate::genesis::manifest::GenesisManifest;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES;
use tenrai_traidag::pos::attendance_slot_at_finalized_height;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, AttendanceState, AvailabilityCertificate,
    AvailabilityOutcome, AvailabilityOutcomeContext, AvailabilityProposal, AvailabilityQueue,
    AvailabilityReceipt, AvailabilityVote, AvailabilityVoteBody, AvailabilityVotePhase,
    CommitteeLimits, CutTransitionProof, ParentSet, Proposal, ProposalBody, ProposalEnvelope,
    ProposalEnvelopeLimits, ProposalEnvelopeParts, RewardLock, TenQCache, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute, VoteBody, VotePhase, WorkBody, WorkHeader,
    tag_extranonce,
};
use tenrai_traidag_storage::SignerSafetyStoreError;

#[path = "engine/signing.rs"]
mod signing;
pub(crate) use signing::*;
#[path = "engine/anchor_publication.rs"]
mod anchor_publication;
#[path = "engine/anchors.rs"]
mod anchors;
pub(crate) use anchors::*;
#[path = "engine/rewards.rs"]
mod rewards;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// The development registration window plus room for the closing cut.
pub(crate) const REGISTRATION_WINDOW_PROBE: usize = 128;

pub(crate) const TEST_MINER_TAG: &str = "engine-test";

const DEVELOPMENT_MANIFEST: &[u8] =
    include_bytes!("../../../../../config/development.traidag.json");

pub(crate) fn directory(label: &str) -> PathBuf {
    let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-node-engine-{label}-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

pub(crate) fn manifest() -> GenesisManifest {
    GenesisManifest::from_json(DEVELOPMENT_MANIFEST).unwrap()
}

/// The development chain switching to Testnet100 timing and the next protocol at `height`.
pub(crate) fn manifest_with_upgrade(height: u64) -> GenesisManifest {
    let mut document: serde_json::Value = serde_json::from_slice(DEVELOPMENT_MANIFEST).unwrap();
    document["upgrades"] = serde_json::json!([{
        "height": height,
        "protocol_version": tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
        "params": "development100",
    }]);
    GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap()
}

/// The development manifest bonds the seed used here to seat zero.
pub(crate) fn seats() -> Vec<CommitteeSeat> {
    vec![CommitteeSeat {
        signer_index: 0,
        seed: MlDsa65KeygenSeed::from_bytes([0x44; 32]),
    }]
}

/// Keeps passed signature checks as `tenraid` does, so the engine tests run what nodes run.
pub(crate) fn engine(path: &PathBuf) -> CutEngine {
    let engine = unprepared_engine(path);
    prepare_signer(&engine);
    engine
}

/// Prepares the signer journal on a new store only; a reopened store keeps its own.
pub(crate) fn prepare_signer(engine: &CutEngine) {
    let chain = engine.chain();
    let key = seats()[0].seed.public_key();
    let prepared = chain
        .store()
        .has_validator_signer_continuity(key.as_bytes())
        .unwrap();
    if !prepared && chain.finalized_head().unwrap().height() == 0 {
        chain
            .prepare_genesis_validator_signer_continuity(key.as_bytes())
            .unwrap();
    }
}

/// Builds a raw genesis store for tests that exercise signer setup itself.
pub(crate) fn unprepared_engine(path: &PathBuf) -> CutEngine {
    tenrai_auth::remember_verified_signatures(VERIFIED_SIGNATURE_ENTRIES).unwrap();
    CutEngine::new(ChainStore::open(path, &manifest()).unwrap(), seats()).unwrap()
}

pub(crate) fn receipt_for_descriptors(
    node: &CutEngine,
    descriptors: Vec<tenrai_traidag::AvailabilityDescriptor>,
    signer: &MlDsa65KeygenSeed,
) -> AvailabilityReceipt {
    let chain = node.chain();
    let rules = chain.rules();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), rules)
        .unwrap();
    let predecessor = view.head();
    let committee = view.successor_committee().unwrap();
    let target = predecessor.height().checked_add(1).unwrap();
    let named = rules.id_at(target);
    let limits = rules.at(target).availability_batch_limits();
    let context = AvailabilityOutcomeContext::new(
        predecessor.chain_id(),
        named.protocol_version,
        named.params_hash,
        predecessor.height(),
        predecessor.cut_id(),
        predecessor.state_root(),
        view.state().availability_queue_root(),
        committee.validator_set_id(),
        target,
    );
    let outcome = AvailabilityOutcome::new(context, descriptors, limits).unwrap();
    let vote = AvailabilityVote::sign(
        AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.target_height(),
            0,
            AvailabilityVotePhase::Precommit,
            outcome.id(),
        ),
        0,
        signer,
        [0x72; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let proposal = AvailabilityProposal::sign(
        outcome,
        0,
        0,
        signer,
        [0x73; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    AvailabilityReceipt::new(
        proposal,
        AvailabilityCertificate::from_votes(vec![vote]).unwrap(),
        limits,
        u32::try_from(committee.active().len()).unwrap(),
    )
    .unwrap()
}

pub(crate) fn receipt_for_current_head(node: &CutEngine) -> AvailabilityReceipt {
    let descriptors = node
        .local_availability_outcome_for_test()
        .unwrap()
        .descriptors()
        .to_vec();
    receipt_for_descriptors(node, descriptors, &seats()[0].seed)
}

pub(crate) fn advance_with_receipt(node: &mut CutEngine) -> CutOutcome {
    let receipt = receipt_for_current_head(node);
    let build = node
        .build_receipt_candidate(node.next_transition_proof().unwrap(), receipt)
        .unwrap();
    let certificate = node.certify_build(&build).unwrap();
    let prepared = node
        .prepare_certified_candidate(build, certificate)
        .unwrap();
    node.install_candidate(prepared).unwrap()
}

/// Mines one empty work block against the anchor the engine last opened.
pub(crate) fn mine(engine: &mut CutEngine, registration_height: u64) -> Hash384 {
    mine_to(engine, registration_height, [7; 40], 0)
}

pub(crate) fn mine_to(
    engine: &mut CutEngine,
    registration_height: u64,
    reward: [u8; 40],
    extranonce: u32,
) -> Hash384 {
    mine_from(engine, registration_height, reward, extranonce, 0).0
}

fn mine_from(
    engine: &mut CutEngine,
    registration_height: u64,
    reward: [u8; 40],
    extranonce: u32,
    first_nonce: u32,
) -> (Hash384, u32) {
    let rules = engine
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let anchor = engine.work_anchor().expect("a cut must be installed first");
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();

    for nonce in first_nonce..first_nonce + 4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65(reward).unwrap(),
            nonce_bytes,
            tag_extranonce(
                TEST_MINER_TAG,
                extranonce.to_be_bytes().repeat(8).try_into().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let block_id = header.block_id();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return (block_id, nonce),
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}
