use super::load_fixture::{FundedGenesis, genesis_outpoints};
use super::payments::{Funded, KeyProfile, fan_out_at, outputs_of};
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{CommitteeSeat, CutEngine, CutEngineError, CutOutcome};
use crate::chain::work_pool::WorkPoolError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ConsensusProfile, OutPoint, ParentSet, RewardLock, TenQCacheKey, TenQVerifier, WireTransaction,
    WorkBody, WorkHeader,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn directory(label: &str) -> PathBuf {
    let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-prefill-{label}-{}-{nonce}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn seats() -> Vec<CommitteeSeat> {
    vec![CommitteeSeat {
        signer_index: 0,
        seed: MlDsa65KeygenSeed::from_bytes([0x44; 32]),
    }]
}

pub(crate) fn engine(path: &PathBuf, fixture: &FundedGenesis) -> CutEngine {
    CutEngine::new(ChainStore::open(path, &fixture.manifest).unwrap(), seats()).unwrap()
}

/// Uses the full verifier; the light path costs about 20 times as much per block.
pub(crate) fn use_full_verifier(node: &mut CutEngine, threads: usize) -> u128 {
    let (millis, _) = build_dataset(node, threads);
    millis
}

pub(crate) fn build_dataset(
    node: &mut CutEngine,
    threads: usize,
) -> (u128, std::sync::Arc<Vec<u32>>) {
    let anchor = node.work_anchor().expect("an anchor");
    let rules = node.chain().rules().genesis().execution_rules();
    let height = node.chain().finalized_head().unwrap().height();
    let resolved = node
        .pool()
        .anchors()
        .resolve(anchor.work_ref(), height + 1)
        .expect("the anchor resolves");
    let tenq = rules.tenq_anchor(resolved).expect("a tenq anchor");
    let key = TenQCacheKey::from_anchor(tenq);
    let cache = node
        .pool_mut()
        .prepare_cache(tenq)
        .expect("the epoch cache")
        .clone();

    let started = Instant::now();
    let words = cache.dataset_words().expect("dataset words");
    let mut dataset = vec![0_u32; words];
    let per = (words / 32).div_ceil(threads);
    std::thread::scope(|scope| {
        for (slot, chunk) in dataset.chunks_mut(per * 32).enumerate() {
            let cache = &cache;
            let first = slot * per;
            scope.spawn(move || {
                let mut node = [0_u32; 32];
                for offset in 0..chunk.len() / 32 {
                    cache.dataset_node((first + offset) as u32, &mut node);
                    chunk[offset * 32..offset * 32 + 32].copy_from_slice(&node);
                }
            });
        }
    });
    let shared = std::sync::Arc::new(dataset);
    node.pool_mut()
        .attach_dataset(key, shared.clone())
        .expect("the dataset belongs to this cache");
    node.pool_mut().set_verifier(TenQVerifier::Full);
    (started.elapsed().as_millis(), shared)
}

pub(crate) fn share_dataset(node: &mut CutEngine, dataset: std::sync::Arc<Vec<u32>>) {
    let anchor = node.work_anchor().expect("an anchor");
    let rules = node.chain().rules().genesis().execution_rules();
    let height = node.chain().finalized_head().unwrap().height();
    let resolved = node
        .pool()
        .anchors()
        .resolve(anchor.work_ref(), height + 1)
        .expect("the anchor resolves");
    let tenq = rules.tenq_anchor(resolved).expect("a tenq anchor");
    let key = TenQCacheKey::from_anchor(tenq);
    node.pool_mut()
        .prepare_cache(tenq)
        .expect("the epoch cache");
    node.pool_mut()
        .attach_dataset(key, dataset)
        .expect("the dataset belongs to this cache");
    node.pool_mut().set_verifier(TenQVerifier::Full);
}

/// Packs what fits into one body and mines it. Returns how many were taken.
fn mine_with(
    engine: &mut CutEngine,
    registration_height: u64,
    transactions: &[WireTransaction],
    salt: u32,
) -> usize {
    let rules = engine.chain().rules().genesis().execution_rules();
    let limits = rules.work_body();
    let parents = ParentSet::new(Vec::new()).unwrap();

    let mut packed: Vec<WireTransaction> = Vec::new();
    let mut body = WorkBody::new(parents.clone(), Vec::new(), limits).unwrap();
    for transaction in transactions {
        packed.push(transaction.clone());
        match WorkBody::new(parents.clone(), packed.clone(), limits) {
            Ok(next) => body = next,
            Err(_) => {
                packed.pop();
                break;
            }
        }
    }
    let taken = packed.len();

    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    for nonce in 0_u32..8_192 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            engine.work_anchor().expect("an anchor").work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([7; 40]).unwrap(),
            nonce_bytes,
            salt.to_be_bytes().repeat(8).try_into().unwrap(),
        )
        .unwrap();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return taken,
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the target within the probe budget");
}

pub(crate) struct Prefilled {
    pub(crate) inputs: Vec<Funded>,
    pub(crate) transactions: usize,
    pub(crate) blocks: usize,
    pub(crate) cuts: u64,
    pub(crate) millis: u128,
    pub(crate) fees_paid: u128,
    pub(crate) state_root: Hash384,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Round {
    pub(crate) fanout: usize,
    pub(crate) fee: u128,
    pub(crate) keys: KeyProfile,
    pub(crate) blocks_per_cut: usize,
}

/// The first round carries each genesis key, which registers it for later rounds.
pub(crate) fn round(
    engine: &mut CutEngine,
    profile: ConsensusProfile,
    fixture: &FundedGenesis,
    inputs: &[Funded],
    plan: Round,
) -> Result<Prefilled, CutEngineError> {
    round_from(engine, profile, fixture, inputs, plan, 1)
}

/// As `round`, with payments valid from cut `valid_from` on, for a round far past the genesis.
pub(crate) fn round_from(
    engine: &mut CutEngine,
    profile: ConsensusProfile,
    fixture: &FundedGenesis,
    inputs: &[Funded],
    plan: Round,
    valid_from: u64,
) -> Result<Prefilled, CutEngineError> {
    let started = Instant::now();
    let built: Vec<(WireTransaction, usize)> = inputs
        .iter()
        .map(|input| {
            (
                fan_out_at(
                    profile,
                    &fixture.spenders,
                    input,
                    plan.fanout,
                    plan.fee,
                    plan.keys,
                    valid_from,
                ),
                input.owner,
            )
        })
        .collect();

    let mut produced = Vec::new();
    let mut pending: Vec<WireTransaction> = built.iter().map(|(tx, _)| tx.clone()).collect();
    let owners: Vec<usize> = built.iter().map(|(_, owner)| *owner).collect();
    let mut owner_at = 0_usize;
    let mut blocks = 0_usize;
    let mut cuts = 0_u64;
    let mut fees_paid = 0_u128;

    let staging = plan
        .blocks_per_cut
        .min(profile.execution_limits().max_blocks as usize);
    while !pending.is_empty() {
        let head = engine.chain().finalized_head().unwrap().height();
        let mut staged = 0_usize;
        while !pending.is_empty() && staged < staging {
            let taken = mine_with(engine, head + 1, &pending, blocks as u32);
            for (offset, transaction) in pending[..taken].iter().enumerate() {
                let owner = owners[owner_at + offset];
                let id = transaction.transaction_id();
                for (index, amount) in outputs_of(transaction) {
                    produced.push(Funded {
                        outpoint: OutPoint {
                            transaction_id: id,
                            output_index: index,
                        },
                        amount,
                        owner,
                    });
                }
            }
            owner_at += taken;
            pending.drain(..taken);
            blocks += 1;
            staged += 1;
        }
        let registered: CutOutcome = engine.advance_seated_for_test()?;
        cuts += 1;
        fees_paid += registered.fees.total_atoms;
    }

    let registered = engine.advance_seated_for_test()?;
    cuts += 1;
    fees_paid += registered.fees.total_atoms;
    let executed = engine.advance_seated_for_test()?;
    cuts += 1;
    fees_paid += executed.fees.total_atoms;

    Ok(Prefilled {
        inputs: produced,
        transactions: built.len(),
        blocks,
        cuts,
        millis: started.elapsed().as_millis(),
        fees_paid,
        state_root: executed.head.state_root(),
    })
}

pub(crate) fn seed_inputs(fixture: &FundedGenesis) -> Vec<Funded> {
    genesis_outpoints(fixture)
        .into_iter()
        .map(|(owner, outpoint, amount)| Funded {
            outpoint,
            amount,
            owner,
        })
        .collect()
}

/// Checks up front that the inputs cover every round and the final payment.
pub(crate) fn covers_depth(
    amount: u128,
    fee: u128,
    dust: u128,
    fanout: u128,
    rounds: u32,
) -> Option<u128> {
    let mut left = amount;
    for _ in 0..rounds {
        let after = left.checked_sub(fee)?;
        let each = after.checked_div(fanout)?;
        if each < dust {
            return None;
        }
        left = each;
    }
    let after = left.checked_sub(fee)?;
    if after / 2 < dust {
        return None;
    }
    Some(left)
}

pub(crate) fn directory_bytes(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => directory_bytes(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        })
        .sum()
}

pub(crate) const FIRST_USE_PER_BODY: usize = 8;

#[cfg(test)]
#[path = "prefill_tests.rs"]
mod tests;
