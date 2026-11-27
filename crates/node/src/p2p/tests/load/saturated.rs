use super::load_fixture::{FundedGenesis, Validator, committee_manifest, seats_of};
use super::payments::{Funded, KeyProfile, lock_of, one_in_two_out, outputs_of};
use super::prefill::{Round, directory, directory_bytes, round, seed_inputs, use_full_verifier};
use super::swarm_socket_tests::copy_file;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{CommitteeSeat, CutEngine};
use crate::chain::work_pool::WorkPoolError;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tenrai_primitives::params::staking::MIN_VALIDATOR_SELF_BOND_ATOMS;
use tenrai_traidag::{
    ConsensusProfile, Network, ParentSet, RewardLock, WORK_HEADER_BYTES, WireTransaction, WorkBody,
    WorkHeader,
};

/// Quorum lands at 43 signers with equal bonds.
pub(crate) const SEATS: usize = 64;
pub(crate) const QUORUM: usize = 43;
pub(crate) const SPENDERS: usize = 958;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Corpus {
    pub(crate) network: Network,
    pub(crate) spenders: usize,
    pub(crate) cuts: usize,
    pub(crate) blocks_per_cut: usize,
    pub(crate) per_body: usize,
}

impl Corpus {
    pub(crate) const fn small() -> Self {
        Self {
            network: Network::Testnet100,
            spenders: 4,
            cuts: 3,
            blocks_per_cut: 2,
            per_body: 2,
        }
    }

    pub(crate) const fn saturated() -> Self {
        Self {
            network: Network::Testnet100,
            spenders: SPENDERS,
            cuts: 40,
            blocks_per_cut: 150,
            per_body: 10,
        }
    }

    /// Moves every committed domain, small enough for four nodes on one box.
    pub(crate) const fn determinism(network: Network) -> Self {
        Self {
            network,
            spenders: 64,
            cuts: 6,
            blocks_per_cut: 8,
            per_body: 4,
        }
    }

    pub(crate) const fn medium() -> Self {
        Self {
            network: Network::Testnet100,
            spenders: 200,
            cuts: 8,
            blocks_per_cut: 40,
            per_body: 10,
        }
    }

    pub(crate) const fn payments(self) -> usize {
        self.cuts * self.blocks_per_cut * self.per_body
    }
}
const SEED_ATOMS: u128 = 1_000_000_000_000;
const BOND: u128 = MIN_VALIDATOR_SELF_BOND_ATOMS;
const FEE: u128 = 10_000;
const FANOUT: usize = 8;

pub(crate) struct Batch {
    pub(crate) work: Vec<(WorkHeader, WorkBody)>,
    pub(crate) registration_height: u64,
}

pub(crate) struct Prepared {
    pub(crate) image: PathBuf,
    pub(crate) fixture: FundedGenesis,
    pub(crate) members: Vec<Validator>,
    pub(crate) batches: Vec<Batch>,
    pub(crate) payments: usize,
    pub(crate) prefill_millis: u128,
    pub(crate) sign_millis: u128,
    pub(crate) mine_millis: u128,
    pub(crate) image_bytes: u64,
    pub(crate) batches_bytes: Vec<u64>,
    pub(crate) timings: Vec<crate::chain::engine::CutTiming>,
}

fn threads() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
}

/// Each payment spends its own prepared input, so no payment depends on another.
fn sign_stream(
    profile: ConsensusProfile,
    fixture: &FundedGenesis,
    inputs: &[Funded],
    height: u64,
) -> Vec<WireTransaction> {
    let workers = threads();
    let per = inputs.len().div_ceil(workers);
    let mut out: Vec<Vec<WireTransaction>> = vec![Vec::new(); workers];

    std::thread::scope(|scope| {
        for (slot, (chunk, sink)) in inputs.chunks(per).zip(out.iter_mut()).enumerate() {
            let spenders = &fixture.spenders;
            scope.spawn(move || {
                let _ = slot;
                *sink = chunk
                    .iter()
                    .map(|input| {
                        let to = lock_of(&spenders[(input.owner + 1) % spenders.len()]);
                        one_in_two_out(
                            profile,
                            spenders,
                            input,
                            to,
                            FEE,
                            height,
                            KeyProfile::Registered,
                        )
                    })
                    .collect();
            });
        }
    });
    out.into_iter().flatten().collect()
}

pub(crate) fn mine_body(
    engine: &mut CutEngine,
    registration_height: u64,
    transactions: Vec<WireTransaction>,
    salt: u32,
) -> (WorkHeader, WorkBody) {
    mine_body_paying(
        engine,
        registration_height,
        transactions,
        salt,
        RewardLock::key_mldsa65([7; 40]).unwrap(),
    )
}

/// [`mine_body`] with the reward going to `payout`.
pub(crate) fn mine_body_paying(
    engine: &mut CutEngine,
    registration_height: u64,
    transactions: Vec<WireTransaction>,
    salt: u32,
    payout: RewardLock,
) -> (WorkHeader, WorkBody) {
    let rules = engine.chain().rules().genesis().execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        transactions,
        rules.work_body(),
    )
    .expect("the body fits the limits");
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();

    for nonce in 0_u32..16_384 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            engine.work_anchor().expect("an anchor").work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            payout,
            nonce_bytes,
            salt.to_be_bytes().repeat(8).try_into().unwrap(),
        )
        .unwrap();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header.clone(), body.clone())
        {
            Ok(_) => return (header, body),
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the target within the probe budget");
}

/// Mined against the anchor progression the run then follows.
pub(crate) fn prepare(shape: Corpus) -> Prepared {
    let (fixture, members) =
        committee_manifest(shape.network, shape.spenders, SEED_ATOMS, SEATS, BOND);

    let build = directory("saturated-build");
    let chain = ChainStore::open(&build, &fixture.manifest).expect("the store opens");
    // Every seat, so the availability proposer of each cut is one of them.
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).expect("the engine starts");
    let rules = node.chain().rules();

    node.advance_seated_for_test()
        .expect("the first cut opens an anchor");
    use_full_verifier(&mut node, threads());

    let started = Instant::now();
    let mut inputs = seed_inputs(&fixture);
    for keys in [KeyProfile::FirstUse, KeyProfile::Registered] {
        inputs = round(
            &mut node,
            rules.genesis(),
            &fixture,
            &inputs,
            Round {
                fanout: FANOUT,
                fee: FEE,
                keys,
                blocks_per_cut: FANOUT,
            },
        )
        .expect("the prefill round installs")
        .inputs;
    }
    let prefill_millis = started.elapsed().as_millis();

    let image = directory("saturated-image");
    let head = node.chain().finalized_head().unwrap().height();
    drop(node);
    copy_tree(&build, &image);
    let image_bytes = directory_bytes(&image);

    let wanted = shape.payments();
    assert!(
        inputs.len() >= wanted,
        "the prefill produced {} inputs, the run needs {wanted}",
        inputs.len()
    );
    inputs.truncate(wanted);

    let started = Instant::now();
    let stream = sign_stream(rules.genesis(), &fixture, &inputs, head);
    let sign_millis = started.elapsed().as_millis();

    let chain = ChainStore::open(&build, &fixture.manifest).expect("the store reopens");
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).expect("the engine restarts");
    use_full_verifier(&mut node, threads());

    let started = Instant::now();
    let mut batches = Vec::with_capacity(shape.cuts);
    let mut batch_bytes = Vec::with_capacity(shape.cuts);
    let mut timings = Vec::with_capacity(shape.cuts);
    let mut at = 0_usize;
    for cut in 0..shape.cuts {
        let registration_height = node.chain().finalized_head().unwrap().height() + 1;
        let mut work = Vec::with_capacity(shape.blocks_per_cut);
        for block in 0..shape.blocks_per_cut {
            let slice = stream[at..at + shape.per_body].to_vec();
            at += shape.per_body;
            work.push(mine_body(
                &mut node,
                registration_height,
                slice,
                (cut * shape.blocks_per_cut + block) as u32,
            ));
        }
        batches.push(Batch {
            work,
            registration_height,
        });
        let installed = node
            .advance_seated_for_test()
            .expect("the generation cut installs");
        batch_bytes.push(installed.batch.bytes());
        timings.push(installed.timing);
    }
    let mine_millis = started.elapsed().as_millis();
    drop(node);
    let _ = std::fs::remove_dir_all(&build);

    Prepared {
        image,
        fixture,
        members,
        batches,
        payments: stream.len(),
        prefill_millis,
        sign_millis,
        mine_millis,
        image_bytes,
        batches_bytes: batch_bytes,
        timings,
    }
}

pub(crate) fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("the target directory");
    for entry in std::fs::read_dir(from).expect("the source directory") {
        let entry = entry.expect("a directory entry");
        // RocksDB writes a fresh one on open.
        if entry.file_name() == "LOCK" {
            continue;
        }
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            copy_file(&entry.path(), &target);
        }
    }
}

pub(crate) fn payments_in(batch: &Batch) -> usize {
    batch
        .work
        .iter()
        .map(|(_, body)| body.transactions().len())
        .sum()
}

pub(crate) fn outputs_in(batch: &Batch) -> usize {
    batch
        .work
        .iter()
        .flat_map(|(_, body)| body.transactions())
        .map(|transaction| outputs_of(transaction).len())
        .sum()
}

/// Written beside a corpus whose cuts were signed deterministically; an older cache without it
/// names cut ids no rebuilt chain reaches again.
const DETERMINISTIC_MARKER: &str = "deterministic-signatures";

/// Tests run side by side: one builds a cache while the others wait, so none reads a cache that
/// another is replacing.
fn one_cache_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static BUILDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    BUILDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn cache_root(shape: Corpus) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tenrai-corpus-{}-{}-{}-{}-{}",
        shape.network.as_str(),
        shape.spenders,
        shape.cuts,
        shape.blocks_per_cut,
        shape.per_body
    ))
}

fn save(prepared: &Prepared, root: &Path) {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root).expect("the cache directory");
    copy_tree(&prepared.image, &root.join("image"));

    let mut out = Vec::new();
    out.extend_from_slice(&(prepared.batches.len() as u32).to_be_bytes());
    for batch in &prepared.batches {
        out.extend_from_slice(&batch.registration_height.to_be_bytes());
        out.extend_from_slice(&(batch.work.len() as u32).to_be_bytes());
        for (header, body) in &batch.work {
            out.extend_from_slice(&header.encode());
            let encoded = body.encode();
            out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            out.extend_from_slice(&encoded);
        }
    }
    std::fs::write(root.join("corpus"), out).expect("the corpus writes");
    std::fs::write(root.join(DETERMINISTIC_MARKER), b"1").expect("the marker writes");
}

fn load(shape: Corpus, root: &Path) -> Option<Prepared> {
    if !root.join(DETERMINISTIC_MARKER).exists() {
        return None;
    }
    let bytes = std::fs::read(root.join("corpus")).ok()?;
    let (fixture, members) =
        committee_manifest(shape.network, shape.spenders, SEED_ATOMS, SEATS, BOND);
    let limits = fixture
        .manifest
        .build()
        .ok()?
        .0
        .genesis()
        .execution_rules()
        .work_body();

    let mut at = 0_usize;
    let mut take = |count: usize| {
        let slice = bytes.get(at..at + count)?;
        at += count;
        Some(slice.to_vec())
    };
    let count = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
    let mut batches = Vec::with_capacity(count);
    for _ in 0..count {
        let registration_height = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let blocks = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        let mut work = Vec::with_capacity(blocks);
        for _ in 0..blocks {
            let header = WorkHeader::from_bytes(&take(WORK_HEADER_BYTES)?).ok()?;
            let length = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
            let body = WorkBody::from_bytes(&take(length)?, limits).ok()?;
            work.push((header, body));
        }
        batches.push(Batch {
            work,
            registration_height,
        });
    }

    let image = directory("saturated-image");
    copy_tree(&root.join("image"), &image);
    // Rebuild cached state when the chain or storage layout changes.
    if ChainStore::open(&image, &fixture.manifest).is_err() {
        let _ = std::fs::remove_dir_all(&image);
        return None;
    }
    Some(Prepared {
        image,
        fixture,
        members,
        batches,
        payments: shape.payments(),
        prefill_millis: 0,
        sign_millis: 0,
        mine_millis: 0,
        image_bytes: 0,
        batches_bytes: Vec::new(),
        timings: Vec::new(),
    })
}

pub(crate) fn served_image(prepared: &Prepared, shape: Corpus) -> PathBuf {
    let _building = one_cache_at_a_time();
    let cached = cache_root(shape).join("served");
    let marker = cached.join("complete");
    if marker.exists() {
        return cached;
    }
    let build = directory("saturated-served");
    copy_tree(&prepared.image, &build);
    let chain = ChainStore::open(&build, &prepared.fixture.manifest).expect("the image opens");
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &prepared.members);
    let mut node = CutEngine::new(chain, seats).expect("the engine starts");
    use_full_verifier(&mut node, threads());
    for batch in &prepared.batches {
        for (header, body) in &batch.work {
            node.pool_mut()
                .admit_raw_at(batch.registration_height, header.clone(), body.clone())
                .expect("the corpus is valid");
        }
        node.advance_seated_for_test().expect("the cut installs");
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&cached);
    copy_tree(&build, &cached);
    std::fs::write(&marker, b"1").expect("the marker writes");
    let _ = std::fs::remove_dir_all(&build);
    cached
}

pub(crate) fn prepare_cached(shape: Corpus) -> Prepared {
    let _building = one_cache_at_a_time();
    let root = cache_root(shape);
    if let Some(prepared) = load(shape, &root) {
        return prepared;
    }
    let prepared = prepare(shape);
    save(&prepared, &root);
    prepared
}

#[cfg(test)]
#[path = "saturated_tests.rs"]
mod tests;
