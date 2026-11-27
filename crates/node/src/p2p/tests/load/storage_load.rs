use super::load_fixture::{FundedGenesis, funded};
use super::payments::{Funded, KeyProfile, lock_of, payment};
use super::prefill::{directory, directory_bytes, engine, seed_inputs, use_full_verifier};
use super::process_stats;
use crate::chain::engine::CutEngine;
use crate::chain::work_pool::WorkPoolError;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{ParentSet, RewardLock, TxOutput, WireTransaction, WorkBody, WorkHeader};

/// A mainnet cut at 50 blocks per second and 2.5 s per cut.
const BLOCKS: usize = 125;
const MINERS: u8 = 8;
const SEED_ATOMS: u128 = 1_000_000_000_000;
const SENT: u128 = 1_000_000;
const FEE: u128 = 10_000;
/// A spender's previous payment has executed by then.
const SPEND_GAP: usize = 4;

#[derive(Clone, Copy, Debug)]
struct Load {
    cuts: usize,
    blocks: usize,
    payments: usize,
    history_cuts: u64,
}

impl Load {
    fn from_env() -> Self {
        let read = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        Self {
            cuts: read("TENRAI_LOAD_CUTS", 200),
            blocks: read("TENRAI_LOAD_BLOCKS", BLOCKS),
            payments: read("TENRAI_LOAD_PAYMENTS", 0),
            history_cuts: read("TENRAI_LOAD_HISTORY_CUTS", 0) as u64,
        }
    }

    fn spenders(self) -> usize {
        (self.payments * SPEND_GAP).max(1)
    }
}

struct Payer {
    input: Funded,
    first: bool,
}

fn store_directory() -> PathBuf {
    match std::env::var_os("TENRAI_LOAD_DIR") {
        Some(root) => PathBuf::from(root).join(format!(
            "storage-load-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        )),
        None => directory("storage-load"),
    }
}

/// The next `count` payments, signed: each sends to the spender after its own and keeps the
/// change. Several payers may hold coins of one spender.
fn signed_payments(
    engine: &CutEngine,
    fixture: &FundedGenesis,
    payers: &mut [Payer],
    first: usize,
    count: usize,
) -> Vec<WireTransaction> {
    let height = engine.chain().finalized_head().unwrap().height() + 1;
    let profile = engine.chain().rules().at(height);
    let total = payers.len();
    let spenders = payers
        .iter()
        .map(|payer| payer.input.owner)
        .max()
        .map_or(0, |last| last + 1);
    let mut signed = Vec::with_capacity(count);
    for offset in 0..count {
        let position = (first + offset) % total;
        let payer = &payers[position];
        let owner = payer.input.owner;
        let change = payer.input.amount - SENT - FEE;
        let transaction = payment(
            profile,
            &fixture.spenders,
            &payer.input,
            vec![
                TxOutput {
                    amount: SENT,
                    lock: lock_of(&fixture.spenders[(owner + 1) % spenders]),
                },
                TxOutput {
                    amount: change,
                    lock: lock_of(&fixture.spenders[owner]),
                },
            ],
            height,
            if payer.first {
                KeyProfile::FirstUse
            } else {
                KeyProfile::Registered
            },
        );
        payers[position] = Payer {
            input: Funded {
                outpoint: tenrai_traidag::OutPoint {
                    transaction_id: transaction.transaction_id(),
                    output_index: 1,
                },
                amount: change,
                owner,
            },
            first: false,
        };
        signed.push(transaction);
    }
    signed
}

fn pay(
    engine: &mut CutEngine,
    fixture: &FundedGenesis,
    payers: &mut [Payer],
    first: usize,
    count: usize,
) {
    for transaction in signed_payments(engine, fixture, payers, first, count) {
        engine
            .admit_transaction_bytes(&transaction.canonical_bytes())
            .expect("the payment enters the mempool");
    }
}

fn template_body(engine: &CutEngine, payout: SpendLock, limit: usize) -> (u64, WorkBody) {
    let template = engine
        .work_template(payout, limit)
        .expect("the node hands out a template");
    let rules = engine
        .chain()
        .rules()
        .at(template.registration_height)
        .execution_rules();
    let body = WorkBody::from_bytes(&hex::decode(&template.body_hex).unwrap(), rules.work_body())
        .expect("the template body decodes");
    (template.registration_height, body)
}

thread_local! {
    /// What `mine` spent on this thread, for a harness that tells its own work apart from the
    /// node's: block templates, nonces that missed the target, and the admissions that took.
    pub(super) static MINING: std::cell::Cell<[Duration; 3]> =
        const { std::cell::Cell::new([Duration::ZERO; 3]) };
}

fn spent_on(part: usize, since: Instant) {
    MINING.with(|mining| {
        let mut spent = mining.get();
        spent[part] += since.elapsed();
        mining.set(spent);
    });
}

/// Miners side by side all start a cut from the tips it began with.
fn mine(engine: &mut CutEngine, parents: &ParentSet, miner: u8, limit: usize, salt: u64) -> usize {
    let payout = SpendLock::key_mldsa65([miner; 40]).unwrap();
    let templating = Instant::now();
    let (registration_height, leased) = template_body(engine, payout, limit);
    spent_on(0, templating);
    let rules = engine
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let body = WorkBody::new(
        parents.clone(),
        leased.transactions().to_vec(),
        rules.work_body(),
    )
    .expect("the body fits the limits");
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    let anchor = engine.work_anchor().expect("an anchor");
    let mut extra = [0_u8; 32];
    extra[..8].copy_from_slice(&salt.to_be_bytes());
    for nonce in 0_u32.. {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::from_bytes(*payout.as_bytes()).unwrap(),
            nonce_bytes,
            extra,
        )
        .unwrap();
        let trying = Instant::now();
        match engine
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => {
                spent_on(2, trying);
                return body.transactions().len();
            }
            Err(WorkPoolError::Registration(_)) => spent_on(1, trying),
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    unreachable!()
}

fn percentile(sorted: &[Duration], hundredths: usize) -> u128 {
    sorted
        .get((sorted.len() * hundredths / 100).min(sorted.len().saturating_sub(1)))
        .map_or(0, Duration::as_millis)
}

#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn storage_load() {
    let load = Load::from_env();
    let fixture = funded(load.spenders(), SEED_ATOMS);
    let path = store_directory();
    let mut node = engine(&path, &fixture);
    node.keep_state_history_cuts(load.history_cuts);
    node.advance_seated_for_test()
        .expect("the first cut installs");
    // Four threads leave the rest of the machine to what else runs on it.
    let dataset_millis = use_full_verifier(&mut node, 4);

    let mut payers: Vec<Payer> = seed_inputs(&fixture)
        .into_iter()
        .map(|input| Payer { input, first: true })
        .collect();
    payers.sort_by_key(|payer| payer.input.owner);

    let before = process_stats::sample().unwrap_or_default();
    let started = Instant::now();
    let mut ingest = 0_u64;
    let mut records = 0_u64;
    let mut installs = Vec::with_capacity(load.cuts);
    let mut builds = Vec::with_capacity(load.cuts);
    let mut paid = 0_usize;
    let mut salt = 0_u64;
    for cut in 0..load.cuts {
        if load.payments > 0 {
            pay(
                &mut node,
                &fixture,
                &mut payers,
                cut * load.payments,
                load.payments,
            );
        }
        let per_body = load.payments.div_ceil(load.blocks);
        let (_, tips) = template_body(&node, SpendLock::key_mldsa65([0; 40]).unwrap(), 0);
        for block in 0..load.blocks {
            salt += 1;
            paid += mine(
                &mut node,
                tips.parents(),
                (block % MINERS as usize) as u8,
                per_body,
                salt,
            );
        }
        let outcome = node.advance_seated_for_test().expect("the cut installs");
        ingest += outcome.batch.bytes();
        records += outcome.batch.records();
        installs.push(outcome.timing.install);
        builds.push(outcome.timing.build);
    }
    let elapsed = started.elapsed();
    let head = node.chain().finalized_head().unwrap().height();
    let used = process_stats::sample().unwrap_or_default().since(before);
    let store = node.chain().store();
    store
        .flush_and_compact_for_measurement()
        .expect("the store flushes and compacts");
    let wal = store
        .rocks_property("rocksdb.dbstats")
        .and_then(|stats| {
            stats
                .lines()
                .find(|line| line.starts_with("Cumulative WAL"))
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let settled = process_stats::sample().unwrap_or_default().since(before);
    drop(node);

    installs.sort_unstable();
    builds.sort_unstable();
    println!(
        "load {load:?} head {head} dataset {dataset_millis} ms run {:.1} s",
        elapsed.as_secs_f64()
    );
    println!(
        "batches {:.1} MiB ({:.0} KiB per cut, {} records per cut), placed payments {paid}",
        ingest as f64 / 1_048_576.0,
        ingest as f64 / 1024.0 / load.cuts as f64,
        records / load.cuts as u64,
    );
    println!(
        "install ms p50 {} p90 {} max {}; build ms p50 {} p90 {}",
        percentile(&installs, 50),
        percentile(&installs, 90),
        percentile(&installs, 100),
        percentile(&builds, 50),
        percentile(&builds, 90),
    );
    println!(
        "process cpu {:.1} s, read {:.1} MiB in {} calls, write {:.1} MiB in {} calls",
        used.cpu_millis as f64 / 1000.0,
        used.read_bytes as f64 / 1_048_576.0,
        used.read_operations,
        used.write_bytes as f64 / 1_048_576.0,
        used.write_operations,
    );
    println!(
        "after one flush and compaction of everything: write {:.1} MiB in total; {wal}",
        settled.write_bytes as f64 / 1_048_576.0,
    );
    println!(
        "store {} ({:.1} MiB on disk)",
        path.display(),
        directory_bytes(&path) as f64 / 1_048_576.0
    );
}

#[path = "private_load.rs"]
mod private_load;

#[path = "snapshot_scale.rs"]
mod snapshot_scale;
