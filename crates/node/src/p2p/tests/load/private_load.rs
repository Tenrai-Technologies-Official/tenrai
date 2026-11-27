//! Measure cut installation and follower verification with transparent and TSP-2 load.
//! Prove the private statements before timing. `TENRAI_LOAD_CORPUS` can reuse proofs
//! and the anchor store. `TENRAI_LOAD_DIR` keeps the working stores.

use super::*;
use crate::chain::engine::CutOutcome;
use crate::chain::private_stage::PrivateItemAdmission;
use crate::chain::private_tests::{
    ACTIVATION, account, anchor, balanced, open, paths, prove, scanned, signed,
};
use crate::identity::private_file::install_private_file;
use crate::p2p::payments::{MAX_OUTPUTS, fan_out, outputs_of};
use crate::p2p::prefill::{build_dataset, share_dataset};
use rand_core::OsRng;
use std::collections::BTreeMap;
use std::path::Path;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::params::consensus::WORK_TRANSACTIONS;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass};
use tenrai_traidag::tsp2::profile::{TSP2_MAX_TRANSFERS_PER_CUT, Tsp2Profile};
use tenrai_traidag::tsp2::wallet::{
    Tsp2EnterPlan, Tsp2ExitPlan, Tsp2RecipientPath, Tsp2TransferPlan, Tsp2WalletAccount,
    Tsp2WalletAnchor, Tsp2WalletNotes,
};
use tenrai_traidag::{ManifestUpgrade, PaymentRules};

#[path = "private_load_cases.rs"]
mod load;

/// What every funded output holds: payers pay from it for the whole run, depositors enter it.
const FUNDING: u128 = 10_000_000_000;
const FIRST_NOTE: u128 = 3_000_000_000;
const TRANSFERRED: u128 = 1_000_000_000;
/// Cuts a statement stays valid for after its anchor; the run takes far fewer.
const VALIDITY: u64 = 600;
const SENDER_ENTROPY: [u8; 32] = [0x61; 32];
const RECEIVER_ENTROPY: [u8; 32] = [0x62; 32];
const CLASSES: [Tsp2StatementClass; 3] = [
    Tsp2StatementClass::Enter,
    Tsp2StatementClass::Transfer,
    Tsp2StatementClass::Exit,
];

#[derive(Clone, Copy, Debug)]
struct PrivateLoad {
    cuts: usize,
    blocks: usize,
    payments: usize,
    payers: usize,
    statements: usize,
}

impl PrivateLoad {
    fn from_env() -> Self {
        let read = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let limit = TSP2_MAX_TRANSFERS_PER_CUT as usize;
        let statements = read("TENRAI_LOAD_PRIVATE", limit);
        assert!(
            (1..=limit).contains(&statements),
            "a cut runs at most {limit} private statements"
        );
        let payments = read("TENRAI_LOAD_PAYMENTS", 50);
        let payers = read("TENRAI_LOAD_PAYERS", payments * SPEND_GAP);
        Self {
            cuts: read("TENRAI_LOAD_CUTS", 16),
            blocks: read("TENRAI_LOAD_BLOCKS", BLOCKS),
            payments,
            payers,
            statements,
        }
    }

    /// What the saved stores and statements depend on.
    fn fixture(self) -> String {
        format!(
            "payers {} cuts {} statements {}",
            self.payers, self.cuts, self.statements
        )
    }

    /// The classes of the measured statements, in the order they run.
    fn classes(self) -> Vec<Tsp2StatementClass> {
        (0..self.cuts * self.statements)
            .map(|index| CLASSES[index % CLASSES.len()])
            .collect()
    }
}

/// What the cuts of one kind took.
#[derive(Default)]
struct Kind {
    payments: Vec<Duration>,
    blocks: Vec<Duration>,
    builds: Vec<Duration>,
    certifies: Vec<Duration>,
    installs: Vec<Duration>,
    follows: Vec<Duration>,
    placed: usize,
    fetched: u64,
    cpu_millis: u64,
    read_bytes: u64,
    write_bytes: u64,
    rss_bytes: u64,
}

impl Kind {
    fn cuts(&self) -> u64 {
        self.builds.len() as u64
    }
}

/// p50, p90 and the maximum, in milliseconds.
fn spread(values: &[Duration]) -> String {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let at = |hundredths: usize| {
        sorted
            .get((sorted.len() * hundredths / 100).min(sorted.len().saturating_sub(1)))
            .map_or(0.0, |value| value.as_secs_f64() * 1000.0)
    };
    format!(
        "p50 {:>7.1} p90 {:>7.1} max {:>7.1}",
        at(50),
        at(90),
        at(100)
    )
}

fn depositor(fixture: &FundedGenesis, input: &Funded) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes(*fixture.spenders[input.owner].seed.as_bytes())
}

/// A proven ENTER of `input` into two notes of `recipient`, signed by the input's owner.
fn enter(
    node: &CutEngine,
    anchor: &Tsp2WalletAnchor,
    recipient: &Tsp2RecipientPath,
    input: &Funded,
    owner: &MlDsa65KeygenSeed,
) -> Vec<u8> {
    let profile = Tsp2Profile::release();
    let height = anchor.height();
    let fee = profile.transfer_fee_atoms();
    let payments =
        PaymentRules::from_execution_rules(node.chain().rules().at(height + 1).execution_rules());
    let limits = payments.ledger().transaction_limits();
    let enter = anchor
        .prepare_enter(
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2EnterPlan {
                inputs: &[(input.outpoint, input.amount)],
                notes: &[
                    (recipient, FIRST_NOTE),
                    (recipient, input.amount - fee - FIRST_NOTE),
                ],
                valid_from_height: height + 1,
                valid_until_height: height + VALIDITY,
            },
            &mut OsRng,
        )
        .unwrap();
    let rules_hash = payments
        .signed_ledger_hash(enter.statement().prefix().protocol_version)
        .unwrap();
    let transaction = signed(
        enter.transaction_body(rules_hash, limits).unwrap(),
        owner,
        input.amount,
        limits,
    );
    enter
        .frame(transaction, prove(enter.prover_input()))
        .unwrap()
}

/// A proven transfer of two of the sender's notes: part to the receiver, the rest back.
fn transfer(
    wallet: &Tsp2WalletNotes,
    sender: &Tsp2WalletAccount,
    anchor: &Tsp2WalletAnchor,
    recipients: &[Tsp2RecipientPath],
    sources: [u64; 2],
) -> Vec<u8> {
    let profile = Tsp2Profile::release();
    let height = anchor.height();
    let transfer = wallet
        .prepare_transfer(
            sender,
            anchor,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2TransferPlan {
                sources,
                sender: &recipients[0],
                receiver: &recipients[1],
                amount_atoms: TRANSFERRED,
                valid_from_height: height + 1,
                valid_until_height: height + VALIDITY,
            },
            &mut OsRng,
        )
        .unwrap();
    transfer.artifact(prove(transfer.prover_input())).unwrap()
}

/// A proven EXIT that pays one of the sender's notes out to a transparent output.
fn exit(
    wallet: &Tsp2WalletNotes,
    sender: &Tsp2WalletAccount,
    anchor: &Tsp2WalletAnchor,
    recipient: &Tsp2RecipientPath,
    source: u64,
) -> Vec<u8> {
    let profile = Tsp2Profile::release();
    let height = anchor.height();
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    let exit = wallet
        .prepare_exit(
            sender,
            anchor,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2ExitPlan {
                sources: &[source],
                sender: recipient,
                destination,
                valid_from_height: height + 1,
                valid_until_height: height + VALIDITY,
            },
            &mut OsRng,
        )
        .unwrap();
    exit.frame(prove(exit.prover_input())).unwrap()
}

/// Pools a statement as the API does: verified before it is taken.
fn admit(node: &CutEngine, class: Tsp2StatementClass, bytes: &[u8]) {
    match class {
        Tsp2StatementClass::Enter => node.admit_private_enter(bytes),
        Tsp2StatementClass::Transfer => node.admit_private_transfer(bytes),
        Tsp2StatementClass::Exit => node.admit_private_exit(bytes),
    }
    .expect("the statement verifies");
}

/// The follower takes the cut as a peer hands it over: first the items it names, each as the
/// canonical bytes the leader serves and verified on arrival, then the cut. Returns the bytes it
/// fetched and the time the cut took.
fn follow(
    leader: &CutEngine,
    follower: &mut CutEngine,
    outcome: &CutOutcome,
    verified: &mut BTreeMap<Tsp2StatementClass, Vec<Duration>>,
) -> (u64, Duration) {
    let mut fetched = 0;
    for id in outcome.payload.private.ids() {
        let bytes = leader
            .private_item(id)
            .unwrap()
            .expect("the leader serves what it ran");
        fetched += bytes.len() as u64;
        let started = Instant::now();
        assert_eq!(
            follower.admit_private_item(id, &bytes),
            PrivateItemAdmission::Admitted,
            "{id:?}"
        );
        if let Tsp2ItemId::Statement(statement) = id {
            verified
                .entry(statement.class)
                .or_default()
                .push(started.elapsed());
        }
    }
    let started = Instant::now();
    let followed = follower
        .apply_certified_cut(outcome.payload.clone())
        .unwrap();
    assert_eq!(
        followed.head, outcome.head,
        "the follower reaches the leader's head"
    );
    (fetched, started.elapsed())
}

/// Takes the signed payments of a cut into the mempool.
fn admit_payments(leader: &mut CutEngine, signed: &[WireTransaction]) {
    for transaction in signed {
        leader
            .admit_transaction_bytes(&transaction.canonical_bytes())
            .expect("the payment enters the mempool");
    }
}

/// The blocks of a cut, carrying what the mempool holds. Returns the transactions they placed.
fn mine_blocks(
    leader: &mut CutEngine,
    load: PrivateLoad,
    per_body: usize,
    salt: &mut u64,
) -> usize {
    let (_, tips) = template_body(leader, SpendLock::key_mldsa65([0; 40]).unwrap(), 0);
    let mut placed = 0;
    for block in 0..load.blocks {
        *salt += 1;
        placed += mine(
            leader,
            tips.parents(),
            (block % MINERS as usize) as u8,
            per_body,
            *salt,
        );
    }
    placed
}

/// Splits the payers' coins when a cut needs more of them than the genesis could fund: a coin
/// pays again only once its last payment has executed. Both nodes follow the cuts this takes.
fn fan_out_payers(
    leader: &mut CutEngine,
    follower: &mut CutEngine,
    fixture: &FundedGenesis,
    load: PrivateLoad,
    payers: Vec<Payer>,
    salt: &mut u64,
) -> Vec<Payer> {
    let needed = load.payments * SPEND_GAP;
    if payers.is_empty() || payers.len() >= needed {
        return payers;
    }
    let fanout = needed.div_ceil(payers.len());
    assert!(
        fanout <= MAX_OUTPUTS,
        "one round splits a coin into at most {MAX_OUTPUTS} outputs"
    );
    let height = leader.chain().finalized_head().unwrap().height() + 1;
    let profile = leader.chain().rules().at(height);
    let mut split = Vec::with_capacity(payers.len() * fanout);
    let mut signed = Vec::with_capacity(payers.len());
    for payer in &payers {
        let keys = if payer.first {
            KeyProfile::FirstUse
        } else {
            KeyProfile::Registered
        };
        let transaction = fan_out(profile, &fixture.spenders, &payer.input, fanout, FEE, keys);
        for (index, amount) in outputs_of(&transaction) {
            split.push(Payer {
                input: Funded {
                    outpoint: tenrai_traidag::OutPoint {
                        transaction_id: transaction.transaction_id(),
                        output_index: index,
                    },
                    amount,
                    owner: payer.input.owner,
                },
                first: false,
            });
        }
        signed.push(transaction);
    }
    let mut setup = BTreeMap::new();
    for chunk in signed.chunks(load.blocks * WORK_TRANSACTIONS as usize) {
        admit_payments(leader, chunk);
        mine_blocks(leader, load, WORK_TRANSACTIONS as usize, salt);
        let outcome = leader.advance_detailed().unwrap();
        follow(leader, follower, &outcome, &mut setup);
    }
    // The cuts until the outputs can be spent and the keys are registered.
    for _ in 0..SPEND_GAP {
        let outcome = leader.advance_detailed().unwrap();
        follow(leader, follower, &outcome, &mut setup);
    }
    split
}

fn report(label: &str, kind: &Kind) {
    let cuts = kind.cuts().max(1);
    println!(
        "{label}: {} cuts, {} payments placed",
        kind.cuts(),
        kind.placed
    );
    println!("  leader payments ms {}", spread(&kind.payments));
    println!("  leader blocks   ms {}", spread(&kind.blocks));
    println!("  leader build    ms {}", spread(&kind.builds));
    println!("  leader certify  ms {}", spread(&kind.certifies));
    println!("  leader install  ms {}", spread(&kind.installs));
    println!("  follower cut    ms {}", spread(&kind.follows));
    println!(
        "  both nodes per cut: cpu {:.0} ms, write {:.0} KiB, read {:.0} KiB; largest working set {:.0} MiB",
        kind.cpu_millis as f64 / cuts as f64,
        kind.write_bytes as f64 / 1024.0 / cuts as f64,
        kind.read_bytes as f64 / 1024.0 / cuts as f64,
        kind.rss_bytes as f64 / 1_048_576.0,
    );
    if kind.fetched > 0 {
        println!(
            "  the follower fetched {:.0} KiB of items per cut",
            kind.fetched as f64 / 1024.0 / cuts as f64
        );
    }
}

/// One measured cut, in the order it ran.
struct Measured {
    height: u64,
    private: bool,
    build: Duration,
    install: Duration,
    follow: Duration,
    write_bytes: u64,
    unix_millis: u128,
}

/// Copies a store. Its key files are written private to this user again, as the node requires;
/// a plain copy would inherit the access rules of the directory.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "key")
        {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert!(
                install_private_file(&target, &bytes).unwrap(),
                "the copy is new"
            );
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

const fn class_name(class: Tsp2StatementClass) -> &'static str {
    match class {
        Tsp2StatementClass::Enter => "enter",
        Tsp2StatementClass::Transfer => "transfer",
        Tsp2StatementClass::Exit => "exit",
    }
}

fn save_statements(directory: &Path, corpus: &[(Tsp2StatementClass, Vec<u8>)]) {
    let statements = directory.join("statements");
    std::fs::create_dir_all(&statements).unwrap();
    for (index, (class, bytes)) in corpus.iter().enumerate() {
        std::fs::write(
            statements.join(format!("{index:04}-{}.bin", class_name(*class))),
            bytes,
        )
        .unwrap();
    }
}

fn saved_statements(directory: &Path) -> Vec<(Tsp2StatementClass, Vec<u8>)> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(directory.join("statements"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or_default()
                .to_owned();
            let class = CLASSES
                .into_iter()
                .find(|class| name.ends_with(class_name(*class)))
                .expect("the file names its class");
            (class, std::fs::read(&path).unwrap())
        })
        .collect()
}
