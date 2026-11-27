use super::*;
use crate::chain::bootstrap::ChainStore;
use crate::p2p::load_fixture::{funded, funded_for};
use crate::p2p::payments::KeyProfile;
use std::time::Instant;
use tenrai_primitives::Hash384;
use tenrai_traidag::Network;

#[test]
fn every_funded_spender_has_a_genesis_coin() {
    let fixture = funded(8, 1_000_000_000);
    let inputs = seed_inputs(&fixture);
    assert_eq!(inputs.len(), 8, "every spender is funded at genesis");
    let mut owners: Vec<usize> = inputs.iter().map(|input| input.owner).collect();
    owners.sort_unstable();
    owners.dedup();
    assert_eq!(owners.len(), 8, "and each coin belongs to a different one");
    for input in &inputs {
        assert_eq!(input.amount, 1_000_000_000);
    }
}

#[test]
fn value_depth_is_checked_before_a_run_not_during_it() {
    let dust = 1_000_u128;
    let fee = 10_000_u128;
    assert_eq!(
        covers_depth(1_000_000_000_000, fee, dust, 8, 2),
        Some(15_624_998_593),
        "a trillion atoms survives two eight-way rounds and still pays"
    );
    assert_eq!(
        covers_depth(100_000, fee, dust, 8, 2),
        None,
        "a hundred thousand is dust by the second round"
    );
    assert_eq!(
        covers_depth(fee - 1, fee, dust, 8, 1),
        None,
        "an input below the fee cannot be spent at all"
    );
}

#[test]
fn one_round_of_fan_out_runs_through_real_cuts() {
    let path = directory("one-round");
    let fixture = funded(4, 1_000_000_000);
    let (rules, _) = fixture.manifest.build().unwrap();
    let mut node = engine(&path, &fixture);
    node.advance().unwrap();

    let seeds = seed_inputs(&fixture);
    let result = round(
        &mut node,
        rules.genesis(),
        &fixture,
        &seeds,
        Round {
            fanout: 8,
            fee: 10_000,
            keys: KeyProfile::FirstUse,
            blocks_per_cut: 8,
        },
    )
    .unwrap();

    assert_eq!(result.transactions, 4);
    assert_eq!(result.inputs.len(), 32, "four coins split eight ways");
    assert!(result.cuts >= 2, "registration and execution are separate");
    assert!(
        result.fees_paid > 0,
        "the fan-out paid fees, so it really executed"
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_first_use_body_holds_eight_payments() {
    assert_eq!(FIRST_USE_PER_BODY, 8);
}

/// Prices one round of fan-out through the real pipeline at a few sizes.
#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn prefill_throughput() {
    println!(
        "\n{:>9} {:>7} {:>8} {:>7} {:>9} {:>9} {:>9} {:>10}",
        "spenders", "tx", "outputs", "blocks", "cuts", "build ms", "total ms", "tx/s"
    );
    for count in [64_usize, 256, 1_022] {
        let path = directory("throughput");
        let fixture = funded(count, 1_000_000_000_000);
        let (rules, _) = fixture.manifest.build().unwrap();
        let mut node = engine(&path, &fixture);
        node.advance().unwrap();

        let seeds = seed_inputs(&fixture);
        let started = Instant::now();
        let result = round(
            &mut node,
            rules.genesis(),
            &fixture,
            &seeds,
            Round {
                fanout: 8,
                fee: 10_000,
                keys: KeyProfile::FirstUse,
                blocks_per_cut: 8,
            },
        )
        .unwrap();
        let total = started.elapsed();

        println!(
            "{:>9} {:>7} {:>8} {:>7} {:>9} {:>9} {:>9} {:>10}",
            count,
            result.transactions,
            result.inputs.len(),
            result.blocks,
            result.cuts,
            result.millis,
            total.as_millis(),
            u128::try_from(result.transactions).unwrap() * 1_000 / total.as_millis().max(1),
        );
        drop(node);
        let _ = std::fs::remove_dir_all(&path);
    }
}

/// How many payment-carrying blocks fit in one synced install batch.
#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn install_budget_ceiling() {
    println!(
        "\n{:>7} {:>8} {:>9} {:>9} {:>10}",
        "blocks", "tx", "outputs", "ms", "result"
    );
    for blocks in [4_usize, 8, 12, 16, 24, 32] {
        let path = directory("ceiling");
        let fixture = funded(blocks * 8, 1_000_000_000_000);
        let (rules, _) = fixture.manifest.build().unwrap();
        let mut node = engine(&path, &fixture);
        node.advance().unwrap();

        let seeds = seed_inputs(&fixture);
        let started = Instant::now();
        let outcome = round(
            &mut node,
            rules.genesis(),
            &fixture,
            &seeds,
            Round {
                fanout: 8,
                fee: 10_000,
                keys: KeyProfile::FirstUse,
                blocks_per_cut: blocks,
            },
        );
        let millis = started.elapsed().as_millis();
        match outcome {
            Ok(result) => println!(
                "{:>7} {:>8} {:>9} {:>9} {:>10}",
                blocks,
                result.transactions,
                result.inputs.len(),
                millis,
                "installed"
            ),
            Err(error) => println!(
                "{:>7} {:>8} {:>9} {:>9} {:>10}",
                blocks,
                blocks * 8,
                blocks * 64,
                millis,
                format!("{error}")
            ),
        }
        drop(node);
        let _ = std::fs::remove_dir_all(&path);
    }
}

const SPENDERS: usize = 1_022;
const SEED_ATOMS: u128 = 1_000_000_000_000;
const FEE: u128 = 10_000;
const DUST: u128 = 1_000;
const FANOUT: usize = 8;

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn benchmark_fixture_testnet_100() {
    build_fixture(Network::Testnet100);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn benchmark_fixture_release() {
    build_fixture(Network::Development);
}

/// Two eight-way rounds off the genesis coins, then persist and reopen.
fn build_fixture(network: Network) {
    assert!(
        covers_depth(SEED_ATOMS, FEE, DUST, FANOUT as u128, 2).is_some(),
        "the seed does not survive two rounds and a payment"
    );

    let path = directory("fixture");
    let fixture = funded_for(network, SPENDERS, SEED_ATOMS);
    let (rules, _) = fixture.manifest.build().unwrap();
    let mut node = engine(&path, &fixture);
    node.advance().unwrap();

    println!("\n{} fixture", network.as_str());
    if network == Network::Testnet100 {
        let threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4);
        let millis = use_full_verifier(&mut node, threads);
        println!("epoch dataset built on {threads} threads in {millis} ms");
    }

    println!(
        "{:<10} {:>8} {:>9} {:>8} {:>7} {:>9} {:>8}",
        "round", "tx", "outputs", "blocks", "cuts", "ms", "tx/s"
    );
    let mut inputs = seed_inputs(&fixture);
    let mut state_root = Hash384([0; 48]);
    let mut total_cuts = 0_u64;
    let started = Instant::now();
    for (index, keys) in [KeyProfile::FirstUse, KeyProfile::Registered]
        .into_iter()
        .enumerate()
    {
        let result = round(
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
        .expect("the round installs");
        println!(
            "{:<10} {:>8} {:>9} {:>8} {:>7} {:>9} {:>8}",
            index + 1,
            result.transactions,
            result.inputs.len(),
            result.blocks,
            result.cuts,
            result.millis,
            u128::try_from(result.transactions).unwrap() * 1_000 / result.millis.max(1),
        );
        total_cuts += result.cuts;
        state_root = result.state_root;
        inputs = result.inputs;
    }
    let elapsed = started.elapsed();

    let height = node.chain().finalized_head().unwrap().height();
    drop(node);
    let bytes = directory_bytes(&path);

    println!(
        "\n{} independent inputs, {} cuts, height {}, {} s, {} MiB on disk",
        inputs.len(),
        total_cuts,
        height,
        elapsed.as_secs(),
        bytes / (1024 * 1024),
    );
    println!("state root {}", hex(state_root));

    let reopened = ChainStore::open(&path, &fixture.manifest).unwrap();
    let head = reopened.finalized_head().unwrap();
    assert_eq!(
        head.height(),
        height,
        "the fixture reopens where it stopped"
    );
    assert_eq!(head.state_root(), state_root, "and at the same state");
    println!("reopened at height {} with the same root", head.height());

    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

fn hex(hash: Hash384) -> String {
    hash.as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
