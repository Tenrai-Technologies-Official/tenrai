use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn the_corpus_arithmetic_matches_the_profile_budget() {
    let shape = Corpus::saturated();
    assert_eq!(
        shape.cuts * shape.blocks_per_cut,
        6_000,
        "100 Work/s for 60 s"
    );
    assert_eq!(shape.payments(), 60_000, "1000 payments/s for 60 s");
    let budget = tenrai_traidag::consensus_profile::canonical::batch_limits(
        tenrai_traidag::consensus_profile::canonical::operating_work(
            tenrai_traidag::Network::Testnet100,
        ),
    )
    .2;
    assert_eq!(
        2 * shape.blocks_per_cut * shape.per_body,
        budget as usize,
        "a cut at the nominal rate fills half the authorization budget"
    );
    assert!(
        SPENDERS * 8 * 8 >= shape.payments(),
        "the prefill covers the whole stream"
    );
}

/// Pre-mined corpus work names the cut ids of the pass that mined it; a chain built again
/// from the same inputs must reach the very same ids, or that work no longer fits it.
#[test]
fn a_test_chain_built_twice_keeps_its_cut_ids() {
    let (fixture, members) = committee_manifest(Network::Testnet100, 1, SEED_ATOMS, 4, BOND);
    let build = || {
        let store = directory("rebuilt-cut-ids");
        let chain = ChainStore::open(&store, &fixture.manifest).expect("the store opens");
        let seats: Vec<CommitteeSeat> = seats_of(&chain, &members);
        let mut node = CutEngine::new(chain, seats).expect("the engine starts");
        let ids = (0..3)
            .map(|_| {
                node.advance_seated_for_test().expect("the cut installs");
                node.chain().finalized_head().unwrap().cut_id()
            })
            .collect::<Vec<_>>();
        drop(node);
        let _ = std::fs::remove_dir_all(&store);
        ids
    };
    assert_eq!(build(), build());
}

#[test]
#[ignore = "builds the production TenQ dataset; run with --release --ignored"]
fn a_small_corpus_is_anchor_correct_and_installs() {
    let prepared = prepare(Corpus::small());
    assert_eq!(prepared.batches.len(), 3);
    assert_eq!(prepared.payments, 12);
    for batch in &prepared.batches {
        assert_eq!(batch.work.len(), 2);
        assert_eq!(payments_in(batch), 4);
        assert_eq!(outputs_in(batch), 8, "one input, two outputs each");
    }

    let heights: Vec<u64> = prepared
        .batches
        .iter()
        .map(|batch| batch.registration_height)
        .collect();
    for pair in heights.windows(2) {
        assert_eq!(pair[1], pair[0] + 1, "one batch per cut");
    }

    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
#[ignore = "builds the production TenQ dataset; run with --release --ignored"]
fn a_replayed_corpus_reaches_the_same_head_as_the_generation_pass() {
    let prepared = prepare(Corpus::small());
    let replay = directory("saturated-replay");
    copy_tree(&prepared.image, &replay);

    let chain = ChainStore::open(&replay, &prepared.fixture.manifest).expect("the image opens");
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &prepared.members);
    let mut node = CutEngine::new(chain, seats).expect("the engine starts");

    for batch in &prepared.batches {
        for (header, body) in &batch.work {
            node.pool_mut()
                .admit_raw_at(batch.registration_height, header.clone(), body.clone())
                .expect("the corpus is valid against this anchor");
        }
        node.advance_seated_for_test()
            .expect("the replayed cut installs");
    }

    let head = node.chain().finalized_head().unwrap();
    assert_eq!(
        head.height(),
        prepared.batches.last().unwrap().registration_height,
        "the replay ends where the generation pass did"
    );

    drop(node);
    let _ = std::fs::remove_dir_all(&replay);
    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn install_batch_footprint() {
    println!(
        "
{:>8} {:>8} {:>12} {:>12} {:>14}",
        "blocks", "auth", "bodies", "batch", "per auth"
    );
    for blocks in [16_usize, 32, 48, 64] {
        let mut shape = Corpus::small();
        shape.spenders = 200;
        shape.cuts = 2;
        shape.blocks_per_cut = blocks;
        shape.per_body = 10;

        let prepared = prepare(shape);
        let auth = blocks * 10;
        let bodies: usize = prepared.batches[0]
            .work
            .iter()
            .map(|(_, body)| body.encode().len())
            .sum();
        let batch = *prepared.batches_bytes.last().unwrap();
        println!(
            "{:>8} {:>8} {:>12} {:>12} {:>14}",
            blocks,
            auth,
            bodies,
            batch,
            batch as usize / auth,
        );
        let _ = std::fs::remove_dir_all(&prepared.image);
    }
}

#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn full_cut_phase_costs() {
    let mut shape = Corpus::saturated();
    shape.cuts = 6;
    let prepared = prepare(shape);

    println!(
        "
{:>6} {:>10} {:>10} {:>10} {:>10} {:>12}",
        "cut", "build ms", "certify", "install", "total", "batch bytes"
    );
    for (index, timing) in prepared.timings.iter().enumerate() {
        let total = timing.build + timing.certify + timing.install;
        println!(
            "{:>6} {:>10} {:>10} {:>10} {:>10} {:>12}",
            index,
            timing.build.as_millis(),
            timing.certify.as_millis(),
            timing.install.as_millis(),
            total.as_millis(),
            prepared.batches_bytes[index],
        );
    }
    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
#[ignore = "measurement; run with --release --ignored"]
fn the_node_still_answers_while_a_cut_is_being_built() {
    use crate::p2p::host::NodeHost;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // The development network, whose validator produces cuts with `NodeHost::produce`.
    let shape = Corpus::small();
    let (fixture, members) = crate::p2p::load_fixture::committee_manifest(
        tenrai_traidag::Network::Development,
        shape.spenders,
        1_000_000_000_000,
        SEATS,
        tenrai_primitives::params::staking::MIN_VALIDATOR_SELF_BOND_ATOMS,
    );
    let path = directory("shared-lock");
    let chain = ChainStore::open(&path, &fixture.manifest).expect("the store opens");
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &members);
    let engine = Arc::new(EngineLock::new(
        CutEngine::new(chain, seats).expect("the engine starts"),
    ));
    let host = NodeHost::new(engine.clone());
    host.produce().expect("a first cut");

    let building = host.clone();
    let worker = std::thread::spawn(move || building.produce());

    let started = Instant::now();
    let mut served = 0_usize;
    while started.elapsed() < Duration::from_millis(200) {
        if host.head().is_ok() {
            served += 1;
        }
    }
    worker.join().expect("the builder finishes").expect("a cut");

    assert!(
        served > 0,
        "a peer read must not block behind the build phase"
    );

    drop(host);
    let _ = std::fs::remove_dir_all(&path);
}
