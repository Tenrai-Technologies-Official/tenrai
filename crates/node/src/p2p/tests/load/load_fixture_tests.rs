use super::*;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{CommitteeSeat, CutEngine};
use tenrai_primitives::params::staking::MIN_VALIDATOR_SELF_BOND_ATOMS;

#[test]
fn a_funded_manifest_builds_and_every_spender_is_distinct() {
    let funded = funded(8, 1_000_000);
    assert_eq!(funded.spenders.len(), 8);
    let mut addresses: Vec<&str> = funded
        .spenders
        .iter()
        .map(|spender| spender.address.as_str())
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    assert_eq!(addresses.len(), 8, "no two spenders share an address");

    let (rules, genesis) = funded.manifest.build().expect("the genesis builds");
    assert_eq!(
        rules.genesis().execution_rules().chain_id(),
        genesis.descriptor().chain_id()
    );
}

#[test]
fn a_funded_address_is_spendable_by_its_own_key() {
    let funded = funded(2, 1_000_000);
    for spender in &funded.spenders {
        let public = spender.seed.public_key();
        let address = Address::parse_for_network(&spender.address, AddressNetwork::Development)
            .expect("the address parses");
        assert_eq!(address.lock(), SpendLock::for_mldsa65(&public.to_bytes()));

        let signature = spender
            .seed
            .sign(b"load fixture", b"tenrai-load", [3; 32])
            .expect("the key signs");
        assert!(
            public
                .verify(b"load fixture", b"tenrai-load", &signature)
                .is_ok(),
            "the generator can spend it"
        );
    }
}

#[test]
fn the_production_manifest_is_left_alone() {
    let production = GenesisManifest::from_json(DEVELOPMENT_MANIFEST).expect("it parses");
    let (_, before) = production.build().expect("it builds");
    let (_, after) = funded(4, 1_000_000)
        .manifest
        .build()
        .expect("the funded one builds");
    assert_ne!(
        before.descriptor().finalized_head().state_root(),
        after.descriptor().finalized_head().state_root()
    );
}

#[test]
fn the_testnet_hundred_fixture_builds_on_its_own_profile() {
    let fixture = funded_for(Network::Testnet100, 4, 1_000_000_000);
    let (rules, _) = fixture.manifest.build().expect("the genesis builds");
    assert_eq!(fixture.manifest.difficulty_calibration.starting_bps, 100);
    assert_eq!(
        fixture
            .manifest
            .difficulty_calibration
            .aggregate_hashes_per_second,
        1_600
    );
    assert_eq!(
        rules
            .genesis()
            .operating_work()
            .rate()
            .work_blocks_per_second(),
        100
    );
    assert_eq!(
        rules.genesis().execution_limits().max_authorizations,
        3_000,
        "twice the 1,500 of a nominal Testnet100 cut"
    );
    for spender in &fixture.spenders {
        assert!(
            spender.address.starts_with("ttrai"),
            "testnet addresses, not development ones: {}",
            spender.address
        );
    }
}

#[test]
fn the_two_networks_are_different_chains() {
    let development = funded(2, 1_000_000_000).manifest.build().unwrap().1;
    let hundred = funded_for(Network::Testnet100, 2, 1_000_000_000)
        .manifest
        .build()
        .unwrap()
        .1;
    assert_ne!(
        development.descriptor().finalized_head().state_root(),
        hundred.descriptor().finalized_head().state_root()
    );
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn funded_genesis_generation_cost() {
    println!(
        "\n{:>8} {:>12} {:>14} {:>14} {:>14}",
        "spenders", "keygen ms", "manifest ms", "manifest kB", "genesis ms"
    );
    for count in [100_usize, 500, 1_000, 1_022] {
        let funded = funded_for(Network::Testnet100, count, 1_000_000_000);
        let started = Instant::now();
        let _ = funded.manifest.build().expect("the genesis builds");
        println!(
            "{:>8} {:>12} {:>14} {:>14} {:>14}",
            count,
            funded.keygen_millis,
            funded.manifest_millis,
            funded.manifest_bytes / 1024,
            started.elapsed().as_millis(),
        );
    }
}

fn committee_chain(label: &str, seats: usize) -> (ChainStore, Vec<Validator>, std::path::PathBuf) {
    let (fixture, members) = committee_manifest(
        Network::Development,
        4,
        1_000_000_000,
        seats,
        MIN_VALIDATOR_SELF_BOND_ATOMS,
    );
    let path = std::env::temp_dir().join(format!(
        "tenrai-committee-{label}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let chain = ChainStore::open(&path, &fixture.manifest).expect("the store opens");
    (chain, members, path)
}

#[test]
fn a_sixty_four_seat_committee_crosses_quorum_at_forty_three() {
    let (chain, members, path) = committee_chain("quorum", 64);
    let seats = seats_of(&chain, &members);
    assert_eq!(seats.len(), 64, "every validator found its seat");

    let mut indices: Vec<u32> = seats.iter().map(|seat| seat.signer_index).collect();
    indices.sort_unstable();
    indices.dedup();
    assert_eq!(indices.len(), 64, "no two seats share an index");

    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let committee = view.active_committee().unwrap();
    let bond = MIN_VALIDATOR_SELF_BOND_ATOMS;
    let signers = committee.quorum_weight().div_ceil(bond);
    assert_eq!(signers, 43, "64 equal seats cross quorum at 43 signers");

    let quorum: Vec<CommitteeSeat> = seats.into_iter().take(43).collect();
    let mut node = CutEngine::new(chain, quorum).expect("the engine starts");
    assert_eq!(node.advance().expect("43 of 64 certify").height(), 1);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn one_signer_below_quorum_cannot_certify() {
    let (chain, members, path) = committee_chain("short", 64);
    let seats: Vec<CommitteeSeat> = seats_of(&chain, &members).into_iter().take(42).collect();

    let mut node = CutEngine::new(chain, seats).expect("the engine starts");
    assert!(node.advance().is_err(), "42 of 64 is below quorum");

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_whole_committee_can_certify_the_largest_valid_certificate() {
    let (chain, members, path) = committee_chain("maximum", 64);
    let seats = seats_of(&chain, &members);
    let mut node = CutEngine::new(chain, seats).expect("the engine starts");
    assert_eq!(node.advance().expect("64 of 64 certify").height(), 1);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn funding_past_the_treasury_takes_the_rest_from_the_next_allocation_and_keeps_the_supply() {
    let (spenders, seats) = (958, 64);
    let bonds = seats as u128 * MIN_VALIDATOR_SELF_BOND_ATOMS;
    let amount = (genesis_funds() - bonds) / spenders as u128;
    let treasury = GenesisManifest::from_json(DEVELOPMENT_MANIFEST)
        .unwrap()
        .allocations
        .iter()
        .map(|entry| entry.amount)
        .max()
        .unwrap();
    assert!(
        amount * spenders as u128 + bonds > treasury,
        "more than the treasury alone"
    );
    let (fixture, _) = committee_manifest(
        Network::Development,
        spenders,
        amount,
        seats,
        MIN_VALIDATOR_SELF_BOND_ATOMS,
    );
    fixture.manifest.build().expect("the genesis builds");
    let amounts = fixture
        .manifest
        .allocations
        .iter()
        .map(|entry| entry.amount)
        .collect::<Vec<_>>();
    assert_eq!(
        amounts.iter().sum::<u128>(),
        tenrai_primitives::params::economics::DEVELOPER_ALLOCATION_ATOMS,
        "the supply does not move"
    );
    assert!(amounts.iter().all(|amount| *amount >= 1));
}
