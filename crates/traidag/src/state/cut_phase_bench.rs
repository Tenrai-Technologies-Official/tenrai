use super::payment_test_support::{
    anchor_for, empty_key_registry, limits, output, payment_batch, rules, signed_payment,
};
use super::register_payment;
use crate::daa::OperatingWorkProfile;
use crate::pos::PosMemoryNodeStore;
use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, Vote, VoteBody, VotePhase,
};
use crate::{
    OutPoint, PosState, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource, WireTransaction,
};
use std::time::{Duration, Instant};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};

#[derive(Clone, Copy)]
struct Shape {
    label: &'static str,
    profile: OperatingWorkProfile,
}

const SHAPES: [Shape; 2] = [
    Shape {
        label: "mainnet",
        profile: OperatingWorkProfile::release(),
    },
    Shape {
        label: "testnet100",
        profile: OperatingWorkProfile::testnet_100(),
    },
];

impl Shape {
    fn cut_millis(self) -> u64 {
        u64::from(self.profile.rate().target_cut_interval_millis())
    }

    fn payments_per_cut(self) -> usize {
        let expected = self
            .profile
            .expected_transactions_per_cut()
            .expect("benchmark profile must define transaction capacity");
        assert_eq!(expected.denominator(), 1);
        usize::try_from(expected.numerator()).expect("benchmark payment count fits usize")
    }

    fn target_transactions_per_second(self) -> u64 {
        self.profile
            .target_transactions_per_second()
            .expect("benchmark profile must define transaction capacity")
    }
}

fn spender(index: u32) -> MlDsa65KeygenSeed {
    let mut seed = [0_u8; 32];
    seed[..4].copy_from_slice(&index.to_be_bytes());
    seed[4] = 0xa5;
    MlDsa65KeygenSeed::from_bytes(seed)
}

fn funding(index: u32, key: &MlDsa65KeygenSeed) -> UtxoRecord {
    let mut transaction_id = [0_u8; 48];
    transaction_id[..4].copy_from_slice(&index.to_be_bytes());
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384(transaction_id),
            output_index: 0,
        },
        1_000_000,
        SpendLock::for_mldsa65(key.public_key().as_bytes()),
        0,
        UtxoSource::Genesis,
    )
    .unwrap()
}

fn funded_map(
    count: u32,
) -> (
    UtxoMap,
    UtxoMemoryNodeStore,
    Vec<(MlDsa65KeygenSeed, UtxoRecord)>,
) {
    let mut map = UtxoMap::empty();
    let mut store = UtxoMemoryNodeStore::default();
    let mut owners = Vec::with_capacity(count as usize);
    for index in 0..count {
        let key = spender(index);
        let record = funding(index, &key);
        let update = map.insert(&store, record).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
        owners.push((key, record));
    }
    (map, store, owners)
}

fn certificate_of(size: u32) -> (ActiveCommittee, Certificate) {
    let chain_id = Hash384([0x11; 48]);
    let keys: Vec<MlDsa65KeygenSeed> = (0..size)
        .map(|index| {
            let mut seed = [0_u8; 32];
            seed[..4].copy_from_slice(&index.to_be_bytes());
            seed[4] = 0xc7;
            MlDsa65KeygenSeed::from_bytes(seed)
        })
        .collect();
    let committee = ActiveCommittee::new(
        chain_id,
        1,
        u128::from(size),
        keys.iter()
            .enumerate()
            .map(|(index, key)| ActiveValidator {
                validator_id: Hash384([index as u8; 48]),
                consensus_public_key: key.public_key().to_bytes(),
                endpoint: crate::test_support::validator_endpoint(index as u8),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 256,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();

    let body = VoteBody::new(
        chain_id,
        1,
        committee.validator_set_id(),
        7,
        0,
        VotePhase::Precommit,
        Hash384([0x2b; 48]),
    );
    let votes: Vec<Vote> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            Vote::sign(
                body,
                index as u32,
                key,
                [index as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    (committee, Certificate::from_votes(votes).unwrap())
}

fn share(elapsed: Duration, cut_millis: u64) -> f64 {
    elapsed.as_secs_f64() * 1e3 / cut_millis as f64 * 100.0
}

#[test]
#[ignore = "local integrated cut-phase benchmark"]
fn cut_phase_budget() {
    let recipient = MlDsa65KeygenSeed::from_bytes([0x5a; 32]);

    for shape in SHAPES {
        for population in [4_000_u32, 65_536] {
            let payments = shape.payments_per_cut();
            let cut_millis = shape.cut_millis();
            assert!(payments as u32 <= population);

            let (map, store, owners) = funded_map(population);
            let (key_registry, key_store) = empty_key_registry();
            let stake_store = PosMemoryNodeStore::default();
            let stakes = PosState::empty();

            let started = Instant::now();
            let transactions: Vec<WireTransaction> = owners
                .iter()
                .take(payments)
                .enumerate()
                .map(|(index, (key, record))| {
                    signed_payment(
                        rules(1),
                        &[(key, *record)],
                        output(900_000, &recipient),
                        7,
                        7,
                        index as u8,
                    )
                })
                .collect();
            let sign = started.elapsed();

            let started = Instant::now();
            let wire: Vec<Vec<u8>> = transactions
                .iter()
                .map(WireTransaction::canonical_bytes)
                .collect();
            let encode = started.elapsed();

            let started = Instant::now();
            let decoded: Vec<WireTransaction> = wire
                .iter()
                .map(|bytes| WireTransaction::from_bytes(bytes, limits()).unwrap())
                .collect();
            let decode = started.elapsed();

            let anchor = anchor_for(&map, &key_registry, 40);
            let started = Instant::now();
            let registrations: Vec<_> = decoded
                .into_iter()
                .map(|transaction| {
                    register_payment(
                        transaction,
                        rules(1),
                        anchor,
                        &map,
                        &store,
                        &key_registry,
                        &key_store,
                    )
                    .unwrap()
                })
                .collect();
            let register = started.elapsed();

            let mut batch = payment_batch(
                rules(1),
                7,
                map.clone(),
                key_registry.clone(),
                &store,
                &key_store,
                &stake_store,
            );
            let started = Instant::now();
            for registration in &registrations {
                batch
                    .execute_payment(registration, anchor.resolved())
                    .unwrap();
            }
            let update = batch.finish().unwrap();
            let execute = started.elapsed();

            let started = Instant::now();
            let prepared = update
                .prepare(&map, &key_registry, &stakes, &store)
                .unwrap();
            let roots = started.elapsed();

            let (committee, certificate) = certificate_of(64);
            let started = Instant::now();
            certificate.verify(&committee).unwrap();
            let certificate_verify = started.elapsed();

            let nodes = prepared.state_nodes().count();
            let total = decode + register + execute + roots + certificate_verify;

            eprintln!(
                "\n{} {} BPS / {} TPS / {} ms",
                shape.label,
                shape.profile.rate().work_blocks_per_second(),
                shape.target_transactions_per_second(),
                cut_millis,
            );
            eprintln!("  {payments} payments, 1-in/2-out, against a {population}-record UTXO set");
            eprintln!("  (fixture) sign          {:>9.1?}", sign);
            eprintln!("  (fixture) encode        {:>9.1?}", encode);
            eprintln!(
                "  decode                  {:>9.1?}   {:>5.1}%",
                decode,
                share(decode, cut_millis)
            );
            eprintln!(
                "  register + ML-DSA       {:>9.1?}   {:>5.1}%",
                register,
                share(register, cut_millis)
            );
            eprintln!(
                "  UTXO/state execution    {:>9.1?}   {:>5.1}%",
                execute,
                share(execute, cut_millis)
            );
            eprintln!(
                "  Patricia build          {:>9.1?}   {:>5.1}%   ({nodes} nodes)",
                roots,
                share(roots, cut_millis)
            );
            eprintln!(
                "  certificate (64 signers){:>9.1?}   {:>5.1}%",
                certificate_verify,
                share(certificate_verify, cut_millis)
            );
            eprintln!("  ----------------------------------------------");
            eprintln!(
                "  measured total          {:>9.1?}   {:>5.1}%   of the {} ms cut",
                total,
                share(total, cut_millis),
                cut_millis
            );
        }
    }
}

#[path = "committee_load.rs"]
mod committee_load;
