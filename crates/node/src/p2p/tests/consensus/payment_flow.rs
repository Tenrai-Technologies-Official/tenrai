use super::*;
use crate::p2p::load_fixture::funded;

#[test]
fn a_built_payment_carries_one_input_and_two_outputs() {
    let fixture = funded(2, 1_000_000);
    let profile = fixture
        .manifest
        .build()
        .expect("the genesis builds")
        .0
        .genesis();
    let input = Funded {
        outpoint: OutPoint {
            transaction_id: tenrai_primitives::Hash384([1; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
        owner: 0,
    };
    let payment = one_in_two_out(
        profile,
        &fixture.spenders,
        &input,
        lock_of(&fixture.spenders[1]),
        1_000,
        1,
        KeyProfile::Registered,
    );
    assert_eq!(payment.body().inputs().len(), 1);
    assert_eq!(payment.body().outputs().len(), 2);
    assert_eq!(
        payment
            .body()
            .outputs()
            .iter()
            .map(|o| o.amount)
            .sum::<u128>(),
        999_000,
        "every base unit except the fee is carried forward"
    );
    assert_eq!(payment.witnesses().len(), 1);
}

fn probe(keys: KeyProfile) -> WireTransaction {
    let fixture = funded(2, 1_000_000);
    let profile = fixture
        .manifest
        .build()
        .expect("the genesis builds")
        .0
        .genesis();
    let input = Funded {
        outpoint: OutPoint {
            transaction_id: tenrai_primitives::Hash384([9; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
        owner: 0,
    };
    one_in_two_out(
        profile,
        &fixture.spenders,
        &input,
        lock_of(&fixture.spenders[1]),
        1_000,
        1,
        keys,
    )
}

#[test]
fn a_registered_key_keeps_the_public_key_off_the_wire() {
    let first_use = encoded_bytes(&probe(KeyProfile::FirstUse));
    let registered = encoded_bytes(&probe(KeyProfile::Registered));
    assert!(
        first_use > registered + 1_900,
        "the inline public key costs about two kilobytes: {first_use} against {registered}"
    );
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn witness_profile_sizes() {
    println!(
        "
{:<12} {:>10} {:>14}",
        "profile", "bytes", "per 1000/s kB"
    );
    for (name, keys) in [
        ("first-use", KeyProfile::FirstUse),
        ("registered", KeyProfile::Registered),
    ] {
        let bytes = encoded_bytes(&probe(keys));
        println!("{:<12} {:>10} {:>14}", name, bytes, bytes * 1_000 / 1_024);
    }
}

#[test]
fn a_wide_pool_needs_two_rounds_of_fan_out() {
    let genesis = 1_022_usize;
    let first = genesis * MAX_OUTPUTS;
    let second = first * MAX_OUTPUTS;
    assert_eq!(first, 8_176);
    assert_eq!(second, 65_408);
    assert!(
        second >= 60_000,
        "two rounds cover a sixty second run at a thousand payments a second"
    );
}

#[test]
fn a_fan_out_splits_one_output_into_many() {
    let fixture = funded(1, 1_000_000);
    let profile = fixture
        .manifest
        .build()
        .expect("the genesis builds")
        .0
        .genesis();
    let input = Funded {
        outpoint: OutPoint {
            transaction_id: tenrai_primitives::Hash384([2; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
        owner: 0,
    };
    let spread = fan_out(
        profile,
        &fixture.spenders,
        &input,
        MAX_OUTPUTS,
        1_000,
        KeyProfile::FirstUse,
    );
    assert_eq!(spread.body().outputs().len(), MAX_OUTPUTS);
    assert_eq!(
        spread
            .body()
            .outputs()
            .iter()
            .map(|o| o.amount)
            .sum::<u128>(),
        999_000
    );
    assert_eq!(outputs_of(&spread).len(), MAX_OUTPUTS);
}
