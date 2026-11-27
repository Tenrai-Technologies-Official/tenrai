use super::*;

#[test]
fn a_split_always_sums_to_the_amount_it_started_with() {
    for amount in [0_u128, 1, 7, 1_000, 2_000_000_000_000_000] {
        for weights in [
            vec![1_u128],
            vec![1, 1, 1],
            vec![1, 2, 3, 4],
            vec![7, 11, 13],
            vec![1, u64::MAX as u128],
            vec![100, 1, 1, 1, 1, 1, 1],
        ] {
            let shares = cumulative_floor_split(amount, &weights).unwrap();
            assert_eq!(shares.len(), weights.len());
            assert_eq!(
                shares.iter().sum::<u128>(),
                amount,
                "amount {amount} over {weights:?}"
            );
        }
    }
}

#[test]
fn equal_weights_differ_by_at_most_one_base_unit() {
    let shares = cumulative_floor_split(10, &[1, 1, 1]).unwrap();
    assert_eq!(shares, vec![3, 3, 4]);
    assert_eq!(shares.iter().sum::<u128>(), 10);
}

#[test]
fn a_larger_weight_never_receives_less() {
    let shares = cumulative_floor_split(1_000, &[1, 10, 100]).unwrap();
    assert!(shares[0] <= shares[1] && shares[1] <= shares[2]);
    assert_eq!(shares.iter().sum::<u128>(), 1_000);
}

#[test]
fn a_zero_weight_total_is_refused() {
    assert_eq!(
        cumulative_floor_split(100, &[0, 0]),
        Err(DistributionError::ZeroWeight)
    );
    assert_eq!(
        cumulative_floor_split(100, &[]),
        Err(DistributionError::ZeroWeight)
    );
}

#[test]
fn the_product_is_widened_before_the_division() {
    // Both factors fit in 128 bits while their product does not.
    let large = 1_u128 << 100;
    assert_eq!(mul_div_floor(large, large, large), Some(large));
    assert_eq!(mul_div_floor(u128::MAX, 2, 4), Some(u128::MAX / 2));
    assert_eq!(
        mul_div_floor(u128::MAX, u128::MAX, u128::MAX),
        Some(u128::MAX)
    );
    assert_eq!(mul_div_floor(1, 1, 0), None);
}

#[test]
fn a_quotient_that_cannot_fit_is_refused_rather_than_wrapped() {
    assert_eq!(mul_div_floor(u128::MAX, u128::MAX, 1), None);
}

#[test]
fn splitting_the_launch_supply_over_many_positions_is_exact() {
    let amount = 2_000_000_000_000_000_u128;
    let weights: Vec<u128> = (1_u32..=512).map(u128::from).collect();
    let shares = cumulative_floor_split(amount, &weights).unwrap();
    assert_eq!(shares.iter().sum::<u128>(), amount);
    assert!(
        shares.windows(2).all(|pair| pair[0] <= pair[1]),
        "shares rise with weight"
    );
}

// The reference uses an arbitrary-precision product and division rather than the
// production helper's two-limb multiplication and fixed-width division.
fn biguint_mul_div_reference(a: u128, b: u128, divisor: u128) -> Option<u128> {
    use num_bigint::BigUint;

    if divisor == 0 {
        return None;
    }
    let quotient = (BigUint::from(a) * BigUint::from(b)) / BigUint::from(divisor);
    let bytes = quotient.to_bytes_le();
    if bytes.len() > 16 {
        return None;
    }
    let mut encoded = [0_u8; 16];
    encoded[..bytes.len()].copy_from_slice(&bytes);
    Some(u128::from_le_bytes(encoded))
}

fn reference_word(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut word = *state;
    word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}

fn reference_u128(state: &mut u64) -> u128 {
    (u128::from(reference_word(state)) << 64) | u128::from(reference_word(state))
}

#[test]
fn mul_div_floor_matches_independent_biguint_boundaries() {
    let boundaries = [
        0_u128,
        1,
        2,
        3,
        (1_u128 << 63) - 1,
        1_u128 << 63,
        u128::from(u64::MAX) - 1,
        u128::from(u64::MAX),
        1_u128 << 64,
        (1_u128 << 64) + 1,
        (1_u128 << 127) - 1,
        1_u128 << 127,
        (1_u128 << 127) + 1,
        u128::MAX - 2,
        u128::MAX - 1,
        u128::MAX,
    ];
    // Exactly 4,096 triples, including zero divisors, products wider than u128,
    // and quotients on either side of the maximum representable result.
    for a in boundaries {
        for b in boundaries {
            for divisor in boundaries {
                assert_eq!(
                    mul_div_floor(a, b, divisor),
                    biguint_mul_div_reference(a, b, divisor),
                    "a={a}, b={b}, divisor={divisor}"
                );
            }
        }
    }
    assert_eq!(mul_div_floor(0, 0, 0), None);
    assert_eq!(mul_div_floor(u128::MAX, 2, 1), None);
    assert_eq!(mul_div_floor(u128::MAX, 2, 2), Some(u128::MAX));
}

#[test]
fn mul_div_floor_matches_independent_biguint_seeded_vectors() {
    let mut state = 0x7e11_aabc_d443_9201_u64;
    let mut represented = 0;
    let mut refused = 0;
    // Another 4,096 triples. The seed, loop count and widths are independent of
    // the OS, CPU, wall clock, thread count and installed randomness provider.
    for _ in 0..512 {
        let a = reference_u128(&mut state);
        let b = reference_u128(&mut state);
        let random_divisor = reference_u128(&mut state);
        for divisor in [random_divisor, 0, 1, 2, a, b, u128::MAX, 1_u128 << 127] {
            let expected = biguint_mul_div_reference(a, b, divisor);
            if expected.is_some() {
                represented += 1;
            } else {
                refused += 1;
            }
            assert_eq!(
                mul_div_floor(a, b, divisor),
                expected,
                "a={a}, b={b}, divisor={divisor}"
            );
        }
    }
    assert!(represented > 0 && refused > 0);
}

#[test]
fn cumulative_floor_split_matches_biguint_and_rejects_weight_overflow() {
    use num_bigint::BigUint;

    let mut state = 0x9bb2_1023_434f_a159_u64;
    for _ in 0..128 {
        let amount = reference_u128(&mut state);
        // Eight u64 weights always have a sum representable as u128. Including
        // zero tests a zero-sized share within a nonzero total, not a zero total.
        let weights = [
            0,
            1,
            u128::from(reference_word(&mut state)),
            u128::from(reference_word(&mut state)),
            u128::from(reference_word(&mut state)),
            u128::from(reference_word(&mut state)),
            u128::from(reference_word(&mut state)),
            u128::from(reference_word(&mut state)),
        ];
        let total: BigUint = weights.iter().copied().map(BigUint::from).sum();
        let mut cumulative = BigUint::from(0_u8);
        let mut previous = BigUint::from(0_u8);
        let expected = weights
            .iter()
            .map(|weight| {
                cumulative += BigUint::from(*weight);
                let boundary = BigUint::from(amount) * &cumulative / &total;
                let bytes = (&boundary - &previous).to_bytes_le();
                assert!(bytes.len() <= 16);
                let mut encoded = [0_u8; 16];
                encoded[..bytes.len()].copy_from_slice(&bytes);
                previous = boundary;
                u128::from_le_bytes(encoded)
            })
            .collect::<Vec<_>>();
        let actual = cumulative_floor_split(amount, &weights).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.iter().copied().sum::<u128>(), amount);
    }
    assert_eq!(
        cumulative_floor_split(1, &[]),
        Err(DistributionError::ZeroWeight)
    );
    assert_eq!(
        cumulative_floor_split(1, &[0, 0]),
        Err(DistributionError::ZeroWeight)
    );
    assert_eq!(
        cumulative_floor_split(0, &[u128::MAX, 1]),
        Err(DistributionError::WeightOverflow)
    );
    assert_eq!(
        cumulative_floor_split(u128::MAX, &[u128::MAX, u128::MAX]),
        Err(DistributionError::WeightOverflow)
    );
}
