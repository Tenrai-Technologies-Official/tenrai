use super::*;
use circuit_common::N_RESERVED;
use circuits::{context::FinalizedContext, ivalue::NoValue};
use stwo::core::fields::qm31::QM31;

type Plain = [u16; ML_KEM768_N];

fn add_mod(a: u16, b: u16) -> u16 {
    ((u32::from(a) + u32::from(b)) % Q) as u16
}
fn sub_mod(a: u16, b: u16) -> u16 {
    ((u32::from(a) + Q - u32::from(b)) % Q) as u16
}
fn mul_mod(a: u16, b: u16) -> u16 {
    ((u32::from(a) * u32::from(b)) % Q) as u16
}

fn forward_reference(mut f: Plain) -> Plain {
    let mut index = 1;
    for length in [128, 64, 32, 16, 8, 4, 2] {
        for start in (0..ML_KEM768_N).step_by(2 * length) {
            for j in start..start + length {
                let t = mul_mod(z(index), f[j + length]);
                f[j + length] = sub_mod(f[j], t);
                f[j] = add_mod(f[j], t);
            }
            index += 1;
        }
    }
    f
}

fn inverse_reference(mut f: Plain) -> Plain {
    let mut index = 127;
    for length in [2, 4, 8, 16, 32, 64, 128] {
        for start in (0..ML_KEM768_N).step_by(2 * length) {
            for j in start..start + length {
                let t = f[j];
                f[j] = add_mod(t, f[j + length]);
                f[j + length] = mul_mod(z(index), sub_mod(f[j + length], t));
            }
            index -= 1;
        }
    }
    f.map(|value| mul_mod(value, INVERSE_128))
}

fn multiply_reference(a: &Plain, b: &Plain) -> Plain {
    let mut out = [0; ML_KEM768_N];
    for pair in 0..ML_KEM768_N / 2 {
        let (a0, a1, b0, b1) = (a[2 * pair], a[2 * pair + 1], b[2 * pair], b[2 * pair + 1]);
        out[2 * pair] = add_mod(mul_mod(a0, b0), mul_mod(mul_mod(a1, b1), g(pair)));
        out[2 * pair + 1] = add_mod(mul_mod(a0, b1), mul_mod(a1, b0));
    }
    out
}

fn random_polynomial(state: &mut u64) -> Plain {
    std::array::from_fn(|_| {
        *state = state
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(0x1234_5678);
        ((*state >> 32) % u64::from(Q)) as u16
    })
}

fn coefficient<V: IValue>(context: &mut Context<V>, value: u16) -> Coefficient {
    Coefficient::witness(context, u32::from(value))
}

fn residues<V: IValue>(context: &mut Context<V>, values: &Plain) -> Polynomial {
    values.map(|value| Residue::of(coefficient(context, value)))
}

fn finish<V: IValue>(mut context: Context<V>) -> FinalizedContext<V> {
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

/// The output holds the expected classes, inside the intervals the shape of the circuit claims.
fn assert_classes(context: &Context<QM31>, output: &Polynomial, expected: &Plain) {
    for (index, (residue, &want)) in output.iter().zip(expected).enumerate() {
        let value = residue.integer(context);
        let (low, high) = residue.bounds();
        assert!(
            (low..=high).contains(&value),
            "coefficient {index} left its interval"
        );
        assert_eq!(
            value.rem_euclid(i64::from(Q)),
            i64::from(want),
            "coefficient {index}"
        );
    }
}

#[test]
fn fips_constants() {
    assert_eq!(z(1), 1729);
    assert_eq!(z(2), 2580);
    assert_eq!(g(0), 17);
    assert_eq!(g(1), 3312);
    assert_eq!(g(2), 2761);
}

#[test]
fn transforms_match_the_reference_on_boundaries_and_samples() {
    let mut state = 0x5eed_0007;
    let mut inputs = vec![
        [0; ML_KEM768_N],
        [1; ML_KEM768_N],
        [3328; ML_KEM768_N],
        [1664; ML_KEM768_N],
    ];
    for _ in 0..8 {
        inputs.push(random_polynomial(&mut state));
    }
    for input in &inputs {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let value = residues(&mut context, input);
        let forward_output = forward(&mut context, value);
        assert_classes(&context, &forward_output, &forward_reference(*input));
        let inverse_output = inverse(&mut context, value);
        assert_classes(&context, &inverse_output, &inverse_reference(*input));
        assert!(finish(context).is_circuit_valid());
    }
}

#[test]
fn signed_inputs_keep_their_classes() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let mut plain = [0_u16; ML_KEM768_N];
    let input: Polynomial = std::array::from_fn(|index| {
        let value = (index % 5) as i64 - 2;
        plain[index] = value.rem_euclid(i64::from(Q)) as u16;
        Residue::constant(&mut context, value)
    });
    let output = forward(&mut context, input);
    assert_classes(&context, &output, &forward_reference(plain));
    assert!(finish(context).is_circuit_valid());
}

#[test]
fn the_dot_product_matches_the_reference_and_the_negacyclic_product() {
    let mut state = 0x5eed_0008;
    let a: [Plain; 3] = std::array::from_fn(|_| random_polynomial(&mut state));
    let b: [Plain; 3] = std::array::from_fn(|_| random_polynomial(&mut state));
    let mut context = Context::<QM31>::new(N_RESERVED);
    let row = a.map(|poly| poly.map(|value| coefficient(&mut context, value)));
    let vector = b.map(|poly| {
        let poly = residues(&mut context, &poly);
        forward(&mut context, poly)
    });
    let output = dot_product(&mut context, &row, &vector);
    let result = inverse(&mut context, output);

    let mut expected = [0; ML_KEM768_N];
    let mut expected_hat = [0; ML_KEM768_N];
    for (a, b) in a.iter().zip(&b) {
        let product = multiply_reference(a, &forward_reference(*b));
        for index in 0..ML_KEM768_N {
            expected_hat[index] = add_mod(expected_hat[index], product[index]);
        }
    }
    assert_classes(&context, &output, &expected_hat);
    for (a, b) in a.iter().zip(&b) {
        // Schoolbook multiplication modulo x^256 + 1 of the inverse transform of `a` with `b`.
        let a = inverse_reference(*a);
        for (i, &left) in a.iter().enumerate() {
            for (j, &right) in b.iter().enumerate() {
                let term = mul_mod(left, right);
                let slot = (i + j) % ML_KEM768_N;
                expected[slot] = if i + j < ML_KEM768_N {
                    add_mod(expected[slot], term)
                } else {
                    sub_mod(expected[slot], term)
                };
            }
        }
    }
    assert_classes(&context, &result, &expected);
    assert!(finish(context).is_circuit_valid());
}

#[test]
fn a_reduction_is_congruent_and_binds_its_private_values() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let mut cases = Vec::new();
    for value in [
        0_i64,
        1,
        -1,
        3328,
        -3329,
        123_456_789,
        -123_456_789,
        900_000_000,
        -900_000_000,
    ] {
        cases.push((value, Residue::constant(&mut context, value)));
    }
    let wide: Vec<(i64, Residue)> = cases
        .iter()
        .map(|&(value, residue)| {
            (
                value,
                Residue::new(residue.value(), -900_000_000, 900_000_000),
            )
        })
        .collect();
    let before = context.values().len();
    let reduced: Vec<(i64, Residue)> = wide
        .iter()
        .map(|&(value, x)| (value, reduce(&mut context, x)))
        .collect();
    let after = context.values().len();
    let inverse_radix = i64::from(pw(RADIX.rem_euclid(i64::from(Q)) as u32, Q as usize - 2));
    for (value, residue) in &reduced {
        let got = residue.integer(&context);
        let (low, high) = residue.bounds();
        assert!((low..=high).contains(&got));
        assert_eq!(
            got.rem_euclid(i64::from(Q)),
            (value * inverse_radix).rem_euclid(i64::from(Q))
        );
    }
    let finalized = finish(context);
    assert!(finalized.is_circuit_valid());
    let mut changed_any = 0;
    for var in before..after {
        let mut changed = finalized.values().clone();
        changed[var] += QM31::from(M31::from(1_u32));
        if finalized.circuit().check(&changed).is_err() {
            changed_any += 1;
        }
    }
    assert!(
        changed_any >= 2 * reduced.len(),
        "every reduction has two private values"
    );
}

#[test]
fn the_equation_of_a_reduction_cannot_wrap() {
    // Honest for x = 0. A quotient that makes the right side wrap around the field would need
    // 2^15 t >= field size, and no 16-bit t reaches it; the module asserts this at compile time.
    let accepts = |multiple: u32, quotient: u32| {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let x = context.zero();
        let multiple = private_limb(&mut context, QM31::from(multiple));
        let quotient = private_limb(&mut context, QM31::from(quotient));
        let modulus = field_constant(&mut context, i64::from(Q));
        let weight = field_constant(&mut context, RADIX);
        let left = eval!(&mut context, (x) + ((multiple) * (modulus)));
        let right = eval!(&mut context, (quotient) * (weight));
        eq(&mut context, left, right);
        finish(context).is_circuit_valid()
    };
    assert!(accepts(0, 0));
    assert!(accepts(1 << 15, u32::from(Q as u16)));
    assert!(!accepts(1, 0));
    assert!(!accepts(1 << 16, 2 * Q), "a multiple above 16 bits");
    assert!(!accepts(0, 1 << 16), "a quotient above 16 bits");
}

#[test]
#[should_panic(expected = "a reduction would leave the field")]
fn an_interval_too_wide_for_a_reduction_is_refused_while_building() {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let zero = context.zero();
    let _ = reduce(&mut context, Residue::new(zero, 0, 2_000_000_000));
}

#[test]
fn the_topology_does_not_depend_on_the_values() {
    fn build<V: IValue>(salt: u64) -> FinalizedContext<V> {
        let mut state = salt;
        let a: [Plain; 3] = std::array::from_fn(|_| random_polynomial(&mut state));
        let b: [Plain; 3] = std::array::from_fn(|_| random_polynomial(&mut state));
        let mut context = Context::<V>::new(N_RESERVED);
        let row = a.map(|poly| poly.map(|value| coefficient(&mut context, value)));
        let vector = b.map(|poly| residues(&mut context, &poly));
        let output = dot_product(&mut context, &row, &vector);
        let _ = inverse(&mut context, output);
        finish(context)
    }
    let topology = build::<NoValue>(1);
    for salt in [2, 3] {
        assert!(
            topology.circuit() == build::<QM31>(salt).circuit(),
            "the topology depends on the witness"
        );
    }
}
