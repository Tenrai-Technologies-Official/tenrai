use super::*;
use crate::{
    hash::sha384::private_bytes,
    mlkem768::public_key::{ML_KEM768_N, ML_KEM768_Q},
};
use circuit_common::N_RESERVED;
use circuits::{ivalue::NoValue, ops::eq};
use sha3::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::core::fields::qm31::QM31;

/// Independent byte-oriented reference, never used by the circuit.
fn host_entry(rho: &[u8; 32], row: u8, column: u8) -> [u16; ML_KEM768_N] {
    let mut hash = Shake128::default();
    hash.update(rho);
    hash.update(&[row, column]);
    let mut reader = hash.finalize_xof();
    let mut prefix = [0u8; 840];
    reader.read(&mut prefix);
    let mut result = Vec::with_capacity(ML_KEM768_N);
    for chunk in prefix.chunks_exact(3) {
        let a = u16::from(chunk[0]) + 256 * u16::from(chunk[1] & 15);
        let b = u16::from(chunk[1] >> 4) + 16 * u16::from(chunk[2]);
        for value in [a, b] {
            if value < ML_KEM768_Q && result.len() < ML_KEM768_N {
                result.push(value);
            }
        }
    }
    result.try_into().expect("test prefix contains 256 values")
}

#[test]
fn transposed_entry_matches_independent_shake128_fixture() {
    let rho = std::array::from_fn(|i| i as u8);
    let entry = host_entry(&rho, 1, 2);
    assert_eq!(
        &entry[..16],
        &[
            1642, 1316, 3309, 3204, 1436, 289, 1683, 2323, 2042, 193, 522, 1142, 963, 3263, 1619,
            1548
        ]
    );
    assert_ne!(entry, host_entry(&rho, 2, 1));
}

fn circuit_entry_matches(rho: [u8; 32], expected: [u16; ML_KEM768_N]) -> bool {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let rho_wires: [Byte; ML_KEM768_RHO_BYTES] = private_bytes(&mut context, &rho)
        .try_into()
        .expect("fixed rho width");
    let got = constrain_mlkem768_matrix_transpose_entry(&mut context, &rho_wires, 1, 2);
    for index in 0..ML_KEM768_N {
        let want = context.constant(QM31::from(u32::from(expected[index])));
        eq(&mut context, got[index].value(), want);
    }
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn circuit_matches_independent_transposed_entry() {
    let rho = std::array::from_fn(|i| i as u8);
    assert!(circuit_entry_matches(rho, host_entry(&rho, 1, 2)));
}

#[test]
fn circuit_rejects_output_from_another_rho() {
    let rho = std::array::from_fn(|i| i as u8);
    let expected = host_entry(&rho, 1, 2);
    let mut changed = rho;
    changed[0] ^= 1;
    assert!(!circuit_entry_matches(changed, expected));
}

#[test]
fn matrix_matches_all_nine_host_entries_with_a_fixed_topology() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rho: [u8; ML_KEM768_RHO_BYTES] = std::array::from_fn(|index| index as u8);
            let mut template = Context::<NoValue>::new(0);
            let template_rho = private_bytes(&mut template, &rho).try_into().expect("rho");
            let _ = constrain_mlkem768_matrix_transpose(&mut template, &template_rho);
            let template = template.finalize(false);

            let mut context = Context::<QM31>::new(0);
            let rho_wires = private_bytes(&mut context, &rho).try_into().expect("rho");
            let output = constrain_mlkem768_matrix_transpose(&mut context, &rho_wires);
            let context = context.finalize(false);
            assert!(context.is_circuit_valid());
            assert!(
                template.circuit() == context.circuit(),
                "the topology depends on the witness"
            );
            for (row, entries) in output.iter().enumerate() {
                for (column, entry) in entries.iter().enumerate() {
                    let expected = host_entry(&rho, row as u8, column as u8);
                    for (coefficient, want) in entry.iter().zip(expected) {
                        let [value, a, b, c] =
                            context.get(coefficient.value()).to_m31_array().map(|x| x.0);
                        assert_eq!([a, b, c], [0; 3]);
                        assert_eq!(value, u32::from(want), "entry {row},{column}");
                    }
                }
            }
        })
        .expect("matrix test thread")
        .join()
        .expect("matrix reference test");
}
