use circuit_prover::witness::components::{blake_g_gate, eq, m_31_to_u_32, triple_xor};
use std::panic::catch_unwind;
use stwo::core::fields::qm31::QM31;

fn fixture() -> (Vec<QM31>, Vec<u32>) {
    let mut words = vec![0, 0xffff, 0xffff_0000, u32::MAX];
    words.extend((4..97_u32).map(|i| i.wrapping_mul(0x7f4a_7c15) ^ 0xa5d3_c209));
    let values = words
        .iter()
        .enumerate()
        .map(|(i, &word)| {
            QM31::from_u32_unchecked(word & 0xffff, word >> 16, i as u32 + 1, i as u32 + 2)
        })
        .collect();
    (values, words)
}

fn extract_blake(columns: &[Vec<u32>; 10], values: &[QM31]) -> Vec<blake_g_gate::InputType> {
    blake_g_gate::extract_component_inputs(
        &columns[0],
        &columns[1],
        &columns[2],
        &columns[3],
        &columns[4],
        &columns[5],
        &columns[6],
        &columns[7],
        &columns[8],
        &columns[9],
        values,
    )
}

fn extract_xor(columns: &[Vec<u32>; 4], values: &[QM31]) -> Vec<triple_xor::InputType> {
    triple_xor::extract_component_inputs(&columns[0], &columns[1], &columns[2], &columns[3], values)
}

#[test]
fn witness_u32_readers_preserve_rows_and_limb_values() {
    let (values, words) = fixture();
    for n_rows in [0, 1, 17, 129, 257] {
        let columns: [Vec<u32>; 10] = std::array::from_fn(|column| {
            (0..n_rows)
                .map(|row| ((row * 17 + column * 23) % values.len()) as u32)
                .collect()
        });
        let expected_eq: Vec<_> = columns[0]
            .iter()
            .map(|&address| values[address as usize].to_m31_array())
            .collect();
        assert_eq!(
            eq::extract_component_inputs(&columns[0], &columns[0], &values),
            expected_eq
        );

        let actual_u32 = m_31_to_u_32::extract_component_inputs(&columns[0], &values);
        assert_eq!(actual_u32.len(), n_rows);
        for (row, (felt, word)) in actual_u32.iter().enumerate() {
            let expected = words[columns[0][row] as usize] & 0xffff;
            assert_eq!(felt.0, expected);
            assert_eq!(word.value, expected);
        }

        let xor_columns = std::array::from_fn(|i| columns[i].clone());
        let actual_xor = extract_xor(&xor_columns, &values);
        let actual_blake = extract_blake(&columns, &values);
        assert_eq!(actual_xor.len(), n_rows);
        assert_eq!(actual_blake.len(), n_rows);
        for row in 0..n_rows {
            for column in 0..4 {
                assert_eq!(
                    actual_xor[row][column].value,
                    words[columns[column][row] as usize]
                );
            }
            for column in 0..10 {
                assert_eq!(
                    actual_blake[row][column].value,
                    words[columns[column][row] as usize]
                );
            }
        }
    }

    // Equal values at distinct addresses are valid for an equality gate.
    let mut equal_values = values.clone();
    equal_values.push(values[0]);
    assert_eq!(
        eq::extract_component_inputs(&[0, 97], &[97, 0], &equal_values),
        vec![values[0].to_m31_array(); 2],
    );

    // The M31-to-u32 reader must preserve valid values beyond one 16-bit limb.
    let large = QM31::from_u32_unchecked(0x7fff_fffe, 0, 0, 0);
    let converted = m_31_to_u_32::extract_component_inputs(&[0], &[large]);
    assert_eq!(converted[0].0.0, 0x7fff_fffe);
    assert_eq!(converted[0].1.value, 0x7fff_fffe);
}

#[test]
fn witness_u32_readers_reject_mismatched_lengths() {
    let (values, _) = fixture();
    assert!(catch_unwind(|| eq::extract_component_inputs(&[0], &[], &values)).is_err());
    assert!(catch_unwind(|| eq::extract_component_inputs(&[], &[0], &values)).is_err());

    for bad_column in 1..4 {
        for bad_length in [0, 2] {
            let mut columns: [Vec<u32>; 4] = std::array::from_fn(|_| vec![0]);
            columns[bad_column] = vec![0; bad_length];
            assert!(catch_unwind(|| extract_xor(&columns, &values)).is_err());
        }
    }
    for bad_column in 1..10 {
        for bad_length in [0, 2] {
            let mut columns: [Vec<u32>; 10] = std::array::from_fn(|_| vec![0]);
            columns[bad_column] = vec![0; bad_length];
            assert!(catch_unwind(|| extract_blake(&columns, &values)).is_err());
        }
    }
}

#[test]
fn witness_u32_readers_reject_out_of_bounds_addresses() {
    let (values, _) = fixture();
    for invalid in [values.len() as u32, u32::MAX] {
        assert!(catch_unwind(|| eq::extract_component_inputs(&[invalid], &[0], &values)).is_err());
        // This must also reject in release builds, where the equality-value check is disabled.
        assert!(catch_unwind(|| eq::extract_component_inputs(&[0], &[invalid], &values)).is_err());
        assert!(
            catch_unwind(|| m_31_to_u_32::extract_component_inputs(&[invalid], &values)).is_err()
        );

        for bad_column in 0..4 {
            let mut columns: [Vec<u32>; 4] = std::array::from_fn(|_| vec![0]);
            columns[bad_column][0] = invalid;
            assert!(catch_unwind(|| extract_xor(&columns, &values)).is_err());
        }
        for bad_column in 0..10 {
            let mut columns: [Vec<u32>; 10] = std::array::from_fn(|_| vec![0]);
            columns[bad_column][0] = invalid;
            assert!(catch_unwind(|| extract_blake(&columns, &values)).is_err());
        }
    }
}
