//! Helpers for lookup data used by AIR traces.
//!
//! `Uninitialized` only accepts element types that implement `Zeroable`.
//! Types for which an all-zero value is invalid are rejected at compile time:
//!
//! ```compile_fail,E0277
//! use std::num::NonZeroU32;
//! use stwo_air_utils_derive::Uninitialized;
//!
//! #[derive(Uninitialized)]
//! struct InvalidLookup {
//!     values: Vec<NonZeroU32>,
//! }
//! ```

#[cfg(test)]
mod tests {
    use itertools::{Itertools, all};
    use rayon::iter::plumbing::Producer;
    use rayon::iter::{IndexedParallelIterator, IntoParallelIterator, ParallelIterator};
    use rayon::slice::ParallelSlice;
    use stwo::core::fields::m31::M31;
    use stwo::core::utils::SliceExt;
    use stwo::prover::backend::simd::m31::{LOG_N_LANES, N_LANES, PackedM31};
    use stwo_air_utils_derive::{IterMut, ParIterMut, Uninitialized};

    use crate::trace::component_trace::ComponentTrace;

    /// Lookup data for the example ComponentTrace.
    /// Vectors are assumed to be of the same length.
    #[derive(Uninitialized, IterMut, ParIterMut)]
    struct LookupData {
        pub field0: Vec<PackedM31>,
        field1: Vec<[PackedM31; 2]>,
        field2: [Vec<[PackedM31; 2]>; 2],
    }

    #[derive(Uninitialized)]
    struct NestedLookupData {
        rows: Vec<([PackedM31; 126], (PackedM31, u32))>,
        columns: [Vec<[PackedM31; 2]>; 2],
        empty: [Vec<PackedM31>; 0],
    }

    #[test]
    fn derived_fields_are_valid_zeroes_before_any_write() {
        for log_size in [0, 2] {
            let data = unsafe { LookupData::uninitialized(log_size) };
            let expected = [M31(0); N_LANES];
            for packed in &data.field0 {
                assert_eq!(packed.to_array(), expected);
            }
            for row in &data.field1 {
                for packed in row {
                    assert_eq!(packed.to_array(), expected);
                }
            }
            for column in &data.field2 {
                for row in column {
                    for packed in row {
                        assert_eq!(packed.to_array(), expected);
                    }
                }
            }

            let nested = unsafe { NestedLookupData::uninitialized(log_size) };
            assert_eq!(nested.rows.len(), 1 << log_size);
            assert!(nested.empty.is_empty());
            for (large_array, (packed, integer)) in &nested.rows {
                assert_eq!(*integer, 0);
                assert_eq!(packed.to_array(), expected);
                for value in large_array {
                    assert_eq!(value.to_array(), expected);
                }
            }
            for column in &nested.columns {
                assert_eq!(column.len(), 1 << log_size);
                for row in column {
                    for packed in row {
                        assert_eq!(packed.to_array(), expected);
                    }
                }
            }
        }
    }

    #[derive(IterMut, ParIterMut)]
    struct SplitColumns {
        plain: Vec<u32>,
        arrays: [Vec<u32>; 2],
    }

    #[test]
    fn derived_producer_split_preserves_columns_at_boundaries() {
        const LEN: usize = 6;
        for split in [0, LEN / 2, LEN] {
            let mut columns =
                SplitColumns { plain: vec![0; LEN], arrays: [vec![0; LEN], vec![0; LEN]] };
            let [first, second] = &mut columns.arrays;
            let producer = SplitColumnsRowProducer {
                plain: Box::new(columns.plain.as_mut_slice()),
                arrays: Box::new([first.as_mut_slice(), second.as_mut_slice()]),
            };
            let (left, right) = producer.split_at(split);
            assert_eq!(
                (left.plain.len(), left.arrays[0].len(), left.arrays[1].len()),
                (split, split, split)
            );
            assert_eq!(
                (right.plain.len(), right.arrays[0].len(), right.arrays[1].len()),
                (LEN - split, LEN - split, LEN - split)
            );
            for (i, row) in left.into_iter().chain(right.into_iter()).enumerate() {
                *row.plain = i as u32 + 1;
                *row.arrays[0] = i as u32 + 101;
                *row.arrays[1] = i as u32 + 201;
            }
            for i in 0..LEN {
                assert_eq!(columns.plain[i], i as u32 + 1);
                assert_eq!(columns.arrays[0][i], i as u32 + 101);
                assert_eq!(columns.arrays[1][i], i as u32 + 201);
            }
            assert_eq!(columns.iter_mut().count(), LEN);
        }
    }

    #[test]
    fn parallel_row_and_derived_iterators_preserve_columns() {
        const LEN: usize = 32;
        for threads in [1, 2, 4] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let mut trace = ComponentTrace::<2>::zeroed(LOG_N_LANES + 5);
            let mut columns =
                SplitColumns { plain: vec![0; LEN], arrays: [vec![0; LEN], vec![0; LEN]] };
            pool.install(|| {
                trace.par_iter_mut().zip(columns.par_iter_mut()).enumerate().for_each(
                    |(i, (trace_row, columns_row))| {
                        *trace_row[0] = PackedM31::broadcast(M31::from(i as u32 + 1));
                        *trace_row[1] = PackedM31::broadcast(M31::from(i as u32 + 101));
                        *columns_row.plain = i as u32 + 201;
                        *columns_row.arrays[0] = i as u32 + 301;
                        *columns_row.arrays[1] = i as u32 + 401;
                    },
                );
            });
            for (i, row) in trace.iter_mut().enumerate() {
                assert_eq!(row[0].to_array(), [M31::from(i as u32 + 1); N_LANES]);
                assert_eq!(row[1].to_array(), [M31::from(i as u32 + 101); N_LANES]);
            }
            for i in 0..LEN {
                assert_eq!(columns.plain[i], i as u32 + 201);
                assert_eq!(columns.arrays[0][i], i as u32 + 301);
                assert_eq!(columns.arrays[1][i], i as u32 + 401);
            }
        }
    }

    #[test]
    fn test_derived_lookup_data() {
        const LOG_SIZE: u32 = 6;
        let LookupData { field0, field1, field2 } = unsafe { LookupData::uninitialized(LOG_SIZE) };

        let lengths = [
            [field0.len()].as_slice(),
            [field1.len()].as_slice(),
            field2.map(|v| v.len()).as_slice(),
        ]
        .concat();
        assert!(all(lengths, |len| len == 1 << LOG_SIZE));
    }

    #[test]
    fn test_derived_lookup_data_iter() {
        const N_COLUMNS: usize = 5;
        const LOG_N_ROWS: u32 = 8;
        let mut trace = ComponentTrace::<N_COLUMNS>::zeroed(LOG_N_ROWS);
        let arr = (0..1 << LOG_N_ROWS).map(M31::from).collect_vec();
        let mut lookup_data = unsafe { LookupData::uninitialized(LOG_N_ROWS - LOG_N_LANES) };
        let (expected_field0, expected_field1, expected_field2): (
            Vec<_>,
            Vec<_>,
            (Vec<_>, Vec<_>),
        ) = arr
            .checked_as_chunks::<N_LANES>()
            .iter()
            .map(|x| {
                let x = PackedM31::from_array(*x);
                let x1 = x + PackedM31::broadcast(M31(1));
                let x2 = x + x1;
                let x3 = x + x1 + x2;
                let x4 = x + x1 + x2 + x3;
                (x4, [x1, x1.double()], ([x2, x2.double()], [x3, x3.double()]))
            })
            .multiunzip();

        trace.iter_mut().zip(arr.chunks(N_LANES)).zip(lookup_data.iter_mut()).for_each(
            |((row, input), lookup_data)| {
                *row[0] = PackedM31::from_array(input.try_into().unwrap());
                *row[1] = *row[0] + PackedM31::broadcast(M31(1));
                *row[2] = *row[0] + *row[1];
                *row[3] = *row[0] + *row[1] + *row[2];
                *row[4] = *row[0] + *row[1] + *row[2] + *row[3];
                *lookup_data.field0 = *row[4];
                *lookup_data.field1 = [*row[1], row[1].double()];
                *lookup_data.field2[0] = [*row[2], row[2].double()];
                *lookup_data.field2[1] = [*row[3], row[3].double()];
            },
        );
        let (actual0, actual1, actual2) = (
            lookup_data.field0,
            lookup_data.field1,
            (lookup_data.field2[0].clone(), lookup_data.field2[1].clone()),
        );

        assert_eq!(
            format!("{expected_field0:?}"),
            format!("{actual0:?}"),
            "Failed on Vec<PackedM31>"
        );
        assert_eq!(
            format!("{expected_field1:?}"),
            format!("{actual1:?}"),
            "Failed on Vec<[PackedM31; 2]>"
        );
        assert_eq!(
            format!("{expected_field2:?}"),
            format!("{actual2:?}"),
            "Failed on [Vec<[PackedM31; 2]>; 2]"
        );
    }

    #[test]
    fn test_derived_lookup_data_par_iter() {
        crate::ensure_rayon_pool();
        const N_COLUMNS: usize = 5;
        const LOG_N_ROWS: u32 = 8;
        let mut trace = ComponentTrace::<N_COLUMNS>::zeroed(LOG_N_ROWS);
        let arr = (0..1 << LOG_N_ROWS).map(M31::from).collect_vec();
        let mut lookup_data = unsafe { LookupData::uninitialized(LOG_N_ROWS - LOG_N_LANES) };
        let (expected_field0, expected_field1, expected_field2): (
            Vec<_>,
            Vec<_>,
            (Vec<_>, Vec<_>),
        ) = arr
            .checked_as_chunks::<N_LANES>()
            .iter()
            .map(|x| {
                let x = PackedM31::from_array(*x);
                let x1 = x + PackedM31::broadcast(M31(1));
                let x2 = x + x1;
                let x3 = x + x1 + x2;
                let x4 = x + x1 + x2 + x3;
                (x4, [x1, x1.double()], ([x2, x2.double()], [x3, x3.double()]))
            })
            .multiunzip();

        trace
            .par_iter_mut()
            .zip(arr.par_chunks(N_LANES).into_par_iter())
            .zip(lookup_data.par_iter_mut())
            .for_each(|((row, input), lookup_data)| {
                *row[0] = PackedM31::from_array(input.try_into().unwrap());
                *row[1] = *row[0] + PackedM31::broadcast(M31(1));
                *row[2] = *row[0] + *row[1];
                *row[3] = *row[0] + *row[1] + *row[2];
                *row[4] = *row[0] + *row[1] + *row[2] + *row[3];
                *lookup_data.field0 = *row[4];
                *lookup_data.field1 = [*row[1], row[1].double()];
                *lookup_data.field2[0] = [*row[2], row[2].double()];
                *lookup_data.field2[1] = [*row[3], row[3].double()];
            });
        let (actual0, actual1, actual2) = (
            lookup_data.field0,
            lookup_data.field1,
            (lookup_data.field2[0].clone(), lookup_data.field2[1].clone()),
        );

        assert_eq!(
            format!("{expected_field0:?}"),
            format!("{actual0:?}"),
            "Failed on Vec<PackedM31>"
        );
        assert_eq!(
            format!("{expected_field1:?}"),
            format!("{actual1:?}"),
            "Failed on Vec<[PackedM31; 2]>"
        );
        assert_eq!(
            format!("{expected_field2:?}"),
            format!("{actual2:?}"),
            "Failed on [Vec<[PackedM31; 2]>; 2]"
        );
    }
}
