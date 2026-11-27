use std::sync::Arc;

use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
use stwo::prover::CommitmentTreeProver;
use stwo::prover::mempool::BaseColumnPool;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::vcs_lifted::persistent::Blake2sPersistentMerkleCodec;
use stwo_constraint_framework::{
    TransactionInteractionStoreLayout, TransactionPrivateInteractionStoreWriter,
};

use super::*;

fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("paged-column-tests");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new().prefix("case-").tempdir_in(root).unwrap()
}

fn fixture(destination: &Path) -> (Arc<TransactionPrivateInteractionStore>, Vec<Vec<BaseField>>) {
    let layout =
        TransactionInteractionStoreLayout { row_count: 32, column_count: 1, page_values: 16 };
    let mut writer =
        TransactionPrivateInteractionStoreWriter::begin(destination, [19; 32], layout).unwrap();
    let values = (0..32_u32)
        .map(|row| {
            QM31::from_u32_unchecked(
                row * row + 3,
                row * 7 + 11,
                row * row * row + 17,
                row * 13 + 23,
            )
        })
        .collect::<Vec<_>>();
    writer
        .write_column(0, |column| {
            for page in values.chunks(16) {
                column.write_page(page)?;
            }
            Ok(())
        })
        .unwrap();
    let columns = (0..4)
        .map(|coordinate| values.iter().map(|value| value.to_m31_array()[coordinate]).collect())
        .collect();
    (Arc::new(writer.finish().unwrap()), columns)
}

fn polynomial(
    values: Vec<BaseField>,
    twiddles: &TwiddleTree<SimdBackend>,
) -> CircleCoefficients<SimdBackend> {
    CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
        CanonicCoset::new(values.len().ilog2()).circle_domain(),
        BaseColumn::from_iter(values),
    )
    .interpolate_with_twiddles(twiddles)
}

#[test]
fn private_coordinate_pcs_matches_resident_root_and_decommitment() {
    for blowup in [1, 2] {
        let scratch = directory();
        let (store, mut raw) = fixture(&scratch.path().join("base"));
        raw.push((0..16_u32).map(|value| BaseField::from(value * value + 1)).collect());
        let config =
            PcsConfig::from_fri_and_lifting_size(FriConfig::new(0, 0, blowup, 1, 1), 6 + blowup);
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(config.trace_lifting_log_size).circle_domain().half_coset,
        );
        let resident = CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(
            raw.iter().cloned().map(|values| polynomial(values, &twiddles)).collect(),
            blowup,
            &twiddles,
            true,
            config.trace_lifting_log_size,
            &BaseColumnPool::new(),
        );
        let mut columns =
            TraceColumn::secure_coordinates(Arc::clone(&store), &store.metadata().context_digest)
                .unwrap();
        columns.push(TraceColumn::Polynomial(polynomial(raw[4].clone(), &twiddles)));
        let persisted = persist_trace_columns::<Blake2sPersistentMerkleCodec>(
            scratch.path().join("pcs"),
            b"private-coordinate-parity",
            columns,
            config,
            &twiddles,
            TracePcsBudget {
                maximum_working_bytes: 16 * 1024 * 1024,
                maximum_storage_bytes: 16 * 1024 * 1024,
            },
        )
        .unwrap();
        assert_eq!(persisted.root(), resident.commitment_root());
        let queries = [0, 1, 3, 19, (1 << config.trace_lifting_log_size) - 1];
        let (persisted_values, persisted_witness) = persisted.decommit(&queries).unwrap();
        let (resident_values, resident_witness) = resident.decommit(&queries).unwrap();
        assert_eq!(persisted_values, resident_values);
        assert_eq!(
            persisted_witness.decommitment.hash_witness,
            resident_witness.decommitment.hash_witness
        );
        assert_eq!(persisted_witness.aux.all_node_values, resident_witness.aux.all_node_values);
    }
}

#[test]
fn private_column_pcs_rejects_context_and_resource_limits_before_writing() {
    let scratch = directory();
    let (store, _) = fixture(&scratch.path().join("base"));
    assert!(TraceColumn::secure_coordinates(Arc::clone(&store), &[0; 32]).is_err());
    let config = PcsConfig::from_fri_and_trace_size(FriConfig::new(0, 0, 2, 1, 1), 5);
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(7).circle_domain().half_coset);
    for budget in [
        TracePcsBudget { maximum_working_bytes: 0, maximum_storage_bytes: 16 * 1024 * 1024 },
        TracePcsBudget { maximum_working_bytes: 16 * 1024 * 1024, maximum_storage_bytes: 0 },
    ] {
        let columns =
            TraceColumn::secure_coordinates(Arc::clone(&store), &store.metadata().context_digest)
                .unwrap();
        let destination = scratch.path().join("rejected");
        assert!(
            persist_trace_columns::<Blake2sPersistentMerkleCodec>(
                &destination,
                b"resource-budget",
                columns,
                config,
                &twiddles,
                budget,
            )
            .is_err()
        );
        assert!(!destination.exists());
    }
}

#[test]
fn corrupted_private_input_never_publishes_a_pcs_tree() {
    let scratch = directory();
    let source = scratch.path().join("base");
    let (store, _) = fixture(&source);
    let columns =
        TraceColumn::secure_coordinates(Arc::clone(&store), &store.metadata().context_digest)
            .unwrap();
    let path = source.join("column-000000.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(path, bytes).unwrap();
    let config = PcsConfig::from_fri_and_trace_size(FriConfig::new(0, 0, 2, 1, 1), 5);
    let twiddles =
        SimdBackend::precompute_twiddles(CanonicCoset::new(7).circle_domain().half_coset);
    let destination = scratch.path().join("corrupt-pcs");
    assert!(
        persist_trace_columns::<Blake2sPersistentMerkleCodec>(
            &destination,
            b"corrupt-private-source",
            columns,
            config,
            &twiddles,
            TracePcsBudget {
                maximum_working_bytes: 16 * 1024 * 1024,
                maximum_storage_bytes: 16 * 1024 * 1024
            },
        )
        .is_err()
    );
    assert!(!destination.exists());
}
