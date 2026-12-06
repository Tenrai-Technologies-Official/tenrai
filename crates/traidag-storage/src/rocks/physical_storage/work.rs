use super::*;
use crate::{CompactWork, RetainedWork};
use std::collections::BTreeSet;
use tenrai_traidag::{
    MLDSA65_SIGNATURE_BYTES, OutPoint, ParentSet, RuleSchedule, TransactionBody, TransactionType,
    TxOutput, WireTransaction, Witness, WorkBody, WorkHeader,
};

const BUCKETS: usize = 10;

struct Workload {
    per_bucket: usize,
    transactions: usize,
    parents: usize,
    overlap: usize,
}

impl Workload {
    fn from_env() -> Self {
        let per_bucket = count("TENRAI_STORAGE_PHYSICAL_WORKS", 4_096, 256, 16_384);
        assert!(per_bucket.is_multiple_of(256));
        Self {
            per_bucket,
            transactions: count("TENRAI_STORAGE_PHYSICAL_TRANSACTIONS", 10, 0, 10),
            parents: count("TENRAI_STORAGE_PHYSICAL_PARENTS", 0, 0, 8),
            overlap: count(
                "TENRAI_STORAGE_PHYSICAL_BUCKET_OVERLAP",
                0,
                0,
                per_bucket / 4,
            ),
        }
    }
}

fn rules() -> RuleSchedule {
    super::super::epoch_snapshot_tests::profile().into()
}

fn work(index: u64, height: u64, workload: &Workload) -> RetainedWork {
    let schedule = rules();
    let execution = schedule.at(height).execution_rules();
    let limits = execution.work_body().transaction_limits;
    let transactions = (0..workload.transactions)
        .map(|ordinal| {
            let transaction = index * workload.transactions as u64 + ordinal as u64;
            let body = TransactionBody::new(
                execution.protocol_version(),
                execution.chain_id(),
                execution.ledger().hash(),
                TransactionType::Payment,
                0,
                1_799,
                vec![OutPoint {
                    transaction_id: id(11, transaction),
                    output_index: 0,
                }],
                vec![
                    TxOutput {
                        amount: 1_000,
                        lock: output_lock(transaction * 2),
                    },
                    TxOutput {
                        amount: 100,
                        lock: output_lock(transaction * 2 + 1),
                    },
                ],
                None,
                limits,
            )
            .unwrap();
            let mut signature = [0; MLDSA65_SIGNATURE_BYTES];
            let mut hasher =
                blake3::Hasher::new_derive_key("tenrai physical storage signature fixture v1");
            hasher.update(&transaction.to_be_bytes());
            hasher.finalize_xof().fill(&mut signature);
            WireTransaction::new(body, vec![Witness::referenced(signature)], limits).unwrap()
        })
        .collect();
    let mut parents: Vec<_> = (0..workload.parents)
        .map(|ordinal| id(13, index * workload.parents as u64 + ordinal as u64))
        .collect();
    parents.sort_unstable();
    let body = WorkBody::new(
        ParentSet::new(parents).unwrap(),
        transactions,
        execution.work_body(),
    )
    .unwrap();
    let mut nonce = [0; 32];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    let header = WorkHeader::new(
        execution.chain_id(),
        id(12, height),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        execution.work_mass().payload_mass(&body).unwrap(),
        output_lock(index),
        nonce,
        [0; 32],
    )
    .unwrap();
    RetainedWork::new(&header, &body, height, schedule).unwrap()
}

fn ingest(
    store: &TraiDagStore,
    path: &Path,
    workload: &Workload,
    bucket: usize,
    ordinals: std::ops::Range<usize>,
    ids: &mut Vec<Hash384>,
) {
    assert_eq!(ids.len(), ordinals.start);
    let mut batch = WriteBatch::default();
    for (batch_index, ordinal) in ordinals.enumerate() {
        let index = (bucket * workload.per_bucket + ordinal) as u64;
        let height = index / 256 + 1;
        let work = work(index, height, workload);
        if index == 0 {
            let (_, body, _) =
                RetainedWork::decode(work.block_id(), work.header(), work.body(), rules()).unwrap();
            let compact = CompactWork::from_validated(&body, rules(), height).unwrap();
            metadata(path, "work.raw-body-bytes", work.body().len());
            metadata(path, "work.retained-header-bytes", work.header().len());
            metadata(
                path,
                "work.compact-projection-bytes",
                compact.encode().len(),
            );
            if let Some(transaction) = body.transactions().first() {
                metadata(
                    path,
                    "work.transaction-body-bytes",
                    transaction.body().canonical_bytes().len(),
                );
                metadata(
                    path,
                    "work.transaction-wire-bytes",
                    transaction.canonical_bytes().len(),
                );
            }
        }
        for (column, bytes) in [
            (schema::CF_WORK_HEADER, work.header()),
            (schema::CF_WORK_BODY, work.body()),
        ] {
            store
                .put_value(&mut batch, column, work.block_id().as_bytes(), bytes)
                .unwrap();
        }
        store
            .stage_work_execution_index(&mut batch, height, &[work.block_id()])
            .unwrap();
        ids.push(work.block_id());
        if (batch_index + 1) % 64 == 0 {
            store.write_sync(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        store.write_sync(batch).unwrap();
    }
}

#[test]
#[ignore = "finite physical Rocks history measurement; explicit owned root and serial release hardware run"]
fn rolling_raw_compact_retirement_reports_physical_files_without_forced_compaction() {
    let mode = std::env::var("TENRAI_STORAGE_PHYSICAL_MODE").expect("Full or Pruned is explicit");
    let (raw_buckets, query_buckets) = match mode.as_str() {
        "Full" => (1, 7),
        "Pruned" => (2, 2),
        _ => panic!("Full or Pruned only"),
    };
    let workload = Workload::from_env();
    let per_bucket = workload.per_bucket;
    let pruned_blob_gc =
        mode == "Pruned" && std::env::var_os("TENRAI_STORAGE_PHYSICAL_BASELINE").is_none();
    let path = directory("physical-work-history");
    metadata(&path, "mode", &mode);
    metadata(&path, "buckets", BUCKETS);
    metadata(&path, "works-per-bucket", per_bucket);
    metadata(&path, "transactions-per-work", workload.transactions);
    metadata(&path, "parents-per-work", workload.parents);
    metadata(&path, "next-bucket-works-per-flush", workload.overlap);
    metadata(&path, "pruned-body-blob-gc", pruned_blob_gc);
    for name in [
        "TENRAI_WORK_BODY_BLOB_GC_FORCE_PERCENT",
        "TENRAI_WORK_BODY_BLOB_GC_AGE_PERCENT",
        "TENRAI_COMPACT_WORK_MIN_BLOB_BYTES",
    ] {
        metadata(
            &path,
            name,
            std::env::var(name).unwrap_or_else(|_| "default".to_owned()),
        );
    }
    metadata(&path, "cryptographic-signatures-validated", false);
    metadata(&path, "snapshot-provider-gating-exercised", false);
    metadata(
        &path,
        "time-model",
        "one accelerated bucket per retention day; not real wall-time",
    );
    metadata(
        &path,
        "flush-policy",
        "flush per bucket; automatic compaction",
    );
    let open_work_store = || {
        let store = open(&path);
        if pruned_blob_gc {
            store.enable_pruned_work_body_blob_gc().unwrap();
        }
        store
    };
    let store = open_work_store();
    let mut buckets: Vec<_> = (0..BUCKETS)
        .map(|_| Vec::with_capacity(per_bucket))
        .collect();
    let mut active = Duration::ZERO;
    report::sample(&store, &path, "empty");
    for bucket in 0..BUCKETS {
        let started = Instant::now();
        let already_written = buckets[bucket].len();
        ingest(
            &store,
            &path,
            &workload,
            bucket,
            already_written..per_bucket,
            &mut buckets[bucket],
        );
        if workload.overlap != 0 && bucket + 1 < BUCKETS {
            ingest(
                &store,
                &path,
                &workload,
                bucket + 1,
                0..workload.overlap,
                &mut buckets[bucket + 1],
            );
        }
        if bucket >= raw_buckets {
            let old = bucket - raw_buckets;
            for chunk in buckets[old].chunks(128) {
                let mut batch = WriteBatch::default();
                for id in chunk {
                    if query_buckets > raw_buckets {
                        store
                            .stage_compact_work(
                                &mut batch,
                                rules(),
                                *id,
                                &rocksdb::ReadOptions::default(),
                            )
                            .unwrap();
                    }
                    batch.delete_cf(&store.cf(schema::CF_WORK_BODY).unwrap(), id.as_bytes());
                }
                store.write_sync(batch).unwrap();
            }
        }
        if bucket >= query_buckets {
            let last_gone = ((bucket - query_buckets + 1) * per_bucket / 256) as u64;
            for chunk in buckets[bucket - query_buckets].chunks(128) {
                let mut batch = WriteBatch::default();
                store
                    .stage_retired_registered_work(&mut batch, chunk, last_gone, &BTreeSet::new())
                    .unwrap();
                store.write_sync(batch).unwrap();
            }
        }
        let elapsed = started.elapsed();
        active += elapsed;
        metadata(
            &path,
            &format!("bucket-{bucket}.work-micros"),
            elapsed.as_micros(),
        );
        settle(&store, &path, &format!("bucket-{bucket}"));
    }
    metadata(&path, "work-micros", active.as_micros());
    for (bucket, ids) in buckets.iter().enumerate() {
        let raw = bucket >= BUCKETS - raw_buckets;
        let compact = !raw && bucket >= BUCKETS - query_buckets;
        for id in [ids[0], *ids.last().unwrap()] {
            assert_eq!(store.retained_work(rules(), id).unwrap().is_some(), raw);
            assert_eq!(store.compact_work(rules(), id).unwrap().is_some(), compact);
        }
    }
    for column in [
        schema::CF_WORK_BODY,
        schema::CF_WORK_HEADER,
        schema::CF_COMPACT_WORK,
    ] {
        report::logical_column(&store, &path, column, "rolling-final");
    }
    drop(store);
    let reopened = open_work_store();
    settle(&reopened, &path, "cold-reopen");
    let newest = buckets.last().unwrap()[0];
    assert!(reopened.retained_work(rules(), newest).unwrap().is_some());
    metadata(&path, "measurement-finished", true);
    // Keep this sample directory for file-size analysis.
}
