use super::NodeMetrics;
use crate::process_memory::{self, ProcessMemory};
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tenrai_metrics::{Exposition, Kind};
use tenrai_node::{ColumnMemory, StorageMemory};
use tokio::time::{MissedTickBehavior, interval};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
const READERS_INTERVAL: Duration = Duration::from_secs(300);
/// Huge pages come from a walk of every mapping under the process's memory map lock.
const HUGE_PAGES_INTERVAL: Duration = Duration::from_secs(900);

struct TableReaders {
    at: Instant,
    columns: Vec<(&'static str, u64)>,
}

pub(super) struct Sample {
    at: Instant,
    duration: Duration,
    process: ProcessMemory,
    huge_pages: Option<(Instant, u64)>,
    storage: Option<StorageMemory>,
    readers: Option<Arc<TableReaders>>,
}

pub(super) async fn collect(metrics: Weak<NodeMetrics>) {
    let mut timer = interval(SAMPLE_INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut readers: Option<Arc<TableReaders>> = None;
    let mut next_readers = None;
    let mut huge_pages = None;
    let mut next_huge_pages = None;
    loop {
        let tick = timer.tick().await;
        let Some(metrics) = metrics.upgrade() else {
            return;
        };
        let refresh_readers = next_readers.is_none_or(|next| tick >= next);
        let refresh_huge_pages = next_huge_pages.is_none_or(|next| tick >= next);
        let chain = metrics.chain.clone();
        let Ok((at, duration, process, huge, storage)) = tokio::task::spawn_blocking(move || {
            let at = Instant::now();
            let process = process_memory::sample();
            let huge = refresh_huge_pages
                .then(process_memory::sample_huge_pages)
                .flatten();
            let storage = chain.sample_memory(refresh_readers).ok();
            (at, at.elapsed(), process, huge, storage)
        })
        .await
        else {
            continue;
        };
        if refresh_huge_pages {
            next_huge_pages = Some(tick + HUGE_PAGES_INTERVAL);
            huge_pages = huge.map(|bytes| (at, bytes));
        }
        if refresh_readers && let Some(storage) = &storage {
            let columns: Vec<_> = storage
                .columns
                .iter()
                .filter_map(|column| Some((column.name, column.table_reader_bytes?)))
                .collect();
            if !columns.is_empty() {
                readers = Some(Arc::new(TableReaders { at, columns }));
                next_readers = Some(tick + READERS_INTERVAL);
            }
        }
        let Ok(mut current) = metrics.memory.write() else {
            return;
        };
        *current = Some(Arc::new(Sample {
            at,
            duration,
            process,
            huge_pages,
            storage,
            readers: readers.clone(),
        }));
    }
}

impl Sample {
    pub(super) fn render(&self, out: &mut Exposition) {
        out.gauge(
            "tenrai_node_memory_sample_age_seconds",
            "Seconds since collection of the current memory sample began",
            self.at.elapsed().as_secs_f64(),
        )
        .gauge(
            "tenrai_node_memory_sample_duration_seconds",
            "Seconds spent collecting the current memory sample",
            self.duration.as_secs_f64(),
        );
        self.render_process(out);
        if let Some(storage) = &self.storage {
            render_storage(out, storage);
        }
        if let Some(readers) = &self.readers {
            out.gauge(
                "tenrai_node_rocksdb_table_reader_sample_age_seconds",
                "Seconds since collection of the table reader sample began",
                readers.at.elapsed().as_secs_f64(),
            )
            .family(
                "tenrai_node_rocksdb_table_reader_bytes",
                Kind::Gauge,
                "Estimated RocksDB memory held by table readers",
            );
            for (name, bytes) in &readers.columns {
                out.sample(
                    "tenrai_node_rocksdb_table_reader_bytes",
                    &[("column_family", name)],
                    *bytes,
                );
            }
        }
    }

    fn render_process(&self, out: &mut Exposition) {
        for (name, help, value) in [
            (
                "tenrai_node_process_rss_bytes",
                "Resident memory of the node process",
                self.process.rss_bytes,
            ),
            (
                "tenrai_node_process_anonymous_rss_bytes",
                "Anonymous resident memory of the node process",
                self.process.anonymous_rss_bytes,
            ),
        ] {
            if let Some(value) = value {
                out.gauge(name, help, value);
            }
        }
        if let Some((at, bytes)) = self.huge_pages {
            out.gauge(
                "tenrai_node_process_anonymous_huge_pages_bytes",
                "Resident anonymous transparent huge pages",
                bytes,
            )
            .gauge(
                "tenrai_node_process_huge_pages_sample_age_seconds",
                "Seconds since the huge pages were sampled",
                at.elapsed().as_secs_f64(),
            );
        }
        if let Some((at, glibc)) = process_memory::last_heap() {
            out.gauge(
                "tenrai_node_glibc_sample_age_seconds",
                "Seconds since the allocator accounting was read for a trim decision",
                at.elapsed().as_secs_f64(),
            )
            .gauge(
                "tenrai_node_glibc_allocated_bytes",
                "Bytes glibc reports in use in arenas and direct mappings",
                glibc.allocated_bytes,
            )
            .gauge(
                "tenrai_node_glibc_arena_used_bytes",
                "Bytes glibc reports in use in arenas",
                glibc.arena_used_bytes,
            )
            .gauge(
                "tenrai_node_glibc_mapped_bytes",
                "Bytes glibc reports in direct mappings",
                glibc.mapped_bytes,
            )
            .gauge(
                "tenrai_node_glibc_arena_free_bytes",
                "Free bytes within glibc arenas",
                glibc.arena_free_bytes,
            );
        }
        let (trims, took) = process_memory::trims();
        out.counter(
            "tenrai_node_heap_trims_total",
            "Times freed heap was given back to the system",
            trims,
        )
        .family(
            "tenrai_node_heap_trim_seconds_total",
            Kind::Counter,
            "Seconds spent giving freed heap back to the system",
        )
        .sample(
            "tenrai_node_heap_trim_seconds_total",
            &[],
            took.as_secs_f64(),
        );
        if let Some(interval) = process_memory::look_interval() {
            out.gauge(
                "tenrai_node_heap_look_interval_seconds",
                "Seconds between periodic looks at the heap for a trim",
                interval.as_secs_f64(),
            );
        }
    }
}

fn render_storage(out: &mut Exposition, storage: &StorageMemory) {
    let columns = &storage.columns;
    column_gauge(
        out,
        columns,
        "tenrai_node_rocksdb_memtable_bytes",
        "RocksDB memory held by all memtables",
        |column| column.memtable_bytes,
    );
    column_gauge(
        out,
        columns,
        "tenrai_node_rocksdb_unflushed_memtable_bytes",
        "RocksDB memory held by active and unflushed immutable memtables",
        |column| column.unflushed_memtable_bytes,
    );
    column_gauge(
        out,
        columns,
        "tenrai_node_rocksdb_active_memtable_bytes",
        "RocksDB memory held by the active memtable",
        |column| column.active_memtable_bytes,
    );
    column_gauge(
        out,
        columns,
        "tenrai_node_rocksdb_immutable_memtables",
        "Immutable memtables awaiting a flush",
        |column| column.immutable_memtables,
    );
    let release = &storage.state_release;
    for (name, help, value) in [
        (
            "tenrai_node_rocksdb_block_cache_bytes",
            "Bytes held by the shared RocksDB block cache",
            storage.block_cache_bytes,
        ),
        (
            "tenrai_node_rocksdb_block_cache_pinned_bytes",
            "Pinned bytes within the shared RocksDB block cache",
            storage.block_cache_pinned_bytes,
        ),
        (
            "tenrai_node_rocksdb_block_cache_capacity_bytes",
            "Configured capacity of the shared RocksDB block cache",
            storage.block_cache_capacity_bytes,
        ),
        (
            "tenrai_node_rocksdb_running_flushes",
            "RocksDB flush jobs currently running",
            storage.running_flushes,
        ),
        (
            "tenrai_node_rocksdb_running_compactions",
            "RocksDB compaction jobs currently running",
            storage.running_compactions,
        ),
        (
            "tenrai_node_decoded_state_cache_bytes",
            "Bytes charged to the decoded state cache",
            storage.decoded_state_cache_bytes,
        ),
        (
            "tenrai_node_state_history_floor",
            "Oldest retained finalized state height",
            release.history_floor,
        ),
        (
            "tenrai_node_state_release_cursor",
            "State release cursor when available from the database cache",
            release.cursor,
        ),
        (
            "tenrai_node_state_release_pending_heights",
            "Heights tracked in the in-memory state release index",
            release.pending_heights.map(|height| height as u64),
        ),
    ] {
        if let Some(value) = value {
            out.gauge(name, help, value);
        }
    }
    out.counter(
        "tenrai_node_state_release_deferred_writes_total",
        "State release writes completed by the background worker",
        release.deferred_writes,
    );
    render_decoded_state_cache(out, storage);
}

/// Report decoded trie cache usage and hit counts.
fn render_decoded_state_cache(out: &mut Exposition, storage: &StorageMemory) {
    let reads = storage.decoded_state_reads;
    out.counter(
        "tenrai_node_decoded_state_cache_hits_total",
        "State node reads the decoded state cache answered",
        reads.cache_hits,
    )
    .counter(
        "tenrai_node_decoded_state_cache_misses_total",
        "State node reads the decoded state cache missed",
        reads.cache_misses,
    )
    .counter(
        "tenrai_node_decoded_state_store_reads_total",
        "State nodes read from the database after a cache miss",
        reads.store_reads,
    )
    .family(
        "tenrai_node_decoded_state_store_read_seconds_total",
        Kind::Counter,
        "Seconds spent reading missed state nodes from the database",
    )
    .sample(
        "tenrai_node_decoded_state_store_read_seconds_total",
        &[],
        Duration::from_nanos(reads.store_read_nanos).as_secs_f64(),
    );
    let Some(cache) = storage.decoded_state_cache else {
        return;
    };
    for (name, help, value) in [
        (
            "tenrai_node_shallow_trie_cache_bytes",
            "Bytes the shallow part of the decoded state cache holds",
            cache.shallow_bytes as u64,
        ),
        (
            "tenrai_node_shallow_trie_cache_limit_bytes",
            "Bytes the shallow part of the decoded state cache may hold",
            cache.shallow_limit_bytes as u64,
        ),
        (
            "tenrai_node_shallow_trie_cache_entries",
            "Trie nodes the shallow part of the decoded state cache holds",
            cache.shallow_entries as u64,
        ),
        (
            "tenrai_node_shallow_trie_depth",
            "Deepest trie level the shallow part keeps",
            u64::from(cache.shallow_depth),
        ),
        (
            "tenrai_node_decoded_state_cache_general_bytes",
            "Bytes the decoded state cache holds outside its shallow part",
            cache.general_bytes as u64,
        ),
        (
            "tenrai_node_decoded_state_cache_general_limit_bytes",
            "Bytes the decoded state cache may hold outside its shallow part",
            cache.general_limit_bytes as u64,
        ),
        (
            "tenrai_node_decoded_state_cache_general_entries",
            "Trie nodes the decoded state cache holds outside its shallow part",
            cache.general_entries as u64,
        ),
    ] {
        out.gauge(name, help, value);
    }
    out.counter(
        "tenrai_node_shallow_trie_cache_resets_total",
        "Times a full shallow part of the decoded state cache started over",
        cache.shallow_resets,
    );
}

fn column_gauge(
    out: &mut Exposition,
    columns: &[ColumnMemory],
    name: &str,
    help: &str,
    value: impl Fn(&ColumnMemory) -> Option<u64>,
) {
    out.family(name, Kind::Gauge, help);
    for column in columns {
        if let Some(value) = value(column) {
            out.sample(name, &[("column_family", column.name)], value);
        }
    }
}
