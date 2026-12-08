use tenrai_metrics::{Exposition, Kind};
use tenrai_node::TraiDagChainStore;
use tenrai_traidag::read_purpose::{READ_KINDS, reads_by_purpose};

/// State node reads by the step of the node that made them, the checks of transactions and blocks
/// with their time, ML-DSA signature checks, and the RocksDB tickers where a measurement build
/// keeps statistics.
pub(super) fn render(out: &mut Exposition, chain: &TraiDagChainStore) {
    let reads = reads_by_purpose();
    out.family(
        "tenrai_node_state_reads_by_purpose_total",
        Kind::Counter,
        "State node reads by node step: answered by the node cache or read from the store",
    );
    for read in &reads {
        let purpose = read.purpose.name();
        out.sample(
            "tenrai_node_state_reads_by_purpose_total",
            &[("purpose", purpose), ("source", "cache")],
            read.cached,
        )
        .sample(
            "tenrai_node_state_reads_by_purpose_total",
            &[("purpose", purpose), ("source", "store")],
            read.stored,
        );
    }
    out.family(
        "tenrai_node_state_store_read_seconds_by_purpose_total",
        Kind::Counter,
        "Seconds the store reads of each node step took",
    );
    for read in &reads {
        out.sample(
            "tenrai_node_state_store_read_seconds_by_purpose_total",
            &[("purpose", read.purpose.name())],
            read.store_time.as_secs_f64(),
        );
    }
    out.family(
        "tenrai_node_state_cache_read_seconds_by_purpose_total",
        Kind::Counter,
        "Seconds the node cache answers of each node step took, lock wait and copy included",
    );
    for read in &reads {
        out.sample(
            "tenrai_node_state_cache_read_seconds_by_purpose_total",
            &[("purpose", read.purpose.name())],
            read.cached_time.as_secs_f64(),
        );
    }
    out.family(
        "tenrai_node_state_cache_lock_wait_seconds_by_purpose_total",
        Kind::Counter,
        "Seconds the node cache lookups of each node step waited for the cache's lock",
    );
    for read in &reads {
        out.sample(
            "tenrai_node_state_cache_lock_wait_seconds_by_purpose_total",
            &[("purpose", read.purpose.name())],
            read.cache_lock_wait.as_secs_f64(),
        );
    }
    out.family(
        "tenrai_node_state_store_nodes_total",
        Kind::Counter,
        "Nodes read from the store by node step and kind of node",
    );
    for read in &reads {
        for (kind, count) in READ_KINDS.iter().zip(read.kinds) {
            out.sample(
                "tenrai_node_state_store_nodes_total",
                &[("purpose", read.purpose.name()), ("kind", kind)],
                count,
            );
        }
    }
    if reads
        .iter()
        .any(|read| read.seen_before > 0 || read.first_time > 0)
    {
        out.family(
            "tenrai_node_state_store_nodes_seen_total",
            Kind::Counter,
            "Nodes read from the store that the node cache had held before, or never",
        );
        for read in &reads {
            out.sample(
                "tenrai_node_state_store_nodes_seen_total",
                &[("purpose", read.purpose.name()), ("before", "yes")],
                read.seen_before,
            )
            .sample(
                "tenrai_node_state_store_nodes_seen_total",
                &[("purpose", read.purpose.name()), ("before", "no")],
                read.first_time,
            );
        }
    }
    render_checks(out);
    for (name, count) in chain.rocks_tickers() {
        if count > 0 {
            out.counter(
                &format!(
                    "tenrai_node_rocksdb_{}_total",
                    name.replace(['.', '-'], "_")
                ),
                "RocksDB ticker",
                count,
            );
        }
    }
}

fn render_checks(out: &mut Exposition) {
    let costs = tenrai_node::step_costs();
    for (name, help, value) in [
        (
            "tenrai_node_checks_total",
            "Checks of transactions and blocks by step",
            None,
        ),
        (
            "tenrai_node_check_seconds_total",
            "Wall seconds of the checks of transactions and blocks by step",
            Some(false),
        ),
        (
            "tenrai_node_check_cpu_seconds_total",
            "CPU seconds of the checking thread by step",
            Some(true),
        ),
    ] {
        out.family(name, Kind::Counter, help);
        for cost in &costs {
            let labels = [("step", cost.step.name())];
            match value {
                None => out.sample(name, &labels, cost.calls),
                Some(false) => out.sample(name, &labels, cost.wall.as_secs_f64()),
                Some(true) => out.sample(name, &labels, cost.cpu.as_secs_f64()),
            };
        }
    }
    let (verified, took, remembered) = tenrai_auth::signature_checks();
    out.family(
        "tenrai_node_signature_checks_total",
        Kind::Counter,
        "ML-DSA-65 signature checks: verified, or answered by a remembered pass",
    )
    .sample(
        "tenrai_node_signature_checks_total",
        &[("result", "verified")],
        verified,
    )
    .sample(
        "tenrai_node_signature_checks_total",
        &[("result", "remembered")],
        remembered,
    )
    .family(
        "tenrai_node_signature_check_seconds_total",
        Kind::Counter,
        "Seconds the verified ML-DSA-65 signature checks took",
    )
    .sample(
        "tenrai_node_signature_check_seconds_total",
        &[],
        took.as_secs_f64(),
    );
}
