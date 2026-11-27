mod api;
mod ask;
mod benchmark;
mod cli;
mod devices;
mod job;
mod metrics;
mod monitor;
mod report;
mod source;
mod stats;

use anyhow::Result;
use cli::{Cli, Mode, Settings};
use job::Work;
use stats::Stats;
use std::{process::ExitCode, sync::Arc};
use tenrai_mining::{
    TenQMode,
    console::{self, Finds, LogOptions},
};
use tokio::sync::mpsc;

const SOLUTION_QUEUE: usize = 256;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = tenrai_transport::install_pinned_provider() {
        eprintln!("cannot configure post-quantum TLS: {error}");
        return console::failure_exit();
    }
    let mut cli = match cli::parse(std::env::args_os().collect()) {
        Ok(cli) => cli,
        Err(error) => {
            return match error.downcast::<clap::Error>() {
                Ok(error) => console::usage_exit(&error),
                Err(error) => {
                    eprintln!("{error:#}");
                    console::failure_exit()
                }
            };
        }
    };
    if let Err(error) = console::init(LogOptions {
        targets: &["tenrai_miner", "tenrai_mining"],
        debug: cli.debug,
        color: !cli.no_color,
        file: cli.log_file.as_deref(),
        stderr: false,
    }) {
        eprintln!("cannot start logging: {error}");
        return console::failure_exit();
    }
    if cli.list_devices {
        devices::print_list();
        return ExitCode::SUCCESS;
    }
    let result = match ask::mining_address(&mut cli) {
        Ok(()) => run(cli).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error:#}");
            console::failure_exit()
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let settings = Settings::from_cli(cli)?;
    tracing::info!("tenrai-miner {}", env!("CARGO_PKG_VERSION"));
    log_settings(&settings);
    let plan = devices::plan(&settings)?;
    let finds = match settings.mode {
        Mode::Node(_) => Finds::Blocks,
        Mode::Stratum(_) | Mode::Benchmark(_) => Finds::Shares,
    };
    let stats = Arc::new(Stats::new(plan.units(), finds, settings.tenq_mode));
    let work = Arc::new(Work::default());
    let (solutions, mut found) = mpsc::channel(SOLUTION_QUEUE);
    devices::start(plan, &work, &solutions, &stats)?;
    monitor::start(Arc::clone(&stats), settings.temp_limit)?;
    if let Some(bind) = settings.api_bind {
        match api::serve(bind, Arc::clone(&stats), settings.dashboard).await {
            Ok(address) if settings.dashboard => {
                tracing::info!("dashboard on http://{address}/, statistics on /v1/stats")
            }
            Ok(address) => tracing::info!("statistics on http://{address}/v1/stats"),
            Err(error) => {
                tracing::warn!("mining without statistics: cannot serve them on {bind}: {error}")
            }
        }
    }
    if let Some(bind) = settings.metrics_bind {
        let source = Arc::clone(&stats);
        match tenrai_metrics::serve(bind, move || metrics::render(&source.snapshot())).await {
            Ok(address) => tracing::info!("metrics on http://{address}/metrics"),
            Err(error) => {
                tracing::warn!("mining without metrics: cannot serve them on {bind}: {error}")
            }
        }
    }
    tokio::spawn(report::run(
        Arc::clone(&stats),
        Arc::clone(&work),
        settings.report_interval,
    ));
    let once = settings.once;
    let mining = async {
        match &settings.mode {
            Mode::Node(node) => {
                let tenq = (settings.tenq_mode, settings.tenq_prefetch);
                source::node::run(node, tenq, &work, &mut found, &stats, once).await
            }
            Mode::Stratum(stratum) => {
                let shared = source::stratum::Shared {
                    settings: stratum,
                    tenq_mode: settings.tenq_mode,
                    tenq_prefetch: settings.tenq_prefetch,
                    work: &work,
                    stats: &stats,
                };
                source::stratum::run(&shared, &mut found, once).await
            }
            Mode::Benchmark(network) => {
                benchmark::run(*network, settings.tenq_mode, &work, &mut found, &stats).await
            }
        }
    };
    let result = tokio::select! {
        result = mining => result,
        _ = shutdown() => {
            tracing::info!("stopping");
            Ok(())
        }
    };
    work.stop();
    stats.found().log();
    result
}

fn log_settings(settings: &Settings) {
    match &settings.mode {
        Mode::Node(node) => tracing::info!(
            "solo mining for {} on the node {}",
            node.mining_address,
            node.url
        ),
        Mode::Stratum(stratum) => {
            let pools: Vec<_> = stratum.pools.iter().map(|pool| pool.url.as_str()).collect();
            tracing::info!(
                "mining for {} as worker {} through {}",
                stratum.mining_address,
                stratum.worker,
                pools.join(", then ")
            );
        }
        Mode::Benchmark(_) => {}
    }
    if settings.tenq_mode == TenQMode::Light {
        tracing::info!(
            "TenQ light mode: cache-only instead of the 2 GiB dataset, far slower on CPU and GPU"
        );
    }
}

/// Ctrl+C, or SIGTERM from a service manager such as HiveOS.
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
