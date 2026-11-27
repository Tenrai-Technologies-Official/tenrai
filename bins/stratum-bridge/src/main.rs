use std::process::ExitCode;
use tenrai_mining::console::{self, LogOptions};
use tenrai_stratum_bridge::BridgeConfig;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = tenrai_transport::install_pinned_provider() {
        eprintln!("cannot configure post-quantum TLS: {error}");
        return console::failure_exit();
    }
    let cli = match tenrai_stratum_bridge::parse_cli(std::env::args_os().collect()) {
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
        targets: &["tenrai_stratum_bridge", "tenrai_mining"],
        debug: cli.debug,
        color: !cli.no_color,
        file: cli.log_file.as_deref(),
        stderr: false,
    }) {
        eprintln!("cannot start logging: {error}");
        return console::failure_exit();
    }
    let result = match BridgeConfig::from_cli(&cli) {
        Ok(config) => tenrai_stratum_bridge::run(config).await,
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
