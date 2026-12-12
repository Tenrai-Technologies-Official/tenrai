use super::*;
use tenrai_primitives::params::network::Ports;

#[path = "config/direct_io.rs"]
mod direct_io;
#[path = "config/node_file.rs"]
mod node_file;
#[path = "config/p2p_options.rs"]
mod p2p_options;
#[path = "config/quic_only.rs"]
mod quic_only;

fn resolve_args(config: ConfigFile, args: RunArgs) -> Result<RuntimeConfig> {
    resolve(
        config,
        &args,
        &LogArgs::default(),
        TraiDagNetwork::Development,
    )
}
