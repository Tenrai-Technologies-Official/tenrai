use crate::{cli::ValidatorEndpointArgs, paths::Chain, peers::direct_routes};
use anyhow::{Context, Result};
use tenrai_node::prepare_validator_overlay_endpoint;

pub(crate) fn print(args: &ValidatorEndpointArgs) -> Result<()> {
    let chain = Chain::locate(&args.chain)?;
    let port = chain.network.address_network().ports().validator_overlay;
    let routes = args
        .route
        .iter()
        .map(|value| direct_routes(value, port))
        .collect::<Result<Vec<_>>>()?
        .concat();
    let endpoint = prepare_validator_overlay_endpoint(&chain.data_dir, &routes)
        .context("cannot prepare validator overlay endpoint")?;
    println!("{}", hex::encode(endpoint.canonical_bytes()));
    Ok(())
}

#[cfg(test)]
#[path = "tests/overlay_endpoint.rs"]
mod tests;
