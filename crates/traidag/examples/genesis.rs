//! Reproduce genesis identifiers without opening a node database.
use std::{error::Error, path::PathBuf};
use tenrai_traidag::genesis::manifest::GenesisManifest;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/mainnet.traidag.json"));
    let manifest = GenesisManifest::from_json(&std::fs::read(path)?)?;
    let (rules, state) = manifest.build()?;
    println!("chain_id={}", state.descriptor().chain_id().to_hex());
    println!("genesis_id={}", state.descriptor().genesis_id().to_hex());
    println!(
        "protocol_version={}",
        rules.genesis().execution_rules().protocol_version()
    );
    println!("params_hash={}", rules.genesis().params_hash().to_hex());
    Ok(())
}
