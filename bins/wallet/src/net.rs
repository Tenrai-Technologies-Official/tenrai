use std::sync::OnceLock;
use tenrai_client_api::Network;
use tenrai_primitives::{AddressNetwork, params::network::Ports};

static CHOSEN: OnceLock<Network> = OnceLock::new();

/// The network of this run: `--network`, or mainnet.
pub(crate) fn chosen() -> Network {
    CHOSEN.get().copied().unwrap_or(Network::Mainnet)
}

pub(crate) fn choose(network: Network) {
    let _ = CHOSEN.set(network);
}

pub(crate) fn parse(name: &str) -> Result<Network, String> {
    name.parse()
        .map_err(|_| "the network is mainnet, testnet, testnet100 or development".to_owned())
}

pub(crate) fn name() -> &'static str {
    chosen().as_str()
}

pub(crate) fn address() -> AddressNetwork {
    chosen().address_network()
}

pub(crate) fn ports() -> Ports {
    address().ports()
}

/// `--network` as typed, read before the options are parsed because their defaults follow it.
pub(crate) fn typed(arguments: impl IntoIterator<Item = String>) -> Option<String> {
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--" {
            return None;
        }
        if argument == "--network" {
            return arguments.next();
        }
        if let Some(value) = argument.strip_prefix("--network=") {
            return Some(value.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests;
