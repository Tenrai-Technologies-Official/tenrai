use crate::error::ApiError;
use tenrai_client_api::{Network, TransactionManifest};
use tenrai_primitives::AddressNetwork;
use tenrai_traidag::{ClientLedgerManifest, validate_client_ledger_rules};
use tenrai_wire::{TransactionLimits, TransactionMassRules};

const MAX_MANIFEST_JSON_BYTES: usize = 8 * 1024;

/// The node's transaction manifest, checked once per call.
pub(crate) struct Context {
    pub(crate) manifest: TransactionManifest,
    pub(crate) limits: TransactionLimits,
    pub(crate) mass: TransactionMassRules,
    pub(crate) network: AddressNetwork,
}

impl Context {
    pub(crate) fn parse(json: &str) -> Result<Self, ApiError> {
        if json.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(ApiError::RequestTooLarge);
        }
        let manifest: TransactionManifest =
            serde_json::from_str(json).map_err(|_| ApiError::Manifest)?;
        let limits = manifest.wire_limits().map_err(|_| ApiError::Manifest)?;
        let mass = manifest.mass_rules().map_err(|_| ApiError::Manifest)?;
        let network =
            tenrai_traidag::Network::parse(manifest.network.as_str()).ok_or(ApiError::Manifest)?;
        validate_client_ledger_rules(ClientLedgerManifest {
            network,
            chain_id: manifest.chain_id.hash(),
            limits,
            mass,
            minimum_fee_per_mass: manifest.minimum_fee_per_mass.atoms(),
            ledger_rules_hash: manifest.ledger_rules_hash.hash(),
            max_transaction_mass: manifest.max_transaction_mass,
            max_transparent_payload_bytes: manifest.max_transparent_payload_bytes,
            max_validity_cuts: manifest.max_validity_cuts,
        })
        .map_err(|_| ApiError::Manifest)?;
        Ok(Self {
            network: address_network(manifest.network),
            manifest,
            limits,
            mass,
        })
    }

    pub(crate) fn minimum_fee(&self, mass: u64) -> Result<u128, ApiError> {
        u128::from(mass)
            .checked_mul(self.manifest.minimum_fee_per_mass.atoms())
            .ok_or(ApiError::Mass)
    }
}

pub(crate) const fn address_network(network: Network) -> AddressNetwork {
    match network {
        Network::Mainnet => AddressNetwork::Mainnet,
        Network::Testnet | Network::Testnet100 => AddressNetwork::Testnet,
        Network::Development => AddressNetwork::Development,
    }
}

pub(crate) fn network_name(value: &str) -> Result<AddressNetwork, ApiError> {
    value
        .parse::<Network>()
        .map(address_network)
        .map_err(|_| ApiError::Network)
}
