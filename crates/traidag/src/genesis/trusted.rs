//! Compiled height-zero trust anchors for mainnet clients.
//! Later checkpoints require their own authenticated artifact.

use super::anchor::require_mainnet_anchors;
use super::descriptor::GenesisDescriptor;
use super::manifest::{GenesisManifest, GenesisManifestError};
use crate::{
    FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, MainnetAnchorError, Network, RuleSchedule,
    STATE_COMMITMENT_BYTES, StateCommitment, VerifiedSnapshotAnchor, VerifiedSnapshotAnchorError,
};
use std::sync::OnceLock;
use thiserror::Error;

const MAINNET_MANIFEST: &[u8] = include_bytes!("../../../../config/mainnet.traidag.json");
const MAINNET_CHAIN_ID: &str = include_str!("../../../../config/mainnet.chain-id");
const MAINNET_GENESIS_ID: &str = include_str!("../../../../config/mainnet.genesis-id");
const DEVELOPMENT_MANIFEST: &[u8] = include_bytes!("../../../../config/development.traidag.json");

/// Versioned format for an exact copy of this build's compiled genesis root.
pub const TRUSTED_GENESIS_FINALITY_BUNDLE_VERSION: u16 = 1;
pub const TRUSTED_GENESIS_FINALITY_BUNDLE_BYTES: usize =
    2 + 48 + FINALIZED_HEAD_RECORD_BYTES + STATE_COMMITMENT_BYTES;

static COMPILED_MAINNET_BUNDLE: OnceLock<TrustedGenesisFinalityBundle> = OnceLock::new();
static COMPILED_DEVELOPMENT_BUNDLE: OnceLock<TrustedGenesisFinalityBundle> = OnceLock::new();

/// The immutable local starting point for a verified finality path.
///
/// It contains no peer input and it is not a post-launch checkpoint. Its
/// [`Self::verified_anchor`] may seed a bounded certified snapshot bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedGenesisFinalityBundle {
    rules: RuleSchedule,
    descriptor: GenesisDescriptor,
    state: StateCommitment,
}

#[derive(Debug, Error)]
pub enum TrustedGenesisFinalityBundleError {
    #[error("the compiled mainnet manifest is invalid: {0}")]
    Manifest(#[from] GenesisManifestError),
    #[error("this network has no compiled finality trust root")]
    Network,
    #[error(transparent)]
    Anchor(#[from] MainnetAnchorError),
    #[error("the trusted genesis finality bundle has the wrong length")]
    Length,
    #[error("the trusted genesis finality bundle does not match this build")]
    Mismatch,
    #[error("the local opening does not match this build's compiled genesis bundle")]
    LocalOpeningMismatch,
    #[error("the compiled genesis state cannot seed a finality path: {0}")]
    GenesisState(#[from] VerifiedSnapshotAnchorError),
}

impl TrustedGenesisFinalityBundle {
    /// Test chains only: a trust root for a genesis this build does not compile in.
    #[cfg(any(test, feature = "test-support"))]
    pub const fn for_test(
        rules: RuleSchedule,
        descriptor: GenesisDescriptor,
        state: StateCommitment,
    ) -> Self {
        Self {
            rules,
            descriptor,
            state,
        }
    }

    /// A test network has no compiled genesis: its root is the manifest its operator gave this
    /// node, which no peer can change. Mainnet and the development network never take this.
    pub const fn of_test_network(
        rules: RuleSchedule,
        descriptor: GenesisDescriptor,
        state: StateCommitment,
    ) -> Option<Self> {
        match descriptor.network() {
            Network::Testnet | Network::Testnet100 => Some(Self {
                rules,
                descriptor,
                state,
            }),
            Network::Mainnet | Network::Development => None,
        }
    }

    pub const fn rules(self) -> RuleSchedule {
        self.rules
    }

    pub const fn descriptor(self) -> GenesisDescriptor {
        self.descriptor
    }

    pub const fn state(self) -> StateCommitment {
        self.state
    }

    /// The trust root of a test network: the genesis manifest the wallet's user names, as an
    /// operator names it to a node. Mainnet has only its compiled root.
    pub fn from_test_network_manifest(
        manifest: &[u8],
    ) -> Result<Self, TrustedGenesisFinalityBundleError> {
        let (rules, genesis) = GenesisManifest::from_json(manifest)?.build()?;
        let descriptor = genesis.descriptor();
        if rules.network() == Network::Mainnet || descriptor.network() == Network::Mainnet {
            return Err(TrustedGenesisFinalityBundleError::Network);
        }
        let bundle = Self {
            rules,
            descriptor,
            state: genesis.bundle().state(),
        };
        let _ = bundle.verified_anchor()?;
        Ok(bundle)
    }

    /// Starts a bridge from the embedded, independently reproducible genesis.
    pub fn verified_anchor(
        self,
    ) -> Result<VerifiedSnapshotAnchor, TrustedGenesisFinalityBundleError> {
        Ok(VerifiedSnapshotAnchor::from_trusted_genesis(
            self.descriptor,
            self.state,
        )?)
    }

    /// Match the local opening's schedule, descriptor, head and state against the
    /// compiled genesis bundle.
    pub fn verified_local_opening(
        self,
        rules: RuleSchedule,
        descriptor: GenesisDescriptor,
        head: FinalizedHead,
        state: StateCommitment,
    ) -> Result<VerifiedSnapshotAnchor, TrustedGenesisFinalityBundleError> {
        if self.rules != rules
            || self.descriptor != descriptor
            || self.descriptor.finalized_head() != head
            || self.state != state
        {
            return Err(TrustedGenesisFinalityBundleError::LocalOpeningMismatch);
        }
        self.verified_anchor()
    }

    /// Canonically encodes the exact compiled root for durable local storage.
    pub fn encode(self) -> [u8; TRUSTED_GENESIS_FINALITY_BUNDLE_BYTES] {
        let mut bytes = [0; TRUSTED_GENESIS_FINALITY_BUNDLE_BYTES];
        bytes[..2].copy_from_slice(&TRUSTED_GENESIS_FINALITY_BUNDLE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(self.descriptor.genesis_id().as_bytes());
        bytes[50..50 + FINALIZED_HEAD_RECORD_BYTES].copy_from_slice(self.descriptor.head_record());
        bytes[50 + FINALIZED_HEAD_RECORD_BYTES..].copy_from_slice(&self.state.encode());
        bytes
    }

    /// Parse a byte-for-byte copy of the compiled trust root.
    pub fn parse_compiled(bytes: &[u8]) -> Result<Self, TrustedGenesisFinalityBundleError> {
        if bytes.len() != TRUSTED_GENESIS_FINALITY_BUNDLE_BYTES {
            return Err(TrustedGenesisFinalityBundleError::Length);
        }
        let compiled = compiled_mainnet_trusted_genesis_finality_bundle()?;
        let encoded = compiled.encode();
        if bytes != encoded.as_slice() {
            return Err(TrustedGenesisFinalityBundleError::Mismatch);
        }
        Ok(compiled)
    }
}

/// Rebuild the mainnet genesis bundle and authenticate it against the
/// compiled chain and genesis IDs.
pub fn compiled_mainnet_trusted_genesis_finality_bundle()
-> Result<TrustedGenesisFinalityBundle, TrustedGenesisFinalityBundleError> {
    if let Some(bundle) = COMPILED_MAINNET_BUNDLE.get() {
        return Ok(*bundle);
    }

    let bundle = compiled_from_sources(MAINNET_MANIFEST, MAINNET_CHAIN_ID, MAINNET_GENESIS_ID)?;
    let _ = COMPILED_MAINNET_BUNDLE.set(bundle);
    Ok(*COMPILED_MAINNET_BUNDLE
        .get()
        .expect("a compiled mainnet bundle was initialized"))
}

/// Returns the height-zero trust root compiled for `network`: the pinned mainnet genesis, or the
/// development genesis of this source tree, whose chains exist only for tests.
pub fn compiled_trusted_genesis_finality_bundle(
    network: Network,
) -> Result<TrustedGenesisFinalityBundle, TrustedGenesisFinalityBundleError> {
    match network {
        Network::Mainnet => compiled_mainnet_trusted_genesis_finality_bundle(),
        Network::Development => compiled_development_trusted_genesis_finality_bundle(),
        _ => Err(TrustedGenesisFinalityBundleError::Network),
    }
}

fn compiled_development_trusted_genesis_finality_bundle()
-> Result<TrustedGenesisFinalityBundle, TrustedGenesisFinalityBundleError> {
    if let Some(bundle) = COMPILED_DEVELOPMENT_BUNDLE.get() {
        return Ok(*bundle);
    }
    let manifest = GenesisManifest::from_json(DEVELOPMENT_MANIFEST)?;
    let (rules, genesis) = manifest.build()?;
    let descriptor = genesis.descriptor();
    if rules.network() != Network::Development || descriptor.network() != Network::Development {
        return Err(TrustedGenesisFinalityBundleError::Network);
    }
    let bundle = TrustedGenesisFinalityBundle {
        rules,
        descriptor,
        state: genesis.bundle().state(),
    };
    let _ = bundle.verified_anchor()?;
    let _ = COMPILED_DEVELOPMENT_BUNDLE.set(bundle);
    Ok(*COMPILED_DEVELOPMENT_BUNDLE
        .get()
        .expect("a compiled development bundle was initialized"))
}

fn compiled_from_sources(
    manifest_source: &[u8],
    chain_id_source: &str,
    genesis_id_source: &str,
) -> Result<TrustedGenesisFinalityBundle, TrustedGenesisFinalityBundleError> {
    let manifest = GenesisManifest::from_json(manifest_source)?;
    let (rules, genesis) = manifest.build()?;
    let descriptor = genesis.descriptor();
    if rules.network() != Network::Mainnet || descriptor.network() != Network::Mainnet {
        return Err(TrustedGenesisFinalityBundleError::Network);
    }
    require_mainnet_anchors(descriptor, genesis_id_source, chain_id_source)?;
    let bundle = TrustedGenesisFinalityBundle {
        rules,
        descriptor,
        state: genesis.bundle().state(),
    };
    let _ = bundle.verified_anchor()?;
    Ok(bundle)
}

#[cfg(test)]
#[path = "tests/trusted.rs"]
mod tests;
