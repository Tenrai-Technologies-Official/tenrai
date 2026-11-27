/// Bech32m address prefixes. Testnet100 shares the testnet prefix.
pub const MAINNET_ADDRESS_PREFIX: &str = "trai";
pub const TESTNET_ADDRESS_PREFIX: &str = "ttrai";
pub const DEVELOPMENT_ADDRESS_PREFIX: &str = "dtrai";

pub const MAINNET_CHAIN_ID: &str = "8395f150390e8b3ac210696c2e095b09a219da031ed563f1a22664dbc31bfe571115fb8ef69d5bbc8250e6cb339489d1";

/// URI schemes of payment requests.
pub const MAINNET_PAYMENT_SCHEME: &str = "trai";
pub const TESTNET_PAYMENT_SCHEME: &str = "trai-test";
pub const DEVELOPMENT_PAYMENT_SCHEME: &str = "trai-dev";

/// Default ports, 28700 to 28799. Testnet100 uses the testnet ports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ports {
    /// P2P listener, over QUIC and TCP.
    pub p2p: u16,
    /// Node HTTP API; wallets connect here by default.
    pub rpc: u16,
    /// Loopback-only mining control for the miner and the stratum bridge.
    pub mining: u16,
    /// Wallet daemon JSON-RPC and WebSocket listener.
    pub wallet_rpc: u16,
    /// Validator overlay, over TCP and QUIC.
    pub validator_overlay: u16,
    /// Gateway (tenrai-api) listener.
    pub gateway: u16,
    /// Stratum bridge: V1 plain, V1 over TLS, V2 over TLS and V1 over WebSocket.
    pub stratum: u16,
    pub stratum_tls: u16,
    pub stratum_v2: u16,
    pub stratum_ws: u16,
    /// Statistics and dashboard of the miner and of the stratum bridge.
    pub miner_api: u16,
    pub stratum_api: u16,
}

impl Ports {
    pub const MAINNET: Self = Self::at(0);
    pub const TESTNET: Self = Self::at(1);
    pub const DEVELOPMENT: Self = Self::at(2);

    const fn at(network: u16) -> Self {
        Self {
            p2p: 28_700 + 5 * network,
            rpc: 28_701 + 5 * network,
            mining: 28_702 + 5 * network,
            wallet_rpc: 28_703 + 5 * network,
            validator_overlay: 28_704 + 5 * network,
            gateway: 28_715 + network,
            stratum: 28_720 + 4 * network,
            stratum_tls: 28_721 + 4 * network,
            stratum_v2: 28_722 + 4 * network,
            stratum_ws: 28_723 + 4 * network,
            miner_api: 28_770 + 3 * network,
            stratum_api: 28_771 + 3 * network,
        }
    }

    pub fn rpc_url(self) -> String {
        format!("http://127.0.0.1:{}", self.rpc)
    }

    pub fn mining_url(self) -> String {
        format!("http://127.0.0.1:{}", self.mining)
    }
}

/// Prometheus listeners given as an IP without a port.
pub const NODE_METRICS_PORT: u16 = 28_790;
pub const GATEWAY_METRICS_PORT: u16 = 28_791;
pub const STRATUM_METRICS_PORT: u16 = 28_792;
pub const MINER_METRICS_PORT: u16 = 28_793;

/// Public Tenrai API, for wallets without a node of their own.
pub const PUBLIC_API_URL: &str = "https://api.tenrai-technologies.org";
/// Public block explorer that the mining dashboards link blocks and heights to.
pub const EXPLORER_URL: &str = "https://explorer.tenrai-technologies.org/";

/// Dialed by every mainnet node, written like `--peer`.
pub const MAINNET_SEED_PEERS: &[&str] = &[
    "seed1.tenrai-technologies.org",
    "seed2.tenrai-technologies.org",
    "seed3.tenrai-technologies.org",
];
