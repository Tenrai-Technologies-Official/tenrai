use super::*;

pub(super) const START_HELP: &str = "Without a command the menu opens. It creates your wallet on the first start and then shows the balance, your address and sending. Every command uses the same wallet file and this machine's node, or the public Tenrai API when no node runs here; nothing has to be configured.\n\nPublic coin cache: privately owned file-backed storage in the local user cache directory, default ceiling up to 128 GiB with a free-space reserve. Set TENRAI_WALLET_COIN_CACHE_MAX_BYTES and TENRAI_WALLET_COIN_CACHE_RESERVE_BYTES to choose explicit byte budgets; TENRAI_WALLET_COIN_CACHE_DIRECTORY selects an existing absolute cache directory on the desired volume. TENRAI_WALLET_MAX_CACHED_OUTPUTS optionally limits rows (no default row limit). TENRAI_WALLET_COIN_CACHE_MAX_EVENTS limits history catch-up work. Reaching a budget refuses an incomplete scan; it never truncates a usable balance.";

#[derive(Args, Clone, Debug)]
pub(crate) struct Log {
    /// Log debug details, such as every service request
    #[arg(short, long, global = true, help_heading = "Logging")]
    pub(super) debug: bool,
    /// Also append the log to this file
    #[arg(long, global = true, value_name = "FILE", help_heading = "Logging")]
    pub(super) log_file: Option<PathBuf>,
    /// Log without colours
    #[arg(long, global = true, help_heading = "Logging")]
    pub(super) no_color: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Vault {
    /// Encrypted wallet file
    #[arg(long, default_value_os_t = home::wallet_file(), help_heading = "Wallet")]
    pub(crate) file: PathBuf,
    /// File holding the wallet password; without it the wallet reads <wallet file>.pass or asks
    #[arg(long, value_name = "FILE", help_heading = "Wallet")]
    pub(crate) password_file: Option<PathBuf>,
    /// The wallet password itself. Other programs on this machine can see it and the shell
    /// keeps it in its history, so prefer the prompt or --password-file
    #[arg(
        long,
        env = secrets::PASSWORD_ENV,
        hide_env_values = true,
        conflicts_with = "password_file",
        help_heading = "Wallet"
    )]
    pub(crate) password: Option<String>,
    /// File holding the recovery passphrase, when the wallet uses one
    #[arg(long, value_name = "FILE", help_heading = "Wallet")]
    pub(crate) passphrase_file: Option<PathBuf>,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Endpoint {
    /// Node (this machine's node), public (the public Tenrai API) or a URL; default: the wallet's
    /// settings, else node
    #[arg(long, value_name = "SERVICE", help_heading = "Connection")]
    pub(crate) service: Option<String>,
    /// Service to use when the first cannot be reached: public, node, a URL or none;
    /// default: public, and none for the daemon
    #[arg(long, value_name = "SERVICE", help_heading = "Connection")]
    pub(crate) fallback: Option<String>,
    /// Pin this service identity up front
    #[arg(long, value_name = "HEX", help_heading = "Connection")]
    pub(crate) identity: Option<String>,
    /// Trust store, default <wallet file>.nodes.json
    #[arg(long, value_name = "FILE", help_heading = "Connection")]
    pub(crate) trust_file: Option<PathBuf>,
    /// Neither read nor show transaction payloads; payments still arrive in full
    #[arg(long, help_heading = "Connection")]
    pub(crate) ignore_payloads: bool,
    /// Send even while the node is not synchronized, as on a new chain or a lone test node;
    /// otherwise a send waits a little for a node that catches up and then stops
    #[arg(long, help_heading = "Connection")]
    pub(crate) send_when_not_synced: bool,
    /// Set by the daemon: nobody is there to notice a change of service.
    #[arg(skip)]
    pub(crate) unattended: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Online {
    #[command(flatten)]
    pub(crate) vault: Vault,
    #[command(flatten)]
    pub(crate) endpoint: Endpoint,
    /// Account number
    #[arg(long, default_value_t = 0, help_heading = "Wallet")]
    pub(crate) account: u32,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Submit {
    /// minimum, normal, priority or a total fee in TRAI
    #[arg(long, default_value = "normal")]
    pub(crate) fee: String,
    /// Show the transaction and its fee without submitting; no signed bytes leave the wallet and nothing is reserved
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Wait until the transaction is final or has failed
    #[arg(long)]
    pub(crate) wait: bool,
    #[arg(skip)]
    pub(crate) confirm: bool,
    #[arg(skip)]
    pub(crate) compound_first: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Payload {
    /// Opaque payload as hexadecimal
    #[arg(long, conflicts_with = "payload_text")]
    pub(crate) payload_hex: Option<String>,
    /// Opaque payload as UTF-8 text
    #[arg(long)]
    pub(crate) payload_text: Option<String>,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct Offline {
    #[command(flatten)]
    pub(crate) vault: Vault,
    #[arg(long, default_value_t = 0)]
    pub(crate) account: u32,
    /// Receive or change
    #[arg(long, default_value = "receive")]
    pub(crate) branch: String,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct DaemonArgs {
    #[command(flatten)]
    pub(crate) online: Online,
    #[command(flatten)]
    pub(crate) trust: private_scan::Trust,
    /// The native prover for private statements, default TENRAI_TSP2_PROVER or tenrai-tsp2-prove beside this program
    #[arg(long, value_name = "FILE")]
    pub(crate) prover: Option<PathBuf>,
    /// Use private transfers although their security review is open; refused on mainnet
    #[arg(long)]
    pub(crate) accept_unreviewed: bool,
    /// Address the JSON-RPC and WebSocket API listens on; default: 127.0.0.1 on the network's port
    #[arg(long, value_name = "IP[:PORT]")]
    pub(crate) listen: Option<String>,
    /// Bearer token file, created with a random token when missing; default <wallet file>.token
    #[arg(long, value_name = "FILE")]
    pub(crate) token_file: Option<PathBuf>,
    /// Allow a listen address outside this machine; put TLS in front of it
    #[arg(long)]
    pub(crate) allow_remote: bool,
    /// Compound automatically once more than this many outputs are spendable
    #[arg(long, value_name = "OUTPUTS")]
    pub(crate) auto_compound: Option<usize>,
    /// Forward every finalized payment to this address
    #[arg(long, value_name = "ADDRESS")]
    pub(crate) auto_sweep_to: Option<String>,
    /// Forward only once at least this much TRAI is available
    #[arg(
        long,
        value_name = "TRAI",
        default_value = "0",
        requires = "auto_sweep_to"
    )]
    pub(crate) auto_sweep_min: String,
    /// Fee for automatic compounds and sweeps: minimum, normal, priority or TRAI
    #[arg(long, default_value = "normal")]
    pub(crate) auto_fee: String,
    /// Execute registered, signed HTLC refund jobs while the wallet is unlocked
    #[arg(long)]
    pub(crate) auto_refund: bool,
    /// Start with signing disabled after opening the vault and discovering public addresses
    #[arg(long)]
    pub(crate) start_locked: bool,
    /// Absolute startup signing lease; reads and automatic polling never renew it
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400), conflicts_with = "start_locked")]
    pub(crate) unlock_for_seconds: Option<u64>,
    /// Also report each payment once it has this many cut confirmations; one is already final
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(2..))]
    pub(crate) confirmations: Option<u64>,
}

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum Command {
    /// Private transfers: status, address, register, balance, enter, transfer, exit
    Private {
        #[command(subcommand)]
        command: private::Command,
    },
    /// Create, inspect, import and spend native timelocks, hashlocks and HTLCs
    Native {
        #[command(subcommand)]
        command: native::Command,
    },
    /// Create a wallet
    Init {
        #[command(flatten)]
        vault: Vault,
        /// Write a random password to <wallet file>.pass, for a wallet that opens unattended
        #[arg(long, conflicts_with_all = ["password_file", "password"])]
        generate_password: bool,
    },
    /// Restore a wallet from 24 words or from a wallet file
    Import {
        #[command(flatten)]
        vault: Vault,
        #[arg(
            long,
            required_unless_present = "from_vault",
            conflicts_with = "from_vault"
        )]
        mnemonic_file: Option<PathBuf>,
        /// Wallet file exported by the web wallet or export-vault; it keeps its password
        #[arg(long, value_name = "FILE")]
        from_vault: Option<PathBuf>,
    },
    /// Keep payments and change on the main address, or use a fresh address for each
    AddressMode {
        /// Encrypted wallet file
        #[arg(long, default_value_os_t = home::wallet_file())]
        file: PathBuf,
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Single or fresh
        mode: String,
    },
    /// Write a copy of the wallet file, for the web wallet or another machine
    ExportVault {
        #[command(flatten)]
        vault: Vault,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Address at one path, offline
    Address {
        #[command(flatten)]
        path: Offline,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// List addresses, offline
    Addresses {
        #[command(flatten)]
        path: Offline,
        #[arg(long, default_value_t = 0)]
        from: u32,
        #[arg(long, default_value_t = 20)]
        count: u16,
    },
    /// Six public words that stand for an address, to compare it with the other side
    AddressWords {
        /// Address or payment URI
        address: String,
    },
    /// Write a request that asks the owner of an address to prove it
    ProofRequest {
        #[arg(long)]
        address: String,
        /// Seconds the owner has to answer
        #[arg(long, value_name = "SECONDS", default_value_t = ADDRESS_PROOF_VALID_FOR.as_secs())]
        valid_for: u64,
        /// File to write the request to
        #[arg(long, value_name = "FILE")]
        request: PathBuf,
    },
    /// Answer a proof request with the key of the requested address
    ProveAddress {
        #[command(flatten)]
        vault: Vault,
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long, value_name = "FILE")]
        request: PathBuf,
        /// File to write the proof to
        #[arg(long, value_name = "FILE")]
        proof: PathBuf,
    },
    /// Check an address proof; with --request also that it answers that request
    VerifyAddressProof {
        #[arg(long, value_name = "FILE")]
        proof: PathBuf,
        #[arg(long, value_name = "FILE")]
        request: Option<PathBuf>,
    },
    /// Show one public key for a threshold descriptor
    MultisigMember {
        #[command(flatten)]
        vault: Vault,
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Receive or change
        #[arg(long, default_value = "receive")]
        branch: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
    },
    /// Create a 2-of-3 or 3-of-5 transparent threshold descriptor
    MultisigCreate {
        #[arg(long)]
        threshold: u8,
        /// Lower-case ML-DSA-65 public key; repeat for every member
        #[arg(long = "member-public-key", required = true)]
        member_keys: Vec<String>,
        #[arg(long, value_name = "FILE")]
        descriptor: PathBuf,
    },
    /// Inspect a threshold descriptor
    MultisigInspect {
        #[arg(long, value_name = "FILE")]
        descriptor: PathBuf,
    },
    /// Build an unsigned threshold payment package
    MultisigBuild {
        #[command(flatten)]
        endpoint: Endpoint,
        #[arg(long, value_name = "FILE")]
        descriptor: PathBuf,
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
        /// Recipient as ADDRESS=AMOUNT, or ADDRESS=AMOUNT=PAYLOAD for its own payload text; repeat for each payment
        #[arg(
            long = "recipient",
            value_name = "ADDRESS=AMOUNT[=PAYLOAD]",
            required = true
        )]
        recipients: Vec<String>,
        /// Address receiving any change
        #[arg(long)]
        change: String,
        /// minimum, normal, priority or a total fee in TRAI
        #[arg(long, default_value = "normal")]
        fee: String,
        #[command(flatten)]
        payload: Payload,
    },
    /// Build an unsigned threshold consolidation package
    MultisigConsolidateBuild {
        #[command(flatten)]
        endpoint: Endpoint,
        #[arg(long, value_name = "FILE")]
        descriptor: PathBuf,
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
        /// minimum, normal, priority or a total fee in TRAI
        #[arg(long, default_value = "normal")]
        fee: String,
        /// Finalized inputs to use, from 2 through 16
        #[arg(long, default_value_t = 16)]
        max_inputs: usize,
    },
    /// Inspect a local threshold payment package
    MultisigPackageInspect {
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
    },
    /// Add one member's signatures to every package input
    MultisigSign {
        #[command(flatten)]
        vault: Vault,
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
        #[arg(long = "signed-package", value_name = "FILE")]
        signed_package: PathBuf,
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Receive or change
        #[arg(long, default_value = "receive")]
        branch: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Reviewed package template digest; required without a terminal
        #[arg(long, value_name = "HEX", value_parser = Hash384::from_hex)]
        approve_template: Option<Hash384>,
    },
    /// Combine partial threshold packages with the same template
    MultisigCombine {
        #[arg(long = "package", value_name = "FILE", required = true)]
        packages: Vec<PathBuf>,
        #[arg(long = "combined-package", value_name = "FILE")]
        combined_package: PathBuf,
    },
    /// Submit a complete threshold payment package
    MultisigSubmit {
        #[command(flatten)]
        endpoint: Endpoint,
        #[arg(long, value_name = "FILE")]
        package: PathBuf,
    },
    /// First unused receive address
    Receive {
        #[command(flatten)]
        online: Online,
        /// Also print the address as a QR code
        #[arg(long)]
        qr: bool,
    },
    /// Hand out a receive address no earlier call returned
    NewAddress {
        #[command(flatten)]
        online: Online,
        /// Label stored beside the wallet, such as a customer number
        #[arg(long)]
        label: Option<String>,
        /// Also print the address as a QR code
        #[arg(long)]
        qr: bool,
    },
    /// Balance, reserved outputs and unconfirmed payments
    Balance {
        #[command(flatten)]
        online: Online,
        /// Also list every address of this wallet that holds funds
        #[arg(long)]
        funded: bool,
        /// Balance of one address, this wallet's or any other; repeat for more
        #[arg(long = "address", value_name = "ADDRESS")]
        addresses: Vec<String>,
    },
    /// Spendable outputs
    Outputs {
        #[command(flatten)]
        online: Online,
        /// Only the outputs of this address
        #[arg(long)]
        address: Option<String>,
        /// Only the N largest outputs no pending send holds, largest first
        #[arg(long, value_name = "N")]
        largest: Option<usize>,
        /// Canonical outpoint cursor returned by the preceding page
        #[arg(long)]
        after: Option<String>,
        /// Maximum rows in one page
        #[arg(long, default_value_t = 256)]
        limit: usize,
    },
    /// Transactions, pending ones first
    History {
        #[command(flatten)]
        online: Online,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Every output paid to this wallet after a finalized height
    Received {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "HEIGHT", default_value_t = 0)]
        since: u64,
        /// Include change coming back from this wallet's own sends
        #[arg(long)]
        change: bool,
    },
    /// Send TRAI
    Send {
        #[command(flatten)]
        online: Online,
        /// Recipient address or payment URI
        #[arg(long, value_name = "ADDRESS")]
        to: String,
        /// Amount in TRAI
        #[arg(long)]
        amount: String,
        #[command(flatten)]
        payload: Payload,
        /// Caller's id for this payment; repeating it never sends twice
        #[arg(long, value_name = "ID")]
        request_id: Option<String>,
        /// Take the fee out of the amount; the recipient gets that much less
        #[arg(long)]
        subtract_fee: bool,
        /// When the amount needs more outputs than one transaction spends, compound them first and wait until that is final
        #[arg(long)]
        compound_first: bool,
        #[command(flatten)]
        submit: Submit,
    },
    /// Send TRAI to several recipients in one transaction
    SendMany {
        #[command(flatten)]
        online: Online,
        /// Recipient as ADDRESS=AMOUNT, or ADDRESS=AMOUNT=PAYLOAD for its own payload text; repeat for each payment
        #[arg(
            long = "recipient",
            value_name = "ADDRESS=AMOUNT[=PAYLOAD]",
            required = true
        )]
        recipients: Vec<String>,
        #[command(flatten)]
        payload: Payload,
        /// Caller's id for this payment; repeating it never sends twice
        #[arg(long, value_name = "ID")]
        request_id: Option<String>,
        /// Take the fee out of the amounts in equal shares
        #[arg(long)]
        subtract_fee: bool,
        /// When the amount needs more outputs than one transaction spends, compound them first and wait until that is final
        #[arg(long)]
        compound_first: bool,
        #[command(flatten)]
        submit: Submit,
    },
    /// Send everything to one address
    Sweep {
        #[command(flatten)]
        online: Online,
        /// Address that receives everything
        #[arg(long, value_name = "ADDRESS")]
        to: String,
        /// Caller's id for this sweep; repeating it never sends twice
        #[arg(long, value_name = "ID")]
        request_id: Option<String>,
        #[command(flatten)]
        submit: Submit,
    },
    /// Burn TRAI: pay it to the burn address, which no key can spend
    Burn {
        #[command(flatten)]
        online: Online,
        /// Amount in TRAI
        #[arg(long)]
        amount: String,
        /// Caller's id for this burn; repeating it never burns twice
        #[arg(long, value_name = "ID")]
        request_id: Option<String>,
        /// Burn without asking; required without a terminal
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        submit: Submit,
    },
    /// Merge small outputs
    Compound {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        submit: Submit,
    },
    /// Stake with a validator
    Stake {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        /// Amount in TRAI
        #[arg(long)]
        amount: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Start unbonding a position
    Unstake {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        position: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Withdraw an unbonded position
    Withdraw {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        position: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Stake positions of this wallet
    Positions {
        #[command(flatten)]
        online: Online,
    },
    /// List validators
    Validators {
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Register a validator with a self bond
    ValidatorRegister {
        #[command(flatten)]
        online: Online,
        /// Self-bond amount in TRAI
        #[arg(long)]
        amount: String,
        /// Validator commission in basis points, from 0 to 1000 in steps of 10
        #[arg(long, default_value_t = staking::DEFAULT_VALIDATOR_COMMISSION_BPS)]
        commission_bps: u16,
        /// Reserved wallet key index for consensus signing
        #[arg(long, default_value_t = staking::DEFAULT_CONSENSUS_KEY_INDEX)]
        consensus_key_index: u32,
        /// Canonical validator-overlay endpoint exported by the validator node
        #[arg(long, value_name = "HEX")]
        overlay_endpoint_hex: String,
        /// Address that receives validator rewards; defaults to the owner
        #[arg(long)]
        reward_address: Option<String>,
        #[command(flatten)]
        submit: Submit,
    },
    /// Request validator exit; unbond its self-bond after finality
    ValidatorExit {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Publish a signed liveness heartbeat for a validator
    ValidatorHeartbeat {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        /// Reserved wallet key index used by this validator
        #[arg(long, default_value_t = staking::DEFAULT_CONSENSUS_KEY_INDEX)]
        consensus_key_index: u32,
        #[command(flatten)]
        submit: Submit,
    },
    /// Schedule a validator consensus-key rotation
    ValidatorRotate {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        /// Unused reserved wallet key index for the new consensus key
        #[arg(long)]
        consensus_key_index: u32,
        /// Canonical validator-overlay endpoint exported by the validator node
        #[arg(long, value_name = "HEX")]
        overlay_endpoint_hex: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Schedule a validator overlay endpoint change without rotating its consensus key
    ValidatorEndpoint {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        /// Reserved wallet key index for the active consensus key
        #[arg(long, default_value_t = staking::DEFAULT_CONSENSUS_KEY_INDEX)]
        consensus_key_index: u32,
        /// Canonical validator-overlay endpoint exported by the validator node
        #[arg(long, value_name = "HEX")]
        overlay_endpoint_hex: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Schedule a validator commission change
    ValidatorCommission {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        validator: String,
        /// New validator commission in basis points, from 0 to 1000 in steps of 10
        #[arg(long)]
        commission_bps: u16,
        #[command(flatten)]
        submit: Submit,
    },
    /// Change the reward address of a stake position
    #[command(alias = "reward-lock")]
    RewardAddress {
        #[command(flatten)]
        online: Online,
        #[arg(long, value_name = "ID")]
        position: String,
        #[arg(long)]
        to: String,
        #[command(flatten)]
        submit: Submit,
    },
    /// Export one encrypted validator signing key for the node
    ValidatorKeyExport {
        #[command(flatten)]
        vault: Vault,
        /// Wallet account that owns the reserved validator key
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Reserved wallet key index used by validator-register or validator-rotate
        #[arg(long, default_value_t = staking::DEFAULT_CONSENSUS_KEY_INDEX)]
        consensus_key_index: u32,
        #[arg(long, value_name = "FILE")]
        validator_key_file: PathBuf,
        #[arg(long, value_name = "FILE")]
        validator_key_password_file: PathBuf,
    },
    /// Export a separate encrypted hot key that pays automatic validator heartbeats
    ValidatorHeartbeatFeeKeyExport {
        #[command(flatten)]
        vault: Vault,
        /// Wallet account that owns the reserved heartbeat fee key
        #[arg(long, default_value_t = 0)]
        account: u32,
        /// Reserved wallet key index used only for validator heartbeat fees
        #[arg(long, default_value_t = staking::DEFAULT_HEARTBEAT_FEE_KEY_INDEX)]
        heartbeat_fee_key_index: u32,
        #[arg(long, value_name = "FILE")]
        heartbeat_fee_key_file: PathBuf,
        #[arg(long, value_name = "FILE")]
        heartbeat_fee_key_password_file: PathBuf,
    },
    /// Read an exported validator signing key and print its public key; nothing secret is printed
    ValidatorKeyCheck {
        #[arg(long, value_name = "FILE")]
        validator_key_file: PathBuf,
        #[arg(long, value_name = "FILE")]
        validator_key_password_file: PathBuf,
    },
    /// Read an exported heartbeat fee key and print the address it pays from; nothing secret is printed
    ValidatorHeartbeatFeeKeyCheck {
        #[arg(long, value_name = "FILE")]
        heartbeat_fee_key_file: PathBuf,
        #[arg(long, value_name = "FILE")]
        heartbeat_fee_key_password_file: PathBuf,
    },
    /// Transaction status
    Status {
        #[command(flatten)]
        endpoint: Endpoint,
        #[arg(long, value_name = "ID")]
        transaction: String,
        #[arg(long)]
        wait: bool,
    },
    /// Service identity and network
    Info {
        #[command(flatten)]
        endpoint: Endpoint,
    },
    /// Follow payments live
    Watch {
        #[command(flatten)]
        online: Online,
    },
    /// Run as a service with a JSON-RPC and WebSocket API
    Daemon(Box<DaemonArgs>),
    /// Menu-driven mode, also started when no command is given
    Interactive(interactive::Start),
    /// Prints the recovery phrase
    ExportRecovery {
        #[command(flatten)]
        vault: Vault,
        #[arg(long)]
        i_understand_this_exposes_my_recovery_phrase: bool,
    },
}
