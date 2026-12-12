use super::consensus::{TESTNET_100, WORK_AUTHORIZATIONS};
use core::time::Duration;

// Public P2P swarm. node.json may override each under "public_p2p".

/// Connections of a standard node, inbound and outbound together.
pub const PUBLIC_MAX_CONNECTIONS: usize = 32;
pub const PUBLIC_OUTBOUND_CONNECTIONS: usize = 8;
pub const PUBLIC_CONNECTIONS_PER_IP: usize = 8;
/// Inbound and outbound connections of a node in the bootstrap role.
pub const BOOTSTRAP_INBOUND_CONNECTIONS: u32 = 64;
pub const BOOTSTRAP_OUTBOUND_CONNECTIONS: u32 = 16;
/// Peers each new block and transaction is pushed to.
pub const RELAY_FANOUT: usize = 6;

// Local transaction pool. A larger mining template window raises these floors.

pub const MIN_POOLED_TRANSACTIONS: usize = 4_096;
pub const MIN_POOLED_TRANSACTION_BYTES: usize = 32 * 1024 * 1024;
pub const MIN_POOLED_TRANSACTION_MASS: u64 = 32 * 1024 * 1024;
/// Seconds of the target rate the pool holds. A transaction stays pooled until the cut that runs
/// its block is installed, about 11 s on a healthy network; the rest is room for slow cuts.
pub const POOLED_SECONDS: u64 = 30;
/// Bytes and mass the pool sets aside per transaction of that window; a typical ML-DSA payment
/// is about 3.6 KB.
pub const POOLED_BYTES_PER_TRANSACTION: usize = 4 * 1024;
pub const POOLED_MASS_PER_TRANSACTION: u64 = 4 * 1024;
/// How long a mining template keeps its transactions to itself.
pub const TEMPLATE_LEASE_TTL: Duration = Duration::from_secs(5);
/// Cut intervals of transactions a template draws from at random, so that the templates of
/// different nodes rarely pick the same ones.
pub const TEMPLATE_SAMPLE_CUTS: u64 = 2;
/// Cut intervals a relayed transaction waits behind those submitted to the node. The node they
/// were submitted to mines them meanwhile, so a queue of a few seconds costs no block slots for
/// copies; the shorter the wait, the more slots carry a copy another node also mines.
pub const TEMPLATE_RELAYED_WAIT_CUTS: u64 = 4;
/// Passed ML-DSA checks a node keeps, so a transaction's signature checked when it reached the
/// pool is not checked again when a block carries it or a cut runs it: twice the signatures of
/// the pool's window at the Testnet100 rate, 60,000 or about 4 MB.
pub const VERIFIED_SIGNATURE_ENTRIES: usize = 2
    * POOLED_SECONDS as usize
    * TESTNET_100.work_blocks_per_second as usize
    * WORK_AUTHORIZATIONS as usize;

// RPC defaults. node.json may override each under "rpc".

pub const RPC_STATUS_SLOTS: usize = 64;
pub const RPC_STATE_QUERY_SLOTS: usize = 16;
pub const RPC_PROOF_QUERY_SLOTS: usize = 2;
pub const RPC_STAKE_QUERY_SLOTS: usize = 2;
pub const RPC_SUBMIT_SLOTS: usize = 8;
pub const RPC_MINING_SLOTS: usize = 8;
pub const RPC_MINING_TEMPLATE_SLOTS: usize = 8;
pub const RPC_EVENT_STREAM_SLOTS: usize = 128;
pub const RPC_EVENT_REPLAY_SLOTS: usize = 4;
pub const RPC_TRANSACTION_STATUS_STREAM_SLOTS: usize = 64;
/// Far above what tenrai-api, wallets and explorers send, so only a broken or hostile client meets them;
/// tenrai-api keeps the tight limits for the public. 0 turns a per-address limit off.
pub const RPC_PER_IP_REQUESTS_PER_SECOND: u32 = 1_000;
pub const RPC_PER_IP_REQUEST_BURST: u32 = 2_000;
pub const RPC_PER_IP_BUCKET_ENTRIES: usize = 16_384;
pub const RPC_PER_IP_STREAM_SLOTS: usize = 32;
pub const RPC_CONNECTIONS: usize = 2_048;
pub const RPC_PER_IP_CONNECTIONS: usize = 256;
/// A connection that sends no complete request head in this time is closed.
pub const RPC_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// The API runs on its own runtime with these threads, apart from consensus and P2P.
pub const RPC_WORKER_THREADS: usize = 2;
pub const RPC_BLOCKING_THREADS: usize = 32;

/// Recent cuts the validator uptime report covers, and certificates one request reads to fill it.
pub const VALIDATOR_UPTIME_CUTS: u64 = 10_000;
pub const VALIDATOR_UPTIME_READS: usize = 500;
/// How far back `/v1/events?after_height=` replays finalized cuts.
pub const EVENT_REPLAY_WINDOW: Duration = Duration::from_secs(3_600);
/// Full and pruned nodes keep at least this span of finalized states complete, for proofs and
/// readers behind the head; older UTXO and block status nodes are deleted. Archives keep all.
pub const STATE_HISTORY_WINDOW: Duration = Duration::from_secs(600);
/// An address index that fell behind, for example while low disk space paused it, keeps the
/// states it still has to read for this much longer; further behind it starts over at the head.
pub const ADDRESS_INDEX_STATE_HOLD: Duration = Duration::from_secs(3 * 3_600);

// Ceilings an "rpc" value in node.json may not exceed.

pub const RPC_MAX_LANE_SLOTS: usize = 256;
pub const RPC_MAX_PER_IP_REQUESTS_PER_SECOND: u32 = 10_000;
pub const RPC_MAX_PER_IP_REQUEST_BURST: u32 = 20_000;
pub const RPC_MAX_PER_IP_BUCKET_ENTRIES: usize = 65_536;
pub const RPC_MAX_PER_IP_STREAM_SLOTS: usize = 64;
pub const RPC_MAX_CONNECTIONS: usize = 65_536;
pub const RPC_MAX_WORKER_THREADS: usize = 64;
pub const RPC_MAX_BLOCKING_THREADS: usize = 512;

/// Canonical and compact history days on pruned nodes.
pub const DEFAULT_PRUNE_DAYS: u16 = 2;
/// Requested canonical-body horizon on full nodes; verified recovery and transfer floors may
/// retain older bodies. Compact query history uses its independent horizon below.
pub const DEFAULT_FULL_BODY_HISTORY_DAYS: u16 = 1;
pub const DEFAULT_FULL_HISTORY_DAYS: u16 = 7;
pub const MIN_PRUNE_DAYS: u16 = 1;
pub const MAX_PRUNE_DAYS: u16 = 999;
/// Target interval between completed local retention checkpoints; bounded pruning may take longer.
pub const RETENTION_CHECKPOINT_INTERVAL_MILLIS: u64 = 300_000;

/// Heights before a TenQ epoch at which its full dataset is built.
pub const TENQ_PREFETCH_HEIGHTS: u64 = 1_024;
/// Memory a dataset built ahead or rebuilt in the background must leave free.
pub const TENQ_SPARE_MEMORY_BYTES: u64 = 512 << 20;
/// How often a miner or bridge running light for lack of memory tries the dataset again.
pub const TENQ_DATASET_RETRY: Duration = Duration::from_secs(60);

/// How often the node logs its status line.
pub const STATUS_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// A node within this many confirmed finalized cuts of its peers counts as synchronized.
pub const SYNC_STATUS_TOLERANCE_CUTS: u64 = 2;

/// A node that follows the network through its sync trails it by the time a certified cut takes
/// to reach it, a few cuts at intercontinental latency. Within this many cuts it still fetches
/// live blocks and parks those whose anchor it has not installed yet, so it holds the open
/// heights' blocks once it reaches the head and its finality takes part again; the parked ones
/// wait about 20 s at the target cut interval, inside the 30 s a parked block is kept. Further
/// behind it fetches none, and the cuts it syncs bring them.
pub const LIVE_WORK_CATCH_UP_CUTS: u64 = 8;

/// Lower bound for prefix preparation workers.
pub const PREFIX_PREPARE_WORKERS: usize = 4;

/// Most threads that prepare a prefix.
pub const PREFIX_PREPARE_WORKERS_MAX: usize = 16;

/// Bodies a background history check validates at once; fewer than a sync, so the live node
/// keeps its cores.
pub const HISTORY_CHECK_VALIDATIONS: usize = 2;

/// A checked history replaces the snapshot store at a start only when it is at most this many
/// cuts behind it, about a minute of catching up.
pub const HISTORY_ACTIVATION_GAP_CUTS: u64 = 64;

/// A node synchronized this recently and at most SYNC_GRACE_CUTS behind still hands out mining
/// work, so a short dip, such as peers reconnecting or a slow disk holding a cut back, pauses no miner.
pub const SYNC_GRACE: Duration = Duration::from_secs(30);
pub const SYNC_GRACE_CUTS: u64 = 20;

/// Free disk space: no new cuts below hard, no new transactions or work below soft.
pub const DISK_HARD_FREE_BYTES: u64 = 1 << 30;
pub const DISK_SOFT_FREE_BYTES: u64 = (5 << 30) / 2;
pub const DISK_RECOVERY_FREE_BYTES: u64 = 5 << 30;
pub const DISK_POLL_SECONDS: u64 = 10;
