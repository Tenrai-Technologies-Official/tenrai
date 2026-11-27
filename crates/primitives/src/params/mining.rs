use super::node::TEMPLATE_LEASE_TTL;
use core::time::Duration;

/// Defaults of the bridge's --start-difficulty, --min-difficulty and --share-interval (seconds).
pub const START_SHARE_DIFFICULTY: &str = "1048576";
pub const MIN_SHARE_DIFFICULTY: &str = "50";
pub const SHARE_INTERVAL: u64 = 20;

/// Vardiff moves the difficulty once the share rate is this many percent off the aim and more
/// than VARDIFF_CONFIDENCE standard deviations for the shares measured.
pub const VARDIFF_TOLERANCE_PERCENT: u32 = 25;
pub const VARDIFF_CONFIDENCE: f64 = 2.5;
/// A measurement needs this many shares, or as many share intervals.
pub const VARDIFF_MIN_SHARES: f64 = 12.0;
/// Shares the estimate keeps at full weight; older ones count half.
pub const VARDIFF_HISTORY_SHARES: f64 = 64.0;
/// Largest factor of one change.
pub const VARDIFF_MAX_STEP: f64 = 4.0;

/// Unverified shares a session may send in one burst; a valid share gives its token back.
pub const SESSION_SHARE_BURST: u32 = 8;
/// Requests a session may send per second and in one burst before it is dropped.
pub const SESSION_MESSAGES_PER_SECOND: u32 = 100;
pub const SESSION_MESSAGE_BURST: u32 = 200;
/// Jobs a session keeps open for shares that arrive late.
pub const SESSION_JOBS: usize = 8;
/// A session gets new work this often, once the node no longer holds its template's transactions.
pub const WORK_REFRESH: Duration = TEMPLATE_LEASE_TTL;

/// Defaults of --max-clients and --max-clients-per-ip; the two-byte nonce prefix caps sessions.
pub const MAX_CLIENTS: u32 = 512;
pub const MAX_CLIENTS_PER_IP: u32 = 64;
pub const CLIENT_LIMIT: u32 = 65_536;

/// Autoban defaults: ban length, invalid shares per checked batch, and protocol strikes.
pub const BAN_SECONDS: u64 = 600;
pub const BAN_INVALID_PERCENT: u8 = 50;
pub const BAN_CHECK_SHARES: u32 = 20;
pub const BAN_STRIKES: u32 = 10;

/// Longest worker name; the bridge cuts longer ones.
pub const MAX_WORKER_NAME_BYTES: usize = 32;

/// Seconds the miner waits after every bridge in its list failed, by default.
pub const STRATUM_RETRY_SECONDS: u64 = 5;

/// Miners and bridges keep their work through a node failure this short; after it they pause
/// until the node hands out work again.
pub const NODE_PATIENCE: Duration = Duration::from_secs(5);
/// While work waits for the node, a reminder is logged at most this often.
pub const WAIT_REMINDER: Duration = Duration::from_secs(60);
/// A miner stops hashing a job once its server sent no newer one for this long. Servers renew
/// work every WORK_REFRESH, so the silence means they have none, as while their node catches up.
pub const JOB_MAX_AGE: Duration = Duration::from_secs(30);

/// CPU threads the miner uses beside the GPUs unless it is told another number.
pub const MINER_CPU_THREADS: usize = 2;
