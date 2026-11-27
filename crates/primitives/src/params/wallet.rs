use core::time::Duration;

/// Unused addresses a wallet scans past before it stops looking.
pub const GAP_LIMIT: u32 = 20;
/// The same, for the first scan of an account, such as after a restore.
pub const RESTORE_GAP_LIMIT: u32 = 100;
/// How far a rescan the user starts looks past the last used address unless told otherwise.
pub const RESCAN_DEPTH: u32 = 1_000;
/// Addresses one account tracks; its live feed needs one node socket per 512 of them.
pub const MAX_TRACKED_ADDRESSES: usize = 10_000;
/// Highest fee rate, in atoms per mass, a transfer pays at normal and at priority speed.
pub const NORMAL_FEE_RATE_CAP: u128 = 4;
pub const PRIORITY_FEE_RATE_CAP: u128 = 16;
/// Sweep and consolidation transfers sent in one wallet run.
pub const MAX_COMPOUND_TRANSFERS_PER_RUN: usize = 64;
/// Most compound transfers open at once; auto compounding starts a new run below this.
pub const MAX_OPEN_COMPOUND_TRANSFERS: usize = 128;
/// Outputs read per address at most.
pub const MAX_ADDRESS_OUTPUTS: usize = 4_000_000;
/// Wallet daemon: API sockets open at once, request body size, events buffered per socket.
pub const DAEMON_MAX_CLIENTS: usize = 64;
pub const DAEMON_MAX_REQUEST_BYTES: usize = 128 * 1024;
pub const DAEMON_EVENT_BUFFER: usize = 1_024;
/// Requests the daemon remembers by request_id so a retried payment is not sent twice.
pub const DAEMON_REQUEST_JOURNAL: usize = 4_096;
/// A pending send the node does not know goes out again this often, until it is known or expires.
pub const RESEND_UNKNOWN: Duration = Duration::from_secs(30);
/// How long a send waits for a node that is catching up, as after a short dip, before it is
/// refused. The daemon does not wait: it answers with a retryable error at once.
pub const SEND_SYNC_WAIT: Duration = Duration::from_secs(30);
/// How long an address proof request stays answerable unless the verifier picks another time.
pub const ADDRESS_PROOF_VALID_FOR: Duration = Duration::from_secs(10 * 60);
/// The longest a wallet lets a proof request it creates stay answerable.
pub const MAX_ADDRESS_PROOF_VALID_FOR: Duration = Duration::from_secs(365 * 24 * 60 * 60);
