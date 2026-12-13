use crate::tables::{DatasetView, Tables};
use serde::Deserialize;
use std::sync::Arc;
use tenq::tenq as engine;
use tenrai_primitives::{Address, AddressNetwork, Hash384, params::node::TENQ_PREFETCH_HEIGHTS};
use tenrai_traidag::{Network, WorkHeader, require_mainnet_chain_anchor};

/// What `mining.subscribe` answers on a V1 listener of the bridge and the reference pool.
pub const PROTOCOL: &str = "tenrai-mining-v1";
pub const NONCE_BYTES: usize = 32;
const COUNTER_BYTES: usize = 8;
const UNIT_BYTES: usize = 4;
const MAX_PREFIX_BYTES: usize = 8;
const MAX_JOB_ID_CHARS: usize = 128;
const MAX_ADDRESS_CHARS: usize = 128;
/// A server message's size limit, the stratum line limit of the bridge and the pool.
pub const MAX_MESSAGE_BYTES: usize = 16_384;
/// The most counters one search call tries, so a call always returns in reasonable time.
pub const MAX_SEARCH: u32 = 1 << 20;

#[derive(Deserialize)]
struct Subscribed {
    protocol: String,
    pow_algorithm_id: u8,
    spec_revision: u32,
    chain_id: String,
    nonce_prefix: String,
    #[serde(default)]
    pool_address: Option<String>,
}

#[derive(Deserialize)]
struct Notice {
    job_id: String,
    header: String,
    share_target: String,
    target: String,
    registration_height: u64,
    network: String,
}

pub struct Job {
    pub id: String,
    pub height: u64,
    pub preimage: [u8; engine::POW_PREIMAGE_BYTES],
    /// Search for both shares and blocks, even when the pool requests harder shares.
    pub target: [u8; 32],
    pub share_target: [u8; 32],
    pub block_target: [u8; 32],
}

pub struct Found {
    pub job_id: String,
    pub counter: u64,
    pub nonce: [u8; NONCE_BYTES],
    pub value: [u8; 32],
    pub block: bool,
}

/// One connection's mining state, fed the server's messages; checks the work as tenrai-miner does.
pub struct Work {
    address: String,
    address_network: AddressNetwork,
    server_chain: Option<Hash384>,
    allow_pool: bool,
    prefix: Option<Vec<u8>>,
    pool: Option<String>,
    full: bool,
    tables: Option<Arc<Tables>>,
    job: Option<Job>,
    prefetch: bool,
    ahead: Option<Arc<Tables>>,
    due: Option<(u32, [u8; 48], u32)>,
}

impl Work {
    /// `address` must be a Tenrai address; its network is checked against each job's.
    pub fn new(address: &str, allow_pool: bool) -> Result<Self, String> {
        let address = address.trim();
        if address.len() > MAX_ADDRESS_CHARS {
            return Err("the mining address is not a Tenrai address".into());
        }
        let parsed = Address::parse(address)
            .map_err(|_| "the mining address is not a Tenrai address".to_owned())?;
        if parsed.address.lock().auth_profile() == tenrai_primitives::AuthProfile::NativeV1 {
            return Err("mining rewards require a direct or threshold address; native timelock and hashlock addresses are not supported".into());
        }
        Ok(Self {
            address: address.to_owned(),
            address_network: parsed.network,
            server_chain: None,
            allow_pool,
            prefix: None,
            pool: None,
            full: true,
            tables: None,
            job: None,
            prefetch: true,
            ahead: None,
            due: None,
        })
    }

    /// Full (the default) hashes from the dataset once it is built, light always from the cache.
    pub fn set_full(&mut self, full: bool) {
        self.full = full;
    }

    /// On (the default), the next epoch's tables are built from `TENQ_PREFETCH_HEIGHTS` cuts before it starts.
    pub fn set_prefetch(&mut self, prefetch: bool) {
        self.prefetch = prefetch;
        if !prefetch {
            self.ahead = None;
            self.due = None;
        }
    }

    /// The epoch whose tables `prepare_ahead` builds now, while this one is still mined.
    pub fn ahead_due(&self) -> Option<u32> {
        self.due.map(|(_, _, epoch)| epoch)
    }

    /// The next epoch's tables once `prepare_ahead` created them.
    pub fn ahead(&self) -> Option<&Tables> {
        self.ahead.as_deref()
    }

    /// One step of the next epoch: first its cache, then in full mode one dataset part per call; false when done.
    pub fn prepare_ahead(&mut self) -> Result<bool, String> {
        let Some((profile, chain, epoch)) = self.due else {
            return Ok(false);
        };
        let built = self.ahead.as_ref().is_some_and(|tables| {
            tables.profile == profile && tables.chain == chain && tables.epoch == epoch
        });
        if !built {
            self.ahead = Some(Tables::shared(profile, chain, epoch)?);
            return Ok(self.full);
        }
        match self.ahead.as_ref().filter(|_| self.full) {
            Some(tables) if !tables.fits_twice() => Err(format!(
                "two {} MiB datasets do not fit in the 4 GiB a page may use",
                tables.dataset_bytes() >> 20
            )),
            Some(tables) => tables.build_part(),
            None => Ok(false),
        }
    }

    /// The result of `mining.subscribe`: protocol, nonce prefix and, from a pool, the address its blocks pay.
    pub fn subscribed(&mut self, text: &str) -> Result<(), String> {
        self.job = None;
        self.prefix = None;
        self.server_chain = None;
        within_limit(text)?;
        let result: Subscribed = serde_json::from_str(text)
            .map_err(|error| format!("the subscribe result is malformed: {error}"))?;
        if result.protocol != PROTOCOL {
            return Err(format!(
                "the server speaks {}, not {PROTOCOL}",
                result.protocol
            ));
        }
        if result.pow_algorithm_id != engine::ALGORITHM_ID
            || result.spec_revision != engine::SPEC_REVISION
        {
            return Err("the server uses unsupported TenQ work rules".into());
        }
        let chain = Hash384::from_hex(&result.chain_id)
            .map_err(|_| "the server sent an invalid chain ID")?;
        if chain == Hash384::ZERO {
            return Err("the server sent a zero chain ID".into());
        }
        if self.address_network == AddressNetwork::Mainnet {
            require_mainnet_chain_anchor(Network::Mainnet, chain)
                .map_err(|error| error.to_string())?;
        }
        let prefix =
            hex::decode(&result.nonce_prefix).map_err(|_| "the nonce prefix is not hexadecimal")?;
        if prefix.len() > MAX_PREFIX_BYTES {
            return Err("the nonce prefix is too long".into());
        }
        if let Some(pool) = &result.pool_address
            && !self.allow_pool
        {
            return Err(format!(
                "this is a pool whose blocks pay {pool}; allow pool work to mine for it"
            ));
        }
        self.server_chain = Some(chain);
        self.prefix = Some(prefix);
        self.pool = result.pool_address;
        self.job = None;
        Ok(())
    }

    /// The params of `mining.notify`; true when the epoch's tables were built anew.
    pub fn notify(&mut self, text: &str) -> Result<bool, String> {
        self.job = None;
        let chain = self.server_chain.ok_or("no valid subscribe result yet")?;
        within_limit(text)?;
        let notice: Notice =
            serde_json::from_str(text).map_err(|error| format!("the job is malformed: {error}"))?;
        if notice.job_id.is_empty() || notice.job_id.chars().count() > MAX_JOB_ID_CHARS {
            return Err("the job id is empty or too long".into());
        }
        let network = network(&notice.network)?;
        let header = hex::decode(&notice.header)
            .ok()
            .and_then(|bytes| WorkHeader::from_bytes(&bytes).ok())
            .ok_or("the server sent a malformed header")?;
        if header.chain_id() != chain {
            return Err("the job belongs to another chain than the subscribe result".into());
        }
        require_mainnet_chain_anchor(network, chain).map_err(|error| error.to_string())?;
        let own =
            Address::parse_for_network(&self.address, network.address_network()).map_err(|_| {
                format!(
                    "{} is not an address of the {} network",
                    self.address, notice.network
                )
            })?;
        if header.reward_lock() != own.lock() {
            let pool = self
                .pool
                .as_deref()
                .ok_or("the server sent work that pays another address; refusing it")?;
            let pool =
                Address::parse_for_network(pool, network.address_network()).map_err(|_| {
                    format!("the pool announced {pool}, which is not an address of this network")
                })?;
            if header.reward_lock() != pool.lock() {
                return Err(
                    "the pool sent work that pays another address than it announced; refusing it"
                        .into(),
                );
            }
        }
        let share_target = decode32(&notice.share_target)?;
        let block_target = decode32(&notice.target)?;
        let height = notice
            .registration_height
            .checked_sub(1)
            .ok_or("the registration height is zero")?;
        let epoch =
            engine::epoch_of_anchor_height_checked(height).ok_or("the height is out of range")?;
        let profile = profile_for(network);
        let chain = *header.chain_id().as_bytes();
        let current = self.tables.as_ref().is_some_and(|tables| {
            tables.profile == profile && tables.chain == chain && tables.epoch == epoch
        });
        if !current {
            // Keep the prefetched tables alive through the epoch lookup.
            let ahead = self.ahead.take();
            self.tables = None;
            self.tables = Some(Tables::shared(profile, chain, epoch)?);
            drop(ahead);
        }
        self.due = upcoming(epoch, notice.registration_height)
            .filter(|_| self.prefetch)
            .map(|next| (profile, chain, next));
        if let Some(tables) = self
            .tables
            .as_ref()
            .filter(|tables| self.full && tables.small())
        {
            while tables.build_part()? {}
        }
        self.job = Some(Job {
            id: notice.job_id,
            height,
            preimage: header.pow_preimage(),
            target: share_target.max(block_target),
            share_target,
            block_target,
        });
        Ok(!current)
    }

    pub fn job(&self) -> Option<&Job> {
        self.job.as_ref()
    }

    pub fn tables(&self) -> Option<&Tables> {
        self.tables.as_deref()
    }

    pub fn pool_address(&self) -> Option<&str> {
        self.pool.as_deref()
    }

    /// The bytes TenQ hashes for `unit`, counter zero; a GPU writes its counter into the first nonce bytes.
    pub fn preimage(&self, unit: u32) -> Result<[u8; engine::POW_PREIMAGE_BYTES], String> {
        self.preimage_at(unit, 0)
    }

    pub fn nonce(&self, unit: u32, counter: u64) -> Result<[u8; NONCE_BYTES], String> {
        let prefix = self.prefix.as_ref().ok_or("no subscribe result yet")?;
        Ok(compose(prefix, unit, counter))
    }

    pub fn value(&self, unit: u32, counter: u64) -> Result<[u8; 32], String> {
        let tables = self.tables.as_ref().ok_or("no work yet")?;
        let preimage = self.preimage_at(unit, counter)?;
        match self.dataset() {
            Some(dataset) => {
                engine::evaluate_nodes(tables.profile, &preimage, &tables.seed, |index, node| {
                    dataset.node(index, node)
                })
            }
            None => engine::evaluate_light(tables.profile, &preimage, &tables.seed, &tables.cache),
        }
        .ok_or_else(|| "TenQ could not evaluate this work".into())
    }

    /// The dataset hashing uses: in full mode, once every part is built.
    pub fn dataset(&self) -> Option<DatasetView<'_>> {
        self.tables.as_ref().filter(|_| self.full)?.dataset()
    }

    /// Builds one part of the dataset in full mode; false when no part is left to claim.
    pub fn build_dataset(&self) -> Result<bool, String> {
        let tables = self.tables.as_ref().ok_or("no work yet")?;
        if !self.full {
            return Ok(false);
        }
        tables.build_part()
    }

    /// The first of `count` counters from `counter` whose value meets the share target.
    pub fn search(&self, unit: u32, counter: u64, count: u32) -> Result<Option<Found>, String> {
        if count > MAX_SEARCH {
            return Err(format!("search at most {MAX_SEARCH} counters at once"));
        }
        if count > 0 && counter.checked_add(u64::from(count) - 1).is_none() {
            return Err("search counter range exceeds u64".into());
        }
        for step in 0..u64::from(count) {
            if let Some(found) = self.check(unit, counter + step)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// A counter's share, or `None` when its value misses the share target.
    pub fn check(&self, unit: u32, counter: u64) -> Result<Option<Found>, String> {
        let job = self.job.as_ref().ok_or("no work yet")?;
        let value = self.value(unit, counter)?;
        if !engine::meets_target(&value, &job.target) {
            return Ok(None);
        }
        Ok(Some(Found {
            job_id: job.id.clone(),
            counter,
            nonce: self.nonce(unit, counter)?,
            value,
            block: engine::meets_target(&value, &job.block_target),
        }))
    }

    fn preimage_at(
        &self,
        unit: u32,
        counter: u64,
    ) -> Result<[u8; engine::POW_PREIMAGE_BYTES], String> {
        let job = self.job.as_ref().ok_or("no work yet")?;
        let mut preimage = job.preimage;
        preimage[engine::OFF_NONCE..engine::OFF_NONCE + NONCE_BYTES]
            .copy_from_slice(&self.nonce(unit, counter)?);
        Ok(preimage)
    }
}

/// The next epoch once its start is `TENQ_PREFETCH_HEIGHTS` cuts away or closer.
fn upcoming(epoch: u32, registration_height: u64) -> Option<u32> {
    let next = epoch.checked_add(1)?;
    let starts = u64::from(next)
        .checked_mul(engine::EPOCH_HEIGHTS)?
        .checked_add(1)?;
    (starts.saturating_sub(registration_height) <= TENQ_PREFETCH_HEIGHTS).then_some(next)
}

/// Counter little-endian in bytes 0..8, unit in 8..12, the server's prefix last, as tenrai-miner composes it.
pub fn compose(prefix: &[u8], unit: u32, counter: u64) -> [u8; NONCE_BYTES] {
    let mut nonce = [0_u8; NONCE_BYTES];
    nonce[..COUNTER_BYTES].copy_from_slice(&counter.to_le_bytes());
    nonce[COUNTER_BYTES..COUNTER_BYTES + UNIT_BYTES].copy_from_slice(&unit.to_le_bytes());
    nonce[NONCE_BYTES - prefix.len()..].copy_from_slice(prefix);
    nonce
}

/// Expected hashes per share or block for a target.
pub fn difficulty(target: &[u8; 32]) -> f64 {
    let value = target
        .iter()
        .fold(0_f64, |total, byte| total * 256.0 + f64::from(*byte));
    2_f64.powi(256) / (value + 1.0)
}

pub const fn profile_for(network: Network) -> u32 {
    match network {
        Network::Development => engine::PROFILE_TEST,
        Network::Testnet | Network::Testnet100 | Network::Mainnet => engine::PROFILE_PROD2G,
    }
}

fn network(name: &str) -> Result<Network, String> {
    match name {
        "development" => Ok(Network::Development),
        "testnet" => Ok(Network::Testnet),
        "testnet100" => Ok(Network::Testnet100),
        "mainnet" => Ok(Network::Mainnet),
        other => Err(format!("the server names an unknown network {other}")),
    }
}

fn within_limit(text: &str) -> Result<(), String> {
    if text.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "a server message over {MAX_MESSAGE_BYTES} bytes is refused"
        ));
    }
    Ok(())
}

fn decode32(text: &str) -> Result<[u8; 32], String> {
    hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "a target is not 32 bytes of hexadecimal".into())
}

#[cfg(test)]
#[path = "tests/work.rs"]
mod tests;
