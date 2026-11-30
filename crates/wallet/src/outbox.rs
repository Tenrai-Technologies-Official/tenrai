use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tenrai_primitives::{Hash384, params::consensus::MAX_WIRE_BYTES};
use tenrai_wire::OutPoint;
use thiserror::Error;

mod private_registration;
pub use private_registration::PRIVATE_REGISTRATION_KIND;
use private_registration::*;

const FORMAT: u16 = 1;
const MAX_ENTRIES: usize = 1_024;
/// Room for the name of every kind a wallet sends; the longest, `validator_commission`, has 20.
const MAX_KIND_BYTES: usize = 32;
/// An entry lists at most the inputs one transaction carries.
const MAX_FILE_BYTES: u64 = (MAX_ENTRIES * MAX_WIRE_BYTES) as u64;

#[derive(Debug, Error)]
pub enum OutboxError {
    #[error("cannot read or write {0}")]
    Io(PathBuf),
    #[error("{0} is not a pending-transaction file this wallet can use")]
    Format(PathBuf),
    #[error("too many transactions are waiting; let some finalize first")]
    Full,
    #[error("the prepared transaction artifact is missing, corrupt or inconsistent")]
    Prepared,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangeOutput {
    pub address: String,
    pub amount: u128,
    pub change_index: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sent {
    pub transaction_id: Hash384,
    pub chain_id: Hash384,
    pub account: u32,
    pub kind: String,
    pub spends: Vec<OutPoint>,
    pub sent: u128,
    pub fee: u128,
    pub change: Vec<ChangeOutput>,
    pub valid_until: u64,
    pub created_at_millis: u64,
    /// The signed transaction, so it can go out again while the node does not know it.
    pub wire: Vec<u8>,
}

const MAX_REQUEST_ARTIFACT_BYTES: usize = 2 * MAX_SIGNED_OBJECT_BYTES + 32 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestArtifact {
    artifact_type: String,
    record: Record,
    wire_hex: String,
}

impl Sent {
    pub(crate) fn public_transaction(&self) -> Result<tenrai_wire::WireTransaction, OutboxError> {
        use tenrai_primitives::params::consensus;
        if self.kind == PRIVATE_REGISTRATION_KIND || self.kind == "native_refund_watch" {
            return Err(OutboxError::Prepared);
        }
        validate_prepared(self)?;
        let wire = tenrai_wire::WireTransaction::from_bytes(
            &self.wire,
            tenrai_wire::TransactionLimits {
                max_wire_bytes: MAX_WIRE_BYTES,
                max_inputs: consensus::MAX_INPUTS,
                max_outputs: consensus::MAX_OUTPUTS,
                max_operation_bytes: consensus::MAX_OPERATION_BYTES,
                max_witnesses: consensus::MAX_WITNESSES,
                max_signature_checks: consensus::MAX_SIGNATURE_CHECKS,
            },
        )
        .map_err(|_| OutboxError::Prepared)?;
        if matches!(
            wire.body().transaction_type(),
            tenrai_wire::TransactionType::PrivateRegister
                | tenrai_wire::TransactionType::PrivateEnter
        ) {
            return Err(OutboxError::Prepared);
        }
        Ok(wire)
    }
    /// Encodes the signed object reserved for exact replay under a request ID.
    pub fn request_artifact(&self) -> Result<Vec<u8>, OutboxError> {
        validate_prepared(self)?;
        let artifact = RequestArtifact {
            artifact_type: artifact_type(&self.kind).to_owned(),
            record: Record::from_sent(self),
            wire_hex: hex::encode(&self.wire),
        };
        let bytes = serde_json::to_vec(&artifact).map_err(|_| OutboxError::Prepared)?;
        if bytes.len() > MAX_REQUEST_ARTIFACT_BYTES {
            return Err(OutboxError::Prepared);
        }
        Ok(bytes)
    }

    pub fn from_request_artifact(bytes: &[u8]) -> Result<Self, OutboxError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_ARTIFACT_BYTES {
            return Err(OutboxError::Prepared);
        }
        let artifact: RequestArtifact =
            serde_json::from_slice(bytes).map_err(|_| OutboxError::Prepared)?;
        if artifact.artifact_type != artifact_type(&artifact.record.kind)
            || artifact.wire_hex.len() > 2 * MAX_SIGNED_OBJECT_BYTES
            || !artifact
                .wire_hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(OutboxError::Prepared);
        }
        let mut sent = artifact.record.into_sent().ok_or(OutboxError::Prepared)?;
        sent.wire = hex::decode(artifact.wire_hex).map_err(|_| OutboxError::Prepared)?;
        if sent.request_artifact()? != bytes {
            return Err(OutboxError::Prepared);
        }
        Ok(sent)
    }
}

fn validate_prepared(sent: &Sent) -> Result<(), OutboxError> {
    use tenrai_primitives::params::consensus;
    use tenrai_wire::{TransactionLimits, WireTransaction};
    let object = transaction_bytes(sent, &sent.wire)?;
    let wire = WireTransaction::from_bytes(
        &object,
        TransactionLimits {
            max_wire_bytes: MAX_WIRE_BYTES,
            max_inputs: consensus::MAX_INPUTS,
            max_outputs: consensus::MAX_OUTPUTS,
            max_operation_bytes: consensus::MAX_OPERATION_BYTES,
            max_witnesses: consensus::MAX_WITNESSES,
            max_signature_checks: consensus::MAX_SIGNATURE_CHECKS,
        },
    )
    .map_err(|_| OutboxError::Prepared)?;
    if wire.canonical_bytes() != object
        || wire.transaction_id() != sent.transaction_id
        || wire.body().chain_id() != sent.chain_id
        || wire.body().valid_until_height() != sent.valid_until
        || sent.spends.len() != wire.body().inputs().len()
        || sent.spends.iter().collect::<BTreeSet<_>>()
            != wire.body().inputs().iter().collect::<BTreeSet<_>>()
        || sent.change.len() > consensus::MAX_OUTPUTS as usize
        || sent.kind.len() > MAX_KIND_BYTES
        || sent.change.iter().any(|change| change.address.len() > 320)
    {
        return Err(OutboxError::Prepared);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Settlement {
    Finalized,
    Expired,
    /// Certified expiry closes this signed attempt, but does not identify its historical spender.
    Unknown,
}

#[derive(Clone, Debug, Default)]
pub struct Outbox {
    entries: Vec<Sent>,
}

impl Outbox {
    pub fn path(wallet_file: &Path) -> PathBuf {
        let mut name = wallet_file.as_os_str().to_owned();
        name.push(".pending.json");
        PathBuf::from(name)
    }

    /// The signed transactions sit next to the list, one file each: `<wallet file>.pending/<id>.tx`.
    fn folder(path: &Path) -> PathBuf {
        path.with_extension("")
    }

    pub fn load(path: &Path) -> Result<Self, OutboxError> {
        let mut outbox = Self::default();
        outbox.reload(path)?;
        Ok(outbox)
    }

    /// Reads the list again; a signed transaction already in memory is not read twice.
    /// A failed read leaves the list in memory as it was.
    pub fn reload(&mut self, path: &Path) -> Result<(), OutboxError> {
        let mut entries = read_list(path)?;
        for entry in &entries {
            if entry.kind == PRIVATE_REGISTRATION_KIND
                && !entry.wire.is_empty()
                && let Some(held) = self
                    .entries
                    .iter()
                    .find(|held| held.transaction_id == entry.transaction_id)
                && !held.wire.is_empty()
                && held.wire != entry.wire
            {
                return Err(OutboxError::Prepared);
            }
        }
        let held = self
            .entries
            .iter()
            .filter(|entry| !entry.wire.is_empty())
            .map(|entry| entry.transaction_id)
            .collect::<BTreeSet<_>>();
        let folder = Self::folder(path);
        let mut read = BTreeMap::new();
        for entry in entries
            .iter()
            .filter(|entry| entry.wire.is_empty() && !held.contains(&entry.transaction_id))
        {
            read.insert(
                entry.transaction_id,
                read_signed_wire(&wire_file(&folder, entry.transaction_id), &entry.kind)?,
            );
        }
        let mut known = std::mem::take(&mut self.entries)
            .into_iter()
            .filter(|entry| !entry.wire.is_empty())
            .map(|entry| (entry.transaction_id, entry.wire))
            .collect::<BTreeMap<_, _>>();
        for entry in &mut entries {
            entry.wire = known
                .remove(&entry.transaction_id)
                .or_else(|| read.remove(&entry.transaction_id))
                .unwrap_or_else(|| std::mem::take(&mut entry.wire));
        }
        self.entries = entries;
        Ok(())
    }

    /// Every pending transaction, of all accounts and chains.
    pub fn ids(&self) -> BTreeSet<Hash384> {
        self.entries
            .iter()
            .map(|entry| entry.transaction_id)
            .collect()
    }

    /// Transactions go to disk before the list that names them, and leave after it.
    pub fn save(&self, path: &Path) -> Result<(), OutboxError> {
        let folder = Self::folder(path);
        for entry in self
            .entries
            .iter()
            .filter(|entry| entry.kind == PRIVATE_REGISTRATION_KIND)
        {
            validate_prepared(entry)?;
        }
        for entry in self.entries.iter().filter(|entry| !entry.wire.is_empty()) {
            let file = wire_file(&folder, entry.transaction_id);
            if entry.kind == PRIVATE_REGISTRATION_KIND
                && file.exists()
                && read_wire(&file)? != entry.wire
            {
                return Err(OutboxError::Prepared);
            }
            if fs::symlink_metadata(&file).is_err() {
                fs::create_dir_all(&folder).map_err(|_| OutboxError::Io(folder.clone()))?;
                write_synced(&file, &entry.wire)?;
            }
        }
        let file = File {
            format: FORMAT,
            pending: self.entries.iter().map(Record::from_sent).collect(),
        };
        let text = serde_json::to_string(&file).map_err(|_| OutboxError::Io(path.to_owned()))?;
        write_synced(path, format!("{text}\n").as_bytes())?;
        self.prune(&folder);
        Ok(())
    }

    fn prune(&self, folder: &Path) {
        let Ok(files) = fs::read_dir(folder) else {
            return;
        };
        let kept = self
            .entries
            .iter()
            .map(|entry| wire_file(folder, entry.transaction_id))
            .collect::<BTreeSet<_>>();
        for file in files.flatten().map(|file| file.path()) {
            let ours = file
                .extension()
                .is_some_and(|extension| extension == "tx" || extension == "tmp");
            if ours && !kept.contains(&file) {
                let _ = fs::remove_file(file);
            }
        }
    }

    pub fn add(&mut self, sent: Sent) -> Result<(), OutboxError> {
        if sent.kind == PRIVATE_REGISTRATION_KIND {
            validate_prepared(&sent)?;
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.transaction_id == sent.transaction_id)
        {
            return Ok(());
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(OutboxError::Full);
        }
        self.entries.push(sent);
        Ok(())
    }

    /// Restores the archived object. Rejects different bytes already stored
    /// under the same transaction ID.
    pub fn restore_prepared(&mut self, path: &Path, sent: Sent) -> Result<bool, OutboxError> {
        validate_prepared(&sent)?;
        let file = wire_file(&Self::folder(path), sent.transaction_id);
        match fs::symlink_metadata(&file) {
            Ok(_) if read_wire(&file)? != sent.wire => return Err(OutboxError::Prepared),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(OutboxError::Io(file)),
        }
        if let Some(held) = self
            .entries
            .iter_mut()
            .find(|held| held.transaction_id == sent.transaction_id)
        {
            let mut expected = held.clone();
            expected.wire = sent.wire.clone();
            if expected != sent || (!held.wire.is_empty() && held.wire != sent.wire) {
                return Err(OutboxError::Prepared);
            }
            if held.wire.is_empty() {
                held.wire = sent.wire;
                return Ok(true);
            }
            return Ok(!file.exists());
        }
        self.add(sent)?;
        Ok(true)
    }

    pub fn forget(&mut self, transaction_id: Hash384) {
        self.entries
            .retain(|entry| entry.transaction_id != transaction_id);
    }

    pub fn entries(&self, chain_id: Hash384, account: u32) -> impl Iterator<Item = &Sent> {
        self.entries
            .iter()
            .filter(move |entry| entry.chain_id == chain_id && entry.account == account)
    }

    pub fn reserved(&self, chain_id: Hash384, account: u32) -> BTreeSet<OutPoint> {
        self.entries(chain_id, account)
            .flat_map(|entry| entry.spends.iter().copied())
            .collect()
    }

    /// Conditional outputs can authorize different branches/accounts of the same wallet.
    /// A pending spend reserves its exact coin across every local account on this chain.
    pub fn reserved_on_chain(&self, chain_id: Hash384) -> BTreeSet<OutPoint> {
        self.entries
            .iter()
            .filter(|entry| entry.chain_id == chain_id)
            .flat_map(|entry| entry.spends.iter().copied())
            .collect()
    }

    pub fn pending_compound_outputs(
        &self,
        chain_id: Hash384,
    ) -> impl Iterator<Item = OutPoint> + '_ {
        self.entries
            .iter()
            .filter(move |entry| entry.chain_id == chain_id && entry.kind == "compound")
            .map(|entry| OutPoint {
                transaction_id: entry.transaction_id,
                // A compound is a sweep to a single wallet output.
                output_index: 0,
            })
    }

    pub fn pending_spenders(&self, chain_id: Hash384, outpoint: OutPoint) -> BTreeSet<Hash384> {
        self.entries
            .iter()
            .filter(|entry| entry.chain_id == chain_id && entry.spends.contains(&outpoint))
            .map(|entry| entry.transaction_id)
            .collect()
    }

    pub fn highest_change_index(&self, chain_id: Hash384, account: u32) -> Option<u32> {
        self.entries(chain_id, account)
            .flat_map(|entry| entry.change.iter().filter_map(|change| change.change_index))
            .max()
    }

    /// A send stays reserved until the account reflects it, its validity closes, or another
    /// transaction spent one of its inputs (`lost`).
    /// Removes only the exact artifact a local proof verifier certified. The owner persists its
    /// closed receipt before calling this; advisory status/tips cannot construct the capability.
    pub fn settle_verified(
        &mut self,
        proof: &crate::VerifiedPublicClosure,
    ) -> Result<Option<(Sent, Settlement)>, OutboxError> {
        let Some(index) = self
            .entries
            .iter()
            .position(|sent| sent.transaction_id == proof.sent().transaction_id)
        else {
            return Ok(None);
        };
        if self.entries[index] != *proof.sent() {
            return Err(OutboxError::Prepared);
        }
        let outcome = match proof.outcome() {
            crate::PublicClosureOutcome::Finalized { .. } => Settlement::Finalized,
            crate::PublicClosureOutcome::ExpiredUnused => Settlement::Expired,
            crate::PublicClosureOutcome::Unknown => Settlement::Unknown,
        };
        Ok(Some((self.entries.remove(index), outcome)))
    }
}

fn wire_file(folder: &Path, transaction_id: Hash384) -> PathBuf {
    folder.join(format!("{}.tx", transaction_id.to_hex()))
}

fn read_list(path: &Path) -> Result<Vec<Sent>, OutboxError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(OutboxError::Io(path.to_owned())),
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(OutboxError::Format(path.to_owned()));
    }
    let text = String::from_utf8(read_bounded(path, MAX_FILE_BYTES)?)
        .map_err(|_| OutboxError::Format(path.to_owned()))?;
    let file: File =
        serde_json::from_str(&text).map_err(|_| OutboxError::Format(path.to_owned()))?;
    if file.format != FORMAT || file.pending.len() > MAX_ENTRIES {
        return Err(OutboxError::Format(path.to_owned()));
    }
    file.pending
        .into_iter()
        .map(|record| {
            let expected = record
                .private_registration_frame_id
                .as_deref()
                .map(Hash384::from_hex)
                .transpose()
                .map_err(|_| OutboxError::Format(path.to_owned()))?;
            let mut sent = record
                .into_sent()
                .ok_or_else(|| OutboxError::Format(path.to_owned()))?;
            if sent.kind == PRIVATE_REGISTRATION_KIND {
                let expected = expected.ok_or_else(|| OutboxError::Format(path.to_owned()))?;
                sent.wire = read_wire(&wire_file(&Outbox::folder(path), sent.transaction_id))?;
                if !sent.wire.is_empty() {
                    if frame_id(&sent.wire) != expected {
                        return Err(OutboxError::Prepared);
                    }
                    validate_prepared(&sent)?;
                }
            } else if expected.is_some() {
                return Err(OutboxError::Prepared);
            }
            Ok(sent)
        })
        .collect()
}

/// A missing file leaves the entry without its transaction; it can then not go out again.
fn read_wire(file: &Path) -> Result<Vec<u8>, OutboxError> {
    match fs::symlink_metadata(file) {
        Ok(metadata)
            if metadata.file_type().is_file()
                && metadata.len() <= MAX_SIGNED_OBJECT_BYTES as u64 =>
        {
            read_bounded(file, MAX_SIGNED_OBJECT_BYTES as u64)
        }
        Ok(_) => Err(OutboxError::Format(file.to_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(OutboxError::Io(file.to_owned())),
    }
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, OutboxError> {
    let handle = fs::File::open(path).map_err(|_| OutboxError::Io(path.to_owned()))?;
    let limit = maximum.checked_add(1).ok_or(OutboxError::Prepared)?;
    let mut bytes = Vec::new();
    handle
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| OutboxError::Io(path.to_owned()))?;
    if bytes.len() as u64 > maximum {
        return Err(OutboxError::Format(path.to_owned()));
    }
    Ok(bytes)
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), OutboxError> {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".tmp");
    let staging = PathBuf::from(staging);
    let written = fs::File::create(&staging)
        .and_then(|mut handle| handle.write_all(bytes).and_then(|()| handle.sync_all()))
        .and_then(|()| tenrai_platform::put_file_atomically(&staging, path));
    if written.is_err() {
        let _ = fs::remove_file(&staging);
        return Err(OutboxError::Io(path.to_owned()));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u16,
    pending: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    transaction_id: String,
    chain_id: String,
    account: u32,
    kind: String,
    spends: Vec<(String, u32)>,
    sent: String,
    fee: String,
    change: Vec<(String, String, Option<u32>)>,
    valid_until: u64,
    created_at_millis: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_registration_frame_id: Option<String>,
}

impl Record {
    fn from_sent(sent: &Sent) -> Self {
        Self {
            transaction_id: sent.transaction_id.to_hex(),
            chain_id: sent.chain_id.to_hex(),
            account: sent.account,
            kind: sent.kind.clone(),
            spends: sent
                .spends
                .iter()
                .map(|point| (point.transaction_id.to_hex(), point.output_index))
                .collect(),
            sent: sent.sent.to_string(),
            fee: sent.fee.to_string(),
            change: sent
                .change
                .iter()
                .map(|change| {
                    (
                        change.address.clone(),
                        change.amount.to_string(),
                        change.change_index,
                    )
                })
                .collect(),
            valid_until: sent.valid_until,
            created_at_millis: sent.created_at_millis,
            private_registration_frame_id: (sent.kind == PRIVATE_REGISTRATION_KIND)
                .then(|| frame_id(&sent.wire).to_hex()),
        }
    }

    fn into_sent(self) -> Option<Sent> {
        let spends = self
            .spends
            .into_iter()
            .map(|(id, output_index)| {
                Some(OutPoint {
                    transaction_id: Hash384::from_hex(&id).ok()?,
                    output_index,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let change = self
            .change
            .into_iter()
            .map(|(address, amount, change_index)| {
                Some(ChangeOutput {
                    address,
                    amount: amount.parse().ok()?,
                    change_index,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        (self.kind.len() <= MAX_KIND_BYTES && !spends.is_empty()).then_some(())?;
        Some(Sent {
            transaction_id: Hash384::from_hex(&self.transaction_id).ok()?,
            chain_id: Hash384::from_hex(&self.chain_id).ok()?,
            account: self.account,
            kind: self.kind,
            spends,
            sent: self.sent.parse().ok()?,
            fee: self.fee.parse().ok()?,
            change,
            valid_until: self.valid_until,
            created_at_millis: self.created_at_millis,
            wire: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "outbox/prepared_tests.rs"]
mod prepared_tests;
