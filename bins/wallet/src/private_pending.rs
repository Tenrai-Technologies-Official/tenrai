//! Durable private submissions. Closed request fingerprints are never evicted.
use anyhow::{Result, anyhow, ensure};
use rand_core::{OsRng, RngCore};
use rusqlite::{TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
use tenrai_traidag::TrustedGenesisFinalityBundle;
use tenrai_traidag::tsp2::wallet::Tsp2VerifiedItemExecution;
use tenrai_wire::OutPoint;
mod files;
mod halts;
mod model;
mod refund_controls;
mod refund_originals;
pub(crate) use model::PrivateExpiredUnused;
pub(crate) use refund_controls::RefundStop;
mod pages;
mod public_active;
mod public_budget;
mod public_receipts;
pub(crate) use public_receipts::UnknownPublicArchiveFull;
mod public_requests;
pub(crate) use public_requests::PublicDeferral;

mod recovery;
mod request_index;
mod request_scope;
use model::PublicHalt;
pub(crate) use model::{
    ClosedOutcome, Entry, Kind, Phase, PublicBudgetRejection, PublicClosedReceipt, PublicInput,
    PublicRecovery, PublicRequestFence, Request,
};
use model::{MAX_ACTIVE, MAX_FRAME, MAX_GLOBAL, MAX_META, ROLE, digest, hash, request_key};

const MAX_UNKNOWN_PUBLIC: usize = 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    role: String,
    id: String,
    generation: u64,
    root: Option<request_index::Pointer>,
    active: Vec<String>,
    public_active: Vec<String>,
    unknown_public: Vec<String>,
    unknown_private: Vec<String>,
    halt: Option<PublicHalt>,
    public_spend_floor: u64,
}
impl Metadata {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.role == ROLE
                && self.id.len() == 64
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid private journal identity"
        );
        ensure!(
            self.active.len() <= MAX_ACTIVE && self.active.windows(2).all(|p| p[0] < p[1]),
            "invalid private intent index"
        );
        ensure!(
            self.public_active.len() <= 1024 && self.public_active.windows(2).all(|p| p[0] < p[1]),
            "invalid global public intent index"
        );
        ensure!(
            self.unknown_public.len() <= MAX_UNKNOWN_PUBLIC
                && self.unknown_private.len() <= 64
                && self.unknown_public.windows(2).all(|p| p[0] < p[1])
                && self.unknown_private.windows(2).all(|p| p[0] < p[1]),
            "unknown artifact archive exceeds its bounded references"
        );
        for k in self.unknown_public.iter().chain(&self.unknown_private) {
            hash(k)?;
        }
        for k in &self.public_active {
            hash(k)?;
        }
        for k in &self.active {
            hash(k)?;
        }
        ensure!(
            self.root
                .as_ref()
                .map_or(self.active.is_empty(), |p| p.count
                    >= self.active.len() as u64),
            "private request count is invalid"
        );
        Ok(())
    }
}
pub(crate) struct Journal<'a> {
    key: &'a tenrai_auth::WalletOperationsKey,
    account: u32,
    path: PathBuf,
    mark: PathBuf,
    poison: Arc<AtomicBool>,
    #[cfg(test)]
    marker_failure: AtomicBool,
}
impl<'a> Journal<'a> {
    pub(crate) fn new(
        vault: &Path,
        account: u32,
        key: &'a tenrai_auth::WalletOperationsKey,
        poison: Arc<AtomicBool>,
    ) -> Result<Self> {
        let vault = match std::fs::canonicalize(vault) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = vault
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                std::fs::canonicalize(parent)?.join(
                    vault
                        .file_name()
                        .ok_or_else(|| anyhow!("wallet path has no file name"))?,
                )
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(account < 1 << 31, "journal account must be below 2^31");
        // Use a fixed-length filename to support long Windows vault names.
        // The identity remains stable when moving the wallet directory.
        let name = tenrai_primitives::sha384_domain_hash(
            b"TRAI/WALLET/OPERATION-FILE",
            &[
                vault
                    .file_name()
                    .ok_or_else(|| anyhow!("wallet path has no file name"))?
                    .as_encoded_bytes(),
                key.chain_id(),
                key.genesis_id(),
            ],
        );
        let path = vault
            .parent()
            .ok_or_else(|| anyhow!("wallet path has no parent"))?
            .join(format!(".tenrai-operations-{}.sqlite3", name.to_hex()));
        let marker = digest(
            b"TRAI/WALLET/PRIVATE-SENDS-MARK",
            path.as_os_str().as_encoded_bytes(),
        );
        let mark = match crate::home::private_marks_directory() {
            Some(home) => home.join(format!("{marker}.private-sends")),
            None => crate::home::beside(&path, ".mark"),
        };
        Ok(Self {
            key,
            account,
            path,
            mark,
            poison,
            #[cfg(test)]
            marker_failure: AtomicBool::new(false),
        })
    }
    #[cfg(test)]
    pub(crate) fn fixture_paths(&self) -> (PathBuf, PathBuf) {
        (self.path.clone(), self.mark.clone())
    }
    #[cfg(test)]
    pub(crate) fn public_spend_floor(&self) -> Result<u64> {
        self.with_db(|_, meta| Ok(meta.public_spend_floor))
    }
    pub(crate) fn public_identity(&self) -> Result<String> {
        self.with_db(|_, meta| Ok(meta.id))
    }
    pub(crate) fn request_id(explicit: Option<&str>) -> Result<String> {
        if let Some(id) = explicit {
            crate::journal::check_request_id(id)?;
            return Ok(id.to_owned());
        }
        let mut bytes = [0; 24];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| anyhow!("system randomness is unavailable"))?;
        Ok(hex::encode(bytes))
    }
    fn decode_entry_any(&self, key: &str, sealed: &[u8], meta: &Metadata) -> Result<Entry> {
        let entry: Entry = self.unseal(sealed, MAX_META)?;
        entry.validate()?;
        ensure!(
            entry.archive == meta.id && request_key(entry.account, &entry.request_id)? == key,
            "private receipt belongs to another archive or request"
        );
        ensure!(
            entry.active()
                == meta
                    .active
                    .binary_search_by(|v| v.as_str().cmp(key))
                    .is_ok(),
            "private receipt activity differs from its authenticated index"
        );
        if let Phase::ExpiredUnused { head, .. } | Phase::Unknown { head, .. } = &entry.phase {
            ensure!(
                tenrai_traidag::FinalizedHead::decode_record(&hex::decode(head)?)?.chain_id()
                    == tenrai_primitives::Hash384(*self.key.chain_id()),
                "private closure receipt belongs to another chain"
            );
        }
        ensure!(
            matches!(entry.phase, Phase::Unknown { .. })
                == meta
                    .unknown_private
                    .binary_search_by(|v| v.as_str().cmp(key))
                    .is_ok(),
            "private UNKNOWN frame reference differs from its authenticated record"
        );
        Ok(entry)
    }
    fn decode_entry(&self, key: &str, sealed: &[u8], meta: &Metadata) -> Result<Entry> {
        let entry = self.decode_entry_any(key, sealed, meta)?;
        ensure!(
            entry.account == self.account,
            "private receipt belongs to another account scope"
        );
        Ok(entry)
    }
    pub(crate) fn lookup(&self, id: &str) -> Result<Option<Entry>> {
        let key = request_key(self.account, id)?;
        self.with_db(|db, meta| {
            let Some(expected) = request_index::lookup(db, &meta.root, &key)? else {
                return Ok(None);
            };
            self.decode_entry(&key, &request_index::row(db, &key, &expected)?, &meta)
                .map(Some)
        })
    }
    pub(crate) fn find(&self, id: &str, request: &Request) -> Result<Option<Entry>> {
        let key = request_key(self.account, id)?;
        let fingerprint = request.fingerprint()?;
        self.with_db(|db, meta| {
            let Some(expected) = request_index::lookup(db, &meta.root, &key)? else {
                return Ok(None);
            };
            let entry =
                self.decode_entry(&key, &request_index::row(db, &key, &expected)?, &meta)?;
            ensure!(
                entry.fingerprint == fingerprint,
                "this private request ID already names another immutable payment"
            );
            Ok(Some(entry))
        })
    }
    fn all_active(&self) -> Result<Vec<Entry>> {
        self.with_db(|db, meta| {
            meta.active
                .iter()
                .map(|key| {
                    let expected = request_index::lookup(db, &meta.root, key)?
                        .ok_or_else(|| anyhow!("private intent is absent"))?;
                    self.decode_entry_any(key, &request_index::row(db, key, &expected)?, &meta)
                })
                .collect()
        })
    }
    pub(crate) fn active(&self) -> Result<Vec<Entry>> {
        Ok(self
            .all_active()?
            .into_iter()
            .filter(|e| e.account == self.account)
            .collect())
    }
    fn save(
        &self,
        id: &str,
        change: impl FnOnce(Option<Entry>, &Metadata) -> Result<(Entry, Option<Vec<u8>>)>,
    ) -> Result<Entry> {
        let key = request_key(self.account, id)?;
        self.with_db(|db,mut meta|{
            let before=meta.clone();
            let current=match request_index::lookup(db,&meta.root,&key)? {Some(h)=>Some(self.decode_entry(&key,&request_index::row(db,&key,&h)?,&meta)?),None=>None};
            let old_active=current.as_ref().is_some_and(Entry::active);
            let (entry,frame)=change(current,&meta)?;entry.validate()?;
            if entry.active() {
                let points=entry.public.iter().map(PublicInput::point).collect::<Result<BTreeSet<_>>>()?;
                for artifact in &meta.public_active {
                    let held=tenrai_wallet::Sent::from_request_artifact(&self.load_public_blob(db,artifact)?)?;
                    ensure!(!held.spends.iter().any(|p|points.contains(p)),"a public request already reserves an ENTER source");
                }
                for other in &meta.active {
                    if *other==key {continue;}
                    let value=request_index::lookup(db,&meta.root,other)?.ok_or_else(||anyhow!("private intent is absent"))?;
                    let held=self.decode_entry_any(other,&request_index::row(db,other,&value)?,&meta)?;
                    ensure!(!held.public.iter().map(PublicInput::point).collect::<Result<Vec<_>>>()?.iter().any(|p|points.contains(p))&&!(held.account==entry.account&&held.leaves.iter().any(|p|entry.leaves.contains(p))),"another private intent already reserves a source");
                }
            }
            ensure!(entry.archive==meta.id&&entry.request_id==id&&entry.account==self.account,"private request identity changed during commit");
            if entry.active()&&!old_active {ensure!(meta.active.len()<MAX_ACTIVE,"64 private submissions are still unresolved; resolve them before creating another");meta.active.push(key.clone());meta.active.sort_unstable();}
            if !entry.active(){meta.active.retain(|k|k!=&key);}
            if matches!(entry.phase,Phase::Unknown{..}) {
                if meta.unknown_private.binary_search(&key).is_err(){ensure!(meta.unknown_private.len()<64,"64 UNKNOWN private proofs require review before more can be archived");meta.unknown_private.push(key.clone());meta.unknown_private.sort_unstable();}
            }else {meta.unknown_private.retain(|k|k!=&key);}
            if !entry.public.is_empty() {
                let floor=match &entry.phase {Phase::Executed{height,..}=>*height,Phase::Unknown{head,..}=>tenrai_traidag::FinalizedHead::decode_record(&hex::decode(head)?)?.height(),_=>0};
                meta.public_spend_floor=meta.public_spend_floor.max(floor);
            }
            let sealed=self.seal(&entry,MAX_META)?;
            let value=digest(b"TRAI/WALLET/PRIVATE-RECEIPT",&sealed);
            meta.generation=meta.generation.checked_add(1).ok_or_else(||anyhow!("private journal generation exhausted"))?;
            self.write_headroom(frame.as_ref().map_or(0,Vec::len))?;
            self.prepare_journal()?;
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            self.expect_metadata(&tx,&before)?;
            tx.execute("INSERT INTO private_requests(key,sealed,frame) VALUES(?1,?2,?3) ON CONFLICT(key) DO UPDATE SET sealed=excluded.sealed,frame=CASE WHEN excluded.frame IS NOT NULL THEN excluded.frame WHEN ?4 THEN NULL ELSE private_requests.frame END",params![key,sealed,frame,!matches!(entry.phase,Phase::Preparing|Phase::Prepared{..}|Phase::Unknown{..})])?;
            meta.root=Some(request_index::insert(&tx,&meta.root,&key,&value)?);meta.validate()?;
            tx.execute("UPDATE private_journal_meta SET sealed=?1 WHERE id=1",[self.seal(&meta,MAX_GLOBAL)?])?;
            tx.commit()?;
            // Marker failure leaves the DB's original frame/intent intact and poisons this session.
            self.acknowledge(&meta)?;Ok(entry)
        })
    }
    pub(crate) fn prepare(&self, mut entry: Entry) -> Result<Entry> {
        ensure!(
            entry.phase == Phase::Preparing,
            "new private intent must precede proving"
        );
        self.save(&entry.request_id.clone(), |old, meta| {
            ensure!(
                old.is_none(),
                "private request ID already exists; retry its original persisted frame"
            );
            // Authenticated active rows are the only reservation authority.
            entry.archive = meta.id.clone();
            entry.account = self.account;
            Ok((entry, None))
        })
    }
    pub(crate) fn persist_frame(
        &self,
        id: &str,
        frame: &[u8],
        trust: TrustedGenesisFinalityBundle,
    ) -> Result<Entry> {
        ensure!(
            trust.rules().chain_id() == tenrai_primitives::Hash384(*self.key.chain_id())
                && trust.descriptor().genesis_id()
                    == tenrai_primitives::Hash384(*self.key.genesis_id()),
            "private frame trust differs from its operational Genesis"
        );
        ensure!(
            !frame.is_empty() && frame.len() <= MAX_FRAME,
            "private frame exceeds its journal bound"
        );
        let (statement, from, until, inputs) =
            tenrai_wallet::Service::private_statement_identity(frame, trust.rules())?;
        let hash = digest(b"TRAI/WALLET/PRIVATE-FRAME", frame);
        let sealed = self.key.seal(frame, &mut OsRng)?;
        self.save(id, |old, _| {
            let mut entry = old.ok_or_else(|| anyhow!("private frame has no durable intent"))?;
            ensure!(
                entry.phase == Phase::Preparing
                    && entry.kind.class() == statement.class
                    && entry.digest == statement.digest.to_hex()
                    && entry.valid_from == from
                    && entry.valid_until == until,
                "private frame differs from its original prepared statement"
            );
            let expected = entry
                .public
                .iter()
                .map(PublicInput::point)
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                inputs == expected,
                "private frame spends different transparent inputs"
            );
            entry.phase = Phase::Prepared { frame_hash: hash };
            Ok((entry, Some(sealed)))
        })
    }
    pub(crate) fn frame(
        &self,
        entry: &Entry,
        trust: TrustedGenesisFinalityBundle,
    ) -> Result<Vec<u8>> {
        ensure!(
            trust.rules().chain_id() == tenrai_primitives::Hash384(*self.key.chain_id())
                && trust.descriptor().genesis_id()
                    == tenrai_primitives::Hash384(*self.key.genesis_id()),
            "restored private frame uses another trusted Genesis"
        );
        self.with_db(|db, meta| {
            let key = request_key(self.account, &entry.request_id)?;
            let expected = request_index::lookup(db, &meta.root, &key)?
                .ok_or_else(|| anyhow!("private receipt is missing"))?;
            let actual =
                self.decode_entry(&key, &request_index::row(db, &key, &expected)?, &meta)?;
            let frame_hash = match &actual.phase {
                Phase::Prepared { frame_hash } | Phase::Unknown { frame_hash, .. } => frame_hash,
                _ => {
                    return Err(anyhow!("private request has no retained original frame"));
                }
            };
            ensure!(
                actual.digest == entry.digest && actual.fingerprint == entry.fingerprint,
                "private request changed while loading its frame"
            );
            let bytes: Vec<u8> = db.query_row(
                "SELECT frame FROM private_requests WHERE key=?1",
                [key],
                |r| r.get(0),
            )?;
            ensure!(
                bytes.len() <= MAX_FRAME + 256,
                "private frame ciphertext is oversized"
            );
            let raw = self.key.open(&bytes)?.to_vec();
            ensure!(
                digest(b"TRAI/WALLET/PRIVATE-FRAME", &raw) == *frame_hash,
                "private frame hash differs from its durable receipt"
            );
            let (identity, from, until, inputs) =
                tenrai_wallet::Service::private_statement_identity(&raw, trust.rules())?;
            ensure!(
                identity.class == actual.kind.class()
                    && identity.digest.to_hex() == actual.digest
                    && from == actual.valid_from
                    && until == actual.valid_until
                    && inputs
                        == actual
                            .public
                            .iter()
                            .map(PublicInput::point)
                            .collect::<Result<Vec<_>>>()?,
                "restored private frame metadata is inconsistent"
            );
            Ok(raw)
        })
    }
    pub(crate) fn abort_preparing(&self, id: &str) -> Result<()> {
        self.save(id, |old, _| {
            let mut e = old.ok_or_else(|| anyhow!("private intent is absent"))?;
            ensure!(
                e.phase == Phase::Preparing,
                "a possibly published private frame cannot be discarded"
            );
            e.phase = Phase::Aborted;
            Ok((e, None))
        })?;
        Ok(())
    }
    pub(crate) fn executed(&self, id: &str, proof: Tsp2VerifiedItemExecution) -> Result<Entry> {
        self.save(id, |old, _| {
            let mut e = old.ok_or_else(|| anyhow!("private request is absent"))?;
            ensure!(
                matches!(e.phase, Phase::Prepared { .. } | Phase::Unknown { .. }),
                "private request has no published frame"
            );
            let expected = tenrai_traidag::tsp2::cut_items::Tsp2ItemId::Statement(
                tenrai_traidag::tsp2::cut_items::Tsp2StatementId {
                    class: e.kind.class(),
                    digest: hash(&e.digest)?,
                },
            );
            ensure!(
                proof.item() == expected
                    && proof.head().chain_id() == tenrai_primitives::Hash384(*self.key.chain_id()),
                "quorum execution evidence names another private payment"
            );
            let frame_hash = match &e.phase {
                Phase::Prepared { frame_hash } | Phase::Unknown { frame_hash, .. } => {
                    frame_hash.clone()
                }
                _ => return Err(anyhow!("private original frame hash is absent")),
            };
            e.phase = Phase::Executed {
                height: proof.head().height(),
                cut_id: proof.head().cut_id().to_hex(),
                frame_hash,
            };
            Ok((e, None))
        })
    }
    pub(crate) fn public_reservation_state(&self) -> Result<(BTreeSet<OutPoint>, u64)> {
        self.with_db(|db, meta| {
            let mut points = BTreeSet::new();
            for key in &meta.active {
                let value = request_index::lookup(db, &meta.root, key)?
                    .ok_or_else(|| anyhow!("private intent is absent"))?;
                let entry =
                    self.decode_entry_any(key, &request_index::row(db, key, &value)?, &meta)?;
                for input in &entry.public {
                    ensure!(
                        points.insert(input.point()?),
                        "two private owners reserve one transparent output"
                    );
                }
            }
            Ok((points, meta.public_spend_floor))
        })
    }
    #[cfg(test)]
    pub(crate) fn public_reservations(&self) -> Result<BTreeSet<OutPoint>> {
        Ok(self.public_reservation_state()?.0)
    }
    pub(crate) fn reserved_leaves(&self) -> Result<Vec<u64>> {
        Ok(self
            .active()?
            .iter()
            .flat_map(|e| e.leaves.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
}
#[cfg(test)]
mod tests;
