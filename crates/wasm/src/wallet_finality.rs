//! Shared opaque finality observations; a page cannot supply an unverified head or a halt flag.
use crate::{error::ApiError, private_scan::trust_root, text::parse_json};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, TrustedGenesisFinalityBundle};
const HEADS: usize = 64;
const CHAINS: usize = 8;
const MAX_SEALED: usize = 65_536;
type Key = (Hash384, Hash384);
#[derive(Clone, Default)]
pub(crate) struct Shared(Rc<RefCell<BTreeMap<Key, State>>>);
#[derive(Default)]
struct State {
    heads: BTreeMap<u64, FinalizedHead>,
    conflict: Option<(FinalizedHead, FinalizedHead)>,
    generation: u64,
    dirty: bool,
    pending: Option<(u64, Vec<u8>)>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    chain_id: String,
    genesis_id: String,
    generation: u64,
    heads: Vec<String>,
    conflict: Option<[String; 2]>,
}
fn refused(message: &str) -> ApiError {
    ApiError::PrivateScan(message.into())
}
fn key(trust: TrustedGenesisFinalityBundle) -> Key {
    (trust.rules().chain_id(), trust.descriptor().genesis_id())
}
fn valid_head(trust: TrustedGenesisFinalityBundle, head: FinalizedHead) -> Result<(), ApiError> {
    let rules = trust.rules().at(head.height());
    if head.chain_id() != trust.rules().chain_id()
        || head.params_hash() != rules.params_hash()
        || head.protocol_version() != rules.execution_rules().protocol_version()
    {
        return Err(refused(
            "finality observation belongs to another trusted rule schedule",
        ));
    }
    Ok(())
}
fn decoded(trust: TrustedGenesisFinalityBundle, text: &str) -> Result<FinalizedHead, ApiError> {
    if text.len() != 516 {
        return Err(ApiError::Field("sealed finality head"));
    }
    let bytes = hex::decode(text).map_err(|_| ApiError::Field("sealed finality head"))?;
    if hex::encode(&bytes) != text {
        return Err(ApiError::Field("sealed finality head"));
    }
    let head = FinalizedHead::decode_record(&bytes)
        .map_err(|_| ApiError::Field("sealed finality head"))?
        .into_head();
    valid_head(trust, head)?;
    Ok(head)
}
fn encoded(head: FinalizedHead) -> String {
    hex::encode(head.encode())
}
impl State {
    fn generation(&mut self) -> Result<(), ApiError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ApiError::Range("finality generation"))?;
        self.dirty = true;
        self.pending = None;
        Ok(())
    }
    fn absorb(&mut self, head: FinalizedHead) -> Result<(), ApiError> {
        if let Some(previous) = self.heads.get(&head.height()) {
            if *previous != head && self.conflict.is_none() {
                self.conflict = Some((*previous, head));
                self.generation()?;
            }
            return Ok(());
        }
        if self.heads.len() == HEADS
            && self
                .heads
                .first_key_value()
                .is_some_and(|(height, _)| head.height() < *height)
        {
            return Ok(());
        }
        self.heads.insert(head.height(), head);
        while self.heads.len() > HEADS {
            self.heads.pop_first();
        }
        self.generation()
    }
    fn document(&self, trust: TrustedGenesisFinalityBundle) -> Document {
        Document {
            version: 1,
            chain_id: trust.rules().chain_id().to_hex(),
            genesis_id: trust.descriptor().genesis_id().to_hex(),
            generation: self.generation,
            heads: self.heads.values().copied().map(encoded).collect(),
            conflict: self.conflict.map(|(a, b)| [encoded(a), encoded(b)]),
        }
    }
}
impl Shared {
    pub(crate) fn bind(&self, trust: TrustedGenesisFinalityBundle) -> Result<(), ApiError> {
        let mut states = self.0.borrow_mut();
        let k = key(trust);
        if !states.contains_key(&k) {
            if states.len() >= CHAINS {
                return Err(ApiError::Range("trusted finality contexts"));
            }
            let genesis = trust
                .verified_anchor()
                .map_err(|error| refused(&error.to_string()))?
                .head();
            states.insert(
                k,
                State {
                    heads: BTreeMap::from([(genesis.height(), genesis)]),
                    ..State::default()
                },
            );
        }
        if states[&k].conflict.is_some() {
            return Err(refused(
                "a genuine finalized quorum conflict halted this wallet",
            ));
        }
        Ok(())
    }
    /// The only observation entry is crate-private and accepts an already verified Rust head.
    pub(crate) fn observe(
        &self,
        trust: TrustedGenesisFinalityBundle,
        head: FinalizedHead,
    ) -> Result<(), ApiError> {
        self.bind(trust)?;
        valid_head(trust, head)?;
        let mut states = self.0.borrow_mut();
        let state = states.get_mut(&key(trust)).expect("bound");
        state.absorb(head)?;
        if state.conflict.is_some() {
            return Err(refused(
                "a genuine finalized quorum conflict halted this wallet",
            ));
        }
        Ok(())
    }
    pub(crate) fn ready(&self, trust: TrustedGenesisFinalityBundle) -> Result<(), ApiError> {
        self.bind(trust)?;
        if self.0.borrow()[&key(trust)].dirty {
            return Err(refused(
                "durably acknowledge verified finality before money preparation",
            ));
        }
        Ok(())
    }
    pub(crate) fn highest(&self, trust: TrustedGenesisFinalityBundle) -> u64 {
        self.0
            .borrow()
            .get(&key(trust))
            .and_then(|state| state.heads.last_key_value().map(|(height, _)| *height))
            .unwrap_or(0)
    }
    pub(crate) fn all_ready(&self) -> Result<(), ApiError> {
        for state in self.0.borrow().values() {
            if state.conflict.is_some() {
                return Err(refused(
                    "a genuine finalized quorum conflict halted this wallet",
                ));
            }
            if state.dirty {
                return Err(refused(
                    "durably acknowledge verified finality before signing",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn scope(
        root: &tenrai_auth::WalletRoot,
        network: &str,
        manifest: Option<&str>,
    ) -> Result<String, ApiError> {
        let trust = trust_root(network, manifest)?;
        Ok(format!(
            "tenrai-finality:{}:{}:{}",
            crate::hd::wallet_fingerprint(root)?,
            trust.rules().chain_id().to_hex(),
            trust.descriptor().genesis_id().to_hex()
        ))
    }
    pub(crate) fn dirty(&self, network: &str, manifest: Option<&str>) -> Result<bool, ApiError> {
        let trust = trust_root(network, manifest)?;
        Ok(self
            .0
            .borrow()
            .get(&key(trust))
            .is_some_and(|state| state.dirty))
    }
    pub(crate) fn halted(&self, network: &str, manifest: Option<&str>) -> Result<bool, ApiError> {
        let trust = trust_root(network, manifest)?;
        Ok(self
            .0
            .borrow()
            .get(&key(trust))
            .is_some_and(|state| state.conflict.is_some()))
    }
    pub(crate) fn seal(
        &self,
        root: &tenrai_auth::WalletRoot,
        network: &str,
        manifest: Option<&str>,
    ) -> Result<Vec<u8>, ApiError> {
        let trust = trust_root(network, manifest)?;
        if !self.0.borrow().contains_key(&key(trust)) {
            self.bind(trust)?;
        }
        let mut states = self.0.borrow_mut();
        let state = states.get_mut(&key(trust)).expect("bound");
        if let Some((generation, bytes)) = &state.pending
            && *generation == state.generation
        {
            return Ok(bytes.clone());
        }
        let plain = serde_json::to_vec(&state.document(trust)).map_err(|_| ApiError::Response)?;
        let sealed = tenrai_auth::seal_wallet_finality_guard(
            root,
            trust.rules().chain_id().as_bytes(),
            trust.descriptor().genesis_id().as_bytes(),
            &plain,
            &mut rand_core::OsRng,
        )
        .map_err(|_| ApiError::Unlock)?;
        if sealed.len() > MAX_SEALED {
            return Err(ApiError::Range("sealed shared finality"));
        }
        state.pending = Some((state.generation, sealed.clone()));
        Ok(sealed)
    }
    pub(crate) fn acknowledge(
        &self,
        network: &str,
        manifest: Option<&str>,
        sealed: &[u8],
    ) -> Result<(), ApiError> {
        let trust = trust_root(network, manifest)?;
        let mut states = self.0.borrow_mut();
        let state = states
            .get_mut(&key(trust))
            .ok_or_else(|| refused("no finality state was exported"))?;
        if state
            .pending
            .as_ref()
            .is_none_or(|(generation, bytes)| *generation != state.generation || bytes != sealed)
        {
            return Err(refused(
                "finality acknowledgment does not match the exact exported generation",
            ));
        }
        state.dirty = false;
        state.pending = None;
        Ok(())
    }
    pub(crate) fn restore(
        &self,
        root: &tenrai_auth::WalletRoot,
        network: &str,
        manifest: Option<&str>,
        sealed: &[u8],
    ) -> Result<(), ApiError> {
        if sealed.len() > MAX_SEALED {
            return Err(ApiError::Range("sealed shared finality"));
        }
        let trust = trust_root(network, manifest)?;
        let plain = tenrai_auth::open_wallet_finality_guard(
            root,
            trust.rules().chain_id().as_bytes(),
            trust.descriptor().genesis_id().as_bytes(),
            sealed,
        )
        .map_err(|_| ApiError::Unlock)?;
        let plain =
            std::str::from_utf8(&plain).map_err(|_| ApiError::Field("sealed shared finality"))?;
        let document: Document = parse_json(plain, MAX_SEALED)?;
        if document.version != 1
            || document.chain_id != trust.rules().chain_id().to_hex()
            || document.genesis_id != trust.descriptor().genesis_id().to_hex()
            || document.heads.is_empty()
            || document.heads.len() > HEADS
        {
            return Err(ApiError::Field("sealed shared finality"));
        }
        let mut incoming = BTreeMap::new();
        let mut previous = None;
        for text in document.heads {
            let head = decoded(trust, &text)?;
            if previous.is_some_and(|height| head.height() <= height) {
                return Err(ApiError::Field("sealed finality order"));
            }
            previous = Some(head.height());
            incoming.insert(head.height(), head);
        }
        let conflict = match document.conflict {
            None => None,
            Some([a, b]) => {
                let (a, b) = (decoded(trust, &a)?, decoded(trust, &b)?);
                if a.height() != b.height()
                    || a == b
                    || !incoming
                        .get(&a.height())
                        .is_some_and(|head| *head == a || *head == b)
                {
                    return Err(ApiError::Field("sealed finality conflict"));
                }
                Some((a, b))
            }
        };
        let mut states = self.0.borrow_mut();
        let k = key(trust);
        if !states.contains_key(&k) && states.len() >= CHAINS {
            return Err(ApiError::Range("trusted finality contexts"));
        }
        let state = states.entry(k).or_default();
        let original = incoming.clone();
        let original_generation = state.generation;
        state.generation = 0;
        for head in incoming.into_values() {
            state.absorb(head)?;
        }
        if state.conflict.is_none() {
            state.conflict = conflict;
        }
        // A durable imported record is an ACK only when it covers all current observations.
        state.dirty = state.heads != original || state.conflict != conflict;
        state.generation = original_generation.max(document.generation);
        if state.dirty {
            state.generation()?;
        }
        state.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
