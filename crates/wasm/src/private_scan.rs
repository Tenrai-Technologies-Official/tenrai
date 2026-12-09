//! Browser wallet state machine for private scans and sealed local state.

use rand_core::OsRng;
use serde::Serialize;
use tenrai_client_api::{
    FinalizedCutProofAnswer, PrivateAnchor, PrivateNotePage, PrivateNullifierKeyPage,
    PrivateNullifierUpdate,
};
use tenrai_primitives::Address;
use tenrai_traidag::tsp2::wallet::{
    Tsp2InventoryRequest, Tsp2PagedRefresh, Tsp2PagedRequest, Tsp2PagedWalletState,
    Tsp2ScanFreshness, Tsp2ScanRefresh, Tsp2ScanRequest, Tsp2ScanState, Tsp2ServedAnchor,
    Tsp2ServedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletRecords,
};
use tenrai_traidag::{
    Network, TrustedGenesisFinalityBundle, compiled_trusted_genesis_finality_bundle,
};

use crate::{error::ApiError, text::parse_json};

mod inventory;
mod shared_finality;
mod statement_execution;

/// A node's answer is at most what a signed response may hold, hexadecimal and all.
pub(crate) const MAX_ANSWER_JSON_BYTES: usize = 16 << 20;

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RequestJson {
    Anchor,
    InventoryRead {
        id: String,
    },
    InventoryWrite {
        id: String,
    },
    Checkpoint,
    LocalRead {
        generation: String,
        page: String,
    },
    LocalWrite {
        generation: String,
        page: String,
    },
    Bridge {
        after: String,
        max_links: u32,
    },
    CutProof {
        height: u64,
    },
    Notes {
        from: u64,
    },
    SpendProof {
        from_height: u64,
        at_height: u64,
        root: String,
    },
    SpendKeys {
        at_height: u64,
        after: Option<String>,
    },
    Done,
}

#[derive(Serialize)]
struct NoteJson {
    note: u64,
    value_atoms: String,
    note_commitment: String,
}

#[derive(Serialize)]
struct SummaryJson {
    height: u64,
    balance_atoms: String,
    note_count: String,
    note_cursor: String,
}

pub(crate) fn scan_error(error: Tsp2WalletError) -> ApiError {
    ApiError::PrivateScan(error.to_string())
}

fn hex_field(value: &str, name: &'static str) -> Result<Vec<u8>, ApiError> {
    hex::decode(value).map_err(|_| ApiError::Field(name))
}

pub(crate) fn trust_root(
    network: &str,
    manifest: Option<&str>,
) -> Result<TrustedGenesisFinalityBundle, ApiError> {
    let network = Network::parse(network).ok_or(ApiError::Network)?;
    if let Some(manifest) = manifest {
        if network == Network::Mainnet {
            return Err(ApiError::PrivateScan(
                "mainnet uses only this build's compiled genesis trust root".to_owned(),
            ));
        }
        let bundle = TrustedGenesisFinalityBundle::from_test_network_manifest(manifest.as_bytes())
            .map_err(|error| ApiError::PrivateScan(error.to_string()))?;
        if bundle.rules().network() != network {
            return Err(ApiError::PrivateScan(
                "the genesis manifest belongs to another requested network".to_owned(),
            ));
        }
        return Ok(bundle);
    }
    compiled_trusted_genesis_finality_bundle(network)
        .map_err(|error| ApiError::PrivateScan(error.to_string()))
}

#[cfg(test)]
mod tests;

pub(crate) struct PrivateScan {
    shared: Option<crate::wallet_finality::Shared>,
    pub(crate) account: Tsp2WalletAccount,
    pub(crate) state: Tsp2PagedWalletState,
    pub(crate) refresh: Option<Tsp2ScanRefresh>,
    pub(crate) paged: Option<Tsp2PagedRefresh>,
    pub(crate) head_anchor: Option<Tsp2WalletAnchor>,
    pub(crate) head_only: bool,
    inventory_query: Option<inventory::Query>,
    key_restarts: u8,
    force_rescan: bool,
    floor: u64,
    rolled_back: Option<u64>,
    damaged: bool,
    pub(crate) network: tenrai_primitives::AddressNetwork,
    /// A global streaming frontier and at most32 selected local recipient paths.
    pub(crate) records: Option<Tsp2WalletRecords>,
    trust_root: TrustedGenesisFinalityBundle,
    served_head: Option<tenrai_traidag::FinalizedHead>,
    statement_context: Option<statement_execution::StatementContext>,
    registration_context: Option<statement_execution::StatementContext>,
}

impl PrivateScan {
    /// Opens saved account state. Starts a fresh scan if it cannot be opened.
    pub(crate) fn open(
        root: &tenrai_auth::WalletRoot,
        network: &str,
        manifest: Option<&str>,
        account: u32,
        sealed: Option<&[u8]>,
        mark: Option<&[u8]>,
    ) -> Result<Self, ApiError> {
        let bundle = trust_root(network, manifest)?;
        let rules = bundle.rules();
        let keys =
            tenrai_auth::derive_tsp2_account_keys(root, rules.chain_id().as_bytes(), account)
                .map_err(|_| ApiError::Derivation)?;
        let account = Tsp2WalletAccount::new(keys).map_err(scan_error)?;
        let new = || Tsp2PagedWalletState::new(bundle, &mut OsRng).map_err(scan_error);
        let (mut state, damaged) = match sealed {
            Some(bytes) => match Tsp2PagedWalletState::unseal(bundle, &account, bytes) {
                Ok(state) => (state, false),
                Err(_) => (new()?, true),
            },
            None => (new()?, false),
        };
        let rolled_back = mark.and_then(|mark| match state.freshness(&account, mark) {
            Tsp2ScanFreshness::RolledBack { height } => Some(height),
            Tsp2ScanFreshness::Current | Tsp2ScanFreshness::Unknown => None,
        });
        if let Some(height) = rolled_back {
            state.retain_verified_floor(height);
        }
        Ok(Self {
            account,
            state,
            refresh: None,
            paged: None,
            head_anchor: None,
            head_only: false,
            inventory_query: None,
            key_restarts: 0,
            force_rescan: false,
            floor: rolled_back.unwrap_or(0),
            rolled_back,
            damaged,
            network: rules.network().address_network(),
            records: None,
            trust_root: bundle,
            served_head: None,
            statement_context: None,
            registration_context: None,
            shared: None,
        })
    }

    pub(crate) fn private_address(&self) -> String {
        Address::new(self.account.owner()).to_text(self.network)
    }

    pub(crate) const fn damaged(&self) -> bool {
        self.damaged
    }

    pub(crate) const fn rolled_back(&self) -> Option<u64> {
        self.rolled_back
    }

    /// Starts a refresh. `rescan` forgets the notes and reads everything again.
    pub(crate) fn start(&mut self, rescan: bool) -> Result<(), ApiError> {
        self.floor = self.floor.max(self.shared_floor());
        self.served_head = None;
        self.statement_context = None;
        self.head_only = false;
        self.inventory_query = None;
        self.key_restarts = 0;
        self.force_rescan = rescan;
        self.head_anchor = None;
        self.paged = None;
        if rescan {
            self.floor = self.floor.max(self.state.highest_verified_height());
            self.state.restart().map_err(scan_error)?;
        }
        if let Some(bytes) = self.state.checkpoint() {
            let (finality, paged) =
                Tsp2PagedRefresh::from_checkpoint(self.trust_root, &self.account, bytes)
                    .map_err(scan_error)?;
            if finality.anchor().head().height() > self.state.finality().anchor().head().height() {
                *self.state.finality_mut() = finality;
            }
            self.served_head = Some(paged.anchor().finalized_head());
            self.head_anchor = Some(paged.anchor().clone());
            self.state.observe_head(paged.anchor());
            self.paged = Some(paged);
            self.refresh = None;
        } else {
            self.refresh = Some(Tsp2ScanRefresh::start_head_only(
                self.state.head_state(),
                self.floor.max(self.state.highest_verified_height()),
            ));
        }
        Ok(())
    }

    /// A separate registration context authenticates finality without scanning private notes.
    pub(crate) fn start_head_only(&mut self) {
        self.floor = self.floor.max(self.shared_floor());
        self.served_head = None;
        self.statement_context = None;
        self.head_only = true;
        self.force_rescan = false;
        self.head_anchor = None;
        self.paged = None;
        self.inventory_query = None;
        self.refresh = Some(Tsp2ScanRefresh::start_head_only(
            self.state.head_state(),
            self.floor.max(self.state.highest_verified_height()),
        ));
    }

    pub(crate) fn next(&mut self) -> Result<String, ApiError> {
        let request = loop {
            if let Some(paged) = self.paged.as_mut() {
                match paged.next(&self.account, &mut OsRng).map_err(scan_error)? {
                    Some(Tsp2PagedRequest::Notes { from }) => break RequestJson::Notes { from },
                    Some(Tsp2PagedRequest::Keys { at_height, after }) => {
                        break RequestJson::SpendKeys {
                            at_height,
                            after: after.map(|key| hex::encode(key.as_bytes())),
                        };
                    }
                    Some(Tsp2PagedRequest::Proof {
                        from_height,
                        at_height,
                        root,
                    }) => {
                        break RequestJson::SpendProof {
                            from_height,
                            at_height,
                            root: hex::encode(root.as_bytes()),
                        };
                    }
                    Some(Tsp2PagedRequest::ScratchRead { generation, page }) => {
                        break RequestJson::LocalRead {
                            generation: hex::encode(generation.as_bytes()),
                            page: page.name(),
                        };
                    }
                    Some(Tsp2PagedRequest::ScratchWrite { generation, page }) => {
                        break RequestJson::LocalWrite {
                            generation: hex::encode(generation.as_bytes()),
                            page: page.name(),
                        };
                    }
                    Some(Tsp2PagedRequest::Local(Tsp2InventoryRequest::Read { id })) => {
                        break RequestJson::InventoryRead {
                            id: hex::encode(id.as_bytes()),
                        };
                    }
                    Some(Tsp2PagedRequest::Local(Tsp2InventoryRequest::Write { id })) => {
                        break RequestJson::InventoryWrite {
                            id: hex::encode(id.as_bytes()),
                        };
                    }
                    Some(Tsp2PagedRequest::Checkpoint) => break RequestJson::Checkpoint,
                    None => {
                        let inventory = paged.working_inventory().clone();
                        self.state
                            .adopt_inventory(paged.anchor(), inventory)
                            .map_err(scan_error)?;
                        break RequestJson::Done;
                    }
                }
            }
            let refresh = self
                .refresh
                .as_mut()
                .ok_or_else(|| ApiError::PrivateScan("no refresh is running".to_owned()))?;
            match refresh
                .next(self.state.head_state_mut(), &self.account)
                .map_err(scan_error)?
            {
                Some(Tsp2ScanRequest::Anchor) => break RequestJson::Anchor,
                Some(Tsp2ScanRequest::Bridge { after }) => {
                    break RequestJson::Bridge {
                        after: hex::encode(after.encode()),
                        max_links: tenrai_traidag::MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
                    };
                }
                Some(Tsp2ScanRequest::CutProof { height }) => {
                    break RequestJson::CutProof { height };
                }
                Some(_) => {
                    return Err(ApiError::PrivateScan(
                        "a head-only refresh requested private history".to_owned(),
                    ));
                }
                None => {
                    let anchor = refresh.anchor().ok_or(ApiError::Field("anchor"))?.clone();
                    self.observe_shared(anchor.finalized_head())?;
                    self.state.observe_head(&anchor);
                    self.head_anchor = Some(anchor.clone());
                    if self.head_only {
                        break RequestJson::Done;
                    }
                    self.paged = Some(
                        Tsp2PagedRefresh::start(
                            anchor,
                            self.state.inventory(),
                            self.force_rescan,
                            &mut OsRng,
                        )
                        .map_err(scan_error)?,
                    );
                }
            }
        };
        serde_json::to_string(&request).map_err(|_| ApiError::Response)
    }

    fn running(&mut self) -> Result<(&mut Tsp2ScanRefresh, &mut Tsp2ScanState), ApiError> {
        let refresh = self
            .refresh
            .as_mut()
            .ok_or(ApiError::PrivateScan("no refresh is running".to_owned()))?;
        Ok((refresh, self.state.head_state_mut()))
    }

    pub(crate) fn take_anchor(&mut self, answer: &str) -> Result<(), ApiError> {
        let served: PrivateAnchor = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        let served = Tsp2ServedAnchor {
            head: hex_field(&served.head, "head")?,
            state: hex_field(&served.state, "state")?,
            record: hex_field(&served.record, "record")?,
            registry: hex_field(&served.registry, "registry")?,
        };
        let head = tenrai_traidag::FinalizedHead::decode_record(&served.head)
            .map_err(|_| ApiError::Field("head"))?
            .into_head();
        let (refresh, state) = self.running()?;
        refresh.take_anchor(state, served).map_err(scan_error)?;
        // It becomes usable only after the refresh authenticates this exact head and finishes.
        self.served_head = Some(head);
        Ok(())
    }

    pub(crate) fn take_bridge(&mut self, answer: &str) -> Result<(), ApiError> {
        let height = self.served_head.ok_or(ApiError::Field("head"))?.height();
        let bytes = statement_execution::bounded_bridge(answer, *self.state.finality(), height)?;
        let (refresh, state) = self.running()?;
        refresh.take_bridge(state, &bytes).map_err(scan_error)?;
        self.observe_shared(self.state.finality().anchor().head())
    }

    pub(crate) fn take_cut_proof(&mut self, answer: &str) -> Result<(), ApiError> {
        let served: FinalizedCutProofAnswer = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        let bytes = hex_field(&served.proof, "proof")?;
        let (refresh, state) = self.running()?;
        refresh.take_cut_proof(state, &bytes).map_err(scan_error)?;
        self.observe_shared(self.state.finality().anchor().head())
    }

    pub(crate) fn take_notes(&mut self, answer: &str) -> Result<(), ApiError> {
        let page: PrivateNotePage = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        if page.notes.len() > 512 {
            return Err(ApiError::Field("notes"));
        }
        let rows: Vec<_> = page
            .notes
            .iter()
            .map(|row| {
                Ok(Tsp2ServedNote {
                    leaf_index: row.leaf_index,
                    entry: hex_field(&row.entry, "entry")?,
                    capsule: hex_field(&row.capsule, "capsule")?,
                })
            })
            .collect::<Result<_, ApiError>>()?;
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .take_notes(&self.account, &rows)
            .map_err(scan_error)
    }
    pub(crate) fn take_spend_proof(&mut self, answer: &str) -> Result<(), ApiError> {
        let page: PrivateNullifierUpdate = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        let bytes = hex_field(&page.proof, "proof")?;
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .take_proof(&bytes, page.next_height)
            .map_err(scan_error)
    }
    pub(crate) fn spend_proof_refused(&mut self) -> Result<(), ApiError> {
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .proof_unavailable()
            .map_err(scan_error)
    }
    pub(crate) fn take_spend_keys(&mut self, answer: &str) -> Result<(), ApiError> {
        let page: PrivateNullifierKeyPage = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        if page.keys.len() > 512 {
            return Err(ApiError::Field("keys"));
        }
        let keys = page.keys.iter().map(|key| key.hash()).collect::<Vec<_>>();
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .take_keys(page.at_height, &keys, page.next.map(|key| key.hash()))
            .map_err(scan_error)
    }
    pub(crate) fn spend_keys_refused(&mut self) -> Result<(), ApiError> {
        if self.key_restarts >= 1 {
            return Err(ApiError::PrivateScan(
                "this node does not hold complete authenticated private recovery data".to_owned(),
            ));
        }
        self.key_restarts += 1;
        self.state.restart().map_err(scan_error)?;
        self.paged = None;
        self.head_anchor = None;
        self.served_head = None;
        self.statement_context = None;
        self.refresh = Some(Tsp2ScanRefresh::start_head_only(
            self.state.head_state(),
            self.floor.max(self.state.highest_verified_height()),
        ));
        Ok(())
    }
    pub(crate) fn take_local_read(&mut self, bytes: &[u8]) -> Result<(), ApiError> {
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .take_scratch_read(&self.account, bytes)
            .map_err(scan_error)
    }
    pub(crate) fn local_write_bytes(&mut self) -> Result<Vec<u8>, ApiError> {
        Ok(self
            .paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .scratch_write_bytes(&self.account, &mut OsRng)
            .map_err(scan_error)?
            .to_vec())
    }
    pub(crate) fn local_written(&mut self) -> Result<(), ApiError> {
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .scratch_written()
            .map_err(scan_error)
    }
    pub(crate) fn checkpoint_written(&mut self) -> Result<(), ApiError> {
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .checkpoint_written()
            .map_err(scan_error)
    }

    pub(crate) fn summary(&self) -> Result<String, ApiError> {
        self.verified_anchor()?;
        let inventory = self.state.inventory();
        let summary = SummaryJson {
            height: inventory.verified_height(),
            balance_atoms: inventory.balance_atoms().to_string(),
            note_count: inventory.note_count().to_string(),
            note_cursor: inventory.next_leaf_index().to_string(),
        };
        serde_json::to_string(&summary).map_err(|_| ApiError::Response)
    }

    /// The state for the next visit; a new generation each time.
    pub(crate) fn seal(&mut self) -> Result<Vec<u8>, ApiError> {
        if let Some(paged) = &self.paged
            && !paged.is_complete()
        {
            let bytes = paged
                .seal_checkpoint(self.state.finality(), &self.account, &mut OsRng)
                .map_err(scan_error)?;
            self.state.set_checkpoint(bytes).map_err(scan_error)?;
        }
        self.state
            .seal(&self.account, &mut OsRng)
            .map_err(scan_error)
    }

    /// Store this mark separately from sealed state to detect rollback.
    pub(crate) fn mark(&self) -> Vec<u8> {
        self.state.mark(&self.account).to_vec()
    }
}
