//! Build a private statement from an authenticated browser-wallet scan.
//! The local prover receives the witness. Verify its proof with the pinned
//! circuit key before returning the encoded frame.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, WalletRoot};
use tenrai_client_api::PrivateRecordPage;
use tenrai_primitives::{Address, Hash384, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SpendLock};
use tenrai_traidag::tsp2::Tsp2RecipientRecord;
use tenrai_traidag::tsp2::class_admission::{tsp2_enter_circuit, tsp2_exit_circuit};
use tenrai_traidag::tsp2::profile::{
    TSP2_MINIMUM_NOTE_VALUE_ATOMS, Tsp2Profile, tsp2_verifier_keys_digest,
};
use tenrai_traidag::tsp2::wallet::{
    TSP2_MAX_WALLET_RECORD_TARGETS, TSP2_STATEMENT_VALIDITY_CUTS, Tsp2EnterPlan, Tsp2ExitPlan,
    Tsp2PreparedEnter, Tsp2PreparedExit, Tsp2PreparedTransfer, Tsp2RecipientPath,
    Tsp2SelectionProblem, Tsp2TransferPlan, Tsp2WalletAnchor, Tsp2WalletRecords,
    tsp2_enter_note_values, tsp2_open_sends, tsp2_pick_transfer_notes, tsp2_seal_sends,
    tsp2_select_enter_coins,
};
use tenrai_tsp2_verifier::{Tsp2Circuit, Tsp2Verifier};
use tenrai_wire::{MLDSA65_SIGNATURE_BYTES, OutPoint, WireTransaction, Witness};

use crate::{
    error::ApiError,
    hd::{SigningPurpose, derive_wallet_public_key, sign_wallet_authorization},
    manifest::Context,
    private_scan::{MAX_ANSWER_JSON_BYTES, PrivateScan, scan_error},
    text::{canonical_u32, canonical_u128, lock_for, lower_hex, parse_json},
};

mod registration;
pub(crate) use registration::PreparedRegistration;

const MAX_PLAN_JSON_BYTES: usize = 256 * 1024;

#[derive(Serialize)]
struct RulesJson {
    verifier_keys_digest: String,
    schedule_digest: String,
    fee_atoms: String,
    minimum_note_atoms: String,
    validity_cuts: u64,
}

/// Local TSP-2 settings used to check the node's advertised rules.
pub(crate) fn rules() -> Result<String, ApiError> {
    let profile = Tsp2Profile::release();
    serde_json::to_string(&RulesJson {
        verifier_keys_digest: hex::encode(tsp2_verifier_keys_digest().as_bytes()),
        schedule_digest: hex::encode(profile.schedule_digest().as_bytes()),
        fee_atoms: profile.transfer_fee_atoms().to_string(),
        minimum_note_atoms: TSP2_MINIMUM_NOTE_VALUE_ATOMS.to_string(),
        validity_cuts: TSP2_STATEMENT_VALIDITY_CUTS,
    })
    .map_err(|_| ApiError::Response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnterCoin {
    transaction_id: String,
    output_index: String,
    amount: String,
    account: String,
    branch: String,
    index: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnterRequest {
    coins: Vec<EnterCoin>,
    amount: String,
    #[serde(default)]
    to: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferRequest {
    to: String,
    amount: String,
    #[serde(default)]
    reserved: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitRequest {
    to: String,
    notes: Vec<u64>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum PlanJson {
    Enter {
        inputs: Vec<usize>,
        rest_atoms: String,
        notes: Vec<String>,
    },
    Problem {
        problem: &'static str,
    },
}

#[derive(Serialize)]
struct InputJson {
    transaction_id: String,
    output_index: u32,
}

/// Wallet review data. Private amounts stay local.
#[derive(Serialize)]
struct StatementJson {
    kind: &'static str,
    route: &'static str,
    digest: String,
    amount_atoms: String,
    fee_atoms: String,
    change_atoms: String,
    anchor_height: u64,
    valid_until_height: u64,
    sources: Vec<u64>,
    inputs: Vec<InputJson>,
    /// The values of the notes it leaves this wallet, which are no payments when they appear.
    own_note_commitments: Vec<String>,
}

enum Prepared {
    Enter(Box<Tsp2PreparedEnter>, Box<WireTransaction>),
    Transfer(Box<Tsp2PreparedTransfer>),
    Exit(Box<Tsp2PreparedExit>),
}

/// One statement, ready for the local prover. Dropping it wipes the prover input.
pub(crate) struct PreparedStatement {
    prepared: Prepared,
    circuit: Tsp2Circuit,
    digest: Hash384,
    summary: String,
}

impl PreparedStatement {
    pub(crate) const fn summary(&self) -> &str {
        self.summary.as_str()
    }

    /// The input of the prover. It holds secrets of the notes: it stays on this device.
    pub(crate) fn prover_input(&self) -> &str {
        match &self.prepared {
            Prepared::Enter(prepared, _) => prepared.prover_input(),
            Prepared::Transfer(prepared) => prepared.prover_input(),
            Prepared::Exit(prepared) => prepared.prover_input(),
        }
    }

    /// The frame a node admits, once the proof holds under the pinned key of the statement's circuit.
    pub(crate) fn frame(&self, proof: &[u8]) -> Result<Vec<u8>, ApiError> {
        let verifier = Tsp2Verifier::pinned(self.circuit)
            .map_err(|error| ApiError::PrivateScan(error.to_string()))?;
        verifier
            .verify(proof, self.digest.as_bytes())
            .map_err(|error| {
                ApiError::PrivateScan(format!("the proof does not verify: {error}"))
            })?;
        match &self.prepared {
            Prepared::Enter(prepared, inputs) => prepared.frame((**inputs).clone(), proof.to_vec()),
            Prepared::Transfer(prepared) => prepared.artifact(proof.to_vec()),
            Prepared::Exit(prepared) => prepared.frame(proof.to_vec()),
        }
        .map_err(scan_error)
    }
}

fn problem(problem: Tsp2SelectionProblem) -> Result<String, ApiError> {
    serde_json::to_string(&PlanJson::Problem {
        problem: problem.name(),
    })
    .map_err(|_| ApiError::Response)
}

fn amount_list(amounts: &str) -> Result<Vec<u128>, ApiError> {
    let amounts: Vec<String> = parse_json(amounts, MAX_PLAN_JSON_BYTES)?;
    amounts
        .iter()
        .map(|amount| canonical_u128(amount, "amount"))
        .collect()
}

fn fee_atoms() -> u128 {
    Tsp2Profile::release().transfer_fee_atoms()
}

/// Which of the coins with these amounts an ENTER of `amount` spends, and the notes it makes.
pub(crate) fn plan_enter(amount: &str, to_itself: bool, amounts: &str) -> Result<String, ApiError> {
    let amount = canonical_u128(amount, "amount")?;
    let needed = amount.checked_add(fee_atoms()).ok_or(ApiError::Value)?;
    let amounts = amount_list(amounts)?;
    match tsp2_select_enter_coins(&amounts, needed) {
        Ok((inputs, rest)) => serde_json::to_string(&PlanJson::Enter {
            inputs,
            rest_atoms: rest.to_string(),
            notes: tsp2_enter_note_values(amount, rest, to_itself)
                .iter()
                .map(u128::to_string)
                .collect(),
        })
        .map_err(|_| ApiError::Response),
        Err(reason) => problem(reason),
    }
}

impl PrivateScan {
    fn reached_anchor(&self) -> Result<&Tsp2WalletAnchor, ApiError> {
        if let Some(paged) = &self.paged {
            return Ok(paged.anchor());
        }
        if let Some(anchor) = &self.head_anchor {
            return Ok(anchor);
        }
        self.refresh
            .as_ref()
            .and_then(|refresh| refresh.anchor())
            .ok_or_else(|| ApiError::PrivateScan("the refresh has no verified cut yet".to_owned()))
    }
    pub(crate) fn verified_head_anchor(&self) -> Result<&Tsp2WalletAnchor, ApiError> {
        if self.paged.is_some() {
            return self.reached_anchor();
        }
        if self
            .refresh
            .as_ref()
            .is_none_or(|refresh| !refresh.is_complete())
        {
            return Err(ApiError::PrivateScan("the head is not verified".to_owned()));
        }
        self.reached_anchor()
    }
    pub(crate) fn notes_refused(&mut self) -> Result<(), ApiError> {
        if self.records_from()?.is_some() {
            return Err(ApiError::Field("record cursor"));
        }
        let records = self
            .records
            .as_ref()
            .ok_or(ApiError::Field("record targets"))?;
        self.paged
            .as_mut()
            .ok_or(ApiError::Field("refresh"))?
            .unpublished(&self.account, records)
            .map_err(scan_error)?;
        Ok(())
    }
    pub(crate) fn verified_anchor(&self) -> Result<&Tsp2WalletAnchor, ApiError> {
        let paged = self.paged.as_ref().ok_or_else(|| {
            ApiError::PrivateScan("the private inventory is not verified".to_owned())
        })?;
        if self.head_only || !paged.is_complete() || !self.state.inventory().matches(paged.anchor())
        {
            return Err(ApiError::PrivateScan(
                "the private inventory is not verified".to_owned(),
            ));
        }
        Ok(paged.anchor())
    }

    /// The list of statements on their way, sealed under this account's key.
    pub(crate) fn seal_sends(&self, plaintext: &[u8]) -> Vec<u8> {
        tsp2_seal_sends(&self.account, plaintext, &mut OsRng)
    }

    pub(crate) fn open_sends(&self, sealed: &[u8]) -> Result<Vec<u8>, ApiError> {
        tsp2_open_sends(&self.account, sealed).map_err(scan_error)
    }

    /// The registration that publishes this account, under the rules of the verified cut.
    pub(crate) fn registration(&self) -> Result<Vec<u8>, ApiError> {
        let rules_hash = self.verified_head_anchor()?.rules_hash();
        let mut randomness = [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng.fill_bytes(&mut randomness);
        let signed = self
            .account
            .registration(rules_hash, randomness)
            .map_err(scan_error)?;
        Ok(signed.encode().to_vec())
    }

    /// Selects only local owners. A new target restarts the global stream, never an owner-index RPC.
    pub(crate) fn begin_records(&mut self, addresses: &str) -> Result<(), ApiError> {
        let addresses: Vec<String> = parse_json(addresses, 8 * 1024)?;
        if addresses.len() > TSP2_MAX_WALLET_RECORD_TARGETS {
            return Err(ApiError::Field("record targets"));
        }
        let mut owners = std::collections::BTreeSet::new();
        owners.insert(self.account.owner());
        for address in addresses {
            owners.insert(lock_for(&address, self.network, "address")?);
        }
        if owners.len() > TSP2_MAX_WALLET_RECORD_TARGETS {
            return Err(ApiError::Field("record targets"));
        }
        let owners: Vec<_> = owners.into_iter().collect();
        let records = match self.records.take() {
            Some(mut records) => {
                records
                    .retarget(self.reached_anchor()?, &owners)
                    .map_err(scan_error)?;
                records
            }
            None => Tsp2WalletRecords::new(self.reached_anchor()?, &owners).map_err(scan_error)?,
        };
        self.records = Some(records);
        Ok(())
    }

    /// The next public record-log index; no selected owner is encoded in the cursor.
    pub(crate) fn records_from(&self) -> Result<Option<u64>, ApiError> {
        let anchor = self.reached_anchor()?;
        let records = self
            .records
            .as_ref()
            .ok_or(ApiError::Field("record targets"))?;
        let next = records.next_index();
        if next.is_none() {
            records.finish(anchor).map_err(scan_error)?;
        }
        Ok(next)
    }

    pub(crate) fn take_records(&mut self, answer: &str) -> Result<(), ApiError> {
        let from = self
            .records_from()?
            .ok_or(ApiError::Field("record cursor"))?;
        let count = self.reached_anchor()?.record_count();
        let page: PrivateRecordPage = parse_json(answer, MAX_ANSWER_JSON_BYTES)?;
        if page.records.is_empty()
            || page.records.len() > 512
            || page
                .records
                .first()
                .is_none_or(|row| row.record_index != from)
        {
            return Err(ApiError::Field("record page"));
        }
        for row in page
            .records
            .into_iter()
            .take_while(|row| u128::from(row.record_index) < count)
        {
            let owner: [u8; SPEND_LOCK_BYTES] = lower_hex(&row.owner, "owner")?;
            let owner = SpendLock::from_bytes(owner).map_err(|_| ApiError::Field("owner"))?;
            let raw = hex::decode(&row.record).map_err(|_| ApiError::Field("record"))?;
            let record =
                Tsp2RecipientRecord::from_bytes(&raw).map_err(|_| ApiError::Field("record"))?;
            self.records
                .as_mut()
                .ok_or(ApiError::Field("record targets"))?
                .take(row.record_index, owner, record)
                .map_err(scan_error)?;
        }
        if self
            .records
            .as_ref()
            .is_some_and(|records| records.next_index().is_none())
            && let Err(error) = self
                .records
                .as_ref()
                .ok_or(ApiError::Field("record targets"))?
                .finish(self.reached_anchor()?)
        {
            self.records = None;
            return Err(scan_error(error));
        }
        Ok(())
    }

    /// Absence is meaningful only for an explicitly selected owner after certified-root completion.
    pub(crate) fn registered(&self, address: Option<&str>) -> Result<bool, ApiError> {
        let anchor = self.verified_head_anchor()?;
        let owner = match address {
            Some(address) => lock_for(address, self.network, "address")?,
            None => self.account.owner(),
        };
        self.records
            .as_ref()
            .ok_or(ApiError::Field("record targets"))?
            .holds(owner, anchor)
            .map_err(scan_error)
    }

    fn paths_of(&mut self, owners: &[SpendLock]) -> Result<Vec<Tsp2RecipientPath>, ApiError> {
        let records = self
            .records
            .as_ref()
            .ok_or(ApiError::Field("record targets"))?;
        let anchor = self.verified_anchor()?;
        owners
            .iter()
            .map(|owner| {
                records
                    .path(*owner, anchor)
                    .map_err(scan_error)?
                    .ok_or_else(|| {
                        ApiError::PrivateScan(format!(
                            "{} has no private account yet",
                            Address::new(*owner).to_text(self.network)
                        ))
                    })
            })
            .collect()
    }

    fn validity(&self) -> Result<(u64, u64), ApiError> {
        let height = self.verified_anchor()?.height();
        Ok((
            height.checked_add(1).ok_or(ApiError::Value)?,
            height
                .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
                .ok_or(ApiError::Value)?,
        ))
    }

    /// An ENTER of the coins `request` names, signed with the keys of their paths.
    pub(crate) fn prepare_enter(
        &mut self,
        root: &WalletRoot,
        manifest: &Context,
        request: &str,
    ) -> Result<PreparedStatement, ApiError> {
        self.money_ready()?;
        let request: EnterRequest = parse_json(request, MAX_PLAN_JSON_BYTES)?;
        if manifest.manifest.chain_id.hash() != self.account.chain_id() {
            return Err(ApiError::ChainBinding);
        }
        let profile = Tsp2Profile::release();
        let amount = canonical_u128(&request.amount, "amount")?;
        let own = self.account.owner();
        let recipient = match &request.to {
            Some(address) => lock_for(address, self.network, "to")?,
            None => own,
        };
        let mut inputs = Vec::with_capacity(request.coins.len());
        for coin in &request.coins {
            let transaction_id = lower_hex::<48>(&coin.transaction_id, "transaction_id")?;
            inputs.push((
                OutPoint {
                    transaction_id: Hash384(transaction_id),
                    output_index: canonical_u32(&coin.output_index, "output_index")?,
                },
                canonical_u128(&coin.amount, "amount")?,
            ));
        }
        // Pair derivation metadata with each input in canonical outpoint order
        // before sealing notes or signing. Coin selection uses amount order.
        let mut ordered: Vec<_> = inputs.into_iter().zip(request.coins).collect();
        ordered.sort_unstable_by_key(|(input, _)| input.0);
        let (inputs, coins): (Vec<_>, Vec<_>) = ordered.into_iter().unzip();
        let held = inputs
            .iter()
            .try_fold(0_u128, |sum, (_, value)| sum.checked_add(*value))
            .ok_or(ApiError::Value)?;
        let rest = held
            .checked_sub(amount)
            .and_then(|rest| rest.checked_sub(profile.transfer_fee_atoms()))
            .ok_or(ApiError::Value)?;
        let paths = self.paths_of(&[recipient, own])?;
        let values = tsp2_enter_note_values(amount, rest, recipient == own);
        let notes: Vec<(&Tsp2RecipientPath, u128)> = values
            .iter()
            .enumerate()
            .map(|(index, value)| (if index == 0 { &paths[0] } else { &paths[1] }, *value))
            .collect();
        let (valid_from_height, valid_until_height) = self.validity()?;
        let anchor = self.verified_anchor()?;
        let prepared = anchor
            .prepare_enter(
                profile.suite(),
                &profile.schedule_bytes(),
                &Tsp2EnterPlan {
                    inputs: &inputs,
                    notes: &notes,
                    valid_from_height,
                    valid_until_height,
                },
                &mut OsRng,
            )
            .map_err(scan_error)?;
        let body = prepared
            .transaction_body(manifest.manifest.ledger_rules_hash.hash(), manifest.limits)
            .map_err(scan_error)?;
        let mut witnesses = Vec::with_capacity(coins.len());
        for (index, coin) in coins.iter().enumerate() {
            let key = derive_wallet_public_key(root, &coin.account, &coin.branch, &coin.index)?;
            let key_bytes: [u8; MLDSA65_PUBLIC_KEY_BYTES] = key.to_bytes();
            let lock = SpendLock::for_mldsa65(&key_bytes);
            let message = body
                .spend_message(index as u32, inputs[index].1, lock)
                .map_err(|_| ApiError::InputIndex)?;
            let signature = sign_wallet_authorization(
                root,
                &coin.account,
                &coin.branch,
                &coin.index,
                message.as_bytes(),
                SigningPurpose::Spend,
            )?;
            let signature: [u8; MLDSA65_SIGNATURE_BYTES] =
                signature.try_into().map_err(|_| ApiError::Authorization)?;
            witnesses.push(Witness::inline(key_bytes, signature));
        }
        let transaction = WireTransaction::new(body, witnesses, manifest.limits)
            .map_err(|_| ApiError::Witness)?;
        let circuit = tsp2_enter_circuit(notes.len()).ok_or(ApiError::Value)?;
        let digest = prepared.statement_digest();
        let summary = StatementJson {
            kind: "enter",
            route: "enters",
            digest: hex::encode(digest.as_bytes()),
            amount_atoms: amount.to_string(),
            fee_atoms: prepared.fee_atoms().to_string(),
            change_atoms: rest.to_string(),
            anchor_height: anchor.height(),
            valid_until_height,
            sources: Vec::new(),
            own_note_commitments: prepared
                .statement()
                .outputs()
                .iter()
                .enumerate()
                .filter(|(index, _)| *index > 0 || recipient == own)
                .map(|(_, output)| output.note_commitment().to_hex())
                .collect(),
            inputs: inputs
                .iter()
                .map(|(outpoint, _)| InputJson {
                    transaction_id: hex::encode(outpoint.transaction_id.as_bytes()),
                    output_index: outpoint.output_index,
                })
                .collect(),
        };
        Ok(PreparedStatement {
            prepared: Prepared::Enter(Box::new(prepared), Box::new(transaction)),
            circuit,
            digest,
            summary: serde_json::to_string(&summary).map_err(|_| ApiError::Response)?,
        })
    }

    /// A transfer of two notes: the amount to `to`, the rest after the fee back to this wallet.
    pub(crate) fn prepare_transfer(
        &mut self,
        request: &str,
    ) -> Result<PreparedStatement, ApiError> {
        self.money_ready()?;
        let request: TransferRequest = parse_json(request, MAX_PLAN_JSON_BYTES)?;
        let profile = Tsp2Profile::release();
        let amount = canonical_u128(&request.amount, "amount")?;
        let needed = amount
            .checked_add(profile.transfer_fee_atoms())
            .ok_or(ApiError::Value)?;
        let receiver = lock_for(&request.to, self.network, "to")?;
        let (sources, _) = tsp2_pick_transfer_notes(self.state.notes(), needed, &request.reserved)
            .map_err(|reason| ApiError::PrivateScan(reason.name().to_owned()))?;
        let paths = self.paths_of(&[self.account.owner(), receiver])?;
        let (valid_from_height, valid_until_height) = self.validity()?;
        let anchor = self.verified_anchor()?;
        let prepared = self
            .state
            .notes()
            .prepare_transfer(
                &self.account,
                anchor,
                profile.suite(),
                &profile.schedule_bytes(),
                &Tsp2TransferPlan {
                    sources,
                    sender: &paths[0],
                    receiver: &paths[1],
                    amount_atoms: amount,
                    valid_from_height,
                    valid_until_height,
                },
                &mut OsRng,
            )
            .map_err(scan_error)?;
        let digest = prepared.statement_digest();
        let summary = StatementJson {
            kind: "transfer",
            route: "transfers",
            digest: hex::encode(digest.as_bytes()),
            amount_atoms: amount.to_string(),
            fee_atoms: prepared.fee_atoms().to_string(),
            change_atoms: prepared.change_atoms().to_string(),
            anchor_height: anchor.height(),
            valid_until_height: prepared.valid_until_height(),
            sources: sources.to_vec(),
            inputs: Vec::new(),
            own_note_commitments: prepared
                .own_note_commitments()
                .iter()
                .map(|commitment| commitment.to_hex())
                .collect(),
        };
        Ok(PreparedStatement {
            prepared: Prepared::Transfer(Box::new(prepared)),
            circuit: Tsp2Circuit::Transfer,
            digest,
            summary: serde_json::to_string(&summary).map_err(|_| ApiError::Response)?,
        })
    }

    /// An EXIT of one or two whole notes to a transparent address, less the fee.
    pub(crate) fn prepare_exit(&mut self, request: &str) -> Result<PreparedStatement, ApiError> {
        self.money_ready()?;
        let request: ExitRequest = parse_json(request, MAX_PLAN_JSON_BYTES)?;
        let profile = Tsp2Profile::release();
        let destination = lock_for(&request.to, self.network, "to")?;
        let circuit = tsp2_exit_circuit(request.notes.len()).ok_or(ApiError::Field("notes"))?;
        let paths = self.paths_of(&[self.account.owner()])?;
        let (valid_from_height, valid_until_height) = self.validity()?;
        let anchor = self.verified_anchor()?;
        let prepared = self
            .state
            .notes()
            .prepare_exit(
                &self.account,
                anchor,
                profile.suite(),
                &profile.schedule_bytes(),
                &Tsp2ExitPlan {
                    sources: &request.notes,
                    sender: &paths[0],
                    destination,
                    valid_from_height,
                    valid_until_height,
                },
                &mut OsRng,
            )
            .map_err(scan_error)?;
        let digest = prepared.statement_digest();
        let summary = StatementJson {
            kind: "exit",
            route: "exits",
            digest: hex::encode(digest.as_bytes()),
            amount_atoms: prepared.amount_atoms().to_string(),
            fee_atoms: prepared.fee_atoms().to_string(),
            change_atoms: "0".to_owned(),
            anchor_height: anchor.height(),
            valid_until_height,
            sources: request.notes.clone(),
            inputs: Vec::new(),
            own_note_commitments: Vec::new(),
        };
        Ok(PreparedStatement {
            prepared: Prepared::Exit(Box::new(prepared)),
            circuit,
            digest,
            summary: serde_json::to_string(&summary).map_err(|_| ApiError::Response)?,
        })
    }
}
