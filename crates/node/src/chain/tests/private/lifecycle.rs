//! Exercise ENTER, TRANSFER and EXIT with real proofs and verify state after restart.
//! Set `TENRAI_TSP2_PROVER` to select the native prover executable.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use rand_core::OsRng;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::tsp2::chain::Tsp2ChainState;
use tenrai_traidag::tsp2::cut_items::{
    Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId,
};
use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;
use tenrai_traidag::tsp2::profile::Tsp2Profile;
use tenrai_traidag::tsp2::wallet::{
    Tsp2EnterPlan, Tsp2ExitPlan, Tsp2RecipientPath, Tsp2ScanRefresh, Tsp2ScanRequest,
    Tsp2ScanState, Tsp2ServedAnchor, Tsp2ServedNote, Tsp2TransferPlan, Tsp2WalletAccount,
    Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletNotes,
};
use tenrai_traidag::tsp2::{Tsp2NullifierKeyRootCheck, Tsp2NullifierUpdateProof};
use tenrai_traidag::{
    ManifestUpgrade, OutPoint, PaymentRules, PosState, TrustedGenesisFinalityBundle, UtxoMap,
    UtxoSource, ValueDomain, WireTransaction, Witness,
};

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{directory, prepare_signer, seats};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::private_updates::{NullifierUpdateError, nullifier_update};
use crate::genesis::manifest::GenesisManifest;
use tenrai_client_api::{AtomAmount, Hash384Hex, InputView, OutPointDto};

#[path = "flows.rs"]
mod flows;
pub(crate) use flows::statement_item;
#[path = "registration_funding.rs"]
mod registration_funding;
pub(crate) use registration_funding::*;

/// Private transfers start with the cut at this height.
pub(crate) const ACTIVATION: u64 = 3;
const FUNDING: u128 = 10_000_000_000;
/// The first note of the sender's ENTER; the second takes the rest.
const FIRST_NOTE: u128 = 3_000_000_000;
const TRANSFERRED: u128 = 2_500_000_000;
const SENDER_ENTROPY: [u8; 32] = [0x41; 32];
const RECEIVER_ENTROPY: [u8; 32] = [0x42; 32];

fn prover_path() -> PathBuf {
    std::env::var_os("TENRAI_TSP2_PROVER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let name = if cfg!(windows) {
                "tenrai-tsp2-prove.exe"
            } else {
                "tenrai-tsp2-prove"
            };
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../tsp2/prover/target/release")
                .join(name)
        })
}

/// One proof from the production prover, through a pipe as a wallet runs it.
pub(crate) fn prove(input: &str) -> Vec<u8> {
    let started = std::time::Instant::now();
    let mut child = Command::new(prover_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the prover starts");
    child
        .stdin
        .take()
        .expect("a pipe")
        .write_all(input.as_bytes())
        .expect("the input goes in");
    let output = child.wait_with_output().expect("the prover finishes");
    assert!(
        output.status.success(),
        "the prover refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!(
        "proved in {:.1} s, {} bytes",
        started.elapsed().as_secs_f64(),
        output.stdout.len()
    );
    output.stdout
}

pub(crate) fn open(path: &PathBuf, manifest: &GenesisManifest) -> CutEngine {
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let engine = CutEngine::new(ChainStore::open(path, manifest).unwrap(), seats()).unwrap();
    prepare_signer(&engine);
    engine
}

pub(crate) fn account(entropy: [u8; 32], chain_id: Hash384) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&entropy, "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), 0).unwrap();
    Tsp2WalletAccount::new(keys).unwrap()
}

fn state(node: &CutEngine) -> Tsp2ChainState {
    node.private_state()
        .unwrap()
        .expect("private transfers run")
}

pub(crate) fn anchor(node: &CutEngine) -> Tsp2WalletAnchor {
    let state = state(node);
    Tsp2WalletAnchor::new(
        state.head(),
        *state.state(),
        &state.record_bytes(),
        &state.registry_bytes(),
    )
    .unwrap()
}

/// The record paths of `indices` at the head, rebuilt from the records the node serves.
pub(crate) fn paths(
    node: &CutEngine,
    anchor: &Tsp2WalletAnchor,
    accounts: &[&Tsp2WalletAccount],
) -> Vec<Tsp2RecipientPath> {
    use tenrai_traidag::tsp2::wallet::Tsp2WalletRecords;
    let owners: Vec<_> = accounts.iter().map(|account| account.owner()).collect();
    let mut selected = Tsp2WalletRecords::new(anchor, &owners).unwrap();
    while let Some(from) = selected.next_index() {
        let rows = node.private_records_from(from, 512).unwrap();
        assert!(!rows.is_empty());
        for row in rows
            .into_iter()
            .take_while(|row| u128::from(row.record_index) < anchor.record_count())
        {
            selected
                .take(row.record_index, row.owner, row.record)
                .unwrap();
        }
    }
    selected.finish(anchor).unwrap();
    owners
        .iter()
        .map(|owner| selected.path(*owner, anchor).unwrap().unwrap())
        .collect()
}

/// A wallet of `accounts` that read the whole note log the node serves, page by page.
pub(crate) fn scanned(node: &CutEngine, accounts: &[&Tsp2WalletAccount]) -> Tsp2WalletNotes {
    const PAGE: usize = 512;
    let mut notes = Tsp2WalletNotes::empty();
    let mut from = 0;
    loop {
        let rows = node.private_notes_from(from, PAGE).unwrap();
        for row in &rows {
            notes.scan(accounts, &row.entry, &row.capsule).unwrap();
        }
        if rows.len() < PAGE {
            return notes;
        }
        from += PAGE as u64;
    }
}

/// How the node answers a wallet that checks it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Served {
    Honest,
    /// One byte of the proof of finality differs.
    ChangedCutProof,
    /// One byte of the anchor's state differs.
    ChangedAnchorState,
    /// The last note of the log is left out.
    HiddenNote,
    /// The first nullifier of each proven page is left out.
    HiddenSpendInProof,
    /// The first nullifier of the rows is left out.
    HiddenSpendInRows,
    /// Both of those.
    HiddenSpendEverywhere,
    /// The node holds no rows from the start, as one that began from a snapshot.
    NoRows,
    /// The node proves no spends from there.
    NoProofs,
}

/// A proof of spends without its first row; the nodes stay.
fn without_first_row(mut bytes: Vec<u8>) -> Vec<u8> {
    let rows = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    if rows > 0 {
        bytes.drain(4..4 + 48);
        bytes[..4].copy_from_slice(&(rows - 1).to_be_bytes());
    }
    bytes
}

/// A wallet that holds only its genesis, reading the node as a stranger, through the refresh
/// every client shares. Returns which ways to the spends it asked for, in order.
fn scan_served(
    node: &CutEngine,
    state: &mut Tsp2ScanState,
    account: &Tsp2WalletAccount,
    served: Served,
) -> Result<Vec<&'static str>, tenrai_traidag::tsp2::wallet::Tsp2WalletError> {
    let chain = node.chain();
    let store = chain.store();
    let mut asked = Vec::new();
    let mut refresh = Tsp2ScanRefresh::start(state, 0);
    let mut local = std::collections::BTreeMap::<(Hash384, u8, u16, u64), Vec<u8>>::new();
    while let Some(request) = refresh.next(state, account)? {
        match request {
            Tsp2ScanRequest::LocalStart => refresh.start_local(&mut rand_core::OsRng)?,
            Tsp2ScanRequest::LocalRead { generation, page } => {
                let key = (generation, page.order as u8, page.pass, page.index);
                refresh.take_local_read(
                    account,
                    local.get(&key).expect("durable local fixture page"),
                )?;
            }
            Tsp2ScanRequest::LocalWrite { generation, page } => {
                let key = (generation, page.order as u8, page.pass, page.index);
                local.insert(
                    key,
                    refresh
                        .local_write_bytes(account, &mut rand_core::OsRng)?
                        .to_vec(),
                );
                refresh.local_written()?;
            }
            Tsp2ScanRequest::Anchor => {
                let current = self::state(node);
                let mut answer = current.state().encode().to_vec();
                if served == Served::ChangedAnchorState {
                    answer[60] ^= 1;
                }
                refresh.take_anchor(
                    state,
                    Tsp2ServedAnchor {
                        head: current.head().encode().to_vec(),
                        state: answer,
                        record: current.record_bytes(),
                        registry: current.registry_bytes(),
                    },
                )?;
            }
            Tsp2ScanRequest::CutProof { height } => {
                let mut proof = store
                    .finalized_cut_proof_at(chain.genesis(), chain.rules(), height)
                    .unwrap()
                    .unwrap()
                    .encode()
                    .unwrap();
                if served == Served::ChangedCutProof {
                    let last = proof.len() - 1;
                    proof[last] ^= 1;
                }
                refresh.take_cut_proof(state, &proof)?;
            }
            Tsp2ScanRequest::Notes { from } => {
                let count = self::state(node).note_count();
                let rows: Vec<_> = node
                    .private_notes_from(from, 512)
                    .unwrap()
                    .into_iter()
                    .filter(|row| {
                        served != Served::HiddenNote || u128::from(row.leaf_index) + 1 < count
                    })
                    .map(|row| Tsp2ServedNote {
                        leaf_index: row.leaf_index,
                        entry: row.entry.canonical_bytes().to_vec(),
                        capsule: row.capsule,
                    })
                    .collect();
                refresh.take_notes(state, account, &rows)?;
            }
            Tsp2ScanRequest::SpendProof {
                from_height,
                at_height,
                root,
            } => {
                if asked.last() != Some(&"proof") {
                    asked.push("proof");
                }
                match (
                    served,
                    nullifier_update(chain, from_height, at_height, root),
                ) {
                    (Served::NoProofs, _) | (_, Err(NullifierUpdateError::Unavailable)) => {
                        refresh.spend_proof_refused()?;
                    }
                    (_, Err(error)) => panic!("the node failed: {error}"),
                    (_, Ok((page, next))) => {
                        let mut bytes = page.encode();
                        if matches!(
                            served,
                            Served::HiddenSpendInProof | Served::HiddenSpendEverywhere
                        ) {
                            bytes = without_first_row(bytes);
                        }
                        refresh.take_spend_proof(state, &bytes, next)?;
                    }
                }
            }
            Tsp2ScanRequest::SpendKeys { at_height, after } => {
                if asked.last() != Some(&"rows") {
                    asked.push("rows");
                }
                if served == Served::NoRows {
                    refresh.spend_keys_refused(state)?;
                    continue;
                }
                loop {
                    match store
                        .maintain_private_nullifier_keys(chain.genesis(), chain.rules())
                        .unwrap()
                    {
                        tenrai_traidag_storage::NullifierKeyMaintenance::Ready => break,
                        tenrai_traidag_storage::NullifierKeyMaintenance::Building => continue,
                        other => panic!("the derived key index is unavailable: {other:?}"),
                    }
                }
                let mut page = store
                    .private_nullifier_key_page(at_height, after, 512)
                    .unwrap();
                if after.is_none()
                    && matches!(
                        served,
                        Served::HiddenSpendInRows | Served::HiddenSpendEverywhere
                    )
                    && !page.keys.is_empty()
                {
                    page.keys.remove(0);
                }
                refresh.take_spend_keys(state, page.at_height, &page.keys, page.next)?;
            }
            other => panic!("this chain needs no {other:?}"),
        }
    }
    assert_eq!(
        state.checked_height(),
        chain.finalized_head().unwrap().height()
    );
    Ok(asked)
}

/// The trust root a wallet of this test chain names.
fn trust_root(node: &CutEngine) -> TrustedGenesisFinalityBundle {
    let chain = node.chain();
    TrustedGenesisFinalityBundle::for_test(
        chain.rules(),
        chain.genesis(),
        chain.genesis_state().state(),
    )
}

/// The issued-value equation of the head, recomputed from what the node stored: transparent
/// outputs, private notes, bonded stake, reserves and burns add up to the minted supply. Returns
/// the burned total.
pub(crate) fn balanced(node: &CutEngine) -> u128 {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let nodes = view.state_nodes();
    let stake = PosState::from_roots(
        view.state().validator_registry_root(),
        view.state().stake_state_root(),
        view.state().pending_exit_root(),
    )
    .unwrap();
    let confidential = view
        .tsp2_state()
        .unwrap()
        .map_or(0, |state| state.confidential_atoms());
    let accounting = view.emission_accounting().unwrap();
    accounting
        .validate_value_domain(ValueDomain::new(
            view.state().utxo().subtotal(),
            confidential,
            stake.stake_principal(&nodes).unwrap(),
            0,
        ))
        .expect("the supply balances");
    accounting.burned_atoms()
}

/// The burned total after a cut that executed one private statement: half of its fee more.
fn paid_fee(node: &CutEngine, burned: u128, fee: u128) -> u128 {
    let now = balanced(node);
    assert_eq!(now - burned, fee / 2, "half of the fee is burned");
    now
}

fn unspent(node: &CutEngine, outpoint: OutPoint) -> Option<tenrai_traidag::UtxoRecord> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
}

/// The `PrivateEnter` transaction of `body`, signed by `owner` for its one input of `amount`.
pub(crate) fn signed(
    body: tenrai_traidag::TransactionBody,
    owner: &MlDsa65KeygenSeed,
    amount: u128,
    limits: tenrai_traidag::TransactionLimits,
) -> WireTransaction {
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let message = body.spend_message(0, amount, lock).unwrap();
    let signature = owner
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [0x5a; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    let witness = Witness::inline(*owner.public_key().as_bytes(), *signature.as_bytes());
    WireTransaction::new(body, vec![witness], limits).unwrap()
}

/// Starts private transfers on a test chain: by an upgrade at `ACTIVATION`, or from genesis on
/// while `TENRAI_PRIVATE_FROM_GENESIS` is set, so that the same tests run the genesis path.
pub(crate) fn start_private(manifest: &mut GenesisManifest) {
    start_private_with(
        manifest,
        std::env::var_os("TENRAI_PRIVATE_FROM_GENESIS").is_some(),
    );
}

/// Selects one exact test path independently of the process-wide fixture override. Returns the
/// first cut that installs private state; genesis rules install it with cut 1.
pub(crate) fn start_private_with(manifest: &mut GenesisManifest, from_genesis: bool) -> u64 {
    fund_registration_sponsors(manifest);
    if from_genesis {
        manifest.upgrades.clear();
        manifest.params = Some("development-private".into());
        1
    } else {
        manifest.params = None;
        manifest.upgrades = vec![ManifestUpgrade {
            height: ACTIVATION,
            protocol_version: tenrai_traidag::GENESIS_PROTOCOL_VERSION + 1,
            params: "development-private".into(),
        }];
        ACTIVATION
    }
}

/// A development chain that runs private transfers from `ACTIVATION` on, with the test seats.
pub(crate) fn private_manifest() -> GenesisManifest {
    let mut fixture = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING);
    start_private(&mut fixture.manifest);
    fixture.manifest
}

fn private_chain(label: &str) -> (PathBuf, GenesisManifest) {
    (directory(label), private_manifest())
}

/// The accounts of the statements below, as `registration` names them.
pub(crate) const STATEMENT_ACCOUNTS: [[u8; 32]; 2] = [SENDER_ENTROPY, RECEIVER_ENTROPY];

/// A proven ENTER of the output the private manifest funds into two notes of the sender,
/// anchored at the head of `node`.
pub(crate) fn proven_enter(node: &CutEngine) -> Vec<u8> {
    let fixture = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING);
    proven_enter_of(node, fixture.outpoint, &fixture.owner, FUNDING)
}

/// A proven ENTER of `outpoint`, which `owner` holds, into two notes of the sender.
pub(crate) fn proven_enter_of(
    node: &CutEngine,
    outpoint: OutPoint,
    owner: &MlDsa65KeygenSeed,
    funding: u128,
) -> Vec<u8> {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let sender = account(SENDER_ENTROPY, chain_id);
    let profile = Tsp2Profile::release();
    let fee = profile.transfer_fee_atoms();
    let anchor_cut = anchor(node);
    let recipient = paths(node, &anchor_cut, &[&sender]);
    let height = anchor_cut.height();
    let enter = anchor_cut
        .prepare_enter(
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2EnterPlan {
                inputs: &[(outpoint, funding)],
                notes: &[
                    (&recipient[0], FIRST_NOTE),
                    (&recipient[0], funding - fee - FIRST_NOTE),
                ],
                valid_from_height: height + 1,
                valid_until_height: height + 40,
            },
            &mut OsRng,
        )
        .unwrap();
    let payments =
        PaymentRules::from_execution_rules(node.chain().rules().at(height + 1).execution_rules());
    let limits = payments.ledger().transaction_limits();
    let rules_hash = payments
        .signed_ledger_hash(enter.statement().prefix().protocol_version)
        .unwrap();
    let transaction = signed(
        enter.transaction_body(rules_hash, limits).unwrap(),
        owner,
        funding,
        limits,
    );
    enter
        .frame(transaction, prove(enter.prover_input()))
        .unwrap()
}

/// A proven transfer of the sender's two notes, part to the receiver and the rest back.
pub(crate) fn proven_transfer(node: &CutEngine) -> Vec<u8> {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let (sender, receiver) = (
        account(SENDER_ENTROPY, chain_id),
        account(RECEIVER_ENTROPY, chain_id),
    );
    let profile = Tsp2Profile::release();
    let anchor_cut = anchor(node);
    let recipients = paths(node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let mut notes = scanned(node, &[&sender]);
    notes.spend(&spent(node));
    let sources: Vec<u64> = notes.notes().map(|note| note.leaf_index()).collect();
    let transfer = notes
        .prepare_transfer(
            &sender,
            &anchor_cut,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2TransferPlan {
                sources: [sources[0], sources[1]],
                sender: &recipients[0],
                receiver: &recipients[1],
                amount_atoms: TRANSFERRED,
                valid_from_height: height + 1,
                valid_until_height: height + 40,
            },
            &mut OsRng,
        )
        .unwrap();
    transfer.artifact(prove(transfer.prover_input())).unwrap()
}

/// A proven EXIT of the receiver's note to a transparent output.
pub(crate) fn proven_exit(node: &CutEngine) -> Vec<u8> {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let profile = Tsp2Profile::release();
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    let anchor_cut = anchor(node);
    let recipient = paths(node, &anchor_cut, &[&receiver]);
    let height = anchor_cut.height();
    let mut notes = scanned(node, &[&receiver]);
    notes.spend(&spent(node));
    let note = notes
        .notes()
        .next()
        .expect("the receiver holds a note")
        .leaf_index();
    let exit = notes
        .prepare_exit(
            &receiver,
            &anchor_cut,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2ExitPlan {
                sources: &[note],
                sender: &recipient[0],
                destination,
                valid_from_height: height + 1,
                valid_until_height: height + 40,
            },
            &mut OsRng,
        )
        .unwrap();
    exit.frame(prove(exit.prover_input())).unwrap()
}

/// Every nullifier the chain published.
/// The unspent notes of the sender and of the receiver, as a wallet that read the note log finds
/// them.
pub(crate) fn statement_notes(node: &CutEngine) -> (usize, usize) {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let spent = spent(node);
    let unspent = |entropy| {
        let owner = account(entropy, chain_id);
        let mut notes = scanned(node, &[&owner]);
        notes.spend(&spent);
        notes.notes().count()
    };
    (unspent(SENDER_ENTROPY), unspent(RECEIVER_ENTROPY))
}

fn spent(node: &CutEngine) -> Vec<tenrai_traidag::tsp2::Tsp2NoteNullifier> {
    node.private_nullifiers_from(0, 512)
        .unwrap()
        .into_iter()
        .map(|row| row.nullifier)
        .collect()
}

/// A proven transfer of the sender's notes at `leaves`, whether the chain spent them or not: what
/// a wallet that tries to spend a note twice would send.
pub(crate) fn proven_transfer_of(node: &CutEngine, leaves: [u64; 2]) -> Vec<u8> {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let (sender, receiver) = (
        account(SENDER_ENTROPY, chain_id),
        account(RECEIVER_ENTROPY, chain_id),
    );
    let profile = Tsp2Profile::release();
    let anchor_cut = anchor(node);
    let recipients = paths(node, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let notes = scanned(node, &[&sender]);
    let transfer = notes
        .prepare_transfer(
            &sender,
            &anchor_cut,
            profile.suite(),
            &profile.schedule_bytes(),
            &Tsp2TransferPlan {
                sources: leaves,
                sender: &recipients[0],
                receiver: &recipients[1],
                amount_atoms: TRANSFERRED,
                valid_from_height: height + 1,
                valid_until_height: height + 40,
            },
            &mut OsRng,
        )
        .unwrap();
    transfer.artifact(prove(transfer.prover_input())).unwrap()
}

#[path = "history.rs"]
mod history;
#[path = "pruned.rs"]
mod pruned;
#[path = "snapshot.rs"]
mod snapshot;
#[path = "storage.rs"]
mod storage;
#[path = "validators.rs"]
mod validators;

fn assert_key_root(nullifiers: &[tenrai_traidag::tsp2::Tsp2NoteNullifier], root: Hash384) {
    let mut check = Tsp2NullifierKeyRootCheck::default();
    let mut keys: Vec<_> = nullifiers
        .iter()
        .map(|row| Tsp2NullifierKeyRootCheck::key_of(*row))
        .collect();
    keys.sort_unstable();
    check.insert_keys(&keys).unwrap();
    assert_eq!(check.root().unwrap(), root);
}
