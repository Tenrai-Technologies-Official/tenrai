//! Dedicated public test sponsors. Registrations never consume the ENTER/proof fixture coins.

use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, OnceLock},
};
use tenrai_primitives::Address;
use tenrai_traidag::tsp2::{
    Tsp2RecipientRegistryAuthorization, Tsp2RegistrationFrame, tsp2_registration_fee_quote,
};
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, ManifestAllocation, NativeOperation,
    TransactionBody, TransactionType, TxOutput, UtxoRecord,
};

const LANES: usize = 256;
const SPONSOR_ATOMS: u128 = 100_000_000_000;

type InitialSponsors = BTreeMap<Hash384, Vec<(u8, OutPoint)>>;
fn initial_sponsors() -> &'static Mutex<InitialSponsors> {
    static BANKS: OnceLock<Mutex<InitialSponsors>> = OnceLock::new();
    BANKS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

type SponsorTips = BTreeMap<std::path::PathBuf, Vec<(u8, OutPoint)>>;
fn sponsor_tips() -> &'static Mutex<SponsorTips> {
    static TIPS: OnceLock<Mutex<SponsorTips>> = OnceLock::new();
    TIPS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The sponsor coins known for the store at `path`, to keep for a later process on that store.
pub(crate) fn known_sponsor_coins(path: &std::path::Path) -> Vec<(u8, OutPoint)> {
    sponsor_tips()
        .lock()
        .unwrap()
        .get(path)
        .cloned()
        .unwrap_or_default()
}

/// How many sponsor lanes the genesis of the node's chain funds; a fixture with many allocations
/// leaves room for fewer than all.
pub(crate) fn funded_sponsor_lanes(node: &CutEngine) -> usize {
    let root = node.chain().genesis_state().state().utxo().root();
    initial_sponsors()
        .lock()
        .unwrap()
        .get(&root)
        .map_or(0, Vec::len)
}

/// Sponsor coins an earlier process knew for the store at `path`.
pub(crate) fn remember_sponsor_coins(path: &std::path::Path, coins: Vec<(u8, OutPoint)>) {
    let mut stores = sponsor_tips().lock().unwrap();
    if stores.len() >= 64 && !stores.contains_key(path) {
        let first = stores.keys().next().unwrap().clone();
        stores.remove(&first);
    }
    stores.insert(path.to_owned(), coins);
}

fn remember_sponsor_change(node: &CutEngine, lock: SpendLock, input: OutPoint, output: OutPoint) {
    let lane = sponsor_locks()
        .iter()
        .position(|held| *held == lock)
        .unwrap() as u8;
    let mut stores = sponsor_tips().lock().unwrap();
    if stores.len() >= 64 && !stores.contains_key(node.chain().database_path()) {
        let first = stores.keys().next().unwrap().clone();
        stores.remove(&first);
    }
    let tips = stores
        .entry(node.chain().database_path().to_owned())
        .or_default();
    // Keep one live input and its unexecuted change per lane.
    // Recover abandoned unsigned requests from the retained cut items.
    tips.retain(|(held, point)| *held != lane || *point == input);
    tips.push((lane, output));
}

/// Existing private fixtures keep their original ENTER allocation amount and receive its correct
/// outpoint under the augmented allocation commitment.
pub(crate) fn funded_manifest_with(
    owner: MlDsa65KeygenSeed,
    amount: u128,
) -> crate::chain::restart_tests::FundedManifest {
    let mut fixture = crate::chain::restart_tests::funded_manifest_with(owner, amount);
    fund_registration_sponsors(&mut fixture.manifest);
    fixture.outpoint = allocation_outpoint(
        &fixture.manifest,
        SpendLock::for_mldsa65(fixture.owner.public_key().as_bytes()),
    );
    fixture
}

fn sponsor(lane: u8) -> MlDsa65KeygenSeed {
    // Public fixed fixture data. This is unrelated to production wallet or validator keys.
    let mut seed = [0xd3; 32];
    seed[0] = lane;
    seed[1] = 0xcf;
    MlDsa65KeygenSeed::from_bytes(seed)
}

fn sponsor_locks() -> &'static [SpendLock] {
    static LOCKS: OnceLock<Vec<SpendLock>> = OnceLock::new();
    LOCKS.get_or_init(|| {
        (0..LANES)
            .map(|lane| SpendLock::for_mldsa65(sponsor(lane as u8).public_key().as_bytes()))
            .collect()
    })
}

/// Adds separate sponsorship coins once, preserving the exact original developer allocation.
pub(crate) fn fund_registration_sponsors(manifest: &mut GenesisManifest) {
    let network = manifest.network().unwrap().address_network();
    let addresses: Vec<_> = sponsor_locks()
        .iter()
        .map(|lock| Address::new(*lock).to_text(network))
        .collect();
    let present = addresses
        .iter()
        .filter(|address| {
            manifest
                .allocations
                .iter()
                .any(|entry| &entry.address == *address)
        })
        .count();
    if present > 0 {
        assert!(
            present >= 16,
            "a fixture must not contain a partial sponsor bank"
        );
        remember_initial_sponsors(manifest);
        return;
    }
    assert_eq!(
        present, 0,
        "a fixture must not contain a partial sponsor bank"
    );
    let capacity = tenrai_traidag::genesis::allocation::MAX_GENESIS_ALLOCATIONS
        .checked_sub(manifest.allocations.len())
        .unwrap();
    let count = LANES.min(capacity);
    assert!(
        count >= 16,
        "the fixture leaves room for a full registration cut"
    );
    let treasury = manifest
        .allocations
        .iter_mut()
        .max_by_key(|entry| entry.amount)
        .unwrap();
    treasury.amount = treasury
        .amount
        .checked_sub(SPONSOR_ATOMS * count as u128)
        .expect("treasury covers public test sponsors");
    manifest
        .allocations
        .extend(
            addresses
                .into_iter()
                .take(count)
                .map(|address| ManifestAllocation {
                    address,
                    amount: SPONSOR_ATOMS,
                }),
        );
    remember_initial_sponsors(manifest);
}

/// Only public fixture outpoints are cached, at most 64 distinct genesis UTXO roots. Looking
/// them up against the current root avoids scanning millions of unrelated scale-test coins.
fn remember_initial_sponsors(manifest: &GenesisManifest) {
    let (rules, genesis) = manifest.build().unwrap();
    let network = manifest.network().unwrap().address_network();
    let allocations: Vec<_> = manifest
        .allocations
        .iter()
        .map(|entry| {
            GenesisAllocation::new(
                Address::parse_for_network(&entry.address, network)
                    .unwrap()
                    .lock(),
                entry.amount,
            )
            .unwrap()
        })
        .collect();
    let allocation_set =
        GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    let mut bank = Vec::new();
    for (index, allocation) in allocation_set.allocations().iter().enumerate() {
        if let Some(lane) = sponsor_locks()
            .iter()
            .position(|lock| *lock == allocation.lock)
        {
            bank.push((lane as u8, allocation_set.outpoint(index).unwrap()));
        }
    }
    let mut banks = initial_sponsors().lock().unwrap();
    if banks.len() >= 64 {
        let first = *banks.keys().next().unwrap();
        banks.remove(&first);
    }
    banks.insert(genesis.bundle().state().utxo().root(), bank);
}

/// Every genesis outpoint commits the allocation manifest. Recompute the ENTER fixture outpoint
/// after adding sponsors rather than accidentally using the previous allocation commitment.
pub(crate) fn allocation_outpoint(manifest: &GenesisManifest, lock: SpendLock) -> OutPoint {
    let (rules, _) = manifest.build().unwrap();
    let network = manifest.network().unwrap().address_network();
    let allocations = manifest
        .allocations
        .iter()
        .map(|entry| {
            GenesisAllocation::new(
                Address::parse_for_network(&entry.address, network)
                    .unwrap()
                    .lock(),
                entry.amount,
            )
            .unwrap()
        })
        .collect();
    let set = GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    let index = set
        .allocations()
        .iter()
        .position(|entry| entry.lock == lock)
        .unwrap();
    set.outpoint(index).unwrap()
}

fn pooled_funding_inputs(node: &CutEngine) -> BTreeSet<OutPoint> {
    let Some(view) = node.private_relay_view() else {
        return BTreeSet::new();
    };
    let mut inputs = BTreeSet::new();
    let height = node.chain().finalized_head().unwrap().height() + 1;
    let limits =
        PaymentRules::from_execution_rules(node.chain().rules().at(height).execution_rules())
            .ledger()
            .transaction_limits();
    for item in view.inventory {
        if let Tsp2ItemId::Registration(id) = item {
            let bytes = node
                .private_item(Tsp2ItemId::Registration(id))
                .unwrap()
                .unwrap();
            let frame = Tsp2RegistrationFrame::from_canonical_bytes(&bytes, limits).unwrap();
            inputs.extend(frame.funding().body().inputs().iter().copied());
        }
    }
    inputs
}

fn sponsor_coin(node: &CutEngine, preferred: u8) -> (MlDsa65KeygenSeed, UtxoRecord) {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    let reserved = pooled_funding_inputs(node);
    let root = chain.genesis_state().state().utxo().root();
    let initial = initial_sponsors()
        .lock()
        .unwrap()
        .get(&root)
        .cloned()
        .unwrap_or_default();
    let preferred = (usize::from(preferred) % initial.len().max(1)) as u8;
    let path = chain.database_path().to_owned();
    let known = sponsor_tips()
        .lock()
        .unwrap()
        .get(&path)
        .cloned()
        .unwrap_or_default();
    let choose = |points: &[(u8, OutPoint)]| {
        let mut available = Vec::new();
        for (lane, point) in points {
            if reserved.contains(point) {
                continue;
            }
            if let Some(coin) = utxos.get(&view.state_nodes(), *point).unwrap() {
                assert_eq!(coin.lock(), sponsor_locks()[usize::from(*lane)]);
                available.push((*lane, coin));
            }
        }
        available.sort_unstable_by_key(|(lane, _)| lane.wrapping_sub(preferred));
        available.into_iter().next()
    };
    let points: Vec<_> = known.into_iter().chain(initial).collect();
    if let Some((lane, coin)) = choose(&points) {
        return (sponsor(lane), coin);
    }
    // A fresh test process or copied fixture follows actual finalized funding outputs. Only
    // retained private cuts are read; no millions-of-UTXOs scan enters a steady scale run.
    let before = chain
        .finalized_head()
        .unwrap()
        .height()
        .checked_add(1)
        .unwrap();
    let mut recovered = Vec::new();
    for (_, items) in chain.store().tsp2_cut_items_before(before, 128).unwrap() {
        for id in items.registrations() {
            let Some(bytes) = chain
                .store()
                .tsp2_item(Tsp2ItemId::Registration(*id))
                .unwrap()
            else {
                continue;
            };
            let frame = registration_frame(&bytes).unwrap();
            for (index, output) in frame.funding().body().outputs().iter().enumerate() {
                if let Some(lane) = sponsor_locks().iter().position(|lock| *lock == output.lock) {
                    recovered.push((
                        lane as u8,
                        OutPoint {
                            transaction_id: frame.funding().transaction_id(),
                            output_index: index as u32,
                        },
                    ));
                }
            }
        }
    }
    if let Some((lane, coin)) = choose(&recovered) {
        let mut stores = sponsor_tips().lock().unwrap();
        if stores.len() >= 64 {
            let first = stores.keys().next().unwrap().clone();
            stores.remove(&first);
        }
        // Retain only live points; a lane owns one explicit funding change at a time.
        recovered.retain(|(_, point)| utxos.get(&view.state_nodes(), *point).unwrap().is_some());
        stores.insert(path, recovered);
        return (sponsor(lane), coin);
    }
    // A full node may have pruned the items that identify the funding lanes.
    // Scan the UTXO set once to recover and retain each lane's live coins.
    let found = discover_sponsor_coins(node);
    let Some((lane, coin)) = choose(&found) else {
        panic!("the dedicated registration sponsor bank has no unreserved coin");
    };
    (sponsor(lane), coin)
}

/// The live change the registrations of the node's last `cuts` cuts with private items returned to
/// their sponsor lanes: each lane's current coin when a process stopped before it saved its coins,
/// found without a walk of every output.
pub(crate) fn retained_sponsor_changes(node: &CutEngine, cuts: usize) -> Vec<(u8, OutPoint)> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    let before = chain
        .finalized_head()
        .unwrap()
        .height()
        .checked_add(1)
        .unwrap();
    let mut found = Vec::new();
    for (_, items) in chain.store().tsp2_cut_items_before(before, cuts).unwrap() {
        for id in items.registrations() {
            let Some(bytes) = chain
                .store()
                .tsp2_item(Tsp2ItemId::Registration(*id))
                .unwrap()
            else {
                continue;
            };
            let frame = registration_frame(&bytes).unwrap();
            for (index, output) in frame.funding().body().outputs().iter().enumerate() {
                let Some(lane) = sponsor_locks().iter().position(|lock| *lock == output.lock)
                else {
                    continue;
                };
                let point = OutPoint {
                    transaction_id: frame.funding().transaction_id(),
                    output_index: index as u32,
                };
                if utxos.get(&view.state_nodes(), point).unwrap().is_some()
                    && !found.contains(&(lane as u8, point))
                {
                    found.push((lane as u8, point));
                }
            }
        }
    }
    found
}

/// Every live coin of every sponsor lane, by one walk of all outputs of the finalized state, kept
/// as the coins known for the node's store from then on.
pub(crate) fn discover_sponsor_coins(node: &CutEngine) -> Vec<(u8, OutPoint)> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let lanes: BTreeMap<SpendLock, u8> = sponsor_locks()
        .iter()
        .enumerate()
        .map(|(lane, lock)| (*lock, lane as u8))
        .collect();
    let mut found = Vec::new();
    tenrai_traidag::patricia::StateMap::from_root(
        tenrai_traidag::patricia::maps::UTXO_MAP,
        view.state().utxo().root(),
    )
    .visit_leaves(
        &view.state_nodes(),
        tenrai_traidag::patricia::WalkLimits::new(usize::MAX, usize::MAX),
        |_, value| {
            let record = UtxoRecord::decode(value.bytes()).map_err(|_| ())?;
            if let Some(lane) = lanes.get(&record.lock()) {
                found.push((*lane, record.outpoint()));
            }
            Ok::<(), ()>(())
        },
    )
    .unwrap();
    remember_sponsor_coins(chain.database_path(), found.clone());
    found
}

/// Wraps an owner's authorization with independent sponsorship, and explicit change returning
/// to that sponsor. Looking up the current coin also follows its finalized change across cuts.
pub(crate) fn fund_registration(
    node: &CutEngine,
    authorization: Tsp2RecipientRegistryAuthorization,
    preferred: u8,
) -> Tsp2RegistrationFrame {
    let (sponsor, coin) = sponsor_coin(node, preferred);
    let chain = node.chain();
    let from = chain.finalized_head().unwrap().height() + 1;
    let rules = PaymentRules::from_execution_rules(chain.rules().at(from).execution_rules());
    let limits = rules.ledger().transaction_limits();
    let make = |change| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::PrivateRegister,
            from,
            from + 600,
            vec![coin.outpoint()],
            vec![TxOutput {
                amount: change,
                lock: coin.lock(),
            }],
            Some(NativeOperation::PrivateRegister {
                authorization_id: authorization.id(),
            }),
            limits,
        )
        .unwrap();
        let message = body.spend_message(0, coin.amount(), coin.lock()).unwrap();
        let signature = sponsor
            .sign(message.as_bytes(), SPEND_CONTEXT, [preferred; 32])
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::inline(
                sponsor.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            limits,
        )
        .unwrap()
    };
    let fee = tsp2_registration_fee_quote(&make(1), rules)
        .unwrap()
        .minimum_fee_atoms;
    let funding = make(
        coin.amount()
            .checked_sub(fee)
            .expect("sponsor covers registration fee"),
    );
    let frame = Tsp2RegistrationFrame::new(authorization, funding, limits).unwrap();
    remember_sponsor_change(
        node,
        coin.lock(),
        coin.outpoint(),
        OutPoint {
            transaction_id: frame.funding().transaction_id(),
            output_index: 0,
        },
    );
    frame
}

pub(crate) fn registration_frame(
    bytes: &[u8],
) -> Result<Tsp2RegistrationFrame, tenrai_traidag::tsp2::Tsp2RegistrationFrameError> {
    use tenrai_primitives::params::consensus;
    Tsp2RegistrationFrame::from_canonical_bytes(
        bytes,
        tenrai_traidag::TransactionLimits {
            max_wire_bytes: consensus::MAX_WIRE_BYTES,
            max_inputs: consensus::MAX_INPUTS,
            max_outputs: consensus::MAX_OUTPUTS,
            max_operation_bytes: consensus::MAX_OPERATION_BYTES,
            max_witnesses: consensus::MAX_WITNESSES,
            max_signature_checks: consensus::MAX_SIGNATURE_CHECKS,
        },
    )
}

/// The signed registration of the account from `entropy`, for the head's rules.
pub(crate) fn registration(node: &CutEngine, entropy: [u8; 32]) -> (Tsp2WalletAccount, Vec<u8>) {
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let rules_hash = node.chain().finalized_head().unwrap().params_hash();
    let (wallet, bytes) = registration_for(chain_id, rules_hash, entropy);
    let authorization = Tsp2RecipientRegistryAuthorization::from_bytes(&bytes).unwrap();
    (
        wallet,
        fund_registration(node, authorization, entropy[0]).canonical_bytes(),
    )
}

/// The same from what it needs of the node, read before: a wallet makes its keys and signs on
/// its own machine, without the node's engine.
pub(crate) fn registration_for(
    chain_id: Hash384,
    rules_hash: Hash384,
    entropy: [u8; 32],
) -> (Tsp2WalletAccount, Vec<u8>) {
    let wallet = account(entropy, chain_id);
    let signed = wallet
        .registration(rules_hash, [entropy[0]; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap();
    (wallet, signed.encode().to_vec())
}

pub(super) fn registration_id(bytes: &[u8]) -> Hash384 {
    registration_frame(bytes).unwrap().id()
}

#[test]
fn funded_registration_keeps_enter_fixture_coins_and_follows_sponsor_change_after_restart() {
    let path = directory("private-registration-funding-bank");
    let manifest = private_manifest();
    let mut node = open(&path, &manifest);
    for _ in 1..=ACTIVATION {
        node.advance().unwrap();
    }
    let depositor = MlDsa65KeygenSeed::from_bytes([0x6c; 32]);
    let enter_point = allocation_outpoint(
        &manifest,
        SpendLock::for_mldsa65(depositor.public_key().as_bytes()),
    );
    let enter_before = unspent(&node, enter_point).unwrap();
    let (_, bytes) = registration(&node, [0x44; 32]);
    let frame = registration_frame(&bytes).unwrap();
    let funding_input = frame.funding().body().inputs()[0];
    let input_total = unspent(&node, funding_input).unwrap().amount();
    assert_ne!(funding_input, enter_point);
    // An exported owner authorization alone is never an executable paid registration.
    assert!(
        node.admit_private_registration(&frame.authorization().encode())
            .is_err()
    );
    node.admit_private_registration(&bytes).unwrap();
    let outcome = node.advance_detailed().unwrap();
    assert_eq!(outcome.payload.private.registrations(), &[frame.id()]);
    assert_eq!(unspent(&node, enter_point), Some(enter_before));
    assert!(unspent(&node, funding_input).is_none());
    let change = OutPoint {
        transaction_id: frame.funding().transaction_id(),
        output_index: 0,
    };
    assert_eq!(
        unspent(&node, change).unwrap().amount(),
        frame.funding().body().outputs()[0].amount
    );
    balanced(&node);
    check_funding_history(&node, &frame, input_total);
    let before_reset = crate::chain::transaction_status::finalized_status_from_store(
        node.chain(),
        frame.funding().transaction_id(),
    )
    .unwrap()
    .unwrap();
    node.chain().store().reset_lock_index().unwrap();
    let after_reset = crate::chain::transaction_status::finalized_status_from_store(
        node.chain(),
        frame.funding().transaction_id(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        before_reset, after_reset,
        "funding status never depends on the optional address index"
    );
    check_funding_history(&node, &frame, input_total);
    drop(node);
    let mut node = open(&path, &manifest);
    check_funding_history(&node, &frame, input_total);
    assert_eq!(unspent(&node, enter_point), Some(enter_before));
    let mut fresh_entropy = [0x44; 32];
    fresh_entropy[1] = 0x45;
    let (_, second) = registration(&node, fresh_entropy);
    assert_eq!(
        registration_frame(&second)
            .unwrap()
            .funding()
            .body()
            .inputs(),
        &[change]
    );
    node.admit_private_registration(&second).unwrap();
    node.advance().unwrap();
    assert!(unspent(&node, change).is_none());
    assert_eq!(unspent(&node, enter_point), Some(enter_before));
    balanced(&node);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

fn check_funding_history(node: &CutEngine, frame: &Tsp2RegistrationFrame, input_total: u128) {
    use tenrai_client_api::TransactionLifecycle;
    use tenrai_traidag_storage::PrivateFundingSource;

    let chain = node.chain();
    let txid = frame.funding().transaction_id();
    let (head, facts) = chain
        .store()
        .private_funding_facts(txid, chain.rules())
        .unwrap()
        .expect("funded registration has an atomic history receipt");
    assert_eq!(facts.height(), head.height());
    assert_eq!(facts.transaction().body(), frame.funding().body());
    assert_eq!(
        facts.transaction().witness_id(),
        frame.funding().witness_id()
    );
    assert_eq!(facts.input_total(), input_total);
    let outputs = frame
        .funding()
        .body()
        .outputs()
        .iter()
        .try_fold(0_u128, |total, output| total.checked_add(output.amount))
        .unwrap();
    assert_eq!(facts.fee_atoms(), input_total.checked_sub(outputs).unwrap());
    assert_eq!(
        facts.source(),
        PrivateFundingSource::Registration {
            frame_id: frame.id(),
            authorization_id: frame.authorization().id(),
            owner: frame.authorization().owner(),
        }
    );
    let canonical = facts
        .canonical_transaction(&frame.canonical_bytes(), chain.rules())
        .unwrap();
    assert_eq!(&canonical, frame.funding());
    let mut damaged = frame.canonical_bytes();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(
        facts
            .canonical_transaction(&damaged, chain.rules())
            .is_err(),
        "the display receipt cannot substitute another frame or funding witness"
    );
    let status = crate::chain::transaction_status::finalized_status_from_store(chain, txid)
        .unwrap()
        .unwrap();
    assert_eq!(status.transaction_id.hash(), txid);
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert!(
        status.observed_work.is_none(),
        "private funding never invents a Work block"
    );
    assert_eq!(status.finalized_cut.unwrap().height, head.height());
    assert!(status.failure.is_none());
}
