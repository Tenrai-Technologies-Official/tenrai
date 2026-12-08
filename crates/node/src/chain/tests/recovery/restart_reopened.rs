use super::*;

const STATUS_TEST_FUNDING: u128 = 1_000_000_000;

pub(crate) struct FundedManifest {
    pub(crate) manifest: GenesisManifest,
    pub(crate) owner: MlDsa65KeygenSeed,
    pub(crate) outpoint: OutPoint,
    pub(crate) amount: u128,
}

pub(crate) fn funded_manifest() -> FundedManifest {
    funded_manifest_with(
        MlDsa65KeygenSeed::from_bytes([0x6b; 32]),
        STATUS_TEST_FUNDING,
    )
}

/// The development genesis with one more output of `amount` that `owner` spends.
pub(crate) fn funded_manifest_with(owner: MlDsa65KeygenSeed, amount: u128) -> FundedManifest {
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let (manifest, outpoint) = manifest_with_allocation(owner_lock, amount);
    FundedManifest {
        manifest,
        owner,
        outpoint,
        amount,
    }
}

struct ThresholdFundedManifest {
    pub(super) manifest: GenesisManifest,
    pub(super) members: [MlDsa65KeygenSeed; 3],
    pub(super) descriptor: ThresholdDescriptor,
    pub(super) outpoint: OutPoint,
    pub(super) amount: u128,
}

fn threshold_funded_manifest() -> ThresholdFundedManifest {
    let members = [
        MlDsa65KeygenSeed::from_bytes([0x81; 32]),
        MlDsa65KeygenSeed::from_bytes([0x82; 32]),
        MlDsa65KeygenSeed::from_bytes([0x83; 32]),
    ];
    let descriptor = ThresholdDescriptor::new(
        2,
        members
            .iter()
            .map(|member| member.public_key().to_bytes())
            .collect(),
    )
    .unwrap();
    let (manifest, outpoint) = manifest_with_allocation(
        SpendLock::for_threshold_mldsa65(&descriptor),
        STATUS_TEST_FUNDING,
    );
    ThresholdFundedManifest {
        manifest,
        members,
        descriptor,
        outpoint,
        amount: STATUS_TEST_FUNDING,
    }
}

fn manifest_with_allocation(lock: SpendLock, amount: u128) -> (GenesisManifest, OutPoint) {
    let address = Address::new(lock).to_text(AddressNetwork::Development);
    let mut document: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let allocations = document["allocations"].as_array_mut().unwrap();
    let treasury = allocations
        .iter_mut()
        .max_by_key(|entry| entry["amount"].as_u64())
        .expect("the development manifest has a treasury allocation");
    let available = treasury["amount"]
        .as_u64()
        .expect("development funding fits in u64");
    treasury["amount"] = serde_json::Value::from(
        available
            .checked_sub(u64::try_from(amount).expect("test funding fits in u64"))
            .expect("the treasury covers the test allocation"),
    );
    allocations.push(serde_json::json!({
        "address": address,
        "amount": amount,
    }));

    let manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    let (rules, _) = manifest.build().unwrap();
    let network = manifest.network().unwrap();
    let allocations = manifest
        .allocations
        .iter()
        .map(|entry| {
            let lock = Address::parse_for_network(&entry.address, network.address_network())
                .unwrap()
                .lock();
            GenesisAllocation::new(lock, entry.amount).unwrap()
        })
        .collect();
    let allocations =
        GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    let index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock == lock)
        .expect("the funding allocation is in the manifest");
    (manifest, allocations.outpoint(index).unwrap())
}

pub(crate) fn signed_payment(
    node: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    owner: &MlDsa65KeygenSeed,
) -> WireTransaction {
    signed_payment_at(node, outpoint, amount, owner, 1)
}

fn signed_threshold_payment(
    node: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    descriptor: &ThresholdDescriptor,
    members: &[MlDsa65KeygenSeed],
    destination: SpendLock,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let source = SpendLock::for_threshold_mldsa65(descriptor);
    let build = |output_amount| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Payment,
            1,
            1 + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![outpoint],
            vec![TxOutput {
                amount: output_amount,
                lock: destination,
            }],
            None,
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let message = body.spend_message(0, amount, source).unwrap();
        let signatures = descriptor
            .members()
            .iter()
            .take(usize::from(descriptor.policy().threshold()))
            .enumerate()
            .map(|(member_index, public_key)| {
                let member = members
                    .iter()
                    .find(|candidate| candidate.public_key().as_bytes() == public_key)
                    .expect("the descriptor only contains test members");
                let signature = member
                    .sign(
                        message.as_bytes(),
                        SPEND_CONTEXT,
                        [0x90_u8.wrapping_add(member_index as u8); 32],
                    )
                    .unwrap();
                IndexedSignature::new(member_index as u8, signature.to_bytes())
            })
            .collect();
        WireTransaction::new(
            body,
            vec![Witness::threshold_inline(descriptor.clone(), signatures)],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };

    let probe = build(amount - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let transaction = build(amount - fee);
    assert_eq!(
        rules.ledger().mass_rules().mass(&transaction).unwrap(),
        rules.ledger().mass_rules().mass(&probe).unwrap(),
        "the fee calculation must use the encoded transaction mass"
    );
    transaction
}

pub(crate) fn mine_body(node: &mut CutEngine, registration_height: u64, body: WorkBody) -> Hash384 {
    let rules = node
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let anchor = node.work_anchor().expect("a cut must be installed first");
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();

    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap();
        let block_id = header.block_id();
        match node
            .pool_mut()
            .admit_raw_at(registration_height, header, body.clone())
        {
            Ok(_) => return block_id,
            Err(WorkPoolError::Registration(_)) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

/// Mines `body` and hands it to the engine the way a miner's block arrives.
pub(crate) fn mine_live(node: &mut CutEngine, body: WorkBody) -> Hash384 {
    let anchor = node.work_anchor().expect("a cut must be installed first");
    let registration_height = anchor.finalized_height() + 1;
    let rules = node
        .chain()
        .rules()
        .at(registration_height)
        .execution_rules();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap();
        let block_id = header.block_id();
        match node.admit_live_work(header, body.clone()) {
            Ok(()) => return block_id,
            Err(CutEngineError::Pool(WorkPoolError::Registration(
                WorkRegistrationError::TenQ(_),
            ))) => continue,
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

fn stopped_with_a_queue(label: &str) -> (std::path::PathBuf, RegistrationQueue) {
    let path = directory(label);
    let mut node = engine(&path);
    node.advance().unwrap();
    mine_to(&mut node, 2, [7; 40], 0);
    node.advance().unwrap();
    let queue = node.queue().clone();
    assert!(
        !queue.entries().is_empty(),
        "this fixture needs work waiting to execute"
    );
    drop(node);
    (path, queue)
}

pub(super) fn reopen(path: &std::path::PathBuf) -> Result<CutEngine, CutEngineError> {
    CutEngine::new(ChainStore::open(path, &manifest())?, seats())
}

pub(crate) fn reopen_with_manifest(
    path: &std::path::PathBuf,
    manifest: &GenesisManifest,
) -> Result<CutEngine, CutEngineError> {
    CutEngine::new(ChainStore::open(path, manifest)?, seats())
}

#[test]
fn a_reopened_node_keeps_the_queue_it_committed_to() {
    let (path, queue) = stopped_with_a_queue("restart-queue");
    let mut node = reopen(&path).expect("the node reopens");
    assert_eq!(
        node.queue().root(),
        queue.root(),
        "the same queue came back"
    );

    node.advance().expect("the next cut still builds");
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_reopened_node_refills_the_work_its_queue_names() {
    let (path, queue) = stopped_with_a_queue("restart-pool");
    let node = reopen(&path).expect("the node reopens");
    for entry in queue.entries() {
        assert!(
            node.pool().get(entry.registered().block_id()).is_some(),
            "the queued body is back in the pool"
        );
    }
    assert!(
        node.pool().pending_availability_work().is_empty(),
        "queued work is not admitted for availability again"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_reopened_node_serves_exactly_what_its_pool_and_mempool_hold_again() {
    let (path, queue) = stopped_with_a_queue("restart-served");
    let node = reopen(&path).expect("the node reopens");
    let served = node.served();
    for entry in queue.entries() {
        assert!(
            served.holds_work(&entry.registered().block_id()),
            "the refilled block is served again"
        );
    }
    assert_eq!(
        served.len(),
        (node.pool().len(), node.mempool().len()),
        "the index holds what the pool and the mempool hold"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

fn continues_after_a_crash(label: &str, crash_point: fn(&CutEngine) -> Result<(), CutEngineError>) {
    let path = directory(label);
    let mut node = engine(&path);
    node.advance().unwrap();
    mine_to(&mut node, 2, [7; 40], 0);
    crash_point(&node).expect("the reservation names the block only this run holds");
    drop(node);

    let mut node = reopen(&path).expect("the node reopens");
    assert!(
        node.pool().pending_availability_work().is_empty(),
        "the mined block was held only in memory"
    );
    let head = node
        .advance()
        .expect("the next cut is signed in a later view");
    assert_eq!(head.height(), 2);
    mine_to(&mut node, 3, [8; 40], 0);
    assert_eq!(node.advance().unwrap().height(), 3, "and the chain goes on");
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_proposal_reserved_before_a_crash_does_not_stop_the_chain() {
    continues_after_a_crash("restart-reserved-proposal", |node| {
        node.development_availability_receipt().map(drop)
    });
}

#[test]
fn a_cut_signed_before_a_crash_does_not_stop_the_chain() {
    continues_after_a_crash("restart-signed-cut", |node| {
        node.build_candidate().map(drop)
    });
}

#[test]
fn an_empty_queue_needs_no_stored_object() {
    let path = directory("restart-empty-queue");
    let mut node = engine(&path);
    node.advance().unwrap();
    assert!(node.queue().entries().is_empty());
    drop(node);

    let node = reopen(&path).expect("an empty queue reopens");
    assert_eq!(node.queue().root(), RegistrationQueue::default().root());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_missing_queue_object_stops_startup() {
    let (path, queue) = stopped_with_a_queue("restart-lost-queue");
    {
        let store = ChainStore::open(&path, &manifest()).unwrap();
        assert!(
            store.store().forget_state_value(queue.root()).unwrap(),
            "the queue was stored in the first place"
        );
        drop(store);
    }
    let Err(error) = reopen(&path) else {
        panic!("a node without its queue must not start");
    };
    assert!(error.to_string().contains("registration queue"), "{error}");
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_queue_that_does_not_match_its_root_stops_startup() {
    let (path, queue) = stopped_with_a_queue("restart-damaged-queue");
    {
        let store = ChainStore::open(&path, &manifest()).unwrap();
        let mut bytes = queue.encode();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        store
            .store()
            .overwrite_state_value(queue.root(), &bytes)
            .unwrap();
        drop(store);
    }
    let Err(error) = reopen(&path) else {
        panic!("a damaged queue must not start");
    };
    assert!(error.to_string().contains("registration queue"), "{error}");
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_reopened_engine_recovers_a_finalized_transaction_status_from_rocksdb() {
    let path = directory("restart-finalized-transaction-status");
    let fixture = funded_manifest();
    let (transaction_id, expected_status, fee) = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();

        let transaction = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
        let transaction_id = transaction.transaction_id();
        let fee = fixture.amount - transaction.body().outputs()[0].amount;
        let wire_bytes = transaction.canonical_bytes();
        assert_eq!(
            node.admit_transaction_bytes(&wire_bytes).unwrap(),
            transaction_id
        );

        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        assert_eq!(
            body.transactions()
                .iter()
                .map(WireTransaction::transaction_id)
                .collect::<Vec<_>>(),
            vec![transaction_id]
        );
        let block_id = mine_body(&mut node, 2, body);
        node.advance().unwrap();
        let registered = node
            .local_transaction_status(transaction_id)
            .expect("registration keeps an advisory transaction status");
        assert_eq!(registered.lifecycle, TransactionLifecycle::Registered);
        assert_eq!(registered.observed_work.unwrap().block_id.hash(), block_id);
        assert_eq!(
            registered.registered_cut.unwrap().height,
            2,
            "the cut that admits the block registers it"
        );

        node.advance().unwrap();

        let status = finalized_status_from_store(node.chain(), transaction_id)
            .unwrap()
            .expect("the executed transaction has a durable status");
        assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
        assert_eq!(status.failure, None);
        assert_eq!(
            status.observed_work.unwrap().block_id.hash(),
            block_id,
            "the durable record keeps the executing work ID"
        );
        assert_eq!(status.finalized_cut.unwrap().height, 3);
        assert_eq!(node.holds_transactions(&[transaction_id]), vec![false]);
        assert_eq!(
            node.knows_transactions(&[transaction_id]),
            vec![true],
            "relay does not fetch a confirmed transaction again"
        );
        (transaction_id, status, fee)
    };

    let node = reopen_with_manifest(&path, &fixture.manifest).expect("the node reopens");
    assert_eq!(
        finalized_status_from_store(node.chain(), transaction_id).unwrap(),
        Some(expected_status),
        "a new engine reads the finalized transaction status from RocksDB"
    );
    let record = node
        .chain()
        .store()
        .finalized_transaction_location(transaction_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.fee_atoms(),
        fee,
        "the record keeps the fee execution charged"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_threshold_payment_is_admitted_and_finalized_once() {
    let path = directory("multisig-finalized-payment");
    let fixture = threshold_funded_manifest();
    let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    node.advance().unwrap();

    let destination = SpendLock::key_mldsa65([0x94; 40]).unwrap();
    let transaction = signed_threshold_payment(
        &node,
        fixture.outpoint,
        fixture.amount,
        &fixture.descriptor,
        &fixture.members,
        destination,
    );
    let message = transaction
        .body()
        .spend_message(
            0,
            fixture.amount,
            SpendLock::for_threshold_mldsa65(&fixture.descriptor),
        )
        .unwrap();
    let attacker = MlDsa65KeygenSeed::from_bytes([0x84; 32]);
    let forged = attacker
        .sign(message.as_bytes(), SPEND_CONTEXT, [0x85; 32])
        .unwrap();
    let rejected = WireTransaction::new(
        transaction.body().clone(),
        vec![Witness::threshold_inline(
            fixture.descriptor.clone(),
            vec![
                IndexedSignature::new(0, forged.to_bytes()),
                transaction.witnesses()[0].indexed_signatures().unwrap()[1].clone(),
            ],
        )],
        node.chain()
            .rules()
            .genesis()
            .execution_rules()
            .ledger()
            .transaction_limits(),
    )
    .unwrap();
    assert!(
        node.admit_transaction_bytes(&rejected.canonical_bytes())
            .is_err()
    );
    assert!(node.mempool().is_empty());

    let transaction_id = transaction.transaction_id();
    assert_eq!(
        node.admit_transaction_bytes(&transaction.canonical_bytes())
            .unwrap(),
        transaction_id
    );
    assert_eq!(
        node.local_transaction_status(transaction_id)
            .unwrap()
            .lifecycle,
        TransactionLifecycle::Processing
    );

    let template = node
        .work_template(SpendLock::key_mldsa65([0x95; 40]).unwrap(), 1)
        .unwrap();
    let rules = node.chain().rules().genesis().execution_rules();
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(
        body.transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![transaction_id]
    );
    let block_id = mine_body(&mut node, 2, body);

    node.advance().unwrap();
    let registered = node.local_transaction_status(transaction_id).unwrap();
    assert_eq!(registered.lifecycle, TransactionLifecycle::Registered);
    assert_eq!(registered.observed_work.unwrap().block_id.hash(), block_id);

    node.advance().unwrap();
    let status = finalized_status_from_store(node.chain(), transaction_id)
        .unwrap()
        .expect("the threshold payment finalizes");
    assert_eq!(status.lifecycle, TransactionLifecycle::Finalized);
    assert_eq!(status.failure, None);

    let view = node
        .chain()
        .store()
        .finalized_state(node.chain().genesis(), node.chain().rules())
        .unwrap();
    let reader = view.state_nodes();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    assert_eq!(utxos.get(&reader, fixture.outpoint).unwrap(), None);
    let output = utxos
        .get(
            &reader,
            OutPoint {
                transaction_id,
                output_index: 0,
            },
        )
        .unwrap()
        .expect("the finalized payment created its destination output");
    assert_eq!(output.lock(), destination);
    assert_eq!(output.amount(), transaction.body().outputs()[0].amount);

    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_reopened_engine_restores_registered_transaction_status() {
    let path = directory("restart-registered-transaction-status");
    let fixture = funded_manifest();
    let (transaction_id, block_id) = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();

        let transaction = signed_payment(&node, fixture.outpoint, fixture.amount, &fixture.owner);
        let transaction_id = transaction.transaction_id();
        node.admit_transaction_bytes(&transaction.canonical_bytes())
            .unwrap();
        let template = node
            .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
            .unwrap();
        let rules = node.chain().rules().genesis().execution_rules();
        let body =
            WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body())
                .unwrap();
        let block_id = mine_body(&mut node, 2, body);
        node.advance().unwrap();
        let registered = node
            .local_transaction_status(transaction_id)
            .expect("registration keeps an advisory transaction status");
        assert_eq!(registered.lifecycle, TransactionLifecycle::Registered);
        (transaction_id, block_id)
    };

    let node = reopen_with_manifest(&path, &fixture.manifest).expect("the node reopens");
    let status = node
        .local_transaction_status(transaction_id)
        .expect("registered status is rebuilt from the durable queue");
    assert_eq!(status.lifecycle, TransactionLifecycle::Registered);
    assert_eq!(status.observed_work.unwrap().block_id.hash(), block_id);
    assert_eq!(status.registered_cut.unwrap().height, 2);
    assert!(status.finalized_cut.is_none());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

/// Work valid only from a later height is admitted at once and registered when it may be.
#[test]
fn a_reopened_engine_restores_the_status_of_admitted_work_that_waits() {
    let path = directory("restart-receiving-transaction-status");
    let fixture = funded_manifest();
    let (transaction_id, block_id) = {
        let mut node = reopen_with_manifest(&path, &fixture.manifest).unwrap();
        node.advance().unwrap();

        let transaction =
            signed_payment_at(&node, fixture.outpoint, fixture.amount, &fixture.owner, 3);
        let transaction_id = transaction.transaction_id();
        let rules = node.chain().rules().genesis().execution_rules();
        let body = WorkBody::new(
            tenrai_traidag::ParentSet::new(Vec::new()).unwrap(),
            vec![transaction],
            rules.work_body(),
        )
        .unwrap();
        let block_id = mine_live(&mut node, body);
        node.advance().unwrap();
        let receiving = node
            .local_transaction_status(transaction_id)
            .expect("availability keeps an advisory transaction status");
        assert_eq!(receiving.lifecycle, TransactionLifecycle::Receiving);
        assert_eq!(receiving.observed_work.unwrap().block_id.hash(), block_id);

        (transaction_id, block_id)
    };

    let mut node = reopen_with_manifest(&path, &fixture.manifest).expect("the node reopens");
    let receiving = node
        .local_transaction_status(transaction_id)
        .expect("availability status is rebuilt from durable artifacts");
    assert_eq!(receiving.lifecycle, TransactionLifecycle::Receiving);
    assert_eq!(receiving.observed_work.unwrap().block_id.hash(), block_id);

    node.advance().unwrap();
    let status = node
        .local_transaction_status(transaction_id)
        .expect("registered status is rebuilt from the durable queue");
    assert_eq!(status.lifecycle, TransactionLifecycle::Registered);
    assert_eq!(status.observed_work.unwrap().block_id.hash(), block_id);
    assert_eq!(status.registered_cut.unwrap().height, 3);
    assert!(status.finalized_cut.is_none());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
