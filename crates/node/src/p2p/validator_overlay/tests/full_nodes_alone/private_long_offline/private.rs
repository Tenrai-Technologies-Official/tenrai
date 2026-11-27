use super::*;
use crate::chain::engine::CutEngineError;

type RecoveryRows = (
    Vec<Tsp2RecordRowRecord>,
    Vec<Tsp2NoteRowRecord>,
    Vec<(u64, tenrai_traidag::tsp2::Tsp2NoteNullifier)>,
);

pub(super) struct Captured {
    pub(super) rows: RecoveryRows,
    pub(super) holdings: Vec<Vec<(u64, u128)>>,
}

pub(super) fn statement(class: Tsp2StatementClass, digest: Hash384) -> Tsp2ItemId {
    Tsp2ItemId::Statement(Tsp2StatementId { class, digest })
}

pub(super) fn capture(node: &NodeHost) -> Captured {
    let shared = node.shared_engine();
    let engine = shared.read().unwrap();
    let state = engine.private_state().unwrap().unwrap();
    assert!(
        state.record_count() <= 8 && state.note_count() <= 8,
        "bounded private acceptance fixture"
    );
    let records = engine.private_records_from(0, 16).unwrap();
    let notes = engine.private_notes_from(0, 16).unwrap();
    let nullifiers = engine
        .private_nullifiers_from(0, 16)
        .unwrap()
        .into_iter()
        .map(|row| (row.height, row.nullifier))
        .collect::<Vec<_>>();
    assert_eq!(records.len() as u128, state.record_count());
    assert_eq!(notes.len() as u128, state.note_count());
    assert!(nullifiers.len() <= 8);
    let spent = nullifiers
        .iter()
        .map(|(_, nullifier)| *nullifier)
        .collect::<Vec<_>>();
    let chain_id = engine.chain().genesis().chain_id();
    let holdings = STATEMENT_ACCOUNTS
        .iter()
        .map(|entropy| {
            let account = account(*entropy, chain_id);
            let mut recovered = scanned(&engine, &[&account]);
            recovered.spend(&spent);
            recovered
                .notes()
                .map(|note| (note.leaf_index(), note.value_atoms()))
                .collect()
        })
        .collect();
    balanced(&engine); // Recompute issued = transparent + private + bonded + reserves + burned.
    Captured {
        rows: (records, notes, nullifiers),
        holdings,
    }
}

pub(super) fn reward(node: &NodeHost, block: Hash384) -> Option<UtxoRecord> {
    let chain = node.chain_store().unwrap();
    utxo(
        node,
        work_reward_outpoint(chain.genesis().chain_id(), block),
    )
}

/// Producers are paused at proof checkpoints. The supported production prover runs exactly once
/// for this exact current chain/rules/public-input tuple; no cached filename is relabeled.
pub(super) async fn proof<F>(node: &NodeHost, build: F) -> Vec<u8>
where
    F: FnOnce(&CutEngine) -> Vec<u8> + Send + 'static,
{
    let shared = node.shared_engine();
    tokio::time::timeout(
        Duration::from_secs(3_600),
        tokio::task::spawn_blocking(move || {
            let engine = shared.read().unwrap();
            build(&engine)
        }),
    )
    .await
    .expect("bounded production proof phase")
    .unwrap()
}

pub(super) async fn submit(
    node: &NodeHost,
    class: PrivateAdmissionClass,
    bytes: Vec<u8>,
) -> Hash384 {
    let node = node.clone();
    tokio::time::timeout(
        PHASE,
        tokio::task::spawn_blocking(move || node.submit_private_class(class, &bytes)),
    )
    .await
    .expect("bounded physical private admission")
    .unwrap()
    .unwrap()
}

pub(super) async fn wait_items(nodes: &[Option<Running>], items: &[Tsp2ItemId]) {
    let deadline = Instant::now() + PHASE;
    loop {
        for running in nodes.iter().flatten() {
            running.healthy();
        }
        if nodes.iter().flatten().all(|running| {
            let chain = running.node.chain_store().unwrap();
            items
                .iter()
                .all(|item| chain.store().tsp2_item(*item).unwrap().is_some())
        }) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the genuine committee did not execute all named private items over TCP"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

pub(super) fn assert_fresh_spent(node: &NodeHost, bytes: &[u8], anchor_height: u64) {
    let parsed = Tsp2ParsedArtifact::parse(bytes, Tsp2Profile::release()).unwrap();
    assert_eq!(parsed.anchor_height(), anchor_height);
    assert_eq!(parsed.valid_from_height(), anchor_height + 1);
    let shared = node.shared_engine();
    let engine = shared.read().unwrap();
    let head = engine.chain().finalized_head().unwrap();
    assert!(
        head.height() < parsed.valid_until_height(),
        "SpentFinal must not be an expired-frame rejection"
    );
    let chain = engine.chain();
    let locator = chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), anchor_height)
        .unwrap()
        .expect("the exact fresh proof anchor is authenticated");
    assert_eq!(locator.cut_id(), parsed.anchor_cut_id());
    let anchored = chain
        .store()
        .tsp2_anchor_state(chain.genesis(), chain.rules(), locator)
        .unwrap()
        .expect("the signed validity window still protects this private anchor");
    let verifier =
        tenrai_tsp2_verifier::Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
            .unwrap();
    parsed
        .verify(&verifier, Tsp2Profile::release(), &anchored)
        .expect(
            "the newly generated proof is genuinely valid; only the permanent spent set refuses it",
        );
    assert!(matches!(
        engine.admit_private_transfer(bytes),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
    ));
    assert_eq!(
        statement_notes(&engine),
        if engine.private_nullifiers_from(0, 16).unwrap().len() == 2 {
            (1, 1)
        } else {
            (1, 0)
        }
    );
}

pub(super) fn utxo(node: &NodeHost, point: OutPoint) -> Option<UtxoRecord> {
    let chain = node.chain_store().unwrap();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), point)
        .unwrap()
}

pub(super) fn expected_exit(bytes: &[u8], anchor: u64, value: u128) -> (OutPoint, u128, SpendLock) {
    let frame = tenrai_traidag::tsp2::class_frame::Tsp2ExitFrame::from_canonical_bytes(
        bytes,
        Tsp2Profile::release().max_proof_bytes(),
    )
    .unwrap();
    let statement = frame.statement();
    assert_eq!(statement.prefix().anchor.height(), anchor);
    assert_eq!(
        statement
            .amount_atoms()
            .checked_add(statement.prefix().fee_atoms),
        Some(value)
    );
    (
        OutPoint {
            transaction_id: statement.digest(),
            output_index: 0,
        },
        statement.amount_atoms(),
        statement.destination(),
    )
}

pub(super) fn rows_text(rows: &RecoveryRows) -> String {
    let mut bytes = Vec::new();
    bytes.extend((rows.0.len() as u64).to_be_bytes());
    for row in &rows.0 {
        bytes.extend(row.record_index.to_be_bytes());
        bytes.extend(row.owner.as_bytes());
        bytes.extend(row.record.encode());
    }
    bytes.extend((rows.1.len() as u64).to_be_bytes());
    for row in &rows.1 {
        bytes.extend(row.leaf_index.to_be_bytes());
        bytes.extend(row.entry.canonical_bytes());
        bytes.extend((row.capsule.len() as u64).to_be_bytes());
        bytes.extend(&row.capsule);
    }
    bytes.extend((rows.2.len() as u64).to_be_bytes());
    for (height, nullifier) in &rows.2 {
        bytes.extend(height.to_be_bytes());
        bytes.extend(nullifier.as_hash384().as_bytes());
    }
    hex::encode(bytes)
}

pub(super) fn holdings_value(holdings: &[Vec<(u64, u128)>]) -> Value {
    holdings
        .iter()
        .map(|notes| {
            notes
                .iter()
                .map(|(leaf, value)| json!([leaf, value.to_string()]))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .into()
}

pub(super) fn holdings_of(value: &Value) -> Vec<Vec<(u64, u128)>> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|notes| {
            notes
                .as_array()
                .unwrap()
                .iter()
                .map(|note| {
                    (
                        note[0].as_u64().unwrap(),
                        note[1].as_str().unwrap().parse().unwrap(),
                    )
                })
                .collect()
        })
        .collect()
}

pub(super) fn items_value(items: &[Tsp2ItemId]) -> Value {
    items
        .iter()
        .map(|item| hex::encode(item.encode()))
        .collect::<Vec<_>>()
        .into()
}

pub(super) fn items_of(phases: &Phases) -> Vec<Tsp2ItemId> {
    phases
        .value("items")
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let bytes = hex::decode(item.as_str().unwrap()).unwrap();
            Tsp2ItemId::from_bytes(&bytes.try_into().unwrap()).unwrap()
        })
        .collect()
}

pub(super) fn raw_work(phases: &Phases, node: &NodeHost) -> (WorkHeader, WorkBody) {
    let chain = node.chain_store().unwrap();
    let rules = chain
        .rules()
        .at(chain.finalized_head().unwrap().height() + 1)
        .execution_rules();
    let header = WorkHeader::from_bytes(&hex::decode(phases.text("raw header")).unwrap()).unwrap();
    let body = WorkBody::from_bytes(
        &hex::decode(phases.text("raw body")).unwrap(),
        rules.work_body(),
    )
    .unwrap();
    (header, body)
}
