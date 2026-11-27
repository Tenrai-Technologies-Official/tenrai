use super::*;
use tenrai_traidag::tsp2::{
    class_frame::Tsp2ExitFrame,
    class_statement::{TSP2_CLASS_STATEMENT_VERSION, Tsp2ExitStatement},
    profile::Tsp2Profile,
};
fn frame() -> (Vec<u8>, Entry, tenrai_traidag::TrustedGenesisFinalityBundle) {
    let mut manifest: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../config/development.traidag.json"
    ))
    .unwrap();
    manifest["params"] = serde_json::json!("development-private");
    manifest["chain_id"] = serde_json::json!(tenrai_primitives::Hash384([7; 48]).to_hex());
    let trust = tenrai_traidag::TrustedGenesisFinalityBundle::from_test_network_manifest(
        &serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let rules = trust.rules();
    let id = rules.id_at(1);
    let lock =
        tenrai_primitives::SpendLock::for_mldsa65(&[2; tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES]);
    // Parse the public wire format to construct the storage fixture.
    // The synthetic anchor and proof cover structural identity.
    let mut encoded = tenrai_wire::Encoder::default();
    encoded.u16(TSP2_CLASS_STATEMENT_VERSION);
    encoded.u16(id.protocol_version);
    encoded.hash384(rules.chain_id());
    encoded.hash384(id.params_hash);
    encoded.hash384(tenrai_primitives::Hash384([4; 48]));
    encoded.hash384(Tsp2Profile::release().schedule_digest());
    encoded.u64(2);
    encoded.u64(100);
    encoded.u128(2);
    encoded.bytes(&[9; 32]);
    encoded.u64(1);
    for marker in [11, 12, 13] {
        encoded.hash384(tenrai_primitives::Hash384([marker; 48]));
    }
    encoded.u128(98);
    encoded.bytes(lock.as_bytes());
    encoded.u8(1);
    encoded.hash384(tenrai_primitives::Hash384([14; 48]));
    let bytes = encoded.finish();
    let statement = Tsp2ExitStatement::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(statement.canonical_bytes(), bytes);
    let request = Request {
        kind: Kind::Exit,
        destination: "fixture-public-recipient".into(),
        amount: 0,
        leaves: vec![5],
    };
    let entry = Entry::intent(
        "exit-original".into(),
        &request,
        statement.digest(),
        2,
        100,
        Vec::new(),
        vec![5],
        98,
        2,
    )
    .unwrap();
    // Use opaque proof bytes to exercise local persistence and identity.
    // The test stops at the storage boundary.
    let frame = Tsp2ExitFrame::new(
        statement,
        vec![7; 32],
        Tsp2Profile::release().max_proof_bytes(),
    )
    .unwrap()
    .canonical_bytes();
    (frame, entry, trust)
}
#[test]
fn complete_frame_is_durable_exact_and_cannot_be_aborted_or_swapped() {
    let (raw, entry, trust) = frame();
    let fixture = Fixture::with_genesis(*trust.descriptor().genesis_id().as_bytes());
    let journal = fixture.journal();
    journal.prepare(entry).unwrap();
    let prepared = journal.persist_frame("exit-original", &raw, trust).unwrap();
    drop(journal);
    let journal = fixture.journal();
    assert_eq!(journal.frame(&prepared, trust).unwrap(), raw);
    assert!(journal.abort_preparing("exit-original").is_err());
    let journal = fixture.journal();
    assert_eq!(journal.reserved_leaves().unwrap(), [5]);
    let mut different = raw.clone();
    let last = different.len() - 1;
    different[last] ^= 1;
    assert!(
        journal
            .persist_frame("exit-original", &different, trust)
            .is_err()
    );
    let journal = fixture.journal();
    assert_eq!(journal.frame(&prepared, trust).unwrap(), raw);
}
#[test]
fn corrupted_complete_frame_preserves_owner_holds_and_never_becomes_a_new_request() {
    let (raw, entry, trust) = frame();
    let fixture = Fixture::with_genesis(*trust.descriptor().genesis_id().as_bytes());
    let journal = fixture.journal();
    journal.prepare(entry).unwrap();
    let prepared = journal.persist_frame("exit-original", &raw, trust).unwrap();
    journal
        .with_db(|db, _| {
            journal.prepare_journal()?;
            db.execute(
                "UPDATE private_requests SET frame=zeroblob(16) WHERE key=?1",
                [request_key(0, "exit-original")?],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(journal.frame(&prepared, trust).is_err());
    let journal = fixture.journal();
    assert_eq!(journal.reserved_leaves().unwrap(), [5]);
    assert!(journal.lookup("exit-original").unwrap().is_some());
}
#[test]
fn original_frame_inspector_rejects_wrong_chain_trailing_and_oversized_input() {
    let (frame, _, trust) = frame();
    let expected =
        tenrai_wallet::Service::private_statement_identity(&frame, trust.rules()).unwrap();
    assert_eq!(expected.0.class, Kind::Exit.class());
    assert_eq!((expected.1, expected.2), (2, 100));
    let mut trailing = frame.clone();
    trailing.push(0);
    assert!(tenrai_wallet::Service::private_statement_identity(&trailing, trust.rules()).is_err());
    assert!(
        tenrai_wallet::Service::private_statement_identity(&vec![0; MAX_FRAME + 1], trust.rules())
            .is_err()
    );
    let other = tenrai_traidag::TrustedGenesisFinalityBundle::from_test_network_manifest(
        include_bytes!("../../../../../config/development.traidag.json"),
    )
    .unwrap();
    assert!(tenrai_wallet::Service::private_statement_identity(&frame, other.rules()).is_err());
}

#[test]
fn large_closed_proofs_reuse_pages_instead_of_becoming_permanent_wire_history() {
    let (raw, base, trust) = frame();
    let fixture = Fixture::with_genesis(*trust.descriptor().genesis_id().as_bytes());
    let journal = fixture.journal();
    // Exercise allocation limits for the storage format.
    // Production closure requires certified execution or expiry.
    let parsed =
        Tsp2ExitFrame::from_canonical_bytes(&raw, Tsp2Profile::release().max_proof_bytes())
            .unwrap();
    let large = Tsp2ExitFrame::new(
        parsed.statement().clone(),
        vec![7; 1_048_576],
        Tsp2Profile::release().max_proof_bytes(),
    )
    .unwrap()
    .canonical_bytes();
    for n in 0..1024u64 {
        let mut entry = base.clone();
        entry.request_id = format!("large-{n}");
        journal.prepare(entry).unwrap();
        journal
            .persist_frame(&format!("large-{n}"), &large, trust)
            .unwrap();
        journal
            .save(&format!("large-{n}"), |old, _| {
                let mut entry = old.unwrap();
                let Phase::Prepared { frame_hash } = &entry.phase else {
                    panic!("prepared original")
                };
                entry.phase = Phase::Executed {
                    height: 2,
                    cut_id: tenrai_primitives::Hash384([21; 48]).to_hex(),
                    frame_hash: frame_hash.clone(),
                };
                Ok((entry, None))
            })
            .unwrap();
    }
    journal.with_db(|db,_|{let bytes:u64=db.query_row("SELECT COALESCE(SUM(length(frame)),0) FROM private_requests",[],|r|r.get(0))?;assert_eq!(bytes,0);let pages:u64=db.query_row("PRAGMA page_count",[],|r|r.get(0))?;let size:u64=db.query_row("PRAGMA page_size",[],|r|r.get(0))?;assert!(pages*size<32*1024*1024,"1024 MiB of transient proofs must leave only the peak live space plus thin metadata");Ok(())}).unwrap();
    assert!(matches!(
        journal.lookup("large-0").unwrap().unwrap().phase,
        Phase::Executed { .. }
    ));
}

#[test]
fn unknown_original_remains_available_while_genuinely_closed_layout_retires_its_frame() {
    let (raw, entry, trust) = frame();
    let fixture = Fixture::with_genesis(*trust.descriptor().genesis_id().as_bytes());
    let journal = fixture.journal();
    journal.prepare(entry).unwrap();
    journal.persist_frame("exit-original", &raw, trust).unwrap();
    // Exercise the expiry state in the storage codec.
    // Production enters it through the certified source-expiry path.
    let mut head = trust.verified_anchor().unwrap().head().encode();
    head[50..58].copy_from_slice(&101u64.to_be_bytes());
    let unknown = journal
        .save("exit-original", |old, _| {
            let mut e = old.unwrap();
            let Phase::Prepared { frame_hash } = &e.phase else {
                panic!("prepared")
            };
            e.phase = Phase::Unknown {
                head: hex::encode(head),
                frame_hash: frame_hash.clone(),
            };
            Ok((e, None))
        })
        .unwrap();
    assert_eq!(journal.frame(&unknown, trust).unwrap(), raw);
    assert!(journal.active().unwrap().is_empty());
    let closed = journal
        .save("exit-original", |old, _| {
            let mut e = old.unwrap();
            let Phase::Unknown { frame_hash, .. } = &e.phase else {
                panic!("unknown")
            };
            e.phase = Phase::Executed {
                height: 2,
                cut_id: tenrai_primitives::Hash384([21; 48]).to_hex(),
                frame_hash: frame_hash.clone(),
            };
            Ok((e, None))
        })
        .unwrap();
    assert!(matches!(closed.phase, Phase::Executed { .. }));
    journal
        .with_db(|db, meta| {
            assert!(meta.unknown_private.is_empty());
            let remaining: u64 = db.query_row(
                "SELECT COALESCE(SUM(length(frame)),0) FROM private_requests",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(remaining, 0);
            Ok(())
        })
        .unwrap();
}
