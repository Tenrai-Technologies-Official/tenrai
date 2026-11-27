use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_node::TraiDagManifest;
use tenrai_wallet::{
    HeartbeatFeeCoin, Rules, plan_evidence, plan_heartbeat, sign_evidence_with_key,
    sign_heartbeat_with_keys,
};
use tenrai_wire::EQUIVOCATION_VOTE_BYTES;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn outpoint(marker: u8, output_index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index,
    }
}

fn intent() -> ReserveIntent {
    ReserveIntent {
        chain_id: Hash384([1; 48]),
        validator_id: Hash384([2; 48]),
        consensus_public_key: [3; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: [4; MLDSA65_PUBLIC_KEY_BYTES],
        operation: IntentOperation::Heartbeat {
            expected_consensus_key_version: 5,
            expected_heartbeat_epoch: 6,
        },
        valid_from_height: 7,
        valid_until_height: 8,
        transaction_id: Hash384([9; 48]),
        input: outpoint(10, 1),
        successor: outpoint(9, 0),
        successor_amount: 11,
        wire: vec![12, 13],
    }
}

fn journal(state: JournalState) -> HeartbeatJournal {
    HeartbeatJournal {
        chain_id: Hash384([1; 48]),
        validator_id: Hash384([2; 48]),
        consensus_public_key: [3; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: [4; MLDSA65_PUBLIC_KEY_BYTES],
        configured_reserve: Some(outpoint(10, 1)),
        observed: ObservedHead {
            height: 14,
            cut_id: Hash384([15; 48]),
            state_root: Hash384([16; 48]),
        },
        state,
    }
}

#[test]
fn journals_round_trip_each_reserve_state() {
    let states = [
        JournalState::Available {
            reserve: outpoint(10, 1),
        },
        JournalState::Pending { intent: intent() },
        JournalState::Pending {
            intent: ReserveIntent {
                operation: IntentOperation::Evidence,
                ..intent()
            },
        },
        JournalState::Suspended {
            reserve: outpoint(17, 2),
        },
    ];
    for state in states {
        let mut journal = journal(state);
        let decoded = HeartbeatJournal::try_from(JournalFile::from(&journal)).unwrap();
        assert_eq!(decoded, journal);

        journal.configured_reserve = None;
        let decoded = HeartbeatJournal::try_from(JournalFile::from(&journal)).unwrap();
        assert_eq!(decoded, journal, "a journal without a configured reserve");
    }
}

#[test]
fn journal_values_reject_noncanonical_encodings() {
    assert!(canonical_outpoint(&format!("{}:01", Hash384([1; 48]).to_hex())).is_err());
    assert!(canonical_outpoint(&format!("{}:4294967296", Hash384([1; 48]).to_hex())).is_err());
    assert!(canonical_amount("00").is_err());
    assert!(canonical_amount("0").is_err());
    assert!(canonical_amount("340282366920938463463374607431768211456").is_err());
}

#[test]
fn journal_store_replaces_a_complete_private_state_file() {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "tenrai-heartbeat-journal-{}-{sequence}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let store = JournalStore::new(&directory);
    let mut first = journal(JournalState::Available {
        reserve: outpoint(10, 1),
    });
    store.save(&first).unwrap();
    assert_eq!(store.load().unwrap(), Some(first.clone()));

    first.state = JournalState::Suspended {
        reserve: outpoint(17, 2),
    };
    store.save(&first).unwrap();
    assert_eq!(store.load().unwrap(), Some(first));

    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn a_signed_pending_heartbeat_survives_restart_and_reconciles_to_its_successor() {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "tenrai-heartbeat-restart-{}-{sequence}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();

    let fee_key = MlDsa65KeygenSeed::from_bytes([0x31; 32]);
    let consensus_key = MlDsa65KeygenSeed::from_bytes([0x32; 32]);
    let reserve = outpoint(0x33, 0);
    let validator_id = Hash384([0x34; 48]);
    let schedule = TraiDagManifest::from_json(include_bytes!(
        "../../../../config/development.traidag.json"
    ))
    .unwrap()
    .build()
    .unwrap()
    .0;
    let rules = Rules::from_profile(schedule.genesis(), 14).unwrap();
    let plan = plan_heartbeat(
        &rules,
        HeartbeatFeeCoin {
            outpoint: reserve,
            amount: 5_000_000,
        },
        &fee_key,
        rules.minimum_fee_per_mass(),
        validator_id,
        1,
        2,
    )
    .unwrap();
    let signed = sign_heartbeat_with_keys(&rules, &plan, &fee_key, &consensus_key).unwrap();
    let intent = ReserveIntent::from_signed(
        rules.chain_id(),
        validator_id,
        consensus_key.public_key().to_bytes(),
        fee_key.public_key().to_bytes(),
        reserve,
        signed,
    )
    .unwrap();

    let store = JournalStore::new(&directory);
    let mut initial = journal(JournalState::Pending {
        intent: intent.clone(),
    });
    initial.chain_id = rules.chain_id();
    initial.validator_id = validator_id;
    initial.consensus_public_key = consensus_key.public_key().to_bytes();
    initial.fee_public_key = fee_key.public_key().to_bytes();
    initial.configured_reserve = Some(reserve);
    store.save(&initial).unwrap();

    let mut restarted = store.load().unwrap().unwrap();
    assert_eq!(restarted.pending(), Some(&intent));
    restarted.set_available_at(
        ObservedHead {
            height: initial.observed.height + 1,
            cut_id: Hash384([0x35; 48]),
            state_root: Hash384([0x36; 48]),
        },
        intent.successor(),
    );
    store.save(&restarted).unwrap();

    let reconciled = store.load().unwrap().unwrap();
    assert_eq!(reconciled.reserve(), intent.successor());
    assert_eq!(reconciled.pending(), None);
    assert!(!reconciled.is_suspended());
    assert_eq!(reconciled.observed.height, initial.observed.height + 1);

    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn an_equivocation_report_spends_the_reserve_into_its_successor() {
    let fee_key = MlDsa65KeygenSeed::from_bytes([0x41; 32]);
    let consensus_key = MlDsa65KeygenSeed::from_bytes([0x42; 32]);
    let reserve = outpoint(0x43, 1);
    let validator_id = Hash384([0x44; 48]);
    let schedule = TraiDagManifest::from_json(include_bytes!(
        "../../../../config/development.traidag.json"
    ))
    .unwrap()
    .build()
    .unwrap()
    .0;
    let rules = Rules::from_profile(schedule.genesis(), 14).unwrap();
    let evidence =
        EquivocationEvidence::vote([1; EQUIVOCATION_VOTE_BYTES], [2; EQUIVOCATION_VOTE_BYTES]);
    let plan = plan_evidence(
        &rules,
        HeartbeatFeeCoin {
            outpoint: reserve,
            amount: 5_000_000,
        },
        &fee_key,
        rules.minimum_fee_per_mass(),
        evidence,
    )
    .unwrap();
    let signed = sign_evidence_with_key(&rules, &plan, &fee_key).unwrap();
    let id = signed.id;

    let intent = ReserveIntent::from_signed(
        rules.chain_id(),
        validator_id,
        consensus_key.public_key().to_bytes(),
        fee_key.public_key().to_bytes(),
        reserve,
        signed,
    )
    .unwrap();

    assert_eq!(intent.operation(), IntentOperation::Evidence);
    assert_eq!(intent.input(), reserve);
    assert_eq!(
        intent.successor(),
        OutPoint {
            transaction_id: id,
            output_index: 0,
        }
    );
    assert_eq!(intent.label(), "equivocation report");
}
