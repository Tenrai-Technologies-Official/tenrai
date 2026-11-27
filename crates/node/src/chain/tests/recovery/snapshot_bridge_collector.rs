//! Rejected offers retain neither historical committees nor partial signature prefixes.

use super::*;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, seats, validator_endpoint};
use crate::chain::snapshot_bridge_tests::{genesis_anchor, grow, short_day_manifest};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{ActiveValidator, CommitteeLimits, FinalizedHead};

fn signed(
    body: SnapshotBridgeBody,
    index: u32,
    seed: &MlDsa65KeygenSeed,
) -> SnapshotBridgeSignature {
    SnapshotBridgeSignature::sign(body, index, seed, [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap()
}

#[test]
fn rejected_finalized_offers_do_not_retain_a_committee() {
    let path = directory("bridge-rejected-offers");
    {
        let chain = ChainStore::open(&path, &short_day_manifest()).unwrap();
        let mut engine = CutEngine::new(chain.clone(), seats()).unwrap();
        let target = next_snapshot_bridge_anchor_height(chain.rules(), 0).unwrap();
        grow(&mut engine, target);
        let body = chain
            .store()
            .snapshot_bridge_body_at(chain.genesis(), chain.rules(), target)
            .unwrap()
            .unwrap();
        let anchor = genesis_anchor(&chain);
        let mut collector = SnapshotBridgeCollector::default();
        let wrong_key = MlDsa65KeygenSeed::from_bytes([0x91; 32]);
        let invalid =
            SnapshotBridgeCertificate::new(body, vec![signed(body, 0, &wrong_key)]).unwrap();
        assert!(matches!(
            collector.offer(&chain, anchor, invalid),
            Err(SnapshotBridgeGatherError::Signature(_))
        ));
        assert!(collector.gathering.is_empty());

        let valid =
            SnapshotBridgeCertificate::new(body, vec![signed(body, 0, &seats()[0].seed)]).unwrap();
        assert!(matches!(
            collector.offer(&chain, anchor, valid.clone()).unwrap(),
            Gathered::New(_)
        ));
        assert!(collector.gathering.is_empty());
        assert!(matches!(
            collector.offer(&chain, anchor, valid).unwrap(),
            Gathered::Known
        ));

        // A different source bypasses the stored-successor lookup for the finished range.
        let foreign = SnapshotBridgeBody::new(
            body.target_head(),
            body.target_head(),
            body.target_epoch(),
            body.attesting_validator_set_id(),
        );
        let foreign =
            SnapshotBridgeCertificate::new(foreign, vec![signed(foreign, 0, &seats()[0].seed)])
                .unwrap();
        assert!(matches!(
            collector.offer(&chain, anchor, foreign),
            Err(SnapshotBridgeGatherError::ForeignRange)
        ));
        assert!(collector.gathering.is_empty());
    }
    let _ = std::fs::remove_dir_all(path);
}

fn gathering() -> (Gathering, Vec<MlDsa65KeygenSeed>) {
    let seeds = (1..=3)
        .map(|marker| MlDsa65KeygenSeed::from_bytes([marker; 32]))
        .collect::<Vec<_>>();
    let committee = ActiveCommittee::new(
        Hash384([8; 48]),
        1,
        3,
        seeds
            .iter()
            .enumerate()
            .map(|(index, seed)| ActiveValidator {
                validator_id: Hash384([index as u8 + 1; 48]),
                consensus_public_key: seed.public_key().to_bytes(),
                endpoint: validator_endpoint(index as u8 + 1),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 3,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let head = |height: u64| {
        let mut encoded = [0_u8; tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES];
        encoded[48..50].copy_from_slice(&1u16.to_be_bytes());
        encoded[50..58].copy_from_slice(&height.to_be_bytes());
        encoded[58..66].copy_from_slice(&height.to_be_bytes());
        FinalizedHead::decode_record(&encoded).unwrap().into_head()
    };
    (
        Gathering {
            body: SnapshotBridgeBody::new(head(0), head(511), 0, committee.validator_set_id()),
            committee,
            signatures: BTreeMap::new(),
            weight: 0,
        },
        seeds,
    )
}

#[test]
fn a_bad_later_signature_cannot_leave_a_valid_prefix_behind() {
    let (mut gathering, seeds) = gathering();
    let body = gathering.body;
    let offer = |signatures| SnapshotBridgeCertificate::new(body, signatures).unwrap();
    gathering
        .admit(&offer(vec![signed(body, 0, &seeds[0])]))
        .unwrap();
    let wrong_key = MlDsa65KeygenSeed::from_bytes([0x92; 32]);
    assert!(matches!(
        gathering.admit(&offer(vec![
            signed(body, 1, &seeds[1]),
            signed(body, 2, &wrong_key),
        ])),
        Err(SnapshotBridgeGatherError::Signature(_))
    ));
    assert_eq!(gathering.weight, 1);
    assert_eq!(
        gathering.signatures.keys().copied().collect::<Vec<_>>(),
        [0]
    );

    assert!(matches!(
        gathering.admit(&offer(vec![signed(body, 0, &wrong_key)])),
        Err(SnapshotBridgeGatherError::Signature(_))
    ));
    assert_eq!(gathering.weight, 1);
    let added = gathering
        .admit(&offer(vec![signed(body, 1, &seeds[1])]))
        .unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(gathering.weight, 2);
    assert!(
        gathering
            .admit(&offer(vec![signed(body, 1, &seeds[1])]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(gathering.weight, 2);
}
