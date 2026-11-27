use super::*;
use crate::{FINALIZED_STATE_COMMITMENT_BYTES, FinalizedUtxoProofRequest};
use serde_json::json;
fn point(index: u32) -> OutPointDto {
    OutPointDto {
        transaction_id: Hash384Hex::new(tenrai_primitives::Hash384([7; 48])),
        output_index: index,
    }
}
fn response() -> FinalizedUtxoPresenceResponse {
    let hash = Hash384Hex::new(tenrai_primitives::Hash384([1; 48]));
    FinalizedUtxoPresenceResponse {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: hash,
        anchor: FinalizedCut {
            height: 8,
            cut_id: hash,
            state_root: hash,
            validator_set_id: hash,
        },
        state_commitment: FinalizedStateCommitmentHex::from_bytes(
            [0; FINALIZED_STATE_COMMITMENT_BYTES],
        ),
        proofs: vec![UtxoPresenceProof {
            outpoint: point(0),
            record: None,
            proof: UtxoMembershipProofHex::from_bytes(&[0; 4]).unwrap(),
        }],
    }
}
#[test]
fn absence_is_explicit_and_omitted_corrupt_or_extra_fields_are_not_absence() {
    let good = serde_json::to_value(response()).unwrap();
    assert_eq!(
        serde_json::from_value::<FinalizedUtxoPresenceResponse>(good.clone()).unwrap(),
        response()
    );
    let mut missing = good.clone();
    missing["proofs"][0]
        .as_object_mut()
        .unwrap()
        .remove("record");
    assert!(serde_json::from_value::<FinalizedUtxoPresenceResponse>(missing).is_err());
    for bad in [json!("00"), json!(false), json!({})] {
        let mut changed = good.clone();
        changed["proofs"][0]["record"] = bad;
        assert!(serde_json::from_value::<FinalizedUtxoPresenceResponse>(changed).is_err());
    }
    let mut extra = good;
    extra["proofs"][0]["absent"] = json!(true);
    assert!(serde_json::from_value::<FinalizedUtxoPresenceResponse>(extra).is_err());
}
#[test]
fn complete_exact_ordered_coverage_is_required_at_one_anchor() {
    let base = response();
    let request = FinalizedUtxoProofRequest {
        api_version: ApiVersion::V1,
        anchor: base.anchor,
        outpoints: vec![point(0)],
    };
    assert_eq!(base.validate_for(&request), Ok(()));
    let mut changed = base.clone();
    changed.anchor.height += 1;
    assert!(changed.validate_for(&request).is_err());
    let mut changed = base.clone();
    changed.proofs[0].outpoint = point(1);
    assert!(changed.validate_for(&request).is_err());
    let mut changed = base.clone();
    changed.proofs.push(changed.proofs[0].clone());
    assert!(changed.validate_for(&request).is_err());
    let mut changed = base.clone();
    changed.proofs.clear();
    assert!(changed.validate_for(&request).is_err());
    let mut changed = base.clone();
    changed.proofs = (0..9)
        .map(|index| UtxoPresenceProof {
            outpoint: point(index),
            ..base.proofs[0].clone()
        })
        .collect();
    assert!(changed.validate().is_err());
}
