use crate::{AdmissionAnchor, ApiVersion, Hash384Hex, KeyReference, KeyReferenceBatch};
use tenrai_primitives::Hash384;

fn anchor(marker: u8) -> AdmissionAnchor {
    AdmissionAnchor {
        height: 17,
        cut_id: Hash384Hex::new(Hash384([marker; 48])),
        work_ref: Hash384Hex::new(Hash384([marker.wrapping_add(1); 48])),
        state_root: Hash384Hex::new(Hash384([marker.wrapping_add(2); 48])),
    }
}

#[test]
fn key_references_bind_availability_to_one_admission_anchor() {
    let batch = KeyReferenceBatch {
        api_version: ApiVersion::V1,
        admission_anchor: anchor(4),
        registrations: vec![KeyReference {
            address: "trai1example".into(),
            usable_at_admission_anchor: true,
        }],
    };
    let document = serde_json::to_value(&batch).unwrap();
    assert_eq!(document["admission_anchor"]["height"], 17);
    assert_eq!(
        document["registrations"][0]["usable_at_admission_anchor"],
        true
    );
    assert_eq!(
        serde_json::from_value::<KeyReferenceBatch>(document).unwrap(),
        batch
    );
}

#[test]
fn key_reference_answers_reject_unknown_fields() {
    let document = serde_json::json!({
        "api_version": 1,
        "admission_anchor": {
            "height": 17,
            "cut_id": "04".repeat(48),
            "work_ref": "05".repeat(48),
            "state_root": "06".repeat(48)
        },
        "registrations": [],
        "unexpected": true
    });
    assert!(serde_json::from_value::<KeyReferenceBatch>(document).is_err());
}
