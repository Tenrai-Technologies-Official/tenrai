use super::{AvailabilityBatchLimits, CutStageError, CutWorkRole, CutWorkStage};
use tenrai_primitives::Hash384;
use tenrai_traidag::RegistrationBatchLimits;

fn id(value: u8) -> Hash384 {
    Hash384([value; 48])
}

fn stage(
    registrations: impl IntoIterator<Item = Hash384>,
    availability: impl IntoIterator<Item = Hash384>,
) -> Result<CutWorkStage, CutStageError> {
    CutWorkStage::new(
        id(9),
        17,
        None,
        registrations,
        availability,
        RegistrationBatchLimits {
            blocks: 4,
            encoded_bytes: 4_096,
            logical_mass: 4_096,
            authorizations: 4,
        },
        AvailabilityBatchLimits {
            max_entries: 4,
            max_encoded_bytes: 4_096,
            max_logical_mass: 4_096,
            max_authorizations: 4,
        },
    )
}

#[test]
fn expected_roles_are_canonical() {
    let stage = stage([id(3), id(1)], [id(4), id(2)]).unwrap();
    assert!(stage.matches(id(9), 17));
    assert!(stage.expects([id(1), id(3)], [id(2), id(4)]));
    assert_eq!(
        stage
            .expected_ids(CutWorkRole::Registration)
            .collect::<Vec<_>>(),
        vec![id(1), id(3)]
    );
    assert_eq!(
        stage
            .expected_ids(CutWorkRole::Availability)
            .collect::<Vec<_>>(),
        vec![id(2), id(4)]
    );
    assert_eq!(
        stage.all_expected_ids().collect::<Vec<_>>(),
        vec![id(1), id(2), id(3), id(4)]
    );
}

#[test]
fn repeated_ids_are_rejected_and_one_block_may_hold_both_roles() {
    assert_eq!(
        stage([id(1), id(1)], []).err().unwrap(),
        CutStageError::DuplicateWork
    );
    let both = stage([id(1)], [id(1), id(2)]).unwrap();
    assert!(both.expects([id(1)], [id(1), id(2)]));
    assert_eq!(both.expected_role(id(1)), Some(CutWorkRole::Registration));
    assert_eq!(both.expected_role(id(2)), Some(CutWorkRole::Availability));
}
