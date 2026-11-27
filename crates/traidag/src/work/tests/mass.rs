use super::*;

fn rules() -> WorkMassRules {
    WorkMassRules {
        base_body_mass: 1,
        parent_mass: 2,
        max_payload_mass: 96_000,
        transaction: TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
    }
}

#[test]
fn the_single_transaction_budget_leaves_room_for_the_body() {
    assert_eq!(rules().maximum_single_transaction_mass(), Ok(95_999));
}

#[test]
fn an_empty_body_must_fit_its_own_mass_budget() {
    let mut invalid = rules();
    invalid.base_body_mass = invalid.max_payload_mass + 1;
    assert_eq!(
        invalid.maximum_single_transaction_mass(),
        Err(WorkMassError::InvalidRules)
    );
}
