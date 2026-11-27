use super::{Cells, P, TABLE_RELATION_ID, violations};
use crate::native::blinding::Blinding;
use crate::native::gates::{
    GateStatement,
    claims::claim_entries,
    layout::{TABLE_BLINDING_RELATION_ID, TABLE_ENTRIES},
    tests_proof::fixture,
};

#[test]
fn free_choices_stay_apart_from_constrained_tuples() {
    let fixture = fixture(5);
    for blinding in [Blinding::PRODUCTION, Blinding::Q1] {
        let statement = GateStatement::with_blinding(&fixture.verifier, blinding)
            .expect("the program lays out");
        assert_eq!(
            violations(statement.program, &Cells::of(&statement)),
            Vec::<String>::new(),
            "{blinding:?}"
        );
    }
}

/// Each kind of mistake in a key's columns is found: the old shared table relation, a sink claim
/// under it, a random numerator on a wire, and a wire whose occurrences no longer balance.
#[test]
fn the_audit_finds_every_kind_of_overlap() {
    let fixture = fixture(6);
    let statement = GateStatement::with_blinding(&fixture.verifier, Blinding::Q1)
        .expect("the program lays out");
    let honest = Cells::of(&statement);
    let log = |rows: usize| rows.ilog2();
    let index = |row: usize, column: &[u32]| {
        crate::native::sha512::trace_storage_index(row, log(column.len()))
    };
    let check = |change: &dyn Fn(&mut Cells), expected: &str| {
        let mut cells = Cells::of(&statement);
        change(&mut cells);
        let found = violations(statement.program, &cells);
        assert!(
            found.iter().any(|message| message.contains(expected)),
            "{expected}: {found:?}"
        );
    };

    let reserved_row = index(TABLE_ENTRIES, &honest.table[0]);
    assert_eq!(honest.table[0][reserved_row], TABLE_BLINDING_RELATION_ID);
    check(
        &|cells| cells.table[0][reserved_row] = TABLE_RELATION_ID,
        "under the byte relation",
    );

    let table_claim = claim_entries(&statement.layout.blinding)
        .iter()
        .position(|(relation, _, _)| *relation == TABLE_BLINDING_RELATION_ID)
        .expect("a table claim");
    let sink_row = index(2 * table_claim, &honest.sink[0]);
    check(
        &|cells| cells.sink[0][sink_row] = TABLE_RELATION_ID,
        "free fraction under relation",
    );

    let wire_row = index(0, &honest.gate[0]);
    assert!(honest.gate[5][wire_row] < crate::native::sha512::BLINDING_ADDRESS_BASE);
    check(
        &|cells| cells.gate[11][wire_row] = 1,
        "adds a random numerator",
    );

    let one = (0..honest.gate[0].len())
        .find(|&row| honest.gate[8][row] == 1)
        .expect("a wire used twice");
    let address = honest.gate[5][one];
    check(
        &|cells| cells.gate[8][one] = 2,
        &format!("address {address} has"),
    );
    check(
        &|cells| cells.gate[8][one] = P - 1,
        &format!("address {address} has"),
    );
}
