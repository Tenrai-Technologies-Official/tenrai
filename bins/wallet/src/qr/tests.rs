use super::*;

fn modules(lines: &[String]) -> Vec<Vec<bool>> {
    let mut rows = Vec::new();
    for line in lines {
        let body = line
            .strip_prefix(BLACK_ON_WHITE)
            .and_then(|rest| rest.strip_suffix(RESET))
            .unwrap();
        let (mut top, mut bottom) = (Vec::new(), Vec::new());
        for character in body.chars() {
            let (upper, lower) = match character {
                '█' => (true, true),
                '▀' => (true, false),
                '▄' => (false, true),
                ' ' => (false, false),
                other => panic!("unexpected {other:?}"),
            };
            top.push(upper);
            bottom.push(lower);
        }
        rows.push(top);
        rows.push(bottom);
    }
    rows
}

#[test]
fn the_blocks_are_exactly_the_code_inside_a_quiet_zone() {
    let address = format!("dtrai1{}", "q".repeat(83));
    let code = QrCode::with_error_correction_level(&address, EcLevel::M).unwrap();
    let width = code.width();
    let rows = modules(&lines(&address).unwrap());
    assert!(rows.len() >= width + 2 * QUIET);
    for (y, row) in rows.iter().enumerate() {
        assert_eq!(row.len(), width + 2 * QUIET);
        for (x, dark) in row.iter().enumerate() {
            let inside = |value: usize| (QUIET..QUIET + width).contains(&value);
            let expected = inside(x) && inside(y) && code[(x - QUIET, y - QUIET)] == Color::Dark;
            assert_eq!(*dark, expected, "module {x},{y}");
        }
    }
}

#[test]
fn an_address_fits_an_eighty_column_terminal() {
    let lines = lines(&format!("trai1{}", "p".repeat(83))).unwrap();
    let columns = lines[0].chars().count() - BLACK_ON_WHITE.len() - RESET.len();
    assert!(columns <= 60, "{columns} columns");
}
