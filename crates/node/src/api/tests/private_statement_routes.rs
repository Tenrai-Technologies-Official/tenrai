use super::*;

fn id(class: Tsp2StatementClass, marker: u8) -> Tsp2StatementId {
    Tsp2StatementId {
        class,
        digest: Hash384([marker; 48]),
    }
}

fn cut(height: u64, markers: &[u8]) -> (u64, Tsp2CutItems) {
    let statements = markers
        .iter()
        .map(|marker| id(Tsp2StatementClass::Transfer, *marker))
        .collect();
    (height, Tsp2CutItems::new(Vec::new(), statements).unwrap())
}

fn page(
    waiting: &[Tsp2StatementId],
    lists: &[(u64, Tsp2CutItems)],
    limit: usize,
) -> PrivateStatementList {
    statement_page(waiting, lists, 2_000, limit, |height| {
        (100 - height.min(100), Some(height * 1_000))
    })
}

fn heights(list: &PrivateStatementList) -> Vec<Option<u64>> {
    list.statements.iter().map(|row| row.height).collect()
}

#[test]
fn the_waiting_ones_come_first_and_cuts_stay_whole() {
    let waiting = [id(Tsp2StatementClass::Exit, 1)];
    let lists = [cut(30, &[2, 3, 4]), cut(20, &[5, 6]), cut(10, &[7])];

    let first = page(&waiting, &lists, 2);
    assert_eq!(
        heights(&first),
        [None, Some(30), Some(30), Some(30)],
        "a cut is not split"
    );
    assert_eq!(first.next_before, Some(30));
    assert_eq!(first.statements[0].class, "exit");
    assert_eq!(first.statements[0].confirmations, 0);
    assert_eq!(first.statements[0].finalized_at_millis, None);
    assert_eq!(first.statements[1].class, "transfer");
    assert_eq!(first.statements[1].confirmations, 70);
    assert_eq!(first.statements[1].finalized_at_millis, Some(30_000));

    let rest = page(&[], &lists[1..], 2);
    assert_eq!(heights(&rest), [Some(20), Some(20)]);
    assert_eq!(rest.next_before, Some(20));
    assert_eq!(
        page(&[], &lists[2..], 2).next_before,
        None,
        "nothing follows the last cut"
    );
}

#[test]
fn a_full_page_of_waiting_statements_still_leads_on_to_the_cuts() {
    let waiting = [
        id(Tsp2StatementClass::Enter, 1),
        id(Tsp2StatementClass::Exit, 2),
    ];
    let lists = [cut(30, &[3])];
    let full = page(&waiting, &lists, 1);
    assert_eq!(heights(&full), [None], "a page keeps its limit");
    assert_eq!(
        full.next_before,
        Some(2_000),
        "the next page begins with the cuts"
    );
}

#[test]
fn cuts_without_a_statement_add_no_row_and_a_page_reads_a_bounded_number() {
    let empty = (
        9,
        Tsp2CutItems::new(vec![Hash384([9; 48])], Vec::new()).unwrap(),
    );
    let list = page(&[], &[empty, cut(8, &[1])], 25);
    assert_eq!(heights(&list), [Some(8)]);
    assert_eq!(list.next_before, None);

    let many: Vec<_> = (0..=MAX_LIST_CUTS as u64)
        .map(|step| {
            (
                1_000 - step,
                Tsp2CutItems::new(vec![Hash384([1; 48])], Vec::new()).unwrap(),
            )
        })
        .collect();
    let bounded = page(&[], &many, 25);
    assert!(bounded.statements.is_empty());
    assert_eq!(
        bounded.next_before,
        Some(1_000 - MAX_LIST_CUTS as u64 + 1),
        "the next page goes on below"
    );
}
