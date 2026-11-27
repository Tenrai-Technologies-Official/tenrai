use super::*;
use crate::p2p::compact_work::tests::{block, limits, transaction};
use tenrai_primitives::Hash384;
use tenrai_traidag::WireTransaction;

fn id(seed: u8) -> Hash384 {
    Hash384([seed; 48])
}

#[test]
fn a_full_batch_leaves_nothing_outstanding() {
    let expected = vec![id(1), id(2), id(3)];
    assert_eq!(unanswered_work(&expected, &expected), Some(Vec::new()));
}

#[test]
fn a_short_batch_returns_what_is_still_missing() {
    let expected = vec![id(1), id(2), id(3)];
    assert_eq!(
        unanswered_work(&expected, &[id(2)]),
        Some(vec![id(1), id(3)])
    );
    assert_eq!(unanswered_work(&expected, &[]), Some(expected));
}

#[test]
fn order_does_not_matter() {
    let expected = vec![id(1), id(2), id(3)];
    assert_eq!(
        unanswered_work(&expected, &[id(3), id(1)]),
        Some(vec![id(2)])
    );
}

#[test]
fn work_nobody_asked_for_is_misconduct() {
    let expected = vec![id(1), id(2)];
    assert_eq!(unanswered_work(&expected, &[id(9)]), None);
    assert_eq!(unanswered_work(&expected, &[id(1), id(1)]), None);
    assert_eq!(unanswered_work(&expected, &[id(1), id(2), id(3)]), None);
}

fn head() -> (u64, Hash384) {
    (118, id(0xaa))
}

#[test]
fn a_live_cut_far_ahead_of_the_local_head_is_not_applied() {
    let (height, head_id) = head();
    assert_eq!(
        announcement_position(height, head_id, 157, id(0xbb)),
        Position::Ahead
    );
}

#[test]
fn the_next_cut_on_the_local_head_applies() {
    let (height, head_id) = head();
    assert_eq!(
        announcement_position(height, head_id, 119, head_id),
        Position::Next
    );
}

#[test]
fn a_cut_at_or_below_the_local_head_is_stale() {
    let (height, head_id) = head();
    assert_eq!(
        announcement_position(height, head_id, 118, id(0xbb)),
        Position::Stale
    );
    assert_eq!(
        announcement_position(height, head_id, 7, id(0xbb)),
        Position::Stale
    );
}

#[test]
fn the_next_height_on_another_parent_goes_to_sync_not_to_judgement() {
    let (height, head_id) = head();
    assert_eq!(
        announcement_position(height, head_id, 119, id(0xcc)),
        Position::Ahead
    );
}

#[test]
fn a_compact_answer_must_match_what_was_asked_for_and_its_headers() {
    let first = CompactWork::of(&block(vec![transaction(1, 4)]));
    let second = CompactWork::of(&block(vec![transaction(2, 4)]));
    let asked = vec![first.block_id(), second.block_id()];

    assert_eq!(
        check_compact_answer(&asked, std::slice::from_ref(&first)),
        Ok(vec![second.block_id()]),
        "a short answer is honest"
    );
    assert!(
        check_compact_answer(&[first.block_id()], &[first.clone(), second.clone()]).is_err(),
        "a block nobody asked for is misconduct"
    );
    let mut forged = second;
    forged.transactions[0].witness_id = transaction(2, 5).witness_id();
    assert!(
        check_compact_answer(&asked, &[first, forged]).is_err(),
        "a list its header does not commit to is misconduct"
    );
}

fn answer(block_id: Hash384, transactions: &[&WireTransaction]) -> BlockTransactions {
    BlockTransactions {
        block_id,
        transactions: transactions
            .iter()
            .map(|transaction| transaction.canonical_bytes())
            .collect(),
    }
}

#[test]
fn only_the_listed_transactions_complete_a_block() {
    let payment = transaction(3, 4);
    let work = block(vec![payment.clone()]);
    let block_id = work.header.block_id();
    let partial = || vec![CompactWork::of(&work).with_candidates(vec![None])];

    let (completed, unanswered) =
        complete_works(partial(), vec![answer(block_id, &[&payment])], limits()).unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].body.encode(), work.body.encode());
    assert!(unanswered.is_empty());

    assert!(
        complete_works(partial(), vec![answer(id(9), &[&payment])], limits()).is_err(),
        "transactions for another block"
    );
    assert!(
        complete_works(
            partial(),
            vec![answer(block_id, &[&transaction(3, 5)])],
            limits()
        )
        .is_err(),
        "the same payment with other signatures"
    );
    assert!(
        complete_works(
            partial(),
            vec![answer(block_id, &[&transaction(4, 4)])],
            limits()
        )
        .is_err(),
        "another payment"
    );
}

#[test]
fn one_answer_completes_several_blocks_and_names_what_it_left_out() {
    let payments = [transaction(5, 4), transaction(6, 4), transaction(7, 4)];
    let works = payments
        .iter()
        .map(|payment| block(vec![payment.clone()]))
        .collect::<Vec<_>>();
    let partials = works
        .iter()
        .map(|work| CompactWork::of(work).with_candidates(vec![None]))
        .collect::<Vec<_>>();
    let answers = vec![
        answer(works[2].header.block_id(), &[&payments[2]]),
        answer(works[0].header.block_id(), &[&payments[0]]),
    ];

    let (completed, unanswered) = complete_works(partials.clone(), answers, limits()).unwrap();
    let completed = completed
        .iter()
        .map(|work| work.header.block_id())
        .collect::<Vec<_>>();
    assert_eq!(
        completed,
        vec![works[2].header.block_id(), works[0].header.block_id()]
    );
    assert_eq!(unanswered, vec![works[1].header.block_id()]);

    let twice = vec![
        answer(works[0].header.block_id(), &[&payments[0]]),
        answer(works[0].header.block_id(), &[&payments[0]]),
    ];
    assert!(
        complete_works(partials, twice, limits()).is_err(),
        "one block answered twice"
    );
}
