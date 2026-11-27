use super::*;

const MINIMUM: u128 = TSP2_MINIMUM_NOTE_VALUE_ATOMS;

#[test]
fn an_enter_takes_the_largest_coins_and_keeps_a_valid_rest() {
    assert_eq!(
        tsp2_select_enter_coins(&[5, 9 * MINIMUM, 3 * MINIMUM], 9 * MINIMUM),
        Ok((vec![1], 0))
    );
    assert_eq!(
        tsp2_select_enter_coins(&[4 * MINIMUM, 9 * MINIMUM], 10 * MINIMUM),
        Ok((vec![1, 0], 3 * MINIMUM)),
    );
    assert_eq!(
        tsp2_select_enter_coins(&[MINIMUM], 2 * MINIMUM),
        Err(Tsp2SelectionProblem::NotEnough)
    );
}

#[test]
fn an_enter_takes_one_more_coin_when_the_rest_would_be_no_note() {
    let (chosen, rest) =
        tsp2_select_enter_coins(&[5 * MINIMUM + 1, 2 * MINIMUM], 5 * MINIMUM).unwrap();
    assert_eq!(chosen, vec![0, 1]);
    assert_eq!(rest, 2 * MINIMUM + 1);
    assert_eq!(
        tsp2_select_enter_coins(&[5 * MINIMUM + 1], 5 * MINIMUM),
        Err(Tsp2SelectionProblem::TooManyCoins)
    );
}

#[test]
fn an_enter_has_room_for_seven_coins() {
    let coins = [MINIMUM; 8];
    assert_eq!(
        tsp2_select_enter_coins(&coins, 8 * MINIMUM),
        Err(Tsp2SelectionProblem::TooManyCoins)
    );
    assert_eq!(
        tsp2_select_enter_coins(&coins, 7 * MINIMUM).map(|(chosen, _)| chosen.len()),
        Ok(7)
    );
}

#[test]
fn an_enter_to_the_wallet_leaves_two_notes_where_it_can() {
    assert_eq!(
        tsp2_enter_note_values(5 * MINIMUM, 2 * MINIMUM, false),
        vec![5 * MINIMUM, 2 * MINIMUM]
    );
    assert_eq!(
        tsp2_enter_note_values(5 * MINIMUM + 1, 0, true),
        vec![2 * MINIMUM + MINIMUM / 2 + 1, 2 * MINIMUM + MINIMUM / 2]
    );
    assert_eq!(
        tsp2_enter_note_values(2 * MINIMUM - 1, 0, true),
        vec![2 * MINIMUM - 1]
    );
    assert_eq!(
        tsp2_enter_note_values(5 * MINIMUM, 0, false),
        vec![5 * MINIMUM]
    );
}
