use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{
    Hash384,
    params::consensus::{MAINNET, TESTNET_100},
};
use tenrai_traidag::{Vote, VoteBody, VotePhase};

const WAIT: Duration = Duration::from_millis(1_500);
const MOMENT: Duration = Duration::from_millis(1);

fn wants() -> CertificateWants<u32> {
    CertificateWants::new(10, WAIT)
}

fn certificate(height: u64) -> Certificate {
    let body = VoteBody::new(
        Hash384([7; 48]),
        1,
        Hash384([8; 48]),
        height,
        0,
        VotePhase::Precommit,
        Hash384([9; 48]),
    );
    let seed = MlDsa65KeygenSeed::from_bytes([1; 32]);
    let vote = Vote::sign(body, 0, &seed, [2; ML_DSA65_SIGNING_RANDOMNESS_BYTES]).unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

#[test]
fn the_wait_is_half_a_cut_of_the_open_height() {
    assert_eq!(
        wait_for(MAINNET.cut_interval_millis),
        Duration::from_millis(1_250)
    );
    assert_eq!(
        wait_for(TESTNET_100.cut_interval_millis),
        Duration::from_millis(750)
    );
    assert_eq!(wait_for(100), MIN_WAIT);
}

#[test]
fn nothing_is_asked_while_the_others_may_only_be_a_moment_ahead() {
    let (mut wants, now) = (wants(), Instant::now());
    wants.saw(1, 12, now);

    assert_eq!(wants.due(now + WAIT - MOMENT), None);
    assert_eq!(wants.due(now + WAIT), Some((1, 11)));
}

#[test]
fn the_next_member_is_asked_after_each_wait() {
    let (mut wants, now) = (wants(), Instant::now());
    wants.saw(3, 12, now);
    wants.saw(1, 12, now);

    let first = now + WAIT;
    assert_eq!(wants.due(first), Some((1, 11)));
    assert_eq!(wants.due(first + WAIT - MOMENT), None);
    assert_eq!(wants.due(first + WAIT), Some((3, 11)));
    assert_eq!(wants.due(first + WAIT * 2), Some((1, 11)));
}

#[test]
fn members_further_ahead_are_left_to_the_sync() {
    let (mut wants, now) = (wants(), Instant::now());
    wants.saw(1, 13, now);
    wants.saw(2, 11, now);

    assert_eq!(wants.due(now + WAIT * 5), None);
}

#[test]
fn finalizing_the_height_ends_the_wait_and_takes_the_next_heights_wait() {
    let (mut wants, now) = (wants(), Instant::now());
    wants.saw(1, 12, now);
    let faster = Duration::from_millis(700);
    wants.finalized(11, faster);
    assert_eq!(wants.due(now + WAIT * 5), None);

    let later = now + WAIT * 6;
    wants.saw(2, 13, later);
    assert_eq!(wants.due(later + faster - MOMENT), None);
    assert_eq!(wants.due(later + faster), Some((2, 12)));
}

#[test]
fn a_member_that_left_is_not_asked() {
    let (mut wants, now) = (wants(), Instant::now());
    wants.saw(1, 12, now);
    wants.forget(1);

    assert_eq!(wants.due(now + WAIT * 5), None);
}

#[test]
fn only_the_last_finalized_heights_are_kept() {
    let now = Instant::now();
    let mut kept = KeptCertificates::<u32>::new(WAIT);
    for height in 1..=6 {
        kept.keep(height, certificate(height), WAIT);
    }

    assert!(kept.answer(1, 2, now).is_none());
    let answer = kept.answer(1, 3, now).unwrap();
    assert_eq!(answer.body().height(), 3);
    assert!(kept.answer(1, 6, now).is_some());
}

#[test]
fn a_member_gets_one_answer_per_wait() {
    let now = Instant::now();
    let mut kept = KeptCertificates::<u32>::new(WAIT);
    kept.keep(4, certificate(4), WAIT);

    assert!(kept.answer(1, 4, now).is_some());
    assert!(kept.answer(1, 4, now + MOMENT).is_none());
    assert!(kept.answer(2, 4, now).is_some());
    assert!(kept.answer(1, 4, now + WAIT).is_some());
}
