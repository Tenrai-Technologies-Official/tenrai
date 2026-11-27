use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{VoteBody, VotePhase, equivocation_evidence};

fn evidence(signer_index: u32, marker: u8) -> EquivocationEvidence {
    let key = MlDsa65KeygenSeed::from_bytes([marker; 32]);
    let vote = |value: u8| {
        Vote::sign(
            VoteBody::new(
                Hash384([1; 48]),
                1,
                Hash384([2; 48]),
                5,
                0,
                VotePhase::Prevote,
                Hash384([value; 48]),
            ),
            signer_index,
            &key,
            [value; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
    };
    equivocation_evidence(&vote(marker), &vote(marker.wrapping_add(1))).unwrap()
}

#[test]
fn one_proof_per_signer_waits_until_it_is_settled() {
    let reports = EquivocationReports::default();
    let first = evidence(0, 10);
    assert!(reports.report(first.clone()));
    assert!(
        !reports.report(first.clone()),
        "the same proof is queued once"
    );
    assert!(
        !reports.report(evidence(0, 20)),
        "a second proof of the same signer is not needed"
    );
    assert!(reports.report(evidence(1, 30)));

    assert_eq!(reports.next(), Some(first.clone()));
    reports.settle(&first);
    assert_eq!(reports.next(), Some(evidence(1, 30)));
}
