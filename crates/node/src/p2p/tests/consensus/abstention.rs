use super::*;
use crate::chain::engine::tests::validator_endpoint;
use tenrai_traidag::{ActiveValidator, CommitteeLimits};

fn committee_with(seeds: &[MlDsa65KeygenSeed], marker: u8) -> ActiveCommittee {
    ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        seeds.len() as u128,
        seeds
            .iter()
            .zip(1_u8..)
            .map(|(seed, index)| ActiveValidator {
                validator_id: Hash384([index ^ marker; 48]),
                consensus_public_key: seed.public_key().to_bytes(),
                endpoint: validator_endpoint(index),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn seeds() -> Vec<MlDsa65KeygenSeed> {
    (1..=4_u8)
        .map(|marker| MlDsa65KeygenSeed::from_bytes([marker; 32]))
        .collect()
}

#[test]
fn an_abstention_round_trips_and_only_its_member_under_its_committee_could_sign_it() {
    let seeds = seeds();
    let committee = committee_with(&seeds, 0);
    let abstention = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        40..=45,
        2,
        &seeds[2],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    assert_eq!(abstention.encode().len(), ABSTENTION_BYTES);
    let decoded = ProposerAbstention::from_bytes(&abstention.encode()).unwrap();
    assert_eq!(decoded, abstention);
    assert_eq!(decoded.heights(), 40..=45);
    decoded.verify(&committee).unwrap();

    // Another member's key, another committee or a changed height do not pass.
    let forged = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        40..=45,
        2,
        &seeds[1],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    assert_eq!(forged.verify(&committee), Err(AbstentionError::Signature));
    assert_eq!(
        abstention.verify(&committee_with(&seeds, 0x80)),
        Err(AbstentionError::Signature)
    );
    let mut bytes = abstention.encode();
    bytes[113] ^= 1;
    let moved = ProposerAbstention::from_bytes(&bytes).unwrap();
    assert_eq!(moved.verify(&committee), Err(AbstentionError::Signature));
}

#[test]
fn an_abstention_names_a_few_heights_above_genesis() {
    let seeds = seeds();
    let committee = committee_with(&seeds, 0);
    for heights in [
        0..=3,
        std::ops::RangeInclusive::new(9, 8),
        1..=MAX_ABSTENTION_HEIGHTS + 1,
    ] {
        assert_eq!(
            ProposerAbstention::sign(
                &committee,
                Hash384([1; 48]),
                1,
                heights,
                0,
                &seeds[0],
                [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            ),
            Err(AbstentionError::Heights)
        );
    }
    assert!(
        ProposerAbstention::sign(
            &committee,
            Hash384([1; 48]),
            1,
            1..=MAX_ABSTENTION_HEIGHTS,
            0,
            &seeds[0],
            [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .is_ok(),
        "as many heights as the bound allows"
    );
    let mut bytes = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        5..=5,
        0,
        &seeds[0],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
    .encode();
    assert!(ProposerAbstention::from_bytes(&bytes[1..]).is_err());
    bytes[106..114].copy_from_slice(&4_u64.to_be_bytes());
    assert_eq!(
        ProposerAbstention::from_bytes(&bytes),
        Err(AbstentionError::Heights)
    );
}

#[test]
fn retired_validator_sets_do_not_accumulate_abstention_promises() {
    let seeds = seeds();
    let template = committee_with(&seeds, 0);
    let mut book = AbstentionBook::default();
    for era in 0..512_u64 {
        let mut active = template.active().to_vec();
        for (index, member) in active.iter_mut().enumerate() {
            let mut id = [0; 48];
            id[..8].copy_from_slice(&era.to_be_bytes());
            id[8..16].copy_from_slice(&(index as u64).to_be_bytes());
            member.validator_id = Hash384(id);
        }
        let committee = ActiveCommittee::new(
            Hash384([0x5e; 48]),
            1,
            4,
            active,
            CommitteeLimits {
                max_active_validators: 64,
                required_coverage_bps: 10_000,
            },
        )
        .unwrap();
        book.set_committee(&committee);
        for member in committee.active() {
            // A signed range far in the future cannot be expired by time alone.
            assert!(book.note(
                committee.validator_set_id(),
                member.validator_id,
                u64::MAX - 31..=u64::MAX,
                Some(era)
            ));
        }
        assert_eq!(book.promises.len(), 4, "only era {era}'s members remain");
        assert_eq!(book.members.len(), 4);
    }
}

#[test]
fn certified_context_and_head_retire_only_ineligible_abstentions() {
    let seeds = seeds();
    let committee = committee_with(&seeds, 0);
    let signer = committee.validator(2).unwrap().validator_id;
    let other = committee.validator(1).unwrap().validator_id;
    let promise = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        40..=45,
        2,
        &seeds[2],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    promise.verify(&committee).unwrap();
    let mut book = AbstentionBook::default();
    book.set_committee(&committee);
    assert!(book.note(
        committee.validator_set_id(),
        signer,
        promise.heights(),
        Some(39)
    ));
    assert!(book.contains(committee.validator_set_id(), signer, 40));
    assert!(book.contains(committee.validator_set_id(), signer, 45));
    assert!(!book.contains(committee.validator_set_id(), signer, 46));

    // An endpoint update changes the overlay authority, not this signed set ID.
    let mut active = committee.active().to_vec();
    for (index, member) in active.iter_mut().enumerate() {
        member.endpoint = validator_endpoint(index as u8 + 50);
    }
    let rerouted = ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        4,
        active,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    assert_eq!(committee.validator_set_id(), rerouted.validator_set_id());
    assert_ne!(
        committee.members_root().unwrap(),
        rerouted.members_root().unwrap()
    );
    book.set_committee(&rerouted);
    assert!(
        book.contains(committee.validator_set_id(), signer, 45),
        "the checked future promise is still valid"
    );
    assert!(book.note(
        committee.validator_set_id(),
        other,
        u64::MAX - 31..=u64::MAX,
        Some(40)
    ));
    assert!(
        book.contains(committee.validator_set_id(), signer, 45),
        "an incoming future range is no expiry clock"
    );
    assert!(book.note(
        committee.validator_set_id(),
        other,
        u64::MAX - 31..=u64::MAX,
        None
    ));
    assert!(
        book.contains(committee.validator_set_id(), signer, 45),
        "a busy head read loses no future promise"
    );
    let next = committee_with(&seeds, 0x80);
    assert!(
        !book.contains(next.validator_set_id(), signer, 45),
        "a new round ignores the old set's hint even before the overlay refresh"
    );

    assert!(book.note(committee.validator_set_id(), other, 46..=50, Some(45)));
    assert!(
        !book.contains(committee.validator_set_id(), signer, 45),
        "the local certified head passed this promise"
    );
    assert!(promise.verify(&next).is_err());
    book.set_committee(&next);
    assert!(book.promises.is_empty());
    assert!(
        !book.note(committee.validator_set_id(), signer, 46..=50, None),
        "a retired member cannot add promises"
    );

    // Rejoining a previous set cannot resurrect an expired signature or a retired hint.
    book.set_committee(&committee);
    assert!(!book.note(
        committee.validator_set_id(),
        signer,
        promise.heights(),
        Some(39)
    ));
    assert!(!book.contains(committee.validator_set_id(), signer, 45));
    let fresh = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        46..=50,
        2,
        &seeds[2],
        [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    fresh.verify(&committee).unwrap();
    assert!(book.note(
        committee.validator_set_id(),
        signer,
        fresh.heights(),
        Some(45)
    ));
    assert!(book.contains(committee.validator_set_id(), signer, 50));
}

#[test]
fn a_surviving_member_cannot_reinsert_a_promise_signed_for_its_previous_set() {
    let seeds = seeds();
    let committee = committee_with(&seeds, 0);
    let signer = committee.validator(2).unwrap().validator_id;
    let old = ProposerAbstention::sign(
        &committee,
        Hash384([1; 48]),
        1,
        40..=45,
        2,
        &seeds[2],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    old.verify(&committee).unwrap();
    let mut active = committee.active().to_vec();
    for member in &mut active {
        member.weight = 2;
    }
    let successor = ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        8,
        active,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    assert_ne!(successor.validator_set_id(), committee.validator_set_id());
    assert!(old.verify(&successor).is_err());
    let mut book = AbstentionBook::default();
    book.set_committee(&committee);
    assert!(book.note(
        committee.validator_set_id(),
        signer,
        old.heights(),
        Some(39)
    ));
    book.set_committee(&successor);
    assert!(book.members.contains(&signer));
    assert!(!book.note(
        committee.validator_set_id(),
        signer,
        old.heights(),
        Some(39)
    ));
    assert!(!book.contains(successor.validator_set_id(), signer, 40));

    let fresh = ProposerAbstention::sign(
        &successor,
        Hash384([1; 48]),
        1,
        40..=45,
        2,
        &seeds[2],
        [8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    fresh.verify(&successor).unwrap();
    assert!(book.note(
        successor.validator_set_id(),
        signer,
        fresh.heights(),
        Some(39)
    ));
    assert!(book.contains(successor.validator_set_id(), signer, 45));
}
