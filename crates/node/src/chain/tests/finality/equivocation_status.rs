use super::*;
use crate::chain::engine::tests::{directory, engine, seats};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_traidag::{Vote, VoteBody, VotePhase, equivocation_evidence};

fn conflicting_prevotes(chain: &ChainStore, validator_set_id: Hash384) -> EquivocationEvidence {
    let head = chain.finalized_head().unwrap();
    let height = head.height() + 1;
    let protocol_version = chain.rules().id_at(height).protocol_version;
    let seat = &seats()[0];
    let vote = |value: u8| {
        Vote::sign(
            VoteBody::new(
                head.chain_id(),
                protocol_version,
                validator_set_id,
                height,
                0,
                VotePhase::Prevote,
                Hash384([value; 48]),
            ),
            seat.signer_index,
            &seat.seed,
            [value; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap()
    };
    equivocation_evidence(&vote(1), &vote(2)).unwrap()
}

#[test]
fn a_double_vote_of_a_bonded_validator_is_reportable() {
    let path = directory("equivocation-status");
    let node = engine(&path);
    let chain = node.chain();
    let committee = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .successor_committee()
        .unwrap();

    let evidence = conflicting_prevotes(chain, committee.validator_set_id());

    let validator_id = committee
        .active()
        .get(seats()[0].signer_index as usize)
        .unwrap()
        .validator_id;
    assert_eq!(
        chain.equivocation_status(&evidence).unwrap(),
        EquivocationStatus::Reportable { validator_id }
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_double_vote_for_an_unknown_validator_set_is_refused() {
    let path = directory("equivocation-status-foreign");
    let node = engine(&path);
    let chain = node.chain();

    let evidence = conflicting_prevotes(chain, Hash384([0x5e; 48]));

    assert!(chain.equivocation_status(&evidence).is_err());
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
