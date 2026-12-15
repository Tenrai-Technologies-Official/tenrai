use super::*;
use crate::chain::cut_stage::{CutStageError, CutWorkRole};
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, manifest, mine_to};
use tenrai_traidag::{CutCandidate, CutCommitment, ParentSet, WorkBody, WorkRegistrationError};

#[path = "follow/refusals.rs"]
mod refusals;
#[path = "follow/replay.rs"]
mod replay;
#[path = "follow/unowned_stage.rs"]
mod unowned_stage;

#[test]
fn a_history_range_never_probes_past_its_initial_head() {
    let path = directory("history-fixed-head");
    let mut node = engine(&path);
    let head = advance_with_receipt(&mut node).head.height();
    let cuts = read_cut_range(head, head, 2, |height| {
        assert_eq!(height, head, "this request must not read the next cut");
        let cut = node.cuts_from(height, 1)?.pop();
        advance_with_receipt(&mut node);
        Ok::<_, CutEngineError>(cut)
    })
    .unwrap();
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].candidate.commitment().height(), head);
    assert_eq!(node.cuts_from(head + 1, 1).unwrap().len(), 1);
    assert_eq!(node.chain().sync_history_anchor_floor().unwrap(), 0);

    let ahead = read_cut_range::<()>(head + 1, head, 1, |_| panic!("future read"));
    assert!(ahead.unwrap().is_empty());
    let last = read_cut_range::<()>(u64::MAX, u64::MAX, 2, |_| Ok(Some(cuts[0].clone())));
    assert_eq!(last.unwrap().len(), 1);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}

/// Two nodes on the same genesis: one produces, the other only follows.
struct Pair {
    producer: CutEngine,
    follower: CutEngine,
    producer_path: std::path::PathBuf,
    follower_path: std::path::PathBuf,
}

fn pair(label: &str) -> Pair {
    let producer_path = directory(&format!("{label}-a"));
    let follower_path = directory(&format!("{label}-b"));
    Pair {
        producer: engine(&producer_path),
        follower: engine(&follower_path),
        producer_path,
        follower_path,
    }
}

impl Pair {
    fn cleanup(self) {
        drop(self.producer);
        drop(self.follower);
        let _ = std::fs::remove_dir_all(&self.producer_path);
        let _ = std::fs::remove_dir_all(&self.follower_path);
    }
}

fn assert_same_state(a: &CutEngine, b: &CutEngine) {
    let left = a.chain().finalized_head().unwrap();
    let right = b.chain().finalized_head().unwrap();
    assert_eq!(left.height(), right.height(), "same height");
    assert_eq!(left.cut_id(), right.cut_id(), "same cut id");
    assert_eq!(left.state_root(), right.state_root(), "same state root");
    assert_eq!(
        left.validator_set_id(),
        right.validator_set_id(),
        "same committee"
    );

    let roots = |node: &CutEngine| {
        let chain = node.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        (
            view.state(),
            view.emission_accounting_record().unwrap().commitment(),
            view.settlement_record().unwrap().commitment(),
            view.daa_record().unwrap().commitment(),
        )
    };
    assert_eq!(roots(a), roots(b), "every committed root agrees");
}

fn with_commitment(payload: &mut CutPayload, commitment: CutCommitment) {
    payload.candidate = CutCandidate::new(commitment, payload.candidate.state()).unwrap();
}

fn utxo_root(node: &CutEngine) -> Hash384 {
    let chain = node.chain();
    chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
        .state()
        .utxo()
        .root()
}

fn block_ids(work: &[RawWorkPayload]) -> Vec<Hash384> {
    work.iter().map(|work| work.header.block_id()).collect()
}
