use super::*;
use crate::{ValueRoot, pos::PendingExitQueue, tsp2::TSP2_STATE_EXTENSION_FORMAT_VERSION};
use tenrai_primitives::Hash384;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn extension(marker: u8) -> Tsp2StateExtension {
    Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        hash(marker),
        hash(marker.wrapping_add(1)),
        hash(marker.wrapping_add(2)),
        hash(marker.wrapping_add(3)),
        hash(marker.wrapping_add(4)),
    )
    .unwrap()
}

fn state(compute_root: Hash384) -> StateCommitment {
    StateCommitment::new(
        7,
        11,
        ValueRoot::new(hash(1), 2),
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        hash(7),
        hash(8),
        PendingExitQueue::empty().root(),
        hash(9),
        hash(10),
        hash(11),
        hash(12),
        hash(13),
        hash(14),
        compute_root,
        hash(15),
    )
}

fn head(state: StateCommitment) -> FinalizedHead {
    FinalizedHead::test_head(
        hash(16),
        state.protocol_version(),
        state.height(),
        hash(17),
        state.root(),
        hash(18),
        state.params_hash(),
    )
}

#[test]
fn finalized_context_binds_the_whole_extension_and_outer_anchor() {
    let extension = extension(0x21);
    let state = state(extension.root());
    let context =
        Tsp2AdmissionAnchorContext::from_finalized_state(head(state), state, extension).unwrap();
    let anchor = context.anchor();

    assert_eq!(context.anchor(), anchor);
    assert_eq!(context.chain_id(), hash(16));
    assert_eq!(context.rules_hash(), hash(15));
    assert_eq!(context.protocol_version(), 7);
    assert_eq!(context.extension(), extension);
    assert_eq!(
        context.extension().private_note_log_state_root(),
        hash(0x21)
    );
    assert_eq!(context.extension().permanent_nullifier_root(), hash(0x22));
    assert_eq!(context.extension().inbox_root(), hash(0x23));
    assert_eq!(
        context.extension().recipient_registry_bundle_root(),
        hash(0x24)
    );
    assert_eq!(context.extension().compute_root(), hash(0x25));
}

#[test]
fn rejects_inactive_or_mismatched_finalized_state() {
    let anchor_extension = extension(0x21);
    let finalized_state = state(anchor_extension.root());
    let finalized_head = head(finalized_state);

    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            FinalizedHead::test_head(
                finalized_head.chain_id(),
                finalized_head.protocol_version().wrapping_add(1),
                finalized_head.height(),
                finalized_head.cut_id(),
                finalized_head.state_root(),
                finalized_head.validator_set_id(),
                finalized_head.params_hash(),
            ),
            finalized_state,
            anchor_extension,
        ),
        Err(Tsp2AdmissionAnchorContextError::ProtocolVersionMismatch)
    );
    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            FinalizedHead::test_head(
                finalized_head.chain_id(),
                finalized_head.protocol_version(),
                finalized_head.height() + 1,
                finalized_head.cut_id(),
                finalized_head.state_root(),
                finalized_head.validator_set_id(),
                finalized_head.params_hash(),
            ),
            finalized_state,
            anchor_extension,
        ),
        Err(Tsp2AdmissionAnchorContextError::HeightMismatch)
    );
    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            FinalizedHead::test_head(
                finalized_head.chain_id(),
                finalized_head.protocol_version(),
                finalized_head.height(),
                finalized_head.cut_id(),
                finalized_head.state_root(),
                finalized_head.validator_set_id(),
                hash(0x41),
            ),
            finalized_state,
            anchor_extension,
        ),
        Err(Tsp2AdmissionAnchorContextError::ParamsHashMismatch)
    );
    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            FinalizedHead::test_head(
                finalized_head.chain_id(),
                finalized_head.protocol_version(),
                finalized_head.height(),
                finalized_head.cut_id(),
                hash(0x42),
                finalized_head.validator_set_id(),
                finalized_head.params_hash(),
            ),
            finalized_state,
            anchor_extension,
        ),
        Err(Tsp2AdmissionAnchorContextError::StateRootMismatch)
    );
    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            head(state(disabled_compute_root())),
            state(disabled_compute_root()),
            anchor_extension,
        ),
        Err(Tsp2AdmissionAnchorContextError::InactiveComputeRoot)
    );
    assert_eq!(
        Tsp2AdmissionAnchorContext::from_finalized_state(
            finalized_head,
            finalized_state,
            extension(0x51),
        ),
        Err(Tsp2AdmissionAnchorContextError::ExtensionRootMismatch)
    );
}
