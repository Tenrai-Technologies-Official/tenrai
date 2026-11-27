use super::{
    SnapshotStateNodeError, SnapshotStateNodeLimits, SnapshotStateNodeLimitsError,
    SnapshotStateNodes,
};
use crate::patricia::NodeReader;
use tenrai_primitives::Hash384;

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn limits() -> SnapshotStateNodeLimits {
    SnapshotStateNodeLimits::new(2, 8).unwrap()
}

#[test]
fn local_limits_are_checked_before_materializing_nodes() {
    assert_eq!(
        SnapshotStateNodeLimits::new(0, 1),
        Err(SnapshotStateNodeLimitsError::ZeroNodes)
    );
    assert_eq!(
        SnapshotStateNodeLimits::new(1, 0),
        Err(SnapshotStateNodeLimitsError::ZeroBytes)
    );
    assert!(matches!(
        SnapshotStateNodes::new([(id(1), Vec::new())], limits()),
        Err(SnapshotStateNodeError::NodeBytes)
    ));
    assert!(matches!(
        SnapshotStateNodes::new([(id(1), vec![1; 5]), (id(2), vec![2; 5])], limits()),
        Err(SnapshotStateNodeError::ByteLimit)
    ));
}

#[test]
fn duplicate_addresses_are_rejected() {
    assert!(matches!(
        SnapshotStateNodes::new([(id(1), vec![1]), (id(1), vec![2])], limits()),
        Err(SnapshotStateNodeError::DuplicateNode)
    ));
}

#[test]
fn source_never_falls_back_and_requires_an_exact_closure() {
    let source = SnapshotStateNodes::new([(id(1), vec![1]), (id(2), vec![2])], limits()).unwrap();

    assert_eq!(source.read_node(id(9)).unwrap(), None);
    assert_eq!(source.read_node(id(1)).unwrap(), Some(vec![1]));
    assert_eq!(
        source.require_complete_closure(),
        Err(SnapshotStateNodeError::ClosureMismatch)
    );

    assert_eq!(source.read_node(id(2)).unwrap(), Some(vec![2]));
    assert_eq!(source.require_complete_closure(), Ok(()));

    source.clear_visited();
    assert_eq!(
        source.require_complete_closure(),
        Err(SnapshotStateNodeError::ClosureMismatch)
    );
}
