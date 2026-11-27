use super::*;

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

#[test]
fn ordered_state_nodes_pass_unchanged() {
    let supplied = vec![
        StateWrite::new(hash(1), vec![1]),
        StateWrite::new(hash(2), vec![2]),
    ];

    assert_eq!(ordered_state_nodes(&supplied).unwrap(), supplied);
}

#[test]
fn unsorted_state_nodes_are_refused() {
    let supplied = vec![
        StateWrite::new(hash(2), vec![2]),
        StateWrite::new(hash(1), vec![1]),
    ];

    assert!(matches!(
        ordered_state_nodes(&supplied),
        Err(CertifiedCutInstallError::StateNodeOrder)
    ));
}
