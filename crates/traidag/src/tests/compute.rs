use super::*;

#[test]
fn disabled_root_is_stable_and_domain_separated() {
    let root = disabled_compute_root();

    assert_eq!(
        root.to_hex(),
        "7788e394d3aa2faeaf053144c6954157845ad4f246e78a29ab6e478dfe4f156df423460c386eca31a0950a4f6ca394fb"
    );
    assert_ne!(root, Hash384::ZERO);
    assert_ne!(
        root,
        sha384_domain_hash(b"TRAI_COMPUTE_ROOT_V1", &[DISABLED_COMPUTE_ROOT_MARKER])
    );
}
