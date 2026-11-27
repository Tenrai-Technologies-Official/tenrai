use super::*;

fn manifest() -> ReleaseManifest {
    ReleaseManifest {
        format: MANIFEST_FORMAT,
        version: "0.1.0".into(),
        commit: "a".repeat(40),
        artifacts: vec![
            Artifact {
                path: "bin/tenrai-wallet".into(),
                bytes: 20,
                sha384: "22".repeat(48),
            },
            Artifact {
                path: "bin/tenraid".into(),
                bytes: 10,
                sha384: "11".repeat(48),
            },
        ],
    }
}

#[test]
fn signable_bytes_are_stable_and_field_separated() {
    let first = manifest().signable().unwrap();
    let second = manifest().signable().unwrap();
    assert_eq!(first, second);

    let mut renamed = manifest();
    renamed.artifacts[0].path = "bin/tenrai-walletX".into();
    assert_ne!(renamed.signable().unwrap(), first);

    let mut resized = manifest();
    resized.artifacts[0].bytes = 11;
    assert_ne!(resized.signable().unwrap(), first);

    let mut revised = manifest();
    revised.commit = "b".repeat(40);
    assert_ne!(revised.signable().unwrap(), first);
}

#[test]
fn concatenation_cannot_be_shifted_between_fields() {
    let mut left = manifest();
    left.version = "0.1".into();
    left.commit = format!("{}{}", "0", "a".repeat(39));
    let mut right = manifest();
    right.version = "0.1".into();
    right.commit = "a".repeat(40);
    assert_ne!(left.signable().unwrap(), right.signable().unwrap());
}

#[test]
fn unordered_or_duplicated_artifacts_are_rejected() {
    let mut swapped = manifest();
    swapped.artifacts.swap(0, 1);
    assert!(swapped.validate().is_err());

    let mut duplicated = manifest();
    duplicated.artifacts[1].path = duplicated.artifacts[0].path.clone();
    assert!(duplicated.validate().is_err());
}

#[test]
fn paths_cannot_escape_the_release_root() {
    for path in ["../secret", "/etc/passwd", "bin//tenraid", "bin\\tenraid"] {
        let mut escaping = manifest();
        escaping.artifacts[0].path = path.into();
        escaping
            .artifacts
            .sort_by(|left, right| left.path.cmp(&right.path));
        assert!(escaping.validate().is_err(), "accepted {path}");
    }
}

#[test]
fn digests_must_be_lower_case_and_exactly_48_bytes() {
    let mut short = manifest();
    short.artifacts[0].sha384 = "11".repeat(47);
    assert!(short.validate().is_err());

    let mut upper = manifest();
    upper.artifacts[0].sha384 = "AA".repeat(48);
    assert!(upper.validate().is_err());
}

#[test]
fn commits_must_be_full_hexadecimal_revisions() {
    for commit in ["", "zz", "abc", &"a".repeat(41)] {
        let mut invalid = manifest();
        invalid.commit = commit.into();
        assert!(invalid.validate().is_err(), "accepted {commit}");
    }
}
