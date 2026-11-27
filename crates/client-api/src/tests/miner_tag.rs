use crate::MinerTag;

#[test]
fn tags_are_validated_when_parsed() {
    let tag: MinerTag = serde_json::from_str("\"/TenraiPool/ #7\"").unwrap();
    assert_eq!(tag.as_str(), "/TenraiPool/ #7");
    assert_eq!(serde_json::to_string(&tag).unwrap(), "\"/TenraiPool/ #7\"");
    for hostile in [
        "\"<script>alert(1)</script>\"",
        "\"a\\\"b\"",
        "\"\"",
        "\" x\"",
        "\"\\u0000\"",
    ] {
        assert!(
            serde_json::from_str::<MinerTag>(hostile).is_err(),
            "{hostile}"
        );
    }
    assert!(MinerTag::new("Tenrai Ref v0.1.0").is_ok());
    assert!(MinerTag::new("x".repeat(21)).is_err());
}
