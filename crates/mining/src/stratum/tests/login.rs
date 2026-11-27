use super::*;

#[test]
fn logins_round_trip() {
    assert_eq!(join_login("trai1abc", "rig.7"), "trai1abc.rig.7");
    assert_eq!(
        split_login("trai1abc.rig.7"),
        ("trai1abc", "rig.7".to_owned())
    );
}

#[test]
fn a_bare_address_is_the_default_worker() {
    assert_eq!(
        split_login("trai1abc"),
        ("trai1abc", DEFAULT_WORKER.to_owned())
    );
    assert_eq!(
        split_login("trai1abc."),
        ("trai1abc", DEFAULT_WORKER.to_owned())
    );
}

#[test]
fn worker_names_cannot_carry_markup_or_control_characters() {
    assert_eq!(worker_name("rig 1<script>"), "rig_1_script_");
    assert_eq!(worker_name("rig\n2026-09-28 ERROR"), "rig_2026-09-28_ERROR");
    assert_eq!(worker_name("gpu-ö"), "gpu-_");
    assert_eq!(worker_name(&"a".repeat(500)).len(), MAX_WORKER_NAME_BYTES);
}

#[test]
fn a_miner_names_its_worker_strictly() {
    assert_eq!(parse_worker("rig-7.a_b"), Ok("rig-7.a_b".to_owned()));
    assert!(parse_worker("").is_err());
    assert!(parse_worker("rig 7").is_err());
    assert!(parse_worker(&"a".repeat(MAX_WORKER_NAME_BYTES + 1)).is_err());
}
