use super::*;
#[test]
fn explicit_native_outpoints_require_canonical_transaction_ids_and_exact_u32_indexes() {
    let id = "12".repeat(48);
    assert_eq!(
        parse_outpoint(&format!("{id}:4294967295"))
            .unwrap()
            .output_index,
        u32::MAX
    );
    for value in [
        format!("{id}:00"),
        format!("{id}:4294967296"),
        format!("{id}:-1"),
        format!("{id}:1e3"),
        format!("{}:0", "AA".repeat(48)),
    ] {
        assert!(parse_outpoint(&value).is_err());
    }
}
#[test]
fn descriptor_creation_refuses_ambiguous_fields_and_foreign_networks() {
    let owner = Address::new(SpendLock::BURN).to_text(AddressNetwork::Development);
    assert!(
        create_descriptor(
            Kind::Timelock,
            &owner,
            None,
            None,
            Some(41),
            AddressNetwork::Development
        )
        .is_ok()
    );
    assert!(
        create_descriptor(
            Kind::Timelock,
            &owner,
            None,
            Some(&"00".repeat(32)),
            Some(41),
            AddressNetwork::Development
        )
        .is_err()
    );
    assert!(
        create_descriptor(
            Kind::Timelock,
            &owner,
            None,
            None,
            Some(41),
            AddressNetwork::Mainnet
        )
        .is_err()
    );
    assert!(
        create_descriptor(
            Kind::Hashlock,
            &owner,
            None,
            Some(&"AA".repeat(32)),
            None,
            AddressNetwork::Development
        )
        .is_err()
    );
}
#[test]
fn imported_descriptors_require_exact_bounded_canonical_bytes() {
    let lock = NativeLock::Timelock {
        owner: SpendLock::BURN,
        not_before_height: 41,
    };
    let value = hex::encode(lock.canonical_bytes());
    assert_eq!(parse_descriptor(&value).unwrap(), lock);
    assert!(parse_descriptor(&(value + "00")).is_err());
    assert!(parse_descriptor(&"00".repeat(MAX_NATIVE_LOCK_DESCRIPTOR_BYTES + 1)).is_err());
}
