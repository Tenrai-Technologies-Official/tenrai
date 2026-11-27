use super::*;
use tenrai_primitives::{Address, SpendLock};
fn address(marker: u8) -> String {
    Address::new(SpendLock::key_mldsa65([marker; 40]).unwrap()).to_text(AddressNetwork::Development)
}
fn digest(intent: PublicIntent) -> String {
    intent.fingerprint(Hash384([1; 48]), 0).unwrap()
}
#[test]
fn equivalent_cli_and_daemon_semantics_have_one_canonical_fingerprint() {
    let address = address(7);
    let uri = super::super::recipient(&address, AddressNetwork::Development)
        .unwrap()
        .to_payment_uri(AddressNetwork::Development);
    let first = PublicIntent::send(
        AddressNetwork::Development,
        &address,
        "1",
        "0.010",
        &[1, 2],
        true,
        true,
    )
    .unwrap();
    let second = PublicIntent::send(
        AddressNetwork::Development,
        &format!(" {uri} "),
        "1.00000000",
        "0.01000000",
        &[1, 2],
        true,
        true,
    )
    .unwrap();
    assert_eq!(digest(first), digest(second));
    let batch1 = vec![
        format!("{}=1", address),
        format!("{}=2=hello", self::address(8)),
    ];
    let batch2 = vec![
        format!("{}=1.00000000", address),
        format!("{}=2.00000000=hello", self::address(8)),
    ];
    assert_eq!(
        digest(
            PublicIntent::many(
                AddressNetwork::Development,
                &batch1,
                "normal",
                &[],
                false,
                false
            )
            .unwrap()
        ),
        digest(
            PublicIntent::many(
                AddressNetwork::Development,
                &batch2,
                "normal",
                &[],
                false,
                false
            )
            .unwrap()
        )
    );
}
#[test]
fn every_money_or_delivery_change_alters_the_request_and_chain_account_are_bound() {
    let address = address(7);
    let make = |to: &str, amount: &str, fee: &str, payload: &[u8], subtract, compound| {
        PublicIntent::send(
            AddressNetwork::Development,
            to,
            amount,
            fee,
            payload,
            subtract,
            compound,
        )
        .unwrap()
    };
    let original = digest(make(&address, "1", "minimum", &[], false, false));
    for changed in [
        make(&self::address(8), "1", "minimum", &[], false, false),
        make(&address, "2", "minimum", &[], false, false),
        make(&address, "1", "priority", &[], false, false),
        make(&address, "1", "minimum", &[1], false, false),
        make(&address, "1", "minimum", &[], true, false),
        make(&address, "1", "minimum", &[], false, true),
    ] {
        assert_ne!(original, digest(changed));
    }
    let intent = make(&address, "1", "minimum", &[], false, false);
    assert_ne!(original, intent.fingerprint(Hash384([1; 48]), 1).unwrap());
    assert_ne!(original, intent.fingerprint(Hash384([2; 48]), 0).unwrap());
    let recipients = vec![format!("{}=1", address), format!("{}=2", self::address(8))];
    let mut reverse = recipients.clone();
    reverse.reverse();
    assert_ne!(
        digest(
            PublicIntent::many(
                AddressNetwork::Development,
                &recipients,
                "minimum",
                &[],
                false,
                false
            )
            .unwrap()
        ),
        digest(
            PublicIntent::many(
                AddressNetwork::Development,
                &reverse,
                "minimum",
                &[],
                false,
                false
            )
            .unwrap()
        )
    );
    assert_ne!(
        digest(PublicIntent::burn("1", "minimum").unwrap()),
        digest(PublicIntent::sweep(AddressNetwork::Development, None, "minimum").unwrap())
    );
}
#[test]
fn invalid_arguments_never_get_a_valid_fingerprint() {
    let address = address(7);
    for amount in ["0", "-1", "nan", "1.000000001"] {
        assert!(
            PublicIntent::send(
                AddressNetwork::Development,
                &address,
                amount,
                "minimum",
                &[],
                false,
                false
            )
            .is_err()
        );
    }
    assert!(
        PublicIntent::send(
            AddressNetwork::Development,
            &address,
            "1",
            "nan",
            &[],
            false,
            false
        )
        .is_err()
    );
    assert!(
        PublicIntent::send(
            AddressNetwork::Mainnet,
            &address,
            "1",
            "minimum",
            &[],
            false,
            false
        )
        .is_err()
    );
    assert!(
        PublicIntent::send(
            AddressNetwork::Development,
            &address,
            "1",
            "minimum",
            &vec![0; MAX_TRANSPARENT_PAYLOAD_BYTES + 1],
            false,
            false
        )
        .is_err()
    );
}

#[test]
fn an_exact_fee_cap_is_part_of_the_immutable_payment_request() {
    let make = || {
        PublicIntent::many(
            AddressNetwork::Development,
            &[format!("{}=1", address(7))],
            "normal",
            &[],
            false,
            false,
        )
        .unwrap()
    };
    let uncapped = digest(make());
    assert_eq!(uncapped, digest(make().with_fee_cap(None)));
    assert_ne!(uncapped, digest(make().with_fee_cap(Some(10))));
    assert_ne!(
        digest(make().with_fee_cap(Some(10))),
        digest(make().with_fee_cap(Some(11)))
    );
    assert_eq!(
        digest(make().with_fee_cap(Some(100_000_000))),
        digest(make().with_fee_cap(Some(parse_trai_amount("1.00000000").unwrap())))
    );
}
