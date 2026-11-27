use super::*;

fn difficulty(value: &str) -> ShareDifficulty {
    ShareDifficulty::parse_decimal(value).unwrap()
}

#[test]
fn difficulty_one_accepts_every_hash() {
    assert_eq!(target_for(&ShareDifficulty::one()), [u8::MAX; 32]);
    assert_eq!(difficulty_of(&[u8::MAX; 32]), ShareDifficulty::one());
    assert_eq!(
        ShareDifficulty::parse_decimal("0.5"),
        Err(DifficultyParseError::BelowOne)
    );
}

#[test]
fn integer_difficulties_keep_their_exact_targets() {
    for value in ["2", "16", "1024", "65536"] {
        let requested = difficulty(value);
        assert_eq!(difficulty_of(&target_for(&requested)), requested, "{value}");
    }
}

#[test]
fn target_round_trips_never_become_harder() {
    for target in [[0xff; 32], [0x7f; 32], [0x01; 32], [0; 32], {
        let mut value = [0xff; 32];
        value[0] = 0x0f;
        value
    }] {
        let recovered = target_for(&difficulty_of(&target));
        assert!(recovered >= target, "{}", hex::encode(target));
    }
}

#[test]
fn decimal_input_rounds_toward_the_harder_target() {
    let exact = difficulty("16");
    let fraction = difficulty("16.00000000001");
    assert!(fraction > exact);
    assert!(target_for(&fraction) < target_for(&exact));
    assert_eq!(difficulty("1e3"), ShareDifficulty::from_u64(1_000));
}

#[test]
fn target_boundaries_are_defined() {
    assert_eq!(target_for(&ShareDifficulty::maximum()), [0; 32]);
    assert_eq!(difficulty_of(&[0; 32]), ShareDifficulty::maximum());
    assert_eq!(
        ShareDifficulty::parse_decimal("1e100"),
        Err(DifficultyParseError::TooLarge)
    );
    assert_eq!(
        ShareDifficulty::parse_positive_decimal("0"),
        Err(DifficultyParseError::Invalid)
    );
    assert_eq!(
        ShareDifficulty::parse_decimal(&"1".repeat(257)),
        Err(DifficultyParseError::TooLarge)
    );
}

#[test]
fn values_are_printed_with_units() {
    assert_eq!(format_difficulty(&difficulty("12.5")), "12.50");
    assert_eq!(format_difficulty(&difficulty("2500")), "2.50k");
    assert_eq!(format_difficulty(&difficulty("3200000000")), "3.20G");
    assert_eq!(format_scaled(12.5), "12.50");
    assert_eq!(format_scaled(-0.0), "0.00");
    assert_eq!(format_scaled(2_500.0), "2.50k");
}
