use super::*;

#[test]
fn parses_trai_without_rounding() {
    assert_eq!(parse_trai_amount("1.25"), Ok(125_000_000));
    assert_eq!(parse_trai_amount("0.00000001"), Ok(1));
    assert_eq!(format_trai_amount(125_000_000), "1.25000000");
    assert_eq!(parse_trai_amount("200000000"), Ok(20_000_000_000_000_000));
}

#[test]
fn rejects_ambiguous_or_lossy_amounts() {
    assert_eq!(parse_trai_amount("01"), Err(AmountParseError::Decimal));
    assert_eq!(parse_trai_amount("1."), Err(AmountParseError::Decimal));
    assert_eq!(
        parse_trai_amount("1.000000001"),
        Err(AmountParseError::Precision)
    );
    assert_eq!(parse_atomic_amount("01"), Err(AmountParseError::Decimal));
    assert_eq!(
        parse_trai_amount(&u128::MAX.to_string()),
        Err(AmountParseError::Overflow)
    );
}
