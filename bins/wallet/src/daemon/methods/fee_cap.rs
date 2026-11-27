//! An estimate is advisory; the canonical planned fee is capped before any signing.
use super::{Doc, Fault, Session, trai};
use tenrai_wallet::Plan;

pub(crate) fn parse_maximum(value: Option<&str>) -> Result<Option<u128>, Fault> {
    value
        .map(|value| {
            tenrai_primitives::parse_trai_amount(value.trim()).map_err(|_| {
                Fault::invalid("max_fee must be a nonnegative TRAI string with at most 8 decimals")
            })
        })
        .transpose()
}
pub(crate) fn check_planned_fee(plan: &Plan, maximum: Option<u128>) -> Result<(), Fault> {
    if let Some(maximum) = maximum
        && plan.fee > maximum
    {
        return Err(Fault::new(
            -32000,
            &format!(
                "the planned fee {} TRAI exceeds max_fee {} TRAI",
                trai(plan.fee),
                trai(maximum)
            ),
        ));
    }
    Ok(())
}
pub(crate) fn finish_budget(
    session: &Session,
    request: Option<&str>,
    plan: &Plan,
    maximum: Option<u128>,
) -> Result<Option<Doc>, Fault> {
    if let (Some(request), Some(maximum)) = (request, maximum)
        && plan.fee > maximum
    {
        // aux() returns only after the sealed row and its independent marker are acknowledged.
        return Ok(Some(
            session.reject_public_budget(request, plan.fee, maximum)?,
        ));
    }
    check_planned_fee(plan, maximum)?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decimal_caps_are_exact_and_never_round_or_wrap() {
        assert_eq!(
            parse_maximum(Some("0")).unwrap_or_else(|e| panic!("{}", e.message)),
            Some(0)
        );
        assert_eq!(
            parse_maximum(Some(" 1.00000000 ")).unwrap_or_else(|e| panic!("{}", e.message)),
            Some(100_000_000)
        );
        assert_eq!(
            parse_maximum(None).unwrap_or_else(|e| panic!("{}", e.message)),
            None
        );
        for value in [
            "-1",
            "nan",
            "0.000000001",
            "340282366920938463463374607431768211456",
        ] {
            assert!(parse_maximum(Some(value)).is_err(), "{value}");
        }
    }
}
