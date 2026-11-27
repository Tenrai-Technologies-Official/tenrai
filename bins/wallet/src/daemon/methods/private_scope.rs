//! Caller-persisted archive identity is checked before private planning or any prover work.
use super::*;
type Fields = (Option<String>, Option<u32>, Option<String>, Option<bool>);
pub(super) fn check(
    wallet: &crate::private::PrivateWallet,
    id: Option<&str>,
    fields: Fields,
) -> Result<(), Fault> {
    let scope = RequestScope::from_fields(id, fields.0, fields.1, fields.2, fields.3)
        .map_err(Fault::invalid)?;
    let journal = wallet.operational_journal()?;
    journal
        .check_private_scope(id, scope.as_ref())
        .map_err(Fault::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fields() -> serde_json::Value {
        serde_json::json!({"request_id":"private-7","expected_request_archive_id":"ab".repeat(32),
            "expected_account":7,"expected_chain_id":"cd".repeat(48),"recovery_only":true})
    }
    #[test]
    fn all_private_rpc_entry_points_accept_complete_scope_without_loosening_unknown_fields() {
        let mut enter = fields();
        enter["amount"] = serde_json::json!("1");
        let enter: private_queries::PrivateEnterParams = serde_json::from_value(enter).unwrap();
        assert_eq!(enter.expected_account, Some(7));
        assert_eq!(enter.recovery_only, Some(true));
        let mut transfer = fields();
        transfer["amount"] = serde_json::json!("1");
        transfer["to"] = serde_json::json!("owner");
        let transfer: private_queries::PrivateTransferParams =
            serde_json::from_value(transfer).unwrap();
        assert_eq!(
            transfer.expected_request_archive_id.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        let mut exit = fields();
        exit["notes"] = serde_json::json!([1]);
        exit["to"] = serde_json::json!("owner");
        let exit: private_queries::PrivateExitParams = serde_json::from_value(exit).unwrap();
        assert_eq!(
            exit.expected_chain_id.as_deref(),
            Some("cd".repeat(48).as_str())
        );
        let retry: private_pending::PrivateRetryParams = serde_json::from_value(fields()).unwrap();
        assert_eq!(retry.expected_account, Some(7));
        let mut bad = fields();
        bad["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<private_pending::PrivateRetryParams>(bad).is_err());
    }
}
