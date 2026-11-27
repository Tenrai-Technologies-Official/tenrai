use crate::{
    AddressEvent, AddressEventKind, ApiVersion, AtomAmount, Hash384Hex, OutPointDto, UtxoCursor,
    UtxoSource,
};
use serde::{Deserialize, Serialize};

/// An independently observed address watermark; request order defines response owner order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHistoryRange {
    pub address: String,
    pub after_height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHistoryRangesRequest {
    pub api_version: ApiVersion,
    pub at_height: u64,
    pub addresses: Vec<AddressHistoryRange>,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

/// The wire shape is flat. Explicit fields preserve strict unknown-field decoding without
/// combining serde(flatten) with deny_unknown_fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHistoryRangeEvent {
    pub address: String,
    pub finalized_height: u64,
    pub kind: AddressEventKind,
    pub outpoint: OutPointDto,
    pub amount: AtomAmount,
    pub source: UtxoSource,
    pub transaction_id: Option<Hash384Hex>,
}

impl AddressHistoryRangeEvent {
    pub fn new(address: String, event: AddressEvent) -> Self {
        Self {
            address,
            finalized_height: event.finalized_height,
            kind: event.kind,
            outpoint: event.outpoint,
            amount: event.amount,
            source: event.source,
            transaction_id: event.transaction_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHistoryRangesPage {
    pub api_version: ApiVersion,
    pub at_height: u64,
    /// Availability watermark, not a moving target for the client's finite scan.
    pub indexed_height: u64,
    pub history_from: u64,
    pub events: Vec<AddressHistoryRangeEvent>,
    /// Cumulative fully traversed prefix of the original request's canonical addresses.
    pub completed: Vec<String>,
    pub next_cursor: Option<UtxoCursor>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn batch_events_have_a_strict_flat_wire_shape() {
        let event = json!({"address":"t1fixture","finalized_height":4,"kind":"received",
            "outpoint":{"transaction_id":"00".repeat(48),"output_index":0},"amount":"7","source":"regular","transaction_id":null});
        let flat: AddressHistoryRangeEvent = serde_json::from_value(event.clone()).unwrap();
        assert_eq!(serde_json::to_value(&flat).unwrap(), event);
        let nested = json!({"address":"t1fixture","event":event});
        assert!(serde_json::from_value::<AddressHistoryRangeEvent>(nested).is_err());
    }
    #[test]
    fn malformed_cursor_text_stays_transport_data_for_the_routes_explicit400_validator() {
        let request: AddressHistoryRangesRequest =
            serde_json::from_value(json!({"api_version":1,"at_height":0,
            "addresses":[{"address":"t1fixture","after_height":0}],"cursor":"not-hex"}))
            .unwrap();
        assert_eq!(request.cursor.as_deref(), Some("not-hex"));
        assert!(
            serde_json::from_value::<AddressHistoryRangesRequest>(
                json!({"api_version":1,"at_height":0,
            "addresses":[{"address":"t1fixture","after_height":0}],"claim_complete":true})
            )
            .is_err()
        );
    }
}
