use super::*;
use tenrai_client_api::{ApiVersion, AtomAmount, Hash384Hex, UtxoSource};
use tenrai_primitives::{Address, Hash384, SpendLock};

fn hash(marker: u8) -> Hash384Hex {
    Hash384Hex::new(Hash384([marker; 48]))
}

fn anchor(marker: u8) -> UtxoPageAnchor {
    UtxoPageAnchor {
        height: 10,
        cut_id: hash(marker),
        state_root: hash(marker.saturating_add(1)),
    }
}

fn address() -> String {
    Address::new(SpendLock::key_mldsa65([7; 40]).unwrap())
        .to_text(Network::Development.address_network())
}

fn page(anchor: UtxoPageAnchor, outpoints: &[(u8, u32)]) -> UtxoPage {
    UtxoPage {
        api_version: ApiVersion::V1,
        network: Network::Development,
        address: address(),
        anchor,
        utxos: outpoints
            .iter()
            .map(|&(id, index)| UtxoRecord {
                outpoint: OutPointDto {
                    transaction_id: hash(id),
                    output_index: index,
                },
                amount: AtomAmount::new(1),
                created_finalized_height: 10,
                source: UtxoSource::Regular,
            })
            .collect(),
        next_cursor: None,
    }
}

#[test]
fn rejects_a_duplicate_or_out_of_order_cross_page_outpoint() {
    let anchor = anchor(1);
    let mut state = PageState::default();
    accept_page(
        &mut state,
        &address(),
        Network::Development,
        None,
        page(anchor, &[(1, 0)]),
    )
    .unwrap();
    assert!(matches!(
        accept_page(
            &mut state,
            &address(),
            Network::Development,
            None,
            page(anchor, &[(1, 0)]),
        ),
        Err(FinalizedUtxoError::DuplicateOutpoint)
    ));

    let mut state = PageState::default();
    accept_page(
        &mut state,
        &address(),
        Network::Development,
        None,
        page(anchor, &[(2, 0)]),
    )
    .unwrap();
    assert!(matches!(
        accept_page(
            &mut state,
            &address(),
            Network::Development,
            None,
            page(anchor, &[(1, 0)]),
        ),
        Err(FinalizedUtxoError::OutpointsNotStrictlyOrdered)
    ));
}

#[test]
fn binds_the_first_page_to_the_expected_anchor() {
    let mut state = PageState::default();
    assert!(matches!(
        accept_page(
            &mut state,
            &address(),
            Network::Development,
            Some(anchor(2)),
            page(anchor(1), &[(1, 0)]),
        ),
        Err(FinalizedUtxoError::SnapshotMoved)
    ));
}

#[test]
fn rejects_a_page_from_another_network() {
    let mut state = PageState::default();
    assert!(matches!(
        accept_page(
            &mut state,
            &address(),
            Network::Testnet,
            None,
            page(anchor(1), &[(1, 0)]),
        ),
        Err(FinalizedUtxoError::Network)
    ));
}
