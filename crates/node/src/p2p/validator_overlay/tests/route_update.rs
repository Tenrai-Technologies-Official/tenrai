use super::*;

fn update(size: usize) -> RouteUpdate {
    let mut wants = Members::default();
    wants.insert(size - 1);
    RouteUpdate {
        validator_set_id: Hash384([7; 48]),
        sequence: 9,
        state: RouteState {
            reach: (0..size).map(|index| index as u8).collect(),
            wants,
            aggregates: true,
        },
    }
}

#[test]
fn updates_round_trip_up_to_the_largest_committee() {
    for size in [1, 4, 64, 65, 128, 205, 255, MAX_ROUTED_MEMBERS] {
        let update = update(size);
        let bytes = update.encode();
        assert!(bytes.len() <= MAX_ROUTE_UPDATE_BYTES);
        assert_eq!(RouteUpdate::decode(&bytes).unwrap(), update);
    }
}

#[test]
fn malformed_updates_are_rejected() {
    let bytes = update(4).encode();
    let mut wrong_version = bytes.clone();
    wrong_version[0] = 2;
    let mut extra_member = bytes.clone();
    extra_member[HEADER_BYTES + 4 + 7] = 0b1_0000;
    let mut flag = bytes.clone();
    *flag.last_mut().unwrap() = 2;

    for bytes in [
        wrong_version,
        extra_member,
        flag,
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.as_slice(), &[0]].concat(),
    ] {
        assert!(RouteUpdate::decode(&bytes).is_err());
    }
}

#[test]
fn wide_route_masks_reject_non_members_and_truncation() {
    let bytes = update(129).encode();
    for size in [0u16, 64, 257, u16::MAX] {
        let mut bad = bytes.clone();
        bad[57..59].copy_from_slice(&size.to_be_bytes());
        assert!(RouteUpdate::decode(&bad).is_err());
    }
    let mut bad = bytes.clone();
    bad[HEADER_BYTES + 1 + 129 + 24] = 0x80;
    assert!(RouteUpdate::decode(&bad).is_err());
    for end in 0..bytes.len() {
        assert!(RouteUpdate::decode(&bytes[..end]).is_err());
    }
}
