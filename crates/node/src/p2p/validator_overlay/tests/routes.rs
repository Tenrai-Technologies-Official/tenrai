use super::*;

fn mesh(size: usize, links: &[(usize, usize)]) -> Vec<RouteTable> {
    let mut tables = (0..size)
        .map(|local| RouteTable::new(local, size).unwrap())
        .collect::<Vec<_>>();
    for (left, right) in links {
        tables[*left].link_up(*right);
        tables[*right].link_up(*left);
    }
    converge(&mut tables);
    tables
}

fn converge(tables: &mut [RouteTable]) {
    for _ in 0..64 {
        let mut changed = false;
        for from in 0..tables.len() {
            for to in tables[from].links().iter().collect::<Vec<_>>() {
                let state = tables[from].state_for(to);
                if tables[to].reports[from].as_ref() != Some(&state) {
                    tables[to].report(from, state);
                    changed = true;
                }
            }
        }
        if !changed {
            return;
        }
    }
    panic!("routes did not settle");
}

fn cut(tables: &mut [RouteTable], left: usize, right: usize) {
    tables[left].link_down(right);
    tables[right].link_down(left);
    converge(tables);
}

fn members(indexes: &[usize]) -> Members {
    let mut members = Members::default();
    for index in indexes {
        members.insert(*index);
    }
    members
}

#[test]
fn a_full_mesh_forwards_nothing() {
    let tables = mesh(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]);

    for table in &tables {
        assert!(table.missing().is_empty());
        for origin in 0..4 {
            assert!(table.upstreams(origin).is_empty());
            assert!(table.forward_to(Some(origin), None).is_empty());
        }
        assert!(table.forward_to(None, None).is_empty());
    }
}

#[test]
fn two_unreachable_validators_hear_each_other_through_two_neighbours() {
    let tables = mesh(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]);

    assert_eq!(tables[2].reach(3), 2);
    assert_eq!(tables[2].upstreams(3).len(), FORWARD_PATHS);
    assert_eq!(tables[3].upstreams(2).len(), FORWARD_PATHS);
    assert_eq!(tables[0].forward_to(Some(3), Some(3)), members(&[2]));
    assert_eq!(tables[1].forward_to(Some(2), Some(2)), members(&[3]));
    assert_eq!(tables[0].forward_to(Some(1), Some(1)), Members::default());
    assert_eq!(tables[0].forward_to(None, Some(1)), members(&[2, 3]));
    assert_eq!(tables[2].state_for(0).reach[3], UNREACHABLE);
    assert_eq!(tables[0].state_for(2).reach[3], 1);
    assert!(tables[0].state_for(2).wants.is_empty());
}

#[test]
fn messages_cross_several_hops() {
    let mut tables = mesh(5, &[(0, 1), (1, 2), (2, 3), (3, 4)]);

    assert_eq!(tables[0].reach(4), 4);
    assert_eq!(tables[0].upstreams(4), &[1]);
    assert_eq!(tables[2].forward_to(Some(4), Some(3)), members(&[1]));
    assert_eq!(tables[2].forward_to(Some(0), Some(1)), members(&[3]));

    cut(&mut tables, 2, 3);
    assert_eq!(tables[0].reach(4), UNREACHABLE);
    assert!(tables[0].upstreams(4).is_empty());
    assert_eq!(tables[4].reach(0), UNREACHABLE);
}

#[test]
fn a_lost_neighbour_is_replaced() {
    let mut tables = mesh(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]);

    cut(&mut tables, 0, 2);
    assert_eq!(tables[2].upstreams(3), &[1]);
    assert_eq!(tables[2].reach(0), 2);
    assert_eq!(tables[1].forward_to(Some(0), Some(0)), members(&[2]));

    tables[0].link_up(2);
    tables[2].link_up(0);
    converge(&mut tables);
    assert_eq!(tables[2].upstreams(3).len(), 2);
    assert_eq!(tables[2].reach(0), 1);
}

#[test]
fn routes_never_point_back_and_forth() {
    let tables = mesh(6, &[(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 0)]);

    for table in &tables {
        for origin in 0..6 {
            for upstream in table.upstreams(origin) {
                assert!(
                    !tables[*upstream].upstreams(origin).contains(&table.local()),
                    "{} and {upstream} wait for each other",
                    table.local()
                );
            }
        }
    }
}

#[test]
fn a_member_too_far_away_is_unreachable() {
    let links = (0..8).map(|index| (index, index + 1)).collect::<Vec<_>>();
    let tables = mesh(9, &links);

    assert_eq!(tables[0].reach(6), 6);
    assert_eq!(tables[0].reach(7), UNREACHABLE);
    assert!(tables[0].upstreams(8).is_empty());
}

#[test]
fn slow_neighbours_are_asked_last() {
    let mut tables = mesh(5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);

    tables[0].observe_rtt(1, Duration::from_millis(400));
    tables[0].observe_rtt(2, Duration::from_millis(20));
    tables[0].observe_rtt(3, Duration::from_millis(30));
    assert_eq!(
        members(tables[0].upstreams(4)),
        members(&[2, 3]),
        "the 400 ms neighbour is only a spare"
    );

    cut(&mut tables, 0, 3);
    assert_eq!(members(tables[0].upstreams(4)), members(&[1, 2]));
}

#[test]
fn one_slow_ping_does_not_move_the_forwarding() {
    let mut tables = mesh(5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);
    tables[0].observe_rtt(1, Duration::from_millis(25));
    tables[0].observe_rtt(2, Duration::from_millis(20));
    tables[0].observe_rtt(3, Duration::from_millis(30));
    let settled = members(tables[0].upstreams(4));
    assert!(settled.contains(1));

    tables[0].observe_rtt(1, Duration::from_millis(300));
    assert_eq!(members(tables[0].upstreams(4)), settled);

    tables[0].observe_rtt(1, Duration::from_millis(300));
    assert_eq!(
        members(tables[0].upstreams(4)),
        members(&[2, 3]),
        "a link that stays slow is replaced"
    );
}

#[test]
fn forwarding_work_is_spread_over_equal_neighbours() {
    let mut links = Vec::new();
    for public in 0..6 {
        for other in public + 1..12 {
            links.push((public, other));
        }
    }
    let tables = mesh(12, &links);

    let mut load = [0_usize; 6];
    for table in &tables[6..] {
        for origin in 6..12 {
            for upstream in table.upstreams(origin) {
                load[*upstream] += 1;
            }
        }
    }
    let total = load.iter().sum::<usize>();
    assert_eq!(total, 6 * 5 * FORWARD_PATHS);
    assert!(
        load.iter().all(|count| *count > 0),
        "every reachable validator takes a share: {load:?}"
    );
}

#[test]
fn inbound_budgets_follow_what_a_neighbour_forwards() {
    let tables = mesh(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]);

    assert_eq!(tables[2].sources_through(0), 3);
    assert_eq!(tables[0].sources_through(2), 1);
}

#[test]
fn reports_cannot_name_members_outside_the_committee() {
    let mut table = RouteTable::new(0, 3).unwrap();
    table.link_up(1);
    table.report(
        1,
        RouteState {
            reach: vec![1, 0],
            wants: Members::below(MAX_ROUTED_MEMBERS),
            aggregates: true,
        },
    );

    assert_eq!(table.forward_to(Some(2), None), members(&[1]));
    assert!(table.forward_to(Some(40), None).is_empty());
    assert_eq!(table.reach(2), UNREACHABLE);
    assert!(RouteTable::new(3, 3).is_none());
    assert!(RouteTable::new(0, MAX_ROUTED_MEMBERS + 1).is_none());
}
