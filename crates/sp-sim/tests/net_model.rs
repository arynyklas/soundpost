//! The simulated network: per-link drop, duplicate, reorder, delay and partition.

use std::collections::BTreeSet;

use sp_sim::{Clock, Delivery, Mono, NetConfig, Seed, SimClock, SimNet, Trace, Wall};

fn make_net(config: NetConfig, seed: u64) -> (SimNet, SimClock) {
    let clock = SimClock::new(Wall::from_nanos(0));
    let trace = Trace::new(clock.clone());
    (SimNet::new(config, Seed(seed), clock.clone(), trace), clock)
}

/// Delivers everything in flight in delivery order, moving the clock to each due time.
fn drain(net: &mut SimNet, clock: &SimClock) -> Vec<Delivery> {
    let mut out = Vec::new();
    while let Some(d) = net.pop_next() {
        clock.advance_to(d.due);
        out.push(d);
    }
    out
}

fn route(d: &Delivery) -> (u32, u32) {
    (d.from, d.to)
}

// obligation: I-sim-9
#[test]
fn a_partition_drops_only_the_cut_links() {
    let (mut net, clock) = make_net(NetConfig::default(), 1);
    // Node 1 is cut off from nodes 2 and 3, in both directions; 2 and 3 still talk.
    net.partition(&[1], &[2, 3]);
    for (from, to) in [(1, 2), (2, 1), (1, 3), (3, 1), (2, 3), (3, 2)] {
        net.send(from, to, vec![from as u8, to as u8]);
    }
    let got: BTreeSet<(u32, u32)> = drain(&mut net, &clock).iter().map(route).collect();
    assert_eq!(got, BTreeSet::from([(2, 3), (3, 2)]));

    // Healed, every link carries again.
    net.heal_all();
    for (from, to) in [(1, 2), (2, 1), (1, 3)] {
        net.send(from, to, vec![]);
    }
    let got: BTreeSet<(u32, u32)> = drain(&mut net, &clock).iter().map(route).collect();
    assert_eq!(got, BTreeSet::from([(1, 2), (2, 1), (1, 3)]));
}

// obligation: I-sim-9
#[test]
fn an_asymmetric_partition_cuts_one_direction_only() {
    let (mut net, clock) = make_net(NetConfig::default(), 1);
    net.cut(1, 2);
    net.send(1, 2, b"lost".to_vec());
    net.send(2, 1, b"kept".to_vec());
    net.send(1, 3, b"other".to_vec());
    let got = drain(&mut net, &clock);
    let routes: BTreeSet<(u32, u32)> = got.iter().map(route).collect();
    assert_eq!(routes, BTreeSet::from([(2, 1), (1, 3)]));

    net.heal(1, 2);
    net.send(1, 2, b"again".to_vec());
    assert_eq!(drain(&mut net, &clock).len(), 1);
}

// obligation: I-sim-9
#[test]
fn a_message_in_flight_when_its_link_is_cut_is_dropped() {
    let cfg = NetConfig {
        min_delay_ns: 5_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(cfg, 1);
    net.send(1, 2, b"a".to_vec());
    net.send(1, 3, b"b".to_vec());
    net.cut(1, 2);
    let got = drain(&mut net, &clock);
    assert_eq!(got.iter().map(route).collect::<Vec<_>>(), [(1, 3)]);
}

// obligation: I-sim-9
#[test]
fn per_link_drop_duplicate_and_delay_are_configurable() {
    // Everything dropped on the default links, a perfect override on one link.
    let lossy = NetConfig {
        drop_ppm: 1_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(lossy, 1);
    net.set_link(4, 5, NetConfig::default());
    for _ in 0..10 {
        net.send(1, 2, vec![1]);
        net.send(4, 5, vec![2]);
    }
    let got = drain(&mut net, &clock);
    assert_eq!(got.len(), 10);
    assert!(got.iter().all(|d| route(d) == (4, 5)));

    // Duplicated with certainty: two identical copies per send.
    let dup = NetConfig {
        duplicate_ppm: 1_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(dup, 1);
    net.send(1, 2, b"twice".to_vec());
    let got = drain(&mut net, &clock);
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|d| d.payload == b"twice"));

    // A fixed delay with no jitter: due exactly `min_delay` after the send.
    let slow = NetConfig {
        min_delay_ns: 7_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(slow, 1);
    clock.advance_to(Mono::from_nanos(1_000));
    net.send(1, 2, vec![]);
    let got = drain(&mut net, &clock);
    assert_eq!(got[0].sent_at, Mono::from_nanos(1_000));
    assert_eq!(got[0].due, Mono::from_nanos(1_000 + 7_000_000));
    assert_eq!(clock.now_mono().as_nanos(), 1_000 + 7_000_000);

    // A partial drop rate drops some and keeps some.
    let half = NetConfig {
        drop_ppm: 500_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(half, 9);
    for i in 0..400u32 {
        net.send(1, 2, i.to_le_bytes().to_vec());
    }
    let kept = drain(&mut net, &clock).len();
    assert!((100..300).contains(&kept), "kept {kept} of 400");
}

// obligation: I-sim-9
#[test]
fn jitter_reorders_messages_and_no_jitter_keeps_them_in_order() {
    let ordered = NetConfig {
        min_delay_ns: 1_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(ordered, 3);
    for i in 0..20u8 {
        net.send(1, 2, vec![i]);
    }
    let got: Vec<u8> = drain(&mut net, &clock)
        .iter()
        .map(|d| d.payload[0])
        .collect();
    assert_eq!(got, (0..20).collect::<Vec<u8>>(), "a fixed delay is FIFO");

    let jittery = NetConfig {
        min_delay_ns: 1_000_000,
        jitter_ns: 10_000_000,
        ..NetConfig::default()
    };
    let mut reordered = 0;
    for seed in 0..50 {
        let (mut net, clock) = make_net(jittery.clone(), seed);
        for i in 0..20u8 {
            net.send(1, 2, vec![i]);
        }
        let got = drain(&mut net, &clock);
        assert_eq!(got.len(), 20);
        let dues: Vec<Mono> = got.iter().map(|d| d.due).collect();
        assert!(
            dues.windows(2).all(|w| w[0] <= w[1]),
            "delivered in due order"
        );
        assert!(
            got.iter().all(|d| {
                let delay = d.due.as_nanos() - d.sent_at.as_nanos();
                (1_000_000..=11_000_000).contains(&delay)
            }),
            "every delay is within [min, min + jitter]"
        );
        if got.iter().map(|d| d.payload[0]).collect::<Vec<_>>() != (0..20).collect::<Vec<u8>>() {
            reordered += 1;
        }
    }
    assert!(reordered > 40, "jitter reorders: {reordered} of 50 seeds");

    // Explicit reordering: a fraction of messages is held back.
    let held = NetConfig {
        min_delay_ns: 1_000_000,
        reorder_ppm: 500_000,
        reorder_delay_ns: 50_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(held, 4);
    for i in 0..40u8 {
        net.send(1, 2, vec![i]);
    }
    let got: Vec<u8> = drain(&mut net, &clock)
        .iter()
        .map(|d| d.payload[0])
        .collect();
    assert_eq!(got.len(), 40);
    assert_ne!(
        got,
        (0..40).collect::<Vec<u8>>(),
        "held-back messages arrive late"
    );
}

// obligation: I-sim-9
#[test]
fn the_same_seed_gives_the_same_deliveries() {
    let cfg = NetConfig {
        min_delay_ns: 1_000_000,
        jitter_ns: 9_000_000,
        drop_ppm: 100_000,
        duplicate_ppm: 100_000,
        reorder_ppm: 100_000,
        reorder_delay_ns: 20_000_000,
    };
    let run = |seed: u64| -> Vec<(u32, u32, Vec<u8>, u64)> {
        let (mut net, clock) = make_net(cfg.clone(), seed);
        for i in 0..60u8 {
            net.send(1 + (i as u32 % 3), 4, vec![i]);
        }
        drain(&mut net, &clock)
            .into_iter()
            .map(|d| (d.from, d.to, d.payload, d.due.as_nanos()))
            .collect()
    };
    assert_eq!(run(11), run(11));
    assert_ne!(run(11), run(12));
}

// obligation: I-sim-9
#[test]
fn cutting_a_link_loses_what_is_in_flight_on_it_even_if_it_is_healed_at_once() {
    let cfg = NetConfig {
        min_delay_ns: 5_000_000,
        ..NetConfig::default()
    };
    let (mut net, clock) = make_net(cfg, 1);
    net.send(1, 2, b"cut".to_vec());
    net.send(1, 3, b"kept".to_vec());
    net.cut(1, 2);
    net.heal(1, 2);
    let got = drain(&mut net, &clock);
    assert_eq!(got.iter().map(route).collect::<Vec<_>>(), [(1, 3)]);

    // Messages sent after the heal travel again.
    net.send(1, 2, b"after".to_vec());
    assert_eq!(drain(&mut net, &clock).len(), 1);
}
