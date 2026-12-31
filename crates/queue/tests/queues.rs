use queue::{control_law, ByteLimit, Codel, Fair, Kind, Pacing, Packet, Queue, PRIOMAP};

#[derive(Debug, Clone, Copy)]
struct Frame(u32, u32, u64, u64, u8);
fn packet(id: u32) -> Frame {
    Frame(id, 1000, 0, u64::MAX, 0)
}
impl Packet for Frame {
    fn bytes(&self) -> u32 {
        self.1
    }
    fn memory(&self) -> u32 {
        self.1 + 100
    }
    fn flow(&self) -> u32 {
        self.0
    }
    fn priority(&self) -> u32 {
        self.0
    }
    fn departure(&self) -> u64 {
        self.2
    }
    fn rate(&self) -> u64 {
        self.3
    }
    fn ecn(&self) -> u8 {
        self.4
    }
    fn mark_ce(&mut self) {
        self.4 = 3;
    }
}
#[test]
fn inverse_square_root() {
    for (n, delta) in [
        (1, 100_000_000),
        (2, 70_710_678),
        (3, 57_735_026),
        (4, 50_000_000),
        (25, 20_000_000),
    ] {
        assert_eq!(control_law(700, 100_000_000, n), 700 + delta);
    }
}
#[test]
fn persistent_delay() {
    for ecn in [false, true] {
        let mut q = Queue::new(
            Kind::Codel(Codel {
                ecn,
                ..Default::default()
            }),
            20,
        );
        for i in 0..12 {
            q.enqueue(Frame(i, 1000, 0, u64::MAX, 1), 0);
        }
        assert_eq!(q.dequeue(6_000_000).unwrap().0, 0);
        assert_eq!(q.dequeue(105_000_000).unwrap().0, 1);
        let head = q.peek(106_000_000).unwrap();
        assert_eq!(head.0, if ecn { 2 } else { 3 });
        assert_eq!(head.4, if ecn { 3 } else { 1 });
        assert_eq!(q.stats.packets, 2);
        assert_eq!(q.stats.drops + q.stats.marks, 1);
        q.dequeue(106_000_000);
        q.dequeue(206_000_000);
        assert_eq!(q.control().next, 276_710_678);
        assert_eq!(q.stats.drops + q.stats.marks, 2);
        while q.dequeue(500_000_000).is_some() {}
        assert!(!q.control().dropping);
    }
}
#[test]
fn limits_and_priority() {
    for (kind, limit) in [(Kind::Bfifo, 2001), (Kind::Pfifo, 2)] {
        let mut q = Queue::new(kind, limit);
        for i in 0..3 {
            q.enqueue(packet(i), 0);
        }
        assert_eq!(q.stats.drops, 1);
        assert_eq!(q.dequeue(0).unwrap().0, 0);
        assert_eq!(q.stats.backlog, 1000);
    }
    for kind in [
        Kind::PfifoFast,
        Kind::Prio {
            bands: 3,
            map: PRIOMAP,
        },
    ] {
        let mut q = Queue::new(kind, 10);
        for i in [1, 0, 6] {
            q.enqueue(packet(i), 0);
        }
        for i in [6, 0, 1] {
            assert_eq!(q.dequeue(0).unwrap().0, i);
        }
    }
    let mut q = Queue::new(Kind::Noqueue, 0);
    assert!(q.bypass(&packet(1)));
    q.enqueue(packet(1), 0);
    assert!(q.empty());
}
#[test]
fn share_by_byte() {
    let mut q = Queue::new(
        Kind::FqCodel(Fair {
            quantum: 1000,
            ..Default::default()
        }),
        200,
    );
    for _ in 0..40 {
        q.enqueue(packet(1), 0);
        for _ in 0..2 {
            q.enqueue(Frame(2, 500, 0, u64::MAX, 0), 0);
        }
    }
    for _ in 0..40 {
        for i in [1, 2, 2] {
            assert_eq!(q.dequeue(0).unwrap().0, i);
        }
    }
    assert!(q.empty());
}
#[test]
fn fattest_loses() {
    let mut q = Queue::new(
        Kind::FqCodel(Fair {
            memory: 3300,
            ..Default::default()
        }),
        10,
    );
    for i in [1, 1, 1, 2] {
        q.enqueue(packet(i), 0);
    }
    assert_eq!(q.stats.overmemory, 2);
    assert_eq!(q.stats.memory, 2200);
    assert_eq!(q.dequeue(0).unwrap().0, 1);
    assert_eq!(q.dequeue(0).unwrap().0, 2);
}
#[test]
fn pace_and_horizon() {
    let mut q = Queue::new(
        Kind::Fq(Pacing {
            horizon: 5_000_000,
            ..Default::default()
        }),
        20,
    );
    let paced = Frame(1, 1000, 0, 1_000_000, 0);
    q.enqueue(paced, 0);
    q.dequeue(0).unwrap();
    q.enqueue(paced, 200);
    q.enqueue(packet(2), 200);
    assert_eq!(q.dequeue(200).unwrap().0, 2);
    assert!(q.dequeue(300).is_none());
    assert_eq!(q.deadline(), Some(1_000_000));
    q.dequeue(1_000_000).unwrap();
    for at in [7_000_000, 5_000_000, 3_000_000] {
        q.enqueue(Frame(3, 100, at, u64::MAX, 0), 1_000_000);
    }
    assert_eq!(q.stats.horizon_drops, 1);
    assert!(q.peek(2_999_999).is_none());
    assert_eq!(q.dequeue(3_000_000).unwrap().2, 3_000_000);
    assert_eq!(q.dequeue(5_000_000).unwrap().2, 5_000_000);
}
#[test]
fn bucket_20_mbit() {
    let mut q = Queue::new(
        Kind::Tbf {
            rate: 2_500_000,
            burst: 2000,
        },
        3000,
    );
    for i in 0..4 {
        q.enqueue(packet(i), 0);
    }
    assert_eq!(q.stats.drops, 1);
    for _ in 0..2 {
        q.dequeue(0).unwrap();
    }
    assert!(q.peek(399_999).is_none());
    assert_eq!(q.deadline(), Some(400_000));
    for _ in 0..3 {
        assert_eq!(q.peek(400_000).unwrap().0, 2);
    }
    assert_eq!(q.stats.packets, 2);
    q.dequeue(400_000).unwrap();
    assert!(q.empty());
}

/// A budget with nothing to keep it above what completions ask for.
fn free_limit() -> ByteLimit {
    let mut limit = ByteLimit::default();
    limit.bound(0, 1 << 20);
    limit.set(0);
    limit
}

#[test]
fn completion_grows_limit() {
    let mut b = free_limit();
    b.sent(1500);
    assert!(!b.available());
    b.completed(1500, 1);
    b.sent(1500);
    assert!(b.available());
    b.sent(1500);
    assert!(!b.available());
}

#[test]
fn bypass_follows_the_selected_band() {
    let mut root = Queue::<Frame>::new(
        Kind::Prio {
            bands: 3,
            map: PRIOMAP,
        },
        100,
    );
    root.replace(
        0,
        Queue::new(
            Kind::Tbf {
                rate: 1000,
                burst: 1500,
            },
            3000,
        ),
    );
    assert!(!root.bypass(&packet(6)));
    assert!(root.bypass(&packet(0)));
    root.sent_direct(&packet(0));
    assert!(root.empty());
    assert_eq!(root.stats.packets, 1);
    assert_eq!(root.children()[1].stats.bytes, 1000);
    assert_eq!(root.children()[0].stats.bytes, 0);
}

#[test]
fn capped_departure_and_weighted_bands() {
    let mut q = Queue::new(
        Kind::Fq(Pacing {
            horizon: 100,
            drop_late: false,
            weights: [2000, 1000, 1000],
            ..Default::default()
        }),
        100,
    );
    q.enqueue(Frame(2, 1000, 1000, u64::MAX, 0), 0);
    assert!(q.dequeue(99).is_none());
    assert_eq!(q.deadline(), Some(100));
    assert_eq!(q.stats.horizon_caps, 1);
    q.dequeue(100).unwrap();
    for _ in 0..6 {
        for id in [6, 0, 1] {
            q.enqueue(packet(id), 101);
        }
    }
    for id in [6, 6, 0, 1, 6, 6, 0, 1] {
        assert_eq!(q.dequeue(101).unwrap().0, id);
    }
}

#[test]
fn completion_remembers_excess_over_the_old_limit() {
    let mut b = free_limit();
    b.sent(1500);
    b.completed(1500, 0);
    assert_eq!(b.limit(), 1500);
    b.sent(500);
    b.completed(500, 1);
    assert_eq!(b.limit(), 3500);
}

#[test]
fn slack_shrinks_the_limit_down_to_its_floor() {
    let mut limit = ByteLimit::default();
    let floor = limit.limit();
    limit.set(4 * floor);
    for (start, left) in [(0, 4 * floor), (limit.hold, floor), (2 * limit.hold, floor)] {
        limit.sent(4500);
        for after in 0..3 {
            limit.completed(1500, start + after);
        }
        assert_eq!(limit.limit(), left, "at {start} ns");
    }
    limit.bound(0, floor / 2);
    assert_eq!(limit.limit(), floor / 2);
}

#[test]
fn immediate_refill_waits_behind_busy_flows() {
    for kind in [
        Kind::FqCodel(Fair {
            quantum: 1000,
            ..Default::default()
        }),
        Kind::Fq(Pacing {
            initial: 1000,
            quantum: 1000,
            map: [0; 16],
            ..Default::default()
        }),
    ] {
        let mut q = Queue::new(kind, 300);
        for _ in 0..100 {
            q.enqueue(packet(1), 0);
            q.enqueue(packet(2), 0);
        }
        q.enqueue(packet(3), 0);
        let mut counts = [0; 3];
        for _ in 0..270 {
            let id = q.dequeue(0).unwrap().0;
            counts[id as usize - 1] += 1;
            if id == 3 {
                q.enqueue(packet(3), 0);
            }
        }
        assert_eq!(counts, [90; 3]);
    }
}

#[test]
fn idle_flow_remembers_control_and_credit() {
    let mut q = Queue::new(Kind::FqCodel(Fair::default()), 50);
    for _ in 0..20 {
        q.enqueue(packet(5), 0);
    }
    q.dequeue(6_000_000);
    q.dequeue(106_000_000);
    q.dequeue(206_000_000);
    while q.dequeue(207_000_000).is_some() {}
    q.enqueue(packet(5), 208_000_000);
    let (_, _, control, _) = q.classes().next().unwrap();
    assert_eq!(control.count, 2);
    assert_eq!(control.next, 276_710_678);
    assert!(!control.dropping);

    let mut q = Queue::new(
        Kind::Fq(Pacing {
            initial: 2500,
            quantum: 2000,
            refill_delay: 100,
            ..Default::default()
        }),
        10,
    );
    q.enqueue(packet(1), 0);
    q.dequeue(0);
    q.enqueue(packet(1), 99);
    assert_eq!(q.classes().next().unwrap().3, 1500);
    q.dequeue(99);
    q.enqueue(packet(1), 200);
    assert_eq!(q.classes().next().unwrap().3, 2000);
}

#[test]
fn changing_limits_keeps_backlog_credit_and_clock() {
    let f = Pacing {
        initial: 5000,
        max_rate: 1_000_000,
        ..Default::default()
    };
    let mut q = Queue::new(Kind::Fq(f), 10);
    for _ in 0..6 {
        q.enqueue(packet(1), 0);
    }
    q.dequeue(0).unwrap();
    q.change(Kind::Fq(Pacing { quantum: 1234, ..f }), 3, 10);
    assert_eq!(q.stats.queued, 3);
    assert_eq!(q.stats.drops, 2);
    assert_eq!(q.stats.packets, 1);
    assert_eq!(q.classes().next().unwrap().3, 4000);
    assert!(q.dequeue(999_999).is_none());
    assert_eq!(q.deadline(), Some(1_000_000));
    assert!(q.dequeue(1_000_000).is_some());
    let fair = Kind::FqCodel(Fair::default());
    let mut q = Queue::new(fair, 10);
    for _ in 0..10 {
        q.enqueue(packet(4), 0);
    }
    q.change(fair, 9, 0);
    assert_eq!(q.stats.queued, 9);
    assert_eq!(q.stats.drops, 1);
}

#[test]
fn earlier_departure_reindexes_only_its_flow() {
    let mut q = Queue::new(Kind::Fq(Pacing::default()), 1000);
    for id in 1..=500 {
        q.enqueue(Frame(id, 100, 1000, u64::MAX, 0), 0);
    }
    assert!(q.dequeue(0).is_none());
    assert_eq!(q.deadline(), Some(1000));
    q.enqueue(Frame(400, 100, 500, u64::MAX, 0), 1);
    assert!(q.dequeue(1).is_none());
    assert_eq!(q.deadline(), Some(500));
    assert_eq!(q.dequeue(500).unwrap().0, 400);
    assert!(q.dequeue(500).is_none());
    assert_eq!(q.deadline(), Some(1000));
    for _ in 0..500 {
        q.dequeue(1000).unwrap();
    }
    assert!(q.empty());
    assert_eq!(q.delayed(), 0);
}

#[test]
fn a_smaller_burst_cannot_stall_the_bucket() {
    let bucket = |burst| Kind::Tbf {
        burst,
        rate: 1_000_000,
    };
    let mut q = Queue::new(bucket(1000), 5000);
    q.enqueue(packet(1), 0);
    q.enqueue(packet(2), 0);
    q.enqueue(Frame(3, 500, 0, u64::MAX, 0), 0);
    assert_eq!(q.dequeue(0).unwrap().0, 1);
    assert!(q.peek(0).is_none());
    q.change(bucket(500), 5000, 0);
    assert_eq!(q.dequeue(500_000).unwrap().0, 3);
    assert_eq!(q.stats.drops, 1);
    assert_eq!(q.stats.packets, 2);
    assert!(q.empty());
}

#[test]
fn a_flow_has_nothing_of_the_one_before_it() {
    let mut q = Queue::new(Kind::Fq(Pacing::default()), 10);
    // Its second packet waits for its time when it goes on.
    q.enqueue(packet(1), 0);
    q.enqueue(Frame(1, 1000, 500, u64::MAX, 0), 0);
    assert_eq!(q.dequeue(0).unwrap().0, 1);
    assert!(q.dequeue(400).is_none());
    assert_eq!(q.dequeue(500).unwrap().0, 1);
    q.enqueue(packet(2), 600);
    let (id, stats, _, _) = q.classes().next().unwrap();
    assert_eq!((id, stats.packets, stats.bytes), (3, 0, 0));
    assert_eq!((stats.queued, stats.backlog), (1, 1000));
    assert_eq!(q.dequeue(600).unwrap().0, 2);
    assert!(q.classes().next().is_none());
}

#[test]
fn only_the_oldest_idle_history_is_evicted() {
    let kind = Kind::Fq(Pacing {
        max_rate: 1_000_000,
        ..Default::default()
    });
    let mut q = Queue::new(kind, 10);
    for id in 0..=4096 {
        q.enqueue(packet(id), u64::from(id));
        assert_eq!(q.dequeue(u64::from(id)).unwrap().0, id);
    }
    assert_eq!(q.inactive(), 4096);
    q.enqueue(packet(1), 5000);
    q.enqueue(packet(0), 5000);
    assert_eq!(q.dequeue(5000).unwrap().0, 0);
    assert!(q.dequeue(5000).is_none());
    assert_eq!(q.deadline(), Some(1_000_001));
}

#[test]
fn a_reset_drops_what_waits_and_keeps_the_choice() {
    let mut q = Queue::new(
        Kind::Prio {
            bands: 3,
            map: PRIOMAP,
        },
        10,
    );
    q.handle = 0x10000;
    let mut leaf = Queue::new(Kind::Fq(Pacing::default()), 7);
    leaf.handle = 0x20000;
    q.replace(1, leaf);
    q.sent_direct(&packet(0));
    for id in [0, 0, 6] {
        q.enqueue(packet(id), 0);
    }
    assert_eq!(q.stats.queued, 3);
    q.reset();
    assert!(q.empty() && q.dequeue(0).is_none());
    assert_eq!((q.stats.queued, q.stats.backlog, q.stats.memory), (0, 0, 0));
    assert_eq!((q.stats.packets, q.handle, q.limit), (1, 0x10000, 10));
    let leaf = &q.children()[1];
    assert_eq!(
        (leaf.kind.name(), leaf.handle, leaf.limit),
        ("fq", 0x20000, 7)
    );
    assert_eq!(leaf.stats.band_packets, [0; 3]);
    q.enqueue(packet(0), 0);
    assert_eq!(q.dequeue(0).unwrap().0, 0);
}

/// What another kernel makes of `queue`.
fn again(queue: &Queue<Frame>, now: u64) -> Queue<Frame> {
    let classes = queue.children().iter().map(|class| again(class, now));
    Queue::again(
        (queue.kind, queue.limit, queue.handle),
        queue.stats,
        queue.tokens(),
        now,
        classes.collect(),
    )
}

#[test]
fn a_bucket_goes_on_with_the_tokens_it_had() {
    const MS: u64 = 1_000_000;
    let kind = Kind::Tbf {
        rate: 1_000_000,
        burst: 4000,
    };
    let mut q = Queue::new(kind, 10_000);
    q.handle = 1 << 16;
    let prio = Kind::Prio {
        bands: 4,
        map: [3; 16],
    };
    q.replace(0, Queue::new(prio, 100));
    for id in 0..7 {
        q.enqueue(packet(id), 0);
    }
    for id in 0..3 {
        assert_eq!(q.dequeue(0).unwrap().0, id);
    }

    // The time without a kernel fills no bucket, and what waited is lost.
    let mut next = again(&q, 50 * MS);
    assert!(next.empty());
    assert_eq!(
        (next.handle, next.stats.packets, next.stats.drops),
        (1 << 16, 3, 4)
    );
    let class = &next.children()[0];
    assert_eq!((class.stats.packets, class.stats.drops), (3, 4));
    assert_eq!(class.children()[3].stats.packets, 3);
    assert_eq!(class.children()[0].stats.packets, 0);
    for id in 0..3 {
        next.enqueue(packet(id), 50 * MS);
    }
    assert_eq!(next.dequeue(50 * MS).unwrap().0, 0);
    assert!(next.dequeue(50 * MS).is_none());
    assert_eq!(next.deadline(), Some(51 * MS));
    assert_eq!(next.dequeue(51 * MS).unwrap().0, 1);
}
