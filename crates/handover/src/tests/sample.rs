//! A record of some programs, as a kernel would write it: the first process has
//! two threads, and two children of which one is stopped and one has ended. No
//! two neighbours have the same value, so that the examples change if two of
//! them trade places.

use alloc::{vec, vec::Vec};

use crate::{check::Surroundings, parts::*, Bytes, Error, Record};

/// The frames that the old kernel kept.
pub const KEPT: core::ops::Range<u64> = 0x100..0x200;

/// The threads that there are.
const TIDS: [i32; 3] = [1, 2, 4];

/// What the checks say of `record`, in a machine that kept these frames.
pub fn check(record: &Record) -> Result<(), Error> {
    record.check(Surroundings {
        user_end: 0x8000_0000,
        take: &mut kept(),
    })
}

/// Takes each frame that the machine kept once.
pub fn kept() -> impl FnMut(u64) -> bool {
    let mut is_taken = [false; (KEPT.end - KEPT.start) as usize];
    move |frame| {
        let at = KEPT.contains(&frame).then(|| (frame - KEPT.start) as usize);
        at.is_some_and(|at| !core::mem::replace(&mut is_taken[at], true))
    }
}

fn bytes(text: &[u8]) -> Bytes {
    Bytes(text.to_vec())
}

/// Whose numbers go up from `first`.
fn interface_settings(first: i32) -> InterfaceSettings {
    InterfaceSettings {
        v4: core::array::from_fn(|at| first + at as i32),
        chosen4: 0x5,
        v6: core::array::from_fn(|at| first + 50 + at as i32),
        chosen6: 0x801,
    }
}

fn interface(number: u32, name: &[u8]) -> Interface {
    let traffic = |first: u64| InterfaceTraffic {
        packets: first,
        bytes: first * 1000,
        errors: first + 1,
        dropped: first + 2,
    };
    let number_of = u64::from(number);
    Interface {
        net: INITIAL,
        number,
        name: bytes(name),
        card: None,
        marks: InterfaceMarks::UP,
        mtu: 65536,
        address: None,
        group: 0,
        alias: bytes(b""),
        queue_len: 1000,
        groups: vec![],
        settings: interface_settings(300 * number as i32),
        secret: None,
        desync: None,
        carrier_changes: [0, 0],
        counts: InterfaceCounts {
            received: traffic(number_of * 10),
            received_multicast: number_of * 10 + 5,
            sent: traffic(number_of * 20),
        },
    }
}

fn interfaces() -> Vec<Interface> {
    let marks = InterfaceMarks::UP
        .with(InterfaceMarks::MULTICAST)
        .with(InterfaceMarks::MERGES);
    let card = Interface {
        card: Some(Card {
            place: bytes(b"devices/pci0000:00/0000:00:03.0/virtio"),
            address: Some([0x52, 0x54, 0, 1, 2, 3]),
        }),
        marks,
        mtu: 1400,
        address: Some([0x52, 0x54, 0, 4, 5, 6]),
        group: 7,
        alias: bytes(b"to the router"),
        queue_len: 500,
        groups: vec![[1, 0, 0x5e, 0, 0, 9], [1, 0, 0x5e, 0, 0, 7]],
        secret: Some([0x3c; 16]),
        desync: Some(345),
        carrier_changes: [2, 1],
        ..interface(3, b"lan0")
    };
    vec![interface(1, b"lo"), card]
}

const ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// Of the prefix 2001:db8::/64.
const PUBLIC: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31];

fn addresses() -> Vec<InterfaceAddress> {
    let address = |interface, host, prefix_len, label| InterfaceAddress {
        net: INITIAL,
        interface,
        host,
        prefix_len,
        peer: None,
        broadcast: None,
        label: bytes(label),
        scope: 0,
        flags: 0x80,
        protocol: 0,
        metric: 0,
        valid_until: None,
        preferred_until: None,
        temporary: None,
        attempt: 0,
        is_in_question: false,
    };
    let mut random = PUBLIC;
    random[8..].copy_from_slice(&[0x1c, 2, 3, 4, 5, 6, 7, 8]);
    vec![
        InterfaceAddress {
            peer: Some(Host::V4([192, 0, 2, 2])),
            broadcast: Some([192, 0, 2, 255]),
            protocol: 4,
            metric: 77,
            ..address(3, Host::V4([192, 0, 2, 1]), 24, b"lan0:1")
        },
        InterfaceAddress {
            scope: 254,
            protocol: 1,
            ..address(1, Host::V6(ROUTER), 128, b"lo")
        },
        InterfaceAddress {
            flags: 0x41,
            valid_until: Some(86_406_900_000_000),
            preferred_until: Some(14_406_900_000_000),
            temporary: Some(TemporaryAddress {
                public: PUBLIC,
                created: 6_000_000_000,
                replaced_at: Some(14_401_900_000_000),
            }),
            attempt: 1,
            is_in_question: true,
            ..address(3, Host::V6(random), 64, b"lan0")
        },
    ]
}

fn hop(gateway: Option<Host>, interface: u32, weight: u16) -> RouteHop {
    RouteHop {
        gateway,
        interface,
        is_on_link: false,
        weight,
    }
}

fn nexthops() -> Vec<Nexthop> {
    let nexthop = |number, way| Nexthop {
        net: INITIAL,
        number,
        is_v6: false,
        protocol: 4,
        way,
    };
    let gateway = Host::V4([192, 0, 2, 254]);
    let member = |nexthop, weight| NexthopMember { nexthop, weight };
    vec![
        nexthop(10, NexthopWay::Hop(hop(Some(gateway), 3, 1))),
        Nexthop {
            is_v6: true,
            ..nexthop(11, NexthopWay::Hop(hop(None, 3, 1)))
        },
        nexthop(12, NexthopWay::Nowhere),
        nexthop(20, NexthopWay::Group(vec![member(11, 3), member(10, 1)])),
    ]
}

fn route(to: Host, len: u8, way: RouteWay) -> Route {
    Route {
        net: INITIAL,
        table: 254,
        to: RoutePrefix { host: to, len },
        kind: 1,
        type_of_service: 0,
        way,
        source: None,
        metric: 0,
        protocol: 2,
        scope: 0,
        preference: 0,
        metrics: None,
    }
}

/// As a router tells of it.
fn advertised() -> Route {
    let hop = hop(Some(Host::V6(ROUTER)), 3, 1);
    Route {
        metric: 1024,
        protocol: 9,
        preference: 3,
        ..route(Host::V6([0; 16]), 0, RouteWay::Hops(vec![hop]))
    }
}

fn routes() -> Vec<Route> {
    let gateway = |last| Some(Host::V4([192, 0, 2, last]));
    let on_link = RouteHop {
        is_on_link: true,
        ..hop(gateway(253), 3, 5)
    };
    let hops = vec![hop(gateway(254), 3, 2), on_link];
    let far = Host::V4([198, 51, 100, 0]);
    let nowhere = RouteWay::Hops(vec![hop(None, 0, 1)]);
    vec![
        Route {
            type_of_service: 0x10,
            source: Some(Host::V4([192, 0, 2, 1])),
            metric: 100,
            protocol: 4,
            metrics: Some(core::array::from_fn(|at| 10 * at as u32)),
            ..route(Host::V4([0; 4]), 0, RouteWay::Hops(hops))
        },
        route(far.clone(), 24, RouteWay::Nexthop(20)),
        Route {
            kind: 7,
            metric: 200,
            scope: 253,
            ..route(far, 24, nowhere)
        },
        advertised(),
    ]
}

fn rule() -> RouteRule {
    RouteRule {
        net: INITIAL,
        priority: 100,
        from: Some(RoutePrefix {
            host: Host::V4([10, 0, 0, 0]),
            len: 8,
        }),
        to: Some(RoutePrefix {
            host: Host::V4([192, 0, 2, 128]),
            len: 25,
        }),
        comes_by: Some(bytes(b"lan0")),
        leaves_by: Some(bytes(b"gone")),
        type_of_service: 8,
        mark: 1,
        mask: 3,
        users: Some([1000, 1999]),
        transport: 6,
        source_ports: Some([1024, 2048]),
        ports: Some([80, 443]),
        marks: RuleMarks::IS_INVERTED,
        action: RuleAction::Lookup(1000),
        passes_over: Some(0),
        protocol: 4,
    }
}

fn other_rule() -> RouteRule {
    RouteRule {
        priority: 0,
        from: None,
        to: None,
        comes_by: None,
        leaves_by: None,
        users: None,
        source_ports: None,
        ports: None,
        marks: RuleMarks::V6,
        action: RuleAction::Goto(32766),
        passes_over: None,
        ..rule()
    }
}

fn neighbors() -> Vec<Neighbor> {
    let neighbor = |host, is| Neighbor {
        net: INITIAL,
        interface: 3,
        host,
        is,
    };
    let mac = [0x52, 0x54, 0, 7, 8, 9];
    vec![
        neighbor(Host::V4([192, 0, 2, 9]), NeighborIs::Permanent(mac)),
        neighbor(Host::V4([192, 0, 2, 10]), NeighborIs::NoArp(mac)),
        neighbor(Host::V6(PUBLIC), NeighborIs::AnsweredFor),
    ]
}

fn run(page: u64, frame: u64, count: u32) -> Run {
    Run {
        page,
        frame,
        count,
        marks: RunMarks::default(),
    }
}

fn mapping(start: u64, end: u64, protection: Protection) -> Mapping {
    Mapping {
        start,
        end,
        protection,
        marks: Marks::default(),
        object: 0,
        is_shared: false,
        first_page: 0,
        name: Name::Nothing,
    }
}

fn space() -> Space {
    const RW: Protection = Protection::READ.with(Protection::WRITE);
    const RX: Protection = Protection::READ.with(Protection::EXECUTE);
    Space {
        number: 1,
        executable: Some(Place { mount: 1, file: 3 }),
        stack_top: 0x7fff_f000,
        below_strings: 0x1000,
        mmap_top: 0x7000_0000,
        program: 0x40_0000,
        before_heap: 0x2000,
        heap_start: 0x50_0000,
        heap_end: 0x50_3210,
        vdso: 0x6fff_f000,
        sigreturn: 0x6fff_f100,
        arguments: [0x7fff_e100, 0x7fff_e180],
        environment: [0x7fff_e180, 0x7fff_e200],
        auxv: bytes(&[6, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0]),
        most_pages: [0x300, 0x20],
        future: Marks::LOCKED,
        dumpable: 1,
        exec_gain: 3,
        dump_filter: 0x33,
        barriers: 0x54,
        user_namespace: 1,
        mappings: vec![
            Mapping {
                object: 1,
                name: Name::Path(bytes(b"/init")),
                ..mapping(0x40_0000, 0x40_2000, RX)
            },
            Mapping {
                object: 1,
                first_page: 2,
                name: Name::Path(bytes(b"/init")),
                ..mapping(0x40_2000, 0x40_3000, RW)
            },
            Mapping {
                name: Name::Heap,
                ..mapping(0x50_0000, 0x50_4000, RW)
            },
            Mapping {
                marks: Marks::DONT_DUMP.with(Marks::SEQUENTIAL),
                ..mapping(0x6000_0000, 0x6001_0000, RW)
            },
            Mapping {
                object: 3,
                is_shared: true,
                first_page: 1,
                ..mapping(0x6100_0000, 0x6100_2000, RW)
            },
            Mapping {
                marks: Marks::OF_RING,
                object: 6,
                is_shared: true,
                ..mapping(0x6180_0000, 0x6180_2000, RW)
            },
            Mapping {
                object: 2,
                name: Name::Vvar,
                ..mapping(0x6fff_e000, 0x6fff_f000, Protection::READ)
            },
            Mapping {
                object: 2,
                first_page: 1,
                name: Name::Vdso,
                ..mapping(0x6fff_f000, 0x7000_0000, RX)
            },
            Mapping {
                marks: Marks::GROWS_DOWN,
                name: Name::Stack,
                ..mapping(0x7ffd_f000, 0x7fff_f000, RW)
            },
        ],
    }
}

/// The one of the child, which stored to a page of its heap since and shares a
/// file with others.
fn other_space() -> Space {
    let mut other = Space {
        number: 2,
        ..space()
    };
    let shared = Mapping {
        object: 5,
        is_shared: true,
        name: Name::Path(bytes(b"/disk/log")),
        ..mapping(
            0x6200_0000,
            0x6200_1000,
            Protection::READ.with(Protection::WRITE),
        )
    };
    let attached = Mapping {
        object: 7,
        is_shared: true,
        name: Name::Segment(1),
        ..mapping(0x6300_0000, 0x6300_2000, Protection::READ)
    };
    other.mappings.insert(6, shared);
    other.mappings.insert(7, attached);
    other
}

fn runs() -> Vec<Runs> {
    let copied = |page, frame, count| Run {
        marks: RunMarks::COPIED,
        ..run(page, frame, count)
    };
    let guard = Run {
        marks: RunMarks::GUARD,
        ..run(0x6_0008, 0, 2)
    };
    let of = |owner, runs| Runs { owner, runs };
    vec![
        of(
            Owner::Space(1),
            vec![
                run(0x402, 0x110, 1),
                copied(0x500, 0x120, 1),
                run(0x501, 0x121, 2),
            ],
        ),
        of(
            Owner::Space(1),
            vec![run(0x6_0000, 0x130, 8), guard, run(0x7_fffc, 0x100, 3)],
        ),
        of(
            Owner::Space(2),
            vec![copied(0x500, 0x120, 1), run(0x501, 0x140, 1)],
        ),
        of(Owner::Object(2), vec![run(0, 0x161, 1), run(1, 0x160, 1)]),
        of(Owner::Object(3), vec![run(2, 0x170, 1)]),
        of(Owner::Object(4), vec![run(0, 0x174, 2)]),
        of(Owner::Object(6), vec![run(0, 0x178, 1), run(1, 0x176, 1)]),
    ]
}

/// A file, and a partition of the disk that has the filesystem, to which pages
/// go last.
fn swap_areas() -> Vec<SwapArea> {
    let area = |number, file, priority| SwapArea {
        number,
        place: Place { mount: 1, file },
        priority,
        slots: 64,
        header: 0x1234_5678,
        pieces: 1,
        lost: Vec::new(),
        disk: None,
    };
    let disk = DiskPart {
        name: bytes(b"vda"),
        disk: 0xfe00,
        is_disk_protected: false,
        partition: 2,
        device: 0xfe02,
        is_protected: false,
        len: 64 << 12,
    };
    vec![
        SwapArea {
            pieces: 3,
            ..area(4, 3, 10)
        },
        SwapArea {
            lost: vec![7, 63],
            disk: Some(disk),
            ..area(0, 1, -2)
        },
    ]
}

/// Beside those of [`runs`]. Both address spaces have a page in one slot.
fn swapped_pages() -> Vec<SwappedPages> {
    let run = |page, area, slot, count, group| SwappedRun {
        page,
        area,
        slot,
        count,
        group,
    };
    let of = |space, runs| SwappedPages { space, runs };
    vec![
        of(1, vec![run(0x503, 0, 5, 1, 7)]),
        of(1, vec![run(0x6_000a, 4, 9, 3, 0)]),
        of(2, vec![run(0x502, 4, 11, 2, 0)]),
    ]
}

fn signal(number: u8) -> Signal {
    let mut info = [0; 128];
    info[0] = number;
    Signal {
        info,
        is_claimed: number == 12,
        is_of_timer: false,
    }
}

/// The one of timer `id`.
fn signal_of_timer(number: u8, id: u8) -> Signal {
    let mut signal = signal(number);
    signal.info[8] = 0xfe;
    signal.info[16] = id;
    Signal {
        is_of_timer: true,
        ..signal
    }
}

/// A context whose ring has 255 slots.
fn requests() -> Requests {
    let poll = |block, file, eventfd, thread| PollRequest {
        block,
        data: 0x77,
        file,
        events: 0x19,
        eventfd,
        thread,
    };
    Requests {
        space: 1,
        address: Some(0x7fff_e000_0000),
        ring: 6,
        tail: 254,
        wanted: 100,
        user: 1000,
        is_privileged: true,
        polls: vec![
            poll(0x50_0040, 3, 1, 2),
            poll(0x50_0080, 3, 0, 0),
            poll(0x50_0080, 4, 0, 1),
        ],
    }
}

/// The signal of the first waits for the process, and that of the second for a
/// thread.
fn timers() -> Vec<ProcessTimer> {
    let timer = |id, clock, named, tells| ProcessTimer {
        process: 1,
        id,
        counts_for: 1000,
        clock,
        named,
        is_relative: false,
        countdown: Countdown {
            phase: Phase::Due,
            due: 6_900_000_300,
            interval: 1_000_000,
            passed: 2,
            overrun: 1,
        },
        tells,
        signal: 34,
        value: Some(0x7000_3000),
        is_unsent: false,
    };
    let by_ticks = TimerClock::Cpu(CpuTime {
        of: Worker::Process(1),
        kind: TimeKind::UserTicks,
    });
    vec![
        ProcessTimer {
            is_relative: true,
            value: None,
            ..timer(0, TimerClock::Wall, 0, TimerTells::Process)
        },
        timer(3, TimerClock::Boottime, 7, TimerTells::Thread(4)),
        ProcessTimer {
            is_unsent: true,
            ..timer(4, by_ticks, -15, TimerTells::Helper)
        },
        ProcessTimer {
            process: 2,
            countdown: Countdown {
                phase: Phase::Running,
                due: 1 << 60,
                interval: 0,
                passed: 0,
                overrun: 0,
            },
            signal: -1,
            ..timer(0, TimerClock::Atomic, 11, TimerTells::Nobody)
        },
    ]
}

fn terminal() -> Terminal {
    Terminal {
        number: 1,
        device: 0x501,
        settings: core::array::from_fn(|at| at as u8),
        initial: core::array::from_fn(|at| at as u8 + 100),
        locks: core::array::from_fn(|at| at as u8 + 150),
        window: [24, 80, 640, 480],
        session: 1,
        foreground: 2,
        is_stopped: true,
        is_stopped_by_call: false,
        is_exclusive: true,
        input: Typed::Lines(Lines {
            lines: vec![bytes(b"yes\n"), bytes(b"")],
            editing: bytes(b"half"),
            start_column: 2,
            is_literal_next: true,
        }),
    }
}

/// One with both ends, and one without a master.
fn pseudo_terminals() -> Vec<PseudoTerminal> {
    let own = |terminal, index, node, news, output| PseudoTerminal {
        terminal,
        filesystem: 8,
        index,
        node,
        is_locked: index == 0,
        has_packets: news != 0,
        news,
        is_left: false,
        output: bytes(output),
        column: output.len() as u32,
    };
    vec![
        own(2, 0x103, Some(owned(0o620)), 0x44, b"login: "),
        own(3, 0, None, 0, b""),
    ]
}

/// One of each, the terminal a second time, a file on the disk that no table has,
/// an instance of `inotify`, and a file of `proc` that is half read.
fn files() -> Vec<File> {
    let opened = |opener| Node {
        place: Place { mount: 0, file: 9 },
        position: 0,
        listed: bytes(b""),
        opener,
        rights: 0x3fff,
        is_writer: false,
        created: false,
        is_unheard: false,
        is_from_below: false,
        errors: [0, 0],
    };
    let on = |terminal, is_hung_up| {
        To::Line(Line {
            node: opened(1),
            terminal,
            outlives_hangup: false,
            is_hung_up,
        })
    };
    let master = Master {
        node: opened(1),
        terminal: 2,
    };
    let line = |outlives_hangup: bool| {
        To::Line(Line {
            node: opened(u32::from(!outlives_hangup)),
            terminal: 1,
            outlives_hangup,
            is_hung_up: false,
        })
    };
    let end = |pipe, alone_since| To::Pipe(End { pipe, alone_since });
    let of_group = Notice {
        signal: 0,
        descriptor: -1,
        to: Hearer::Group(5),
        chooser: None,
    };
    let of_process = Notice {
        signal: 40,
        descriptor: 11,
        to: Hearer::Process(2),
        chooser: Some(Chooser {
            credentials: 1,
            process: 3,
        }),
    };
    let node = To::Node(Node {
        place: Place { mount: 4, file: 7 },
        position: 0x1_2345,
        listed: bytes(b"last"),
        opener: 1,
        rights: 0x3fff,
        is_writer: true,
        created: true,
        is_unheard: false,
        is_from_below: false,
        errors: [5, 28],
    });
    let watcher = Watcher {
        user: 1000,
        limit: 16384,
        last: 9,
    };
    let written = Written {
        node: Node {
            place: Place { mount: 2, file: 4 },
            position: 0x77,
            listed: bytes(b""),
            opener: 1,
            rights: 0x3fff,
            is_writer: false,
            created: false,
            is_unheard: false,
            is_from_below: false,
            errors: [0, 0],
        },
        net: 7,
        end: 0x78,
        is_over: false,
        has_news: true,
        memory: Some(OfMemory {
            is_there: true,
            shows_frames: false,
            auxv: bytes(b"vector"),
        }),
    };
    let fifo = Fifo {
        node: Node {
            place: Place { mount: 1, file: 11 },
            position: 0,
            listed: bytes(b""),
            opener: 1,
            rights: 0x3fff,
            is_writer: false,
            created: false,
            is_unheard: false,
            is_from_below: false,
            errors: [0, 0],
        },
        end: End {
            pipe: 4,
            alone_since: Some(6),
        },
    };
    let namespace = |kind, namespace, place| {
        To::Namespace(NamespaceFile {
            kind,
            namespace,
            opener: 1,
            place,
        })
    };
    let mounted = Place { mount: 7, file: 13 };
    let queue = |file, queue| {
        let mut node = opened(1);
        node.place.file = file;
        To::Queue(QueueFile { node, queue })
    };
    let to = [
        (0o2, None, line(true)),
        (0, None, end(1, Some(0))),
        (0o4001, None, end(3, None)),
        (0o2, None, To::EventFd(1)),
        (0o4002, None, To::TimerFd(1)),
        (0o2, None, To::Signals(1 << 14)),
        (0o4002, None, To::TcpSocket(2)),
        (0o2, None, To::TcpSocket(1)),
        (0o2, None, To::Epoll(1)),
        (0o4002, None, To::Epoll(2)),
        (0o2, None, To::PidFd(89)),
        (0o202, None, To::PidFd(88)),
        (0o4002, None, To::PidFd(70)),
        (0o4002, None, To::Unix(1)),
        (0o2, None, To::Unix(2)),
        (0o2, None, To::Unix(4)),
        (0o2, None, To::Unix(5)),
        (0o2, None, To::Unix(6)),
        (0o2001, Some(of_group), line(false)),
        (0o100_002, Some(of_process), node),
        (0o4000, None, To::Watcher(watcher)),
        (0o100_000, None, To::Written(written)),
        (0o2, None, To::BpfMap(5)),
        (0o2, None, To::BpfProgram(12)),
        (0o4000, None, To::Fifo(fifo)),
        (0o100_000, None, namespace(0x400_0000, 1, None)),
        (0o100_000, None, namespace(0x1000_0000, 2, None)),
        (0o100_000, None, namespace(0x4000_0000, INITIAL, None)),
        (0o100_000, None, namespace(0x2_0000, 2, Some(mounted))),
        (0o2, None, To::Master(master)),
        (0o2, None, on(2, false)),
        (0o2, None, on(2, true)),
        (0o2, None, on(3, true)),
        (0o100_000, None, To::Node(opened(1))),
        (0o4002, None, queue(17, 1)),
        (0, None, queue(18, 2)),
    ];
    let numbered = (1..).zip(to);
    let file = |(number, (flags, notice, to))| File {
        number,
        flags,
        notice,
        to,
    };
    numbered.map(file).collect()
}

/// A file on the disk and one in memory, in two parts.
fn watches() -> Vec<Watches> {
    let of = |descriptor, mask, filesystem, inode| Watches {
        file: 21,
        watches: vec![Watch {
            descriptor,
            mask,
            filesystem,
            inode,
        }],
    };
    vec![of(3, 0x8000_0fff, 1, 12), of(5, 0x400_0100, 2, 7)]
}

fn consoles() -> Consoles {
    Consoles {
        front: 2,
        shows_log: 1,
        is_locked: true,
        repeat: [200, 25],
        keys: Some(Keymap {
            tables: vec![KeyTable {
                modifiers: 1,
                symbols: (0..256).collect(),
            }],
            texts: vec![KeyText {
                number: 3,
                text: bytes(b"\x1b[[D"),
            }],
            accents: vec![[0x60, 0x65, 0xe8]],
        }),
    }
}

/// A console of two rows, of which a program has the other page.
fn screen() -> Screen {
    let page = |scrolled, column| {
        let cursor = ScreenCursor {
            column,
            row: 1,
            is_past_end: column == 79,
            style: TextStyle {
                foreground: TextStyle::RGB | 0x12_3456,
                background: 255,
                marks: TextMarks::BOLD.with(TextMarks::REVERSE),
            },
            first: Characters::Graphics,
            second: Characters::Ibm,
            is_in_second: true,
        };
        ScreenPage {
            scrolled,
            region: [0, 2],
            saved: ScreenCursor {
                row: 0,
                ..cursor.clone()
            },
            cursor,
        }
    };
    Screen {
        terminal: 4,
        columns: 80,
        rows: 2,
        is_whole: true,
        page: page(0, 79),
        hidden: Some(page(1, 7)),
        modes: ScreenModes::UTF8
            .with(ScreenModes::WRAPS)
            .with(ScreenModes::HAS_CURSOR),
        shape: CursorShape::Block,
        tabs: vec![0, 8, 79],
        usual: TextStyle::USUAL,
        underline: Some(3),
        dim: 8,
        sequence: Sequence {
            within: Within::Designation(b'('),
            place: 1,
            numbers: core::array::from_fn(|at| at as u16),
            prefix: b'?',
            color: 0x12,
            character: bytes(b"\xe2\x82"),
            mapping: 11,
        },
        typing: Typing {
            locks: 1,
            sticky: 2,
            composes: true,
            accent: Some(0x60),
            number: Some(12),
        },
    }
}

/// `login`, a wide character and three lines that are blank or were never
/// written.
fn screen_texts() -> Vec<ScreenText> {
    let run = |cells, foreground| TextRun {
        cells,
        style: TextStyle {
            foreground,
            ..TextStyle::USUAL
        },
    };
    let text = |is_hidden, lines, runs, text: &str| ScreenText {
        terminal: 4,
        is_hidden,
        lines,
        runs,
        text: bytes(text.as_bytes()),
    };
    vec![
        text(false, vec![0, 2], vec![run(2, 7)], "\u{65e5} "),
        text(true, vec![5], vec![run(3, 7), run(2, 1)], "login"),
        text(true, vec![0, 3], vec![run(3, 7)], "\u{e9}t\u{e9}"),
    ]
}

fn console_control() -> ConsoleControl {
    let mode = |number, controller| ConsoleMode {
        number,
        wait: 0,
        release: 10,
        acquire: 12,
        controller,
    };
    let by = ConsoleController {
        pid: 1,
        pending: Some(63),
    };
    ConsoleControl {
        is_blank: true,
        held: vec![28],
        modes: vec![mode(2, Some(by)), mode(5, None)],
        hearers: vec![22],
    }
}

fn virtual_consoles() -> Vec<VirtualConsole> {
    let console = VirtualConsole {
        number: 1,
        mode: 1,
        meta: 3,
        locks: 0x22,
        lamps: Some(5),
        palette: [0x55; 48],
        font: None,
    };
    let font = ConsoleFont {
        width: 9,
        height: 2,
        glyphs: bytes(&[0xff, 0x80, 0x81, 0, 1, 0, 2, 0]),
        characters: vec![[0x41, 1], [0x42, 0]],
    };
    let other = VirtualConsole {
        number: 63,
        lamps: None,
        font: Some(font),
        ..console.clone()
    };
    vec![console, other]
}

/// One of the kernel's and one of a program's, of which the reader has a part.
fn log() -> Log {
    let message = |nanos, priority, text| LogMessage {
        nanos,
        priority,
        text: bytes(text),
    };
    Log {
        next: 9,
        messages: vec![
            message(6_880_000_000, 6, b"the kernel\nsays"),
            message(6_890_000_000, 30, b"a program says"),
        ],
        shown_from: 4,
        read_from: 8,
        had: 5,
    }
}

/// One of a watch that is over, one with a name, and that of those lost.
fn heard() -> Vec<Heard> {
    let event = |watch, mask, cookie, name| Event {
        watch,
        mask,
        cookie,
        name: bytes(name),
    };
    vec![Heard {
        file: 21,
        events: vec![
            event(8, 0x8000, 0, b""),
            event(5, 0x4000_0040, 77, b"from"),
            event(-1, 0x4000, 0, b""),
        ],
    }]
}

/// The file's own, by a process that has ended, and what the first process has
/// on a part of it.
fn locks() -> Vec<Locks> {
    let of = |descriptors, is_whole, locks| Locks {
        file: 20,
        descriptors,
        is_whole,
        locks,
    };
    let lock = |first, last, process| Lock {
        first,
        last,
        is_exclusive: first != 0,
        process,
    };
    const END: u64 = i64::MAX as u64;
    vec![
        of(0, true, vec![lock(0, END, 7)]),
        of(1, false, vec![lock(0, 9, 1), lock(10, 99, 1)]),
        of(1, false, vec![lock(4096, END, 2)]),
    ]
}

fn descriptors() -> Descriptors {
    let descriptor = |number, file| Descriptor {
        number,
        is_closed_by_exec: number == 10,
        file,
    };
    Descriptors {
        number: 1,
        descriptors: vec![
            descriptor(0, 1),
            descriptor(1, 2),
            descriptor(2, 2),
            descriptor(10, 1),
        ],
    }
}

fn handlers() -> Handlers {
    Handlers {
        number: 1,
        handlers: vec![Handler {
            signal: 10,
            function: 0x40_1000,
            flags: 0x1000_0004,
            restorer: 0x40_1100,
            mask: 1 << 11,
        }],
    }
}

fn process() -> Process {
    Process {
        pid: 1,
        namespace: INITIAL,
        parent: 0,
        place: 5,
        mother: 0,
        exit_signal: 17,
        parent_programs: 2,
        leaves_no_zombie: false,
        group: 1,
        session: 1,
        life: Life::Runs,
        news: News::Continued,
        stops: 4,
        last_stop: 20,
        space: 1,
        credentials: 1,
        handlers: 1,
        machine: 62,
        is_native: true,
        started: 31_000_000,
        terminal: 1,
        hung_up: Some([8, 9]),
        limits: core::array::from_fn(|at| [at as u64 + 1, u64::MAX]),
        pending: vec![signal(12)],
        next_timer: 5,
        timers: [
            Timer {
                next: 90_000_000_000,
                interval: 1_000_000_000,
            },
            Timer::default(),
            Timer {
                next: 5_000_000,
                interval: 0,
            },
        ],
        death_signal: 15,
        tracer: -1,
        is_subreaper: true,
        oom_score_adj: [-500, -1000],
        is_randomized: true,
        programs_run: 3,
        ended: usage(1000),
        children: usage(2000),
        most_resident: [0x30_0000, 0x40_0000],
        first: Some(First {
            name: *b"gone\0\0\0\0\0\0\0\0\0\0\0\0",
            login: [1000, 3],
            guard: Some(1),
        }),
        serial: 86,
        dump: None,
        control_group: 7,
    }
}

fn processes() -> Vec<Process> {
    let child = |pid, life| Process {
        pid,
        parent: 1,
        place: 3 - pid as u32,
        mother: 4,
        life,
        serial: 0,
        ..process()
    };
    vec![
        Process {
            pending: vec![signal(12), signal_of_timer(34, 0)],
            ..process()
        },
        Process {
            space: 2,
            namespace: 3,
            news: News::Stopped(19),
            serial: 89,
            ..child(2, Life::Stopped(19))
        },
        Process {
            space: 0,
            namespace: 4,
            dump: Some(dump()),
            control_group: 9,
            ..child(3, Life::Ended(0x8b))
        },
    ]
}

fn usage(first: u64) -> Usage {
    Usage {
        time: [first, first + 1],
        faults: [first + 2, first + 3],
        switches: [first + 4, first + 5],
        io: core::array::from_fn(|at| first + 6 + at as u64),
    }
}

fn thread() -> Thread {
    Thread {
        tid: 1,
        process: 1,
        goes_on: GoesOn::InCall(Call {
            like: Like::Resume(Resume::Poll(Polling {
                files: 0x50_0200,
                count: 3,
                until: 80_000_000_000,
            })),
            is_interrupted: true,
            until: Some(70_000_000_000),
            done: 0x1000,
            part: 0x200,
            room: Some([16, 64]),
            began: Some(65_000_000_000),
        }),
        resumes: Some(Resume::Futex(WordWait {
            address: 0x50_0300,
            is_private: true,
            expected: 2,
            until: 60_000_000_000,
        })),
        credentials: 1,
        view: 1,
        places: 1,
        descriptors: 1,
        started: 31_000_000,
        name: *b"init\0\0\0\0\0\0\0\0\0\0\0\0",
        clear_child_tid: 0x50_0010,
        robust_list: 0x50_0020,
        rseq: [0x50_0040, 32, 0x5305_3053],
        blocked: 1 << 11,
        blocked_before: Some(1 << 13),
        alternate_stack: [0x6000_0000, 0, 0x4000],
        pending: vec![signal(11)],
        policy: 0,
        priority: 7,
        nice: -5,
        is_reset_on_fork: false,
        wish: 0b11,
        memory_policy: 0x8002,
        memory_nodes: 1,
        timer_slack: [50_000, 60_000],
        io_priority: 0x4004,
        io_context: 6,
        semaphores: 7,
        has_no_new_privs: true,
        limits: 3,
        is_over_limit: false,
        persona: 0x4_0000,
        login: [1000, 3],
        used: usage(3000),
        serial: 0,
    }
}

/// A user's keyrings, of which one is in the other, and what a thread put in
/// its session.
fn keys() -> Vec<Key> {
    let key = |serial, kind, description: &[u8]| Key {
        serial,
        kind,
        description: bytes(description),
        namespace: Some(INITIAL),
        is_of_user: false,
        made: 9 - serial as u64,
        counts_for: 1000,
        user: 1000,
        group: 100,
        permissions: 0x3f01_0000,
        expires: None,
        revoked: None,
        is_invalid: false,
        is_negative: false,
        payload: Payload::default(),
        is_restricted: false,
        links: Vec::new(),
    };
    vec![
        Key {
            is_of_user: true,
            group: u32::MAX,
            links: vec![7],
            ..key(3, KeyKind::Keyring, b"_uid.1000")
        },
        Key {
            is_of_user: true,
            links: vec![3],
            ..key(4, KeyKind::Keyring, b"_uid_ses.1000")
        },
        Key {
            namespace: Some(2),
            links: vec![7],
            is_restricted: true,
            ..key(5, KeyKind::Keyring, b"_ses")
        },
        Key {
            user: 0,
            expires: Some(1_800_000_000),
            revoked: Some(-1),
            namespace: None,
            is_invalid: true,
            is_negative: true,
            payload: Payload(b"open".to_vec()),
            ..key(7, KeyKind::Logon, b"disk:a")
        },
    ]
}

fn keyrings() -> Vec<Keyrings> {
    vec![
        Keyrings::OfUser(UserKeyrings {
            namespace: INITIAL,
            user: 1000,
            own: 3,
            session: 4,
        }),
        Keyrings::OfThread(ThreadKeyrings {
            thread: 2,
            own: 0,
            process: 0,
            session: 5,
            default: 3,
        }),
    ]
}

/// One that lets all calls through, and one that looks at their numbers first.
fn call_filters() -> Vec<CallFilter> {
    let load = [0x20, 0, 0, 0, 0, 0, 0, 0];
    let allow = [0x06, 0, 0, 0, 0, 0, 0xff, 0x7f];
    vec![
        CallFilter {
            number: 1,
            knows: CallsOf::X86_64,
            logs: false,
            program: bytes(&allow),
        },
        CallFilter {
            number: 2,
            knows: CallsOf::Aarch64,
            logs: true,
            program: bytes(&[load, allow].concat()),
        },
    ]
}

fn limits() -> Vec<CallLimits> {
    let limits = |number, limit| CallLimits { number, limit };
    vec![
        limits(1, CallLimit::Strict),
        limits(2, CallLimit::Filters(vec![1])),
        limits(3, CallLimit::Filters(vec![1, 2])),
    ]
}

/// One that gives up then and is not made again after a signal.
fn until_the_end(end: u64) -> Call {
    Call {
        like: Like::Never,
        is_interrupted: false,
        until: Some(end),
        done: 0,
        part: 0,
        room: None,
        began: None,
    }
}

fn threads() -> Vec<Thread> {
    let other = |tid, process, goes_on| Thread {
        tid,
        process,
        goes_on,
        resumes: None,
        ..thread()
    };
    vec![
        thread(),
        other(2, 2, GoesOn::InCall(until_the_end(1_790_000_009))),
        Thread {
            pending: vec![signal_of_timer(34, 3)],
            serial: 88,
            ..other(4, 1, GoesOn::BehindChild(2))
        },
    ]
}

fn disk_filesystem() -> DiskFilesystem {
    let file = |inode, generation, is_linkable| UnnamedFile {
        inode,
        generation,
        is_linkable,
    };
    DiskFilesystem {
        number: 1,
        disk: bytes(b"vda"),
        disk_device: 0xfe00,
        is_disk_protected: false,
        partition: 1,
        device: 0xfe01,
        is_protected: true,
        len: 1 << 30,
        superblock: 0xe306_9283,
        sequence: 77,
        is_read_only: false,
        is_frozen: true,
        synchrony: 0x1_0000,
        source: bytes(b"/dev/vda1"),
        options: bytes(b"nogrpid,bsddf,discard,resuid=0,resgid=7"),
        unnamed: vec![file(12, 0x1234_5678, false), file(4097, 0, true)],
        fat: None,
    }
}

fn disk_inode(inode: u64, kind: u8) -> DiskInode {
    let mut slot = [0; 128];
    slot[1] = kind << 1;
    slot[127] = inode as u8;
    DiskInode {
        inode,
        bytes: bytes(&slot),
    }
}

/// The filesystem, its inodes, names and attributes.
type Files = (
    MemoryFilesystem,
    Vec<MemoryInodes>,
    Vec<MemoryNames>,
    Vec<MemoryAttributes>,
);

/// A directory with a file of two names, a link in one below it, and what has
/// no name: a new file, and the directory that was removed.
fn memory_filesystem() -> Files {
    let filesystem = 2;
    let time = |seconds| FileTime {
        seconds,
        nanos: 999_999_999,
    };
    let inode = |inode, node, links, above| MemoryInode {
        inode,
        node,
        mode: 0o1751,
        user: 1000,
        group: 100,
        links,
        is_linkable: false,
        above,
        born: time(-1),
        accessed: time(4),
        modified: time(3),
        changed: time(2),
        flags: 0x40,
        is_handed_out: true,
        access: bytes(b""),
        default_access: bytes(b"\x02\0\0\0"),
    };
    let file = |object| {
        MemoryNode::File(MemoryFile {
            len: 5000,
            seals: 1,
            object,
        })
    };
    let inodes = vec![
        inode(1, MemoryNode::Directory(5), 3, 1),
        inode(2, file(4), 2, 3),
        inode(3, MemoryNode::Directory(9), 2, 1),
        inode(4, MemoryNode::Link(bytes(b"../a")), 1, 3),
        MemoryInode {
            is_linkable: true,
            ..inode(5, file(0), 0, 0)
        },
        inode(7, MemoryNode::Directory(1), 0, 3),
    ];
    let name = |directory, cookie, name, inode| MemoryName {
        directory,
        cookie,
        name: bytes(name),
        inode,
    };
    let attribute = |inode, name, value| MemoryAttribute {
        inode,
        name: bytes(name),
        value: bytes(value),
    };
    let usual = |most| Limit {
        most,
        is_usual: true,
    };
    let is_never_swapped = true;
    let root = MemoryFilesystem {
        number: filesystem,
        kind: bytes(b"tmpfs"),
        device: 0x1b,
        uuid: core::array::from_fn(|at| 0x30 + at as u8),
        root: 1,
        next_inode: 8,
        pages: usual(1 << 18),
        inodes: Limit {
            most: 40_000,
            is_usual: false,
        },
        mode: 0o1777,
        user: 5,
        group: 6,
        is_never_swapped,
        synchrony: 8,
        huge: None,
    };
    let names = [
        vec![name(1, 0, b"run", 3), name(1, 4, b"a", 2)],
        vec![name(3, 1, b"b", 2), name(3, 2, b"link", 4)],
    ];
    let attributes = vec![
        attribute(2, b"security.capability", b"\x01\0"),
        attribute(2, b"user.empty", b""),
        attribute(3, b"trusted.x", b"y"),
    ];
    (
        root,
        vec![MemoryInodes { filesystem, inodes }],
        names
            .map(|names| MemoryNames { filesystem, names })
            .to_vec(),
        vec![MemoryAttributes {
            filesystem,
            attributes,
        }],
    )
}

fn pipe(number: u32, waiting: u64) -> Pipe {
    Pipe {
        number,
        file: Nameless {
            inode: 77,
            user: 1000,
            group: 1001,
            mode: 0o600,
        },
        counts_for: 1002,
        size: 0x1_0000,
        waiting,
        readers_ever: 2,
        writers_ever: 6,
    }
}

fn timerfd() -> TimerFd {
    TimerFd {
        number: 1,
        clock: 7,
        countdown: Countdown {
            phase: Phase::Due,
            due: 6_900_000_100,
            interval: 1_000_000,
            passed: 3,
            overrun: 2,
        },
        is_walled: false,
        expirations: 4,
        interval: [0, 1_000_001],
        flags: 1,
        cancels: false,
        is_canceled: true,
    }
}

/// One that listens for both families.
fn listener() -> TcpSocket {
    let multicast = |interface| MulticastOptions {
        interface,
        hops: 1,
        is_looped: true,
        takes_all: false,
    };
    TcpSocket {
        number: 1,
        net: INITIAL,
        file: Nameless {
            inode: 77,
            user: 2,
            group: 3,
            mode: 0o777,
        },
        is_v6: true,
        options: SocketOptions {
            user: 4,
            group: 5,
            switches: Switches::REUSE_ADDRESS.with(Switches::KEEP_ALIVE),
            priority: 6,
            rate: u64::MAX,
            cpu: Some(1),
            departures: Some(2),
            mark: 7,
            device: 1,
            buffers: [0x8000, 0x1_0000],
            timeouts: [None, Some(2_000_000_000)],
            low_water: 3,
            peek_offset: -1,
            linger: Some(8),
            port_range: 0xea60_8000,
            type_of_service: 0x10,
            hops: 64,
            hops6: Some(65),
            interfaces: [0, 1, 2],
            discover: [1, 2],
            fragments6: 1280,
            preferences: 0x500,
            multicast: multicast(2),
            multicast6: multicast(3),
            multicast_address: [127, 0, 0, 1],
            tells: Tells::MARK.with(Tells::TOS),
            stamps: StampOptions {
                legacy: Some(29),
                flags: 0x18,
                is_new: false,
                was_asked: true,
            },
        },
        own_options: TcpOptions {
            has_no_delay: true,
            is_corked: false,
            has_quick_ack: true,
            keep_times: [Some(60_000_000_000), None],
            keep_count: Some(9),
            defer_accept: 10,
            syn_count: 11,
            max_segment: 1200,
            user_timeout: 12,
            fast_open: 13,
            linger2: -1,
            window_clamp: 14,
            unsent_low_water: 15,
            arrived_type_of_service: 16,
        },
        groups: vec![10, 20],
        control_group: 7,
        local: Some(Address {
            host: Host::V6([0; 16]),
            port: 443,
            flow: 17,
            scope: 18,
        }),
        hold: Some(PortShare::Own(PortHold {
            place: 1,
            rights: super::tcp::rights(),
        })),
        has_chosen_port: true,
        life: TcpLife::Listens(TcpListener {
            backlog: 128,
            queue: Vec::new(),
        }),
    }
}

/// One that is bound to an address and has no port yet.
fn new_socket() -> TcpSocket {
    let listener = listener();
    TcpSocket {
        number: 2,
        file: Nameless {
            inode: 76,
            ..listener.file
        },
        is_v6: false,
        control_group: 0,
        local: Some(Address {
            host: Host::V4([127, 0, 0, 1]),
            port: 0,
            flow: 0,
            scope: 0,
        }),
        hold: None,
        has_chosen_port: false,
        life: TcpLife::New,
        ..listener
    }
}

fn group_inode(mode: u32) -> GroupInode {
    let time = |seconds| FileTime { seconds, nanos: 9 };
    GroupInode {
        own: Owned {
            mode,
            user: 1000,
            group: 100,
            accessed: time(1),
            modified: time(2),
            changed: time(3),
        },
        attributes: vec![Attribute {
            name: bytes(b"user.delegate"),
            value: bytes(b"1"),
        }],
    }
}

/// One with the first number, and what no other says is as in a new one.
fn control_group() -> Group {
    Group {
        number: Group::ROOT,
        above: 0,
        name: bytes(b""),
        is_removed: false,
        directory: GroupInode {
            attributes: Vec::new(),
            ..group_inode(0o555)
        },
        owner: [0, 0],
        controllers: GroupControllers::MEMORY
            .with(GroupControllers::PIDS)
            .with(GroupControllers::IO),
        most_levels: None,
        most_groups: None,
        is_to_freeze: false,
        time: GroupTime {
            shares: 1024,
            quota: None,
            period: 100_000_000,
            left: 0,
            period_end: None,
            was_used: false,
            periods: 0,
            throttled_periods: 0,
            throttled: 0,
            used: [0; 3],
            shown: [0; 2],
        },
        cpus: GroupCpus {
            cpus: 0,
            nodes: 0,
            exclusive: 0,
            partition: GroupPartition::Member,
        },
        memory: GroupMemory {
            most: None,
            high: None,
            least: Some(0),
            low: Some(0),
            most_swap: None,
            ends_whole: false,
            events: [0, 0, 0, 0, 1, 0],
            own_events: [0; 6],
            // The example of a section is the first one of its kind.
            counted: Some(group_pages()),
        },
        processes: GroupProcesses {
            most: None,
            peak: 0,
            refused: 0,
            own_refused: 0,
        },
        pressure: Some(group_pressure()),
    }
}

fn group_pages() -> GroupPages {
    GroupPages {
        pages: 12,
        peak: 0x2fff,
        recent_peak: 0x2000,
        swap_peak: 0x700,
        swap_events: [13, 14],
        scanned: [15, 16, 17],
        taken: [18, 19, 20],
        aged: 21,
        faults: 22,
        major_faults: 23,
    }
}

fn group_pressure() -> GroupPressure {
    GroupPressure {
        is_measured: true,
        times: [21, 22, 23, 24, 25, 26],
        sampled: [11, 12, 13, 14, 15, 16],
        averages: core::array::from_fn(|at| [at as u64, 2047, 100 + at as u64]),
        last: 6_880_000_000,
        next: 6_900_000_001,
        fast_times: Some([31, 32, 33, 34, 35, 36]),
    }
}

/// The root, one below it with everything that somebody may set, and two in
/// that. One of those is removed, but a process that ended is counted in it.
fn control_groups() -> Vec<Group> {
    let set = Group {
        number: 7,
        above: Group::ROOT,
        name: bytes(b"system.slice"),
        is_removed: false,
        directory: group_inode(0o755),
        owner: [1000, 100],
        controllers: GroupControllers::PIDS,
        most_levels: Some(3),
        most_groups: Some(12),
        is_to_freeze: true,
        time: GroupTime {
            shares: 2048,
            quota: Some(20_000_000),
            period: 50_000_000,
            left: -1_500_000,
            period_end: Some(6_910_000_000),
            was_used: true,
            periods: 60,
            throttled_periods: 6,
            throttled: 61_000,
            used: [62_000, 63, 64],
            shown: [60_000, 1_000],
        },
        cpus: GroupCpus {
            cpus: 0b110,
            nodes: 1,
            exclusive: 0b100,
            partition: GroupPartition::Isolated,
        },
        memory: GroupMemory {
            most: Some(0x4000),
            high: Some(0x3000),
            least: Some(0x100),
            low: Some(0x200),
            most_swap: Some(0x800),
            ends_whole: true,
            events: [1, 2, 3, 4, 5, 6],
            own_events: [7, 8, 9, 10, 11, 12],
            counted: Some(group_pages()),
        },
        processes: GroupProcesses {
            most: Some(512),
            peak: 30,
            refused: 31,
            own_refused: 32,
        },
        pressure: Some(GroupPressure {
            is_measured: false,
            fast_times: None,
            ..group_pressure()
        }),
    };
    let inside = |number, is_removed| Group {
        number,
        above: 7,
        name: bytes(b"epitaph.service"),
        is_removed,
        controllers: GroupControllers::default(),
        pressure: None,
        ..control_group()
    };
    vec![control_group(), set, inside(9, true), inside(10, false)]
}

/// Those of the group 7, which has a weight for one of two disks.
fn group_disks() -> GroupDisks {
    GroupDisks {
        group: 7,
        weight: 250,
        disks: vec![
            GroupDisk {
                device: 0x800,
                weight: Some(10_000),
                bytes: [4096, 12_288, 0],
                requests: [1, 2, 0],
            },
            GroupDisk {
                device: 0xfd01,
                weight: None,
                bytes: [0, 0, 1 << 20],
                requests: [0, 0, 1],
            },
        ],
    }
}

/// One of each kind, with two entries each.
fn bpf_maps() -> Vec<BpfMap> {
    let map = |number, kind, key, value, entries: &[u8]| BpfMap {
        number,
        kind,
        name: *b"addresses\0\0\0\0\0\0\0",
        key,
        value,
        most_entries: 2,
        flags: 1,
        is_frozen: number == 6,
        entries: bytes(entries),
    };
    let array: Vec<u8> = (1..=32).collect();
    let hash = b"onefirst   twosecond  ";
    let prefixes = [
        [8, 0, 0, 0, 127, 0, 0, 1],
        [0x61; 8],
        [32, 0, 0, 0, 127, 0, 0, 2],
        [0x62; 8],
    ];
    vec![
        map(2, BpfMapKind::Array, 4, 12, &array),
        map(5, BpfMapKind::Hash, 3, 7, hash),
        map(6, BpfMapKind::Prefixes, 8, 8, prefixes.as_flattened()),
    ]
}

/// The first one loads two maps, and a number that is that of no other.
fn bpf_programs() -> Vec<BpfProgram> {
    let program = |number, purpose, instructions: &[[u8; 8]]| BpfProgram {
        number,
        purpose,
        name: *b"sd_fw_egress\0\0\0\0",
        user: 1000,
        loaded: 6_100_000_000,
        instructions: bytes(instructions.as_flattened()),
    };
    let loads = [
        [0x18, 0x11, 0, 0, 5, 0, 0, 0],
        [0; 8],
        [0x18, 0x22, 0, 0, 2, 0, 0, 0],
        [0, 0, 0, 0, 4, 0, 0, 0],
        [0x18, 0x03, 0, 0, 77, 0, 0, 0],
        [0; 8],
        [0x95, 0, 0, 0, 0, 0, 0, 0],
    ];
    let ends = [[0xb7, 0, 0, 0, 1, 0, 0, 0], [0x95, 0, 0, 0, 0, 0, 0, 0]];
    let binds = BpfPurpose::Sockets(SocketEvent::Bind4);
    vec![
        program(9, BpfPurpose::Packets, &loads),
        program(12, binds, &ends),
        program(13, BpfPurpose::Devices, &ends),
        program(14, BpfPurpose::Filter, &ends),
    ]
}

fn group_programs() -> Vec<GroupPrograms> {
    let own = |group, hook, sharing, programs: &[u32]| GroupPrograms {
        group,
        hook,
        sharing,
        programs: programs.to_vec(),
        revision: 3,
    };
    vec![
        own(1, GroupHook::Devices, BpfSharing::Overridable, &[13]),
        own(7, GroupHook::Sent, BpfSharing::Several, &[9, 13]),
        own(7, GroupHook::Received, BpfSharing::Alone, &[]),
        own(9, GroupHook::Sent, BpfSharing::Several, &[9]),
    ]
}

/// In two parts, with frames of nobody between those of two groups.
fn payers() -> Vec<Payers> {
    let of = |payers: &[(u64, u64)]| Payers {
        payers: payers
            .iter()
            .map(|&(frame, group)| Payer { frame, group })
            .collect(),
    };
    vec![of(&[(0x100, 7), (0x120, 0)]), of(&[(0x130, 9)])]
}

fn owned(mode: u32) -> Owned {
    let time = |seconds| FileTime { seconds, nanos: 7 };
    Owned {
        mode,
        user: 1000,
        group: 100,
        accessed: time(1_700_000_001),
        modified: time(1_700_000_002),
        changed: time(1_700_000_003),
    }
}

fn autofs_place(mode: u32) -> AutofsPlace {
    AutofsPlace {
        file: owned(mode),
        mounted_for: [1000, 100],
        used_at: 70_000_000_000,
        timeout: (mode != 0o555).then_some(30),
    }
}

/// One whose daemon mounts what is at `home` and unmounts what is at `srv/www`.
fn autofs() -> Autofs {
    let request = |token, name, is_expiry| AutofsRequest {
        token,
        name: bytes(name),
        is_expiry,
        user: 1000,
        owner: [1000, 100],
        visitors: 2,
    };
    Autofs {
        filesystem: 6,
        root: autofs_place(0o755),
        next_place: 3,
        next_inode: 6,
        next_token: 9,
        timeout: 300,
        group: 5,
        daemon: Some(AutofsDaemon {
            file: 3,
            descriptor: 7,
        }),
        requests: vec![request(5, b"home", false), request(8, b"srv/www", true)],
    }
}

/// `srv` with `www` in it, and a link, in two parts.
fn autofs_files() -> Vec<AutofsFiles> {
    let file = |inode, directory, place, name, node, mode| AutofsFile {
        inode,
        directory,
        place,
        name: bytes(name),
        node,
        own: autofs_place(mode),
    };
    let part = |files| AutofsFiles {
        filesystem: 6,
        files,
    };
    let to = AutofsNode::Link(bytes(b"/mnt"));
    vec![
        part(vec![
            file(2, 1, 0, b"srv", AutofsNode::Directory(1), 0o700),
            file(4, 1, 2, b"link", to, 0o555),
        ]),
        part(vec![file(5, 2, 0, b"www", AutofsNode::Directory(0), 0o755)]),
    ]
}

fn mounted_filesystems() -> Vec<MountedFilesystem> {
    let of = |number, filesystem, source: Option<&[u8]>| MountedFilesystem {
        number,
        filesystem,
        owner: u32::from(number == 3),
        source: source.map(bytes),
        is_read_only: number == 1,
        has_strays: number == 3,
        internal: match number {
            4 => Some(5),
            10 => Some(6),
            _ => None,
        },
    };
    vec![
        of(1, 1, Some(b"/dev/vda1")),
        of(2, 2, None),
        of(3, 3, Some(b"proc")),
        of(4, 2, None),
        of(5, 9, None),
        of(9, 12, Some(b"all")),
        of(10, 13, None),
    ]
}

/// `/run/b` and a FIFO in memory, a directory on the disk whose name is gone, a
/// file of the kernel that never had one, the directory of a process that has
/// ended, a device that is gone, a namespace of mounts, a directory of an
/// overlay, and a message queue with a name and one without.
fn named_files() -> Vec<NamedFile> {
    let file = |number, mounted, directory, name, inode| NamedFile {
        number,
        mounted,
        directory,
        name: bytes(name),
        inode,
        made: matches!(mounted, 3 | 10).then(|| Made {
            inode: number.into(),
            mode: match number {
                12 => 0o020_620,
                17.. => 0o100_600,
                _ => 0o040_555,
            },
            device: [0, 0x8803][usize::from(number == 12)],
            user: 1000,
            group: 100,
            is_of_process: number == 10,
            is_removed: number == 18,
        }),
        is_gone: matches!(number, 7 | 9 | 10 | 12 | 18),
    };
    vec![
        file(1, 2, 0, b"", Some(1)),
        file(2, 2, 1, b"run", Some(3)),
        file(3, 2, 2, b"b", Some(2)),
        file(4, 3, 0, b"", None),
        file(5, 1, 0, b"", Some(2)),
        file(6, 1, 5, b"srv", Some(12)),
        file(7, 1, 6, b"www", Some(77)),
        file(8, 4, 0, b"", Some(1)),
        file(9, 4, 8, b"memfd:x/y", Some(5)),
        file(10, 3, 4, b"99", None),
        file(11, 2, 2, b"initctl", Some(4)),
        file(12, 3, 4, b"ttyS7", None),
        file(13, 5, 0, b"mnt:[4026532042]", Some(0xf000_00ca)),
        file(14, 9, 0, b"", Some(OVERLAY_ROOT)),
        file(15, 9, 14, b"etc", Some(4)),
        file(16, 10, 0, b"", None),
        file(17, 10, 16, b"jobs", None),
        file(18, 10, 16, b"old", None),
    ]
}

/// The file that has the tree of mounts that is in no namespace.
fn add_holder(record: &mut Record) {
    let mut nodes = record.files.iter().filter_map(|file| match &file.to {
        To::Node(node) => Some(node.clone()),
        _ => None,
    });
    let mut node = nodes.next().unwrap();
    node.place = Place { mount: 10, file: 2 };
    let number = record.files.last().unwrap().number + 1;
    record.files.push(File {
        number,
        flags: 0o1000_0000,
        notice: None,
        to: To::Node(node),
    });
    record.tree_holders = vec![TreeHolder {
        file: number,
        tree: 9,
    }];
}

/// A tree of three, the tree of another namespace, the file of that one in the
/// first tree, three layers of an overlay and a tree that is in no namespace.
fn mounts() -> Vec<Mount> {
    let on = |mount, file| Some(Place { mount, file });
    let mount = |number, mounted, root, place| Mount {
        number,
        // Those of the second tree are older.
        id: u64::from(number) + if number < 5 { 20 } else { 2 },
        mounted,
        root,
        place,
        tree: match number {
            4 | 8 | 9 => None,
            5 | 6 => Some(2),
            10 => Some(9),
            _ => Some(INITIAL),
        },
        is_internal: matches!(number, 4 | 8 | 9),
        flags: 0x1006,
        kept_flags: 6,
        is_locked: number == 3,
        is_expiring: number == 2,
        peers: 0,
        master: 0,
        is_unbindable: false,
        owners: INITIAL,
    };
    vec![
        Mount {
            peers: 5,
            ..mount(1, 2, 1, None)
        },
        Mount {
            is_unbindable: true,
            owners: 1,
            ..mount(2, 3, 4, on(1, 2))
        },
        Mount {
            peers: 6,
            master: 5,
            ..mount(3, 1, 7, on(1, 3))
        },
        mount(4, 1, 5, None),
        mount(5, 2, 1, None),
        Mount {
            master: 6,
            ..mount(6, 1, 6, on(5, 2))
        },
        mount(7, 5, 13, on(1, 11)),
        mount(8, 2, 2, None),
        mount(9, 1, 6, None),
        mount(10, 2, 2, None),
    ]
}

/// One with a layer for changes on the disk, one in memory and one on the disk
/// that only has data.
fn overlay() -> Overlay {
    let layer = |mount, source| OverlayLayer {
        mount,
        source,
        is_marked: mount == 8,
    };
    let source = |device, uuid| OverlaySource { device, uuid };
    Overlay {
        filesystem: 12,
        mounter: 1,
        config: OverlayConfig {
            default_permissions: true,
            redirect: OverlayRedirect::On,
            uuid: OverlayUuid::Null,
            xino: OverlayXino::Auto,
            metacopy: true,
            durable: OverlayDurable::Strict,
            userxattr: true,
            verity: OverlayVerity::Require,
        },
        numbers: OverlayNumbers::Tagged(2),
        sources: vec![source(0x1e, Some([7; 16])), source(0x1f, None)],
        layers: vec![layer(4, 0), layer(8, 1), layer(9, 2)],
        has_upper: true,
        data_only: 1,
        work_base: Some(80),
        work: Some(81),
        index: Some(82),
        owner: [1000, 100],
        has_marks: true,
        is_read_only: true,
        is_unmounted: true,
        synchrony: 8,
        uuid: Some([9; 16]),
        next_file: 10,
        next_temporary: 6,
        seed: [0x1234, 0x5678],
    }
}

/// The root, a directory below it, a file there of which only the attributes were
/// copied, and one from below that lost its name before anybody read it.
fn overlay_files() -> Vec<OverlayFiles> {
    let of = |layer, inode| LayerFile { layer, inode };
    let file = |number, kind, directory, name, lower| OverlayFile {
        number,
        kind,
        directory,
        name: bytes(name),
        upper: None,
        lower,
        is_whole: true,
        data_at: None,
        came: None,
        redirect: None,
        is_opaque: false,
        is_impure: false,
        is_marked: false,
        links: None,
        is_removed: false,
        is_covered: false,
    };
    let root = OverlayFile {
        upper: Some(2),
        is_impure: true,
        is_marked: true,
        ..file(OVERLAY_ROOT, 0o4, 0, b"", vec![of(1, 3)])
    };
    let copied = OverlayFile {
        upper: Some(30),
        is_whole: false,
        came: Some(CameFrom {
            source: 1,
            inode: 2,
        }),
        redirect: Some(bytes(b"/was/there")),
        links: Some(2),
        ..file(7, 0o10, 4, b"hosts", vec![of(1, 2), of(2, 77)])
    };
    let nameless = OverlayFile {
        data_at: Some(bytes(b"/objects/ab")),
        is_covered: true,
        ..file(9, 0o10, 0, b"", vec![of(1, 5)])
    };
    vec![
        OverlayFiles {
            filesystem: 12,
            files: vec![root, file(4, 0o4, 1, b"etc", vec![of(1, 9)])],
        },
        OverlayFiles {
            filesystem: 12,
            files: vec![copied, nameless],
        },
    ]
}

/// A process and a thread.
fn gone() -> Vec<Gone> {
    vec![
        Gone {
            serial: 70,
            control_group: 8,
            namespace: 4,
            was: Was::Process(Ended {
                pid: 37,
                numbers: vec![3, 2],
                status: 0x8b,
                dump: Some(dump()),
            }),
        },
        Gone {
            serial: 71,
            control_group: 1,
            namespace: INITIAL,
            was: Was::Thread(5 << 8),
        },
    ]
}

fn credentials(number: u32, domain: u32) -> Credentials {
    Credentials {
        number,
        users: [0, 1, 2, 3],
        groups: [4, 5, 6, 7],
        others: vec![10, 100],
        inheritable: 1,
        permitted: 2,
        effective: 3,
        bounding: 4,
        ambient: 5,
        securebits: 6,
        user_namespace: 2,
        domain,
    }
}

/// One that has rules and one that needs none.
fn rulesets() -> Vec<Ruleset> {
    vec![
        Ruleset {
            number: 1,
            files: 0x1_8007,
            ports: 3,
            scoped: 0,
        },
        Ruleset {
            number: 2,
            files: 0,
            ports: 0,
            scoped: 2,
        },
    ]
}

/// On a directory, on a device that is gone and on two ports, in two parts.
fn rules() -> Vec<Rules> {
    vec![
        Rules {
            ruleset: 1,
            files: vec![
                Beneath { file: 6, rights: 4 },
                Beneath {
                    file: 11,
                    rights: 0x8006,
                },
            ],
            ports: Vec::new(),
        },
        Rules {
            ruleset: 1,
            files: Vec::new(),
            ports: vec![
                Port {
                    port: 443,
                    rights: 2,
                },
                Port {
                    port: 80,
                    rights: 3,
                },
            ],
        },
    ]
}

/// The first with one in it, and another one of the same ruleset.
fn layers() -> Vec<Layer> {
    let layer = |number, outer, ruleset| Layer {
        number,
        outer,
        ruleset,
    };
    vec![layer(1, 0, 1), layer(2, 1, 2), layer(3, 0, 1)]
}

/// A connection, a listener with a connection that nobody has accepted, and a
/// socket that sends datagrams to one that is closed.
fn unix_sockets() -> Vec<UnixSocket> {
    let sender = |process| Sender {
        process,
        user: 1003,
        group: 1004,
    };
    let socket = |number, kind, role| UnixSocket {
        number,
        file: Nameless {
            inode: 60 + u64::from(number),
            user: 1000,
            group: 1001,
            mode: 0o755,
        },
        attributes: Vec::new(),
        kind,
        address: UnixAddress::Unnamed,
        is_found: false,
        bound: None,
        role,
        is_unaccepted: false,
        is_closed: false,
        is_read_shut: false,
        is_write_shut: false,
        error: 0,
        peer: None,
        options: unix_options(),
        waiting: 0,
        domain: 0,
        net: INITIAL,
    };
    let service = || UnixAddress::Abstract(bytes(b"service"));
    vec![
        UnixSocket {
            attributes: vec![Attribute {
                name: bytes(b"user.what"),
                value: bytes(b"for"),
            }],
            address: UnixAddress::Path(bytes(b"/run/socket")),
            is_write_shut: true,
            domain: 2,
            error: 104,
            peer: Some(Peer {
                sender: sender(70),
                groups: vec![1005],
            }),
            waiting: 7,
            ..socket(1, SocketKind::Stream, Role::Connected(2))
        },
        socket(2, SocketKind::Stream, Role::Connected(1)),
        UnixSocket {
            address: service(),
            is_unaccepted: true,
            net: 7,
            ..socket(3, SocketKind::Packets, Role::Connected(5))
        },
        UnixSocket {
            address: service(),
            is_found: true,
            net: 7,
            ..socket(
                4,
                SocketKind::Packets,
                Role::Listening(Listening {
                    backlog: 128,
                    pending: vec![3],
                }),
            )
        },
        socket(5, SocketKind::Packets, Role::Connected(3)),
        UnixSocket {
            address: UnixAddress::Path(bytes(b"/run/asks")),
            is_found: true,
            bound: Some(Place { mount: 4, file: 7 }),
            waiting: 2,
            ..socket(6, SocketKind::Datagram, Role::Connected(7))
        },
        UnixSocket {
            is_closed: true,
            is_read_shut: true,
            is_write_shut: true,
            ..socket(7, SocketKind::Datagram, Role::Unconnected)
        },
    ]
}

fn unix_options() -> UnixOptions {
    UnixOptions {
        send_buffer: 212_992,
        receive_buffer: 425_984,
        passes: [true, false, true],
        kept: KeptOptions {
            on: 0x44,
            linger: [1, 30],
            priority: 6,
            device: 2,
        },
        stamps: StampOptions {
            legacy: Some(35),
            flags: 0x18,
            is_new: false,
            was_asked: true,
        },
        peek_offset: -1,
        tells_what_is_left: true,
        low_water: 1,
        receive_timeout: Some(5_000_000_000),
        send_timeout: None,
    }
}

fn messages() -> Vec<Messages> {
    let message = |len| Message {
        len,
        taken: 0,
        is_peeked: false,
        files: Vec::new(),
        counts_for: 0,
        counts: 0,
        sender: None,
        from: UnixAddress::Unnamed,
        at: None,
        sent_by: 0,
    };
    vec![
        Messages {
            socket: 1,
            messages: vec![
                Message {
                    taken: 2,
                    counts_for: 1006,
                    counts: 3,
                    ..message(4)
                },
                Message {
                    is_peeked: true,
                    files: vec![14, 2],
                    counts_for: 1007,
                    counts: 2,
                    sender: Some(Sender {
                        process: 89,
                        user: 1008,
                        group: 1009,
                    }),
                    ..message(3)
                },
            ],
        },
        Messages {
            socket: 6,
            messages: vec![
                Message {
                    from: UnixAddress::Abstract(bytes(b"here")),
                    at: Some(1_790_000_000_000_000_002),
                    sent_by: 6,
                    ..message(2)
                },
                message(0),
            ],
        },
    ]
}

fn dump() -> Dump {
    Dump {
        signal: 11,
        code: 1,
        dumpable: 2,
    }
}

/// The second epoll is in the first.
fn interests() -> Vec<Interests> {
    let interest = |descriptor, file, events, data| Interest {
        descriptor,
        file,
        events,
        data,
        signals_of: 0,
    };
    vec![
        Interests {
            epoll: 1,
            interests: vec![
                interest(3, 4, 0x19, 0xdead_beef),
                interest(3, 10, 0x19, u64::MAX),
                interest(9, 2, 1 << 31, 9),
                Interest {
                    signals_of: 2,
                    ..interest(12, 6, 0x19, 12)
                },
            ],
        },
        Interests {
            epoll: 2,
            interests: vec![interest(9, 2, 0x8000_0019, 1 << 40)],
        },
    ]
}

fn ipc(namespace: u32) -> Ipc {
    let table = |place| Table {
        place,
        requested: (namespace == INITIAL).then_some(0x1_8003),
        last: Some(place + 1),
        sequence: place + 2,
    };
    Ipc {
        namespace,
        segments: table(3),
        sets: table(5),
        queues: table(8),
        segment_limits: [1 << 40, 1 << 30, 4096],
        set_limits: [32000, 1_024_000_000, 500, 32001],
        queue_limits: [8192, 16384, 32002],
        posix_limits: [10, 8193, 11, 8194, 256],
    }
}

fn granted(namespace: u32, id: i32, key: i32, mode: u32) -> Granted {
    Granted {
        namespace,
        id,
        key,
        user: 1000,
        group: 1001,
        creator_user: 1002,
        creator_group: 1003,
        mode,
    }
}

/// One that goes with its last mapping, and one that nobody has mapped.
fn segments() -> Vec<Segment> {
    let segment = |number, granted, size| Segment {
        number,
        granted,
        file: Place { mount: 0, file: 9 },
        size,
        creator: 1,
        last: 2,
        times: [1_790_000_004, 0, 1_790_000_003],
    };
    vec![
        segment(1, granted(6, 0x1_8002, 0, 0o3600), 0x1801),
        segment(2, granted(INITIAL, 2, -7, 0o640), 0x9000),
    ]
}

fn semaphore_sets() -> Vec<SemaphoreSet> {
    let semaphore = |value, changer| Semaphore { value, changer };
    let set = |number, granted, semaphores| SemaphoreSet {
        number,
        granted,
        times: [0, 1_790_000_005],
        semaphores,
    };
    vec![
        set(
            1,
            granted(6, 1, 5, 0o600),
            vec![semaphore(32767, 4), semaphore(0, 1), semaphore(3, 0)],
        ),
        // The key of another namespace.
        set(2, granted(INITIAL, 1, 5, 0o666), vec![semaphore(1, 0)]),
        set(3, granted(6, 4, 0, 0o600), vec![semaphore(1, 0)]),
    ]
}

fn semaphore_undos() -> Vec<SemaphoreUndo> {
    let change = |semaphore, by| Change { semaphore, by };
    let undo = |set, changes| SemaphoreUndo {
        set,
        owner: 7,
        changes,
    };
    vec![
        undo(1, vec![change(0, -32768), change(2, 32767)]),
        undo(3, Vec::new()),
    ]
}

fn semaphore_waits() -> Vec<SemaphoreWait> {
    let operation = |semaphore, change, is_hasty| Operation {
        semaphore,
        change,
        is_hasty,
        is_undone: !is_hasty,
    };
    vec![SemaphoreWait {
        thread: 2,
        now: WaitNow::For(Waited {
            set: 1,
            operations: vec![operation(2, -1, true), operation(1, -2, false)],
        }),
    }]
}

fn message_queues() -> Vec<MessageQueue> {
    let letter = |kind, len| Letter { kind, len };
    let queue = |number, granted, letters| MessageQueue {
        number,
        granted,
        room: 16384,
        sender: 2,
        receiver: 4,
        times: [1_790_000_006, 0, 1_790_000_001],
        letters,
    };
    vec![
        queue(
            1,
            granted(6, 0x8000, 9, 0o622),
            vec![letter(1, 3), letter(i64::MAX, 0), letter(2, 5)],
        ),
        queue(2, granted(INITIAL, 0, 0, 0o600), Vec::new()),
    ]
}

/// One with a process that waits for a signal, and one that nobody can find by
/// a name.
fn posix_queues() -> Vec<PosixQueue> {
    let letter = |priority, len| PosixLetter { priority, len };
    let told = |signal| {
        Some(Told {
            process: 1,
            is_another_program: signal == 0,
            signal: (signal != 0).then_some(Signalled {
                signal,
                value: 0xdead_beef,
            }),
        })
    };
    let queue = |number, name: Option<&[u8]>, told, letters| PosixQueue {
        number,
        namespace: INITIAL,
        inode: u64::from(number) + 13,
        name: name.map(bytes),
        file: owned(0o600),
        counts_for: 1000,
        most_messages: 10,
        most_bytes: 8192,
        told,
        letters,
    };
    let letters = vec![letter(32767, 5), letter(3, 0), letter(3, 4)];
    vec![
        queue(1, Some(b"jobs"), told(64), letters),
        queue(2, None, told(0), Vec::new()),
    ]
}

fn waiting() -> Vec<Waiting> {
    let first = |holder, data: &[u8]| Waiting {
        holder,
        part: 0,
        data: Payload(data.to_vec()),
    };
    vec![
        first(Holder::pipe(1), b"in it"),
        first(Holder::unix(1), b"in this"),
        first(Holder::unix(6), b"or"),
        first(Holder::messages(1), b"onethree"),
        first(Holder::posix_messages(1), b"firstlast"),
    ]
}

/// One whose maker maps itself, and one in there that has no map of groups yet.
fn user_namespaces() -> Vec<UserNamespace> {
    let extent = |inside, outside, count| Extent {
        inside,
        outside,
        count,
    };
    let first = UserNamespace {
        number: 1,
        inode: 0xf000_00c8,
        parent: INITIAL,
        owner: 1000,
        group: 100,
        maker_set_fcaps: true,
        allows_setgroups: false,
        users: Some(vec![extent(0, 1000, 1), extent(1, 100_000, 65536)]),
        groups: Some(vec![extent(0, 100, 1)]),
        limits: [8, 7, 6, 5, 4, 3, 2, 1],
    };
    let second = UserNamespace {
        number: 2,
        inode: 0xf000_00cb,
        parent: 1,
        maker_set_fcaps: false,
        allows_setgroups: true,
        users: Some(vec![extent(5, 100_009, u32::MAX - 100_009)]),
        groups: None,
        ..first.clone()
    };
    vec![first, second]
}

/// All but the registers.
fn machine_and_program() -> Record {
    let (filesystem, memory_inodes, memory_names, memory_attributes) = memory_filesystem();
    Record {
        machine: Machine {
            next_pid: 42,
            boot_id: core::array::from_fn(|at| 0xa0 + at as u8),
            host_name: bytes(b"tomb"),
            domain_name: bytes(b"(none)"),
            random_generation: 9,
            next_inode: 78,
            next_eventfd: 12,
            next_serial: 90,
            next_namespace: 0xf000_0100,
            last_session: 3,
            translator: 20,
        },
        clock: Clock {
            base_ticks: 7_000_000_000,
            base_nanos: 6_900_000_000,
            nanos_per_tick: 0x1_0000_1234,
            wall_offset: 1_790_000_000_000_000_000,
            boot_ticks: 100_000_000,
            boot_nanos_per_tick: 0x1_0000_0000,
            steering: Steering {
                status: 0x2011,
                state: 1,
                leap: 1_790_035_200,
                offset: -5 << 32,
                piece: -(3 << 30),
                adjustment: 7 << 70,
                adjustment_piece: 500_000 << 32,
                frequency: -20_000 << 32,
                constant: 7,
                tick: 10_001,
                max_error: 2500,
                estimated_error: 40,
                reference: 1_790_000_002,
                tai: 37,
                last: 6_890_000_000,
                second: 1_790_000_006,
            },
        },
        settings: vec![
            Setting {
                path: bytes(b"kernel/core_pattern"),
                value: bytes(b"/tmp/core.%p\n"),
            },
            Setting {
                path: bytes(b"vm/max_map_count"),
                value: bytes(b"262144\n"),
            },
        ],
        log: Some(log()),
        consoles: Some(consoles()),
        virtual_consoles: virtual_consoles(),
        groups: Some(Groups { last: 11 }),
        control_groups: control_groups(),
        group_disks: vec![group_disks()],
        group_files: vec![GroupFile {
            group: 7,
            name: bytes(b"cgroup.procs"),
            inode: group_inode(0o600),
        }],
        user_namespaces: user_namespaces(),
        namespaces: vec![
            Namespace {
                number: 1,
                inode: 0xf000_00c9,
                owner: 1,
                maker: 1000,
                kind: Kind::Names(Names {
                    host: bytes(b"crypt"),
                    domain: bytes(b"example.org"),
                }),
            },
            Namespace {
                number: 2,
                inode: 0xf000_00ca,
                owner: 2,
                maker: 1000,
                kind: Kind::Mounts,
            },
            Namespace {
                number: 3,
                inode: 0xf000_00cc,
                owner: 1,
                maker: 1000,
                kind: Kind::Numbers(Numbers {
                    parent: INITIAL,
                    device: 0x21,
                    next: 5,
                    has_started: true,
                    is_closed: false,
                    reboot: 0,
                    all: vec![[2, 1], [3, 4]],
                }),
            },
            Namespace {
                number: 4,
                inode: 0xf000_00cd,
                owner: 2,
                maker: 1001,
                kind: Kind::Numbers(Numbers {
                    parent: 3,
                    device: 0x22,
                    next: 2,
                    has_started: true,
                    is_closed: true,
                    reboot: 1,
                    all: vec![[3, 1]],
                }),
            },
            Namespace {
                number: 5,
                inode: 0xf000_00ce,
                owner: 1,
                maker: 1000,
                kind: Kind::Groups(7),
            },
            Namespace {
                number: 6,
                inode: 0xf000_00b0,
                owner: 1,
                maker: 1001,
                kind: Kind::Ipc,
            },
            Namespace {
                number: 7,
                inode: 0xf000_00b1,
                owner: 1,
                maker: 1000,
                kind: Kind::Net,
            },
            Namespace {
                number: 8,
                inode: 0xf000_00b2,
                owner: 1,
                maker: 1001,
                kind: Kind::Time(Offsets {
                    monotonic: 86_400_000_000_000,
                    boottime: -1,
                    is_entered: true,
                }),
            },
        ],
        view_times: vec![ViewTime {
            view: 2,
            time: 8,
            for_children: INITIAL,
        }],
        views: vec![
            View {
                number: 1,
                names: 1,
                mounts: INITIAL,
                processes: 3,
                groups: INITIAL,
                ipc: 6,
                net: INITIAL,
            },
            View {
                number: 2,
                names: INITIAL,
                mounts: 2,
                processes: 4,
                groups: 5,
                ipc: INITIAL,
                net: 7,
            },
        ],
        network: Some(Network {
            key: [0x1234, 0x5678],
            key_of_tables: [0x9abc, 0xdef0],
            quiet_since: 6_895_000_000,
        }),
        net_namespaces: vec![],
        all_interfaces: vec![Interfaces {
            net: INITIAL,
            last_number: 5,
            all: interface_settings(100),
            new: interface_settings(200),
            secret: Some([0x5a; 16]),
        }],
        interfaces: interfaces(),
        tun_devices: Vec::new(),
        made_interfaces: Vec::new(),
        bridge_ports: Vec::new(),
        bridge_stations: Vec::new(),
        wireguard_devices: Vec::new(),
        wireguard_peers: Vec::new(),
        wireguard_prefixes: Vec::new(),
        transmit_queues: Vec::new(),
        multicast_routers: Vec::new(),
        group_reports: Vec::new(),
        addresses: addresses(),
        routing: vec![Routing {
            net: INITIAL,
            last_nexthop: 12,
        }],
        nexthops: nexthops(),
        routes: routes(),
        timed_routes: vec![TimedRoute {
            route: advertised(),
            until: Some(1_806_900_000_000),
        }],
        rules: vec![rule(), other_rule()],
        neighbors: neighbors(),
        objects: vec![
            Object {
                number: 1,
                contents: Contents::File(Place { mount: 3, file: 7 }),
                len: 0,
            },
            Object {
                number: 2,
                contents: Contents::Vdso(1),
                len: 0x2000,
            },
            Object {
                number: 3,
                contents: Contents::Memory(true),
                len: 0x3000,
            },
            Object {
                number: 4,
                contents: Contents::Memory(true),
                len: 0x2000,
            },
            Object {
                number: 5,
                contents: Contents::File(Place { mount: 4, file: 7 }),
                len: 0,
            },
            Object {
                number: 6,
                contents: Contents::Ring,
                len: 0x2000,
            },
            Object {
                number: 7,
                contents: Contents::File(Place { mount: 0, file: 9 }),
                len: 0,
            },
            Object {
                number: 8,
                contents: Contents::VdsoInTime(2),
                len: 0x2000,
            },
        ],
        spaces: vec![space(), other_space()],
        runs: runs(),
        bpf_numbers: Some(BpfNumbers {
            map: 8,
            program: 14,
            link: 4,
        }),
        bpf_maps: bpf_maps(),
        bpf_programs: bpf_programs(),
        group_programs: group_programs(),
        payers: payers(),
        swapped_pages: swapped_pages(),
        terminals: vec![
            terminal(),
            Terminal {
                number: 2,
                device: 0x10_8803,
                input: Typed::Raw(bytes(b"raw")),
                ..terminal()
            },
            Terminal {
                number: 3,
                device: 0x8800,
                session: 0,
                foreground: 0,
                ..terminal()
            },
            Terminal {
                number: 4,
                device: Terminal::of_console(2),
                session: 0,
                foreground: 0,
                ..terminal()
            },
        ],
        pseudo_terminals: pseudo_terminals(),
        screens: vec![screen()],
        screen_texts: screen_texts(),
        pipes: vec![pipe(1, 5), pipe(3, 0), pipe(4, 0)],
        eventfds: vec![EventFd {
            number: 1,
            id: 11,
            count: 5,
            is_semaphore: true,
        }],
        timerfds: vec![timerfd()],
        tcp_sockets: vec![listener(), new_socket()],
        tcp_connections: Vec::new(),
        tcp_closed: Vec::new(),
        udp_sockets: Vec::new(),
        raw_sockets: Vec::new(),
        packet_sockets: Vec::new(),
        tun_queues: Vec::new(),
        frames: Vec::new(),
        netlink_sockets: Vec::new(),
        packet_filter: Vec::new(),
        legacy_tables: Vec::new(),
        tracked_connections: Vec::new(),
        notices: Vec::new(),
        epolls: vec![
            Epoll { number: 1, user: 0 },
            Epoll {
                number: 2,
                user: 1000,
            },
        ],
        native_queues: Vec::new(),
        io_rings: Vec::new(),
        packet_rings: Vec::new(),
        rulesets: rulesets(),
        landlock_rules: rules(),
        layers: layers(),
        unix_sockets: unix_sockets(),
        files: files(),
        loop_disks: Vec::new(),
        memory_disks: Vec::new(),
        memory_frames: Vec::new(),
        interests: interests(),
        handles: Vec::new(),
        queue_events: Vec::new(),
        messages: messages(),
        datagrams: Vec::new(),
        sent_datagrams: Vec::new(),
        socket_filters: Vec::new(),
        socket_programs: Vec::new(),
        socket_attributes: Vec::new(),
        further_options: Vec::new(),
        frame_marks: Vec::new(),
        credentials: vec![credentials(1, 0), credentials(2, 3)],
        handlers: vec![handlers()],
        places: vec![Places {
            number: 1,
            root: Place { mount: 1, file: 1 },
            working: Place { mount: 4, file: 6 },
            umask: 0o27,
        }],
        descriptors: vec![descriptors()],
        locks: locks(),
        leases: vec![Lease {
            file: 20,
            process: 2,
            is_exclusive: true,
            shared_at: Some(75_000_000_000),
            over_at: None,
        }],
        watches: watches(),
        heard: heard(),
        unread: vec![Unread {
            file: 22,
            text: bytes(b"the rest it"),
        }],
        mapped_files: vec![
            MappedFile {
                object: 5,
                file: 20,
                takes_stores: true,
            },
            MappedFile {
                object: 7,
                file: 34,
                takes_stores: false,
            },
        ],
        processes: processes(),
        console_control: Some(console_control()),
        call_filters: call_filters(),
        limits: limits(),
        threads: threads(),
        keys: keys(),
        keyrings: keyrings(),
        ipc: vec![ipc(INITIAL), ipc(6)],
        segments: segments(),
        semaphore_sets: semaphore_sets(),
        message_queues: message_queues(),
        queue_directories: vec![QueueDirectory {
            namespace: INITIAL,
            filesystem: 13,
            root: owned(0o1777),
            next_inode: 16,
        }],
        posix_queues: posix_queues(),
        semaphore_undos: semaphore_undos(),
        semaphore_waits: semaphore_waits(),
        timers: timers(),
        gone: gone(),
        x86_registers: Vec::new(),
        aarch64_registers: Vec::new(),
        pci_functions: vec![PciFunction {
            address: 0x1_0018,
            model: 0x1048_1af4,
            regions: vec![
                PciRegion {
                    register: 1,
                    start: 0xfebd_5000,
                    len: 0x1000,
                    kind: 0,
                },
                PciRegion {
                    register: 4,
                    start: 0x70_0000_c000,
                    len: 0x4000,
                    kind: 0b1100,
                },
            ],
        }],
        disk_settings: vec![DiskSettings {
            place: bytes(b"devices/pci0000:00/0000:00:03.0/nvme/nvme0"),
            namespace: Some(1),
            sectors: 1 << 21,
            read_ahead: 512,
            is_protected: false,
            protected_partitions: vec![1, 3],
        }],
        lower_disks: Vec::new(),
        mapped_disks: Vec::new(),
        mapped_targets: Vec::new(),
        disk_filesystems: vec![disk_filesystem()],
        cairn_volumes: Vec::new(),
        memory_filesystems: vec![filesystem],
        disk_inodes: vec![DiskInodes {
            filesystem: 1,
            inodes: vec![disk_inode(2, 0o40), disk_inode(30, 0o100)],
        }],
        memory_inodes,
        memory_names,
        memory_attributes,
        kernel_filesystems: vec![
            KernelFilesystem {
                number: 3,
                kind: bytes(b"proc"),
                device: 0x1c,
                options: bytes(b"hidepid=2"),
                shows: Shows::Processes(3),
            },
            KernelFilesystem {
                number: 6,
                kind: bytes(b"autofs"),
                device: 0x1b,
                options: bytes(b"minproto=5,maxproto=5,indirect"),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 7,
                kind: bytes(b"efivarfs"),
                device: 0x1a,
                options: bytes(b"gid=5"),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 8,
                kind: bytes(b"devpts"),
                device: 0x1d,
                options: bytes(b"mode=620,ptmxmode=666"),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 9,
                kind: bytes(b"nsfs"),
                device: 7,
                options: bytes(b""),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 10,
                kind: bytes(CONTROL_GROUPS),
                device: 0x23,
                options: bytes(b"nsdelegate"),
                shows: Shows::Groups(7),
            },
            KernelFilesystem {
                number: 12,
                kind: bytes(OVERLAY),
                device: 0x20,
                options: bytes(b"lowerdir=/run::/srv,upperdir=/up,workdir=/work"),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 13,
                kind: bytes(b"mqueue"),
                device: 0x1e,
                options: bytes(b""),
                shows: Shows::All,
            },
            KernelFilesystem {
                number: 14,
                kind: bytes(DEVICES),
                device: 0x1f,
                options: bytes(b""),
                shows: Shows::Interfaces(7),
            },
        ],
        variable_files: vec![VariableFile {
            filesystem: 7,
            name: bytes(b"Boot0001-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            mode: 0o640,
            user: 1000,
            group: 5,
            is_immutable: true,
        }],
        devpts: vec![Devpts {
            filesystem: 8,
            root: owned(0o755),
            ptmx: owned(0o666),
            has_reserve: true,
        }],
        overlays: vec![overlay()],
        overlay_files: overlay_files(),
        nfs_mounts: vec![],
        nfs_files: vec![],
        nfs_opens: vec![],
        nfs_locks: vec![],
        nfs_servers: vec![],
        nfs_server_clients: vec![],
        nfs_server_sessions: vec![],
        nfs_server_opens: vec![],
        nfs_server_connections: vec![],
        fuse_connections: vec![],
        fuse_files: vec![],
        fuse_opens: vec![],
        fuse_lock_owners: vec![],
        autofs: vec![autofs()],
        autofs_files: autofs_files(),
        requests: vec![requests()],
        log_readers: vec![LogReader {
            file: 20,
            next: 6,
            since: Some(6_889_000_000),
            spoke: 10,
            missed: 3,
        }],
        group_openings: vec![GroupOpening {
            file: 22,
            namespace: 5,
            peak: Some(0x31),
            trigger: Some(PressureTrigger {
                state: 2,
                threshold: 150_000_000,
                window: 2_000_000_000,
                is_fast: true,
                start: 6_870_000_000,
                initial: 41,
                previous: 42,
                seen: 43,
                grown_at: Some(6_860_000_000),
                allowed: 6_872_000_000,
                is_pending: true,
                has_news: false,
            }),
            takes_none: false,
        }],
        mounted_filesystems: mounted_filesystems(),
        apart_trees: vec![ApartTree {
            number: 9,
            owner: 1,
        }],
        tree_holders: Vec::new(),
        named_files: named_files(),
        mounts: mounts(),
        swap_areas: swap_areas(),
        next_numbers: Some(NextNumbers {
            mount: 26,
            group: 7,
            device: 29,
            namespace_files: Some(25),
        }),
        waiting: waiting(),
    }
}

fn with_sockets() -> Record {
    let mut record = machine_and_program();
    super::tcp::add(&mut record);
    super::udp::add(&mut record);
    super::raw::add(&mut record);
    super::links::add(&mut record);
    super::links::add_netlink(&mut record);
    super::links::add_options(&mut record);
    super::tun::add(&mut record);
    super::made::add(&mut record);
    super::filters::add(&mut record);
    super::filters::add_attributes(&mut record);
    super::netfilter::add(&mut record);
    super::nets::add(&mut record);
    super::wireguard::add(&mut record);
    super::queues::add(&mut record);
    super::multicast::add(&mut record);
    super::nfs::add(&mut record);
    super::disks::add(&mut record);
    super::cairn::add(&mut record);
    add_holder(&mut record);
    super::rings::add(&mut record);
    super::native::add(&mut record);
    super::rings::add_frames(&mut record);
    super::fuse::add(&mut record);
    super::nfsd::add(&mut record);
    record
}

pub fn x86() -> Record {
    Record {
        x86_registers: TIDS
            .map(|thread| X86Registers {
                thread,
                general: core::array::from_fn(|at| at as u64 + 1),
                fault: [14, 6],
                features: 7,
                extended: Bytes((0..832 / thread).map(|at| at as u8).collect()),
            })
            .to_vec(),
        ..with_sockets()
    }
}

pub fn aarch64() -> Record {
    Record {
        aarch64_registers: TIDS
            .map(|thread| Aarch64Registers {
                thread,
                general: core::array::from_fn(|at| at as u64 + 1),
                call: [98, 0x7000_1000],
                fault: [0x9200_0047, 0x7000_2004],
                thread_pointer: 0x50_0100,
                vectors: core::array::from_fn(|at| at as u64 + 1000),
                fpsr: 0x10,
                fpcr: 0x20,
            })
            .to_vec(),
        ..with_sockets()
    }
}

pub fn both() -> [Record; 2] {
    [x86(), aarch64()]
}
