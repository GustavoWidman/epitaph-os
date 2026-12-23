//! A record of one program, as a kernel would write it. No two neighbours
//! have the same value, so that the examples change if two of them trade
//! places.

use alloc::{vec, vec::Vec};

use crate::{check::Surroundings, parts::*, Bytes, Error, Record};

/// The frames that the old kernel kept.
pub const KEPT: core::ops::Range<u64> = 0x100..0x200;

/// What the checks say of `record`, in a machine that kept these frames.
pub fn check(record: &Record) -> Result<(), Error> {
    let mut is_taken = [false; (KEPT.end - KEPT.start) as usize];
    let mut take = |frame| {
        let at = KEPT.contains(&frame).then(|| (frame - KEPT.start) as usize);
        at.is_some_and(|at| !core::mem::replace(&mut is_taken[at], true))
    };
    record.check(Surroundings {
        user_end: 0x8000_0000,
        take: &mut take,
    })
}

fn bytes(text: &[u8]) -> Bytes {
    Bytes(text.to_vec())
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
        first_page: 0,
        name: Name::Nothing,
    }
}

fn space() -> Space {
    const RW: Protection = Protection::READ.with(Protection::WRITE);
    const RX: Protection = Protection::READ.with(Protection::EXECUTE);
    Space {
        number: 1,
        executable: bytes(b"/bin/init"),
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
        dump_filter: 0x33,
        barriers: 0x54,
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

fn runs() -> Vec<Runs> {
    let guard = Run {
        marks: RunMarks::GUARD,
        ..run(0x6_0008, 0, 2)
    };
    let of = |owner, runs| Runs { owner, runs };
    vec![
        of(
            Owner::Space(1),
            vec![run(0x402, 0x110, 1), run(0x500, 0x120, 3)],
        ),
        of(
            Owner::Space(1),
            vec![run(0x6_0000, 0x130, 8), guard, run(0x7_fffc, 0x100, 3)],
        ),
        of(Owner::Object(1), vec![run(0, 0x150, 3)]),
        of(Owner::Object(2), vec![run(0, 0x161, 1), run(1, 0x160, 1)]),
    ]
}

fn signal(number: u8) -> Signal {
    let mut info = [0; 128];
    info[0] = number;
    Signal {
        info,
        is_claimed: number == 12,
    }
}

fn terminal() -> Terminal {
    Terminal {
        number: 1,
        device: 0x501,
        settings: core::array::from_fn(|at| at as u8),
        initial: core::array::from_fn(|at| at as u8 + 100),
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

fn process() -> Process {
    let descriptor = |number, file| Descriptor {
        number,
        is_closed_by_exec: number == 10,
        file,
    };
    Process {
        pid: 1,
        parent: 0,
        group: 1,
        session: 1,
        space: 1,
        machine: 62,
        started: 31_000_000,
        terminal: 1,
        limits: core::array::from_fn(|at| [at as u64 + 1, u64::MAX]),
        handlers: vec![Handler {
            signal: 10,
            function: 0x40_1000,
            flags: 0x1000_0004,
            restorer: 0x40_1100,
            mask: 1 << 11,
        }],
        pending: vec![signal(12)],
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
        descriptors: vec![
            descriptor(0, 1),
            descriptor(1, 2),
            descriptor(2, 2),
            descriptor(10, 1),
        ],
    }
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
        credentials: 1,
        umask: 0o27,
        started: 31_000_000,
        name: *b"init\0\0\0\0\0\0\0\0\0\0\0\0",
        clear_child_tid: 0x50_0010,
        robust_list: 0x50_0020,
        rseq: [0x50_0040, 32, 0x5305_3053],
        blocked: 1 << 11,
        alternate_stack: [0x6000_0000, 0, 0x4000],
        pending: vec![signal(11)],
        policy: 0,
        priority: 7,
        nice: -5,
        is_reset_on_fork: false,
        affinity: 0b11,
        memory_policy: 0x8002,
        memory_nodes: 1,
        timer_slack: [50_000, 60_000],
        io_priority: 0x4004,
        has_no_new_privs: true,
        is_over_limit: false,
        persona: 0x4_0000,
        login: [1000, 3],
        used: usage(3000),
    }
}

/// All but the registers.
fn machine_and_program() -> Record {
    Record {
        machine: Machine {
            next_pid: 42,
            boot_id: core::array::from_fn(|at| 0xa0 + at as u8),
            host_name: bytes(b"tomb"),
            domain_name: bytes(b"(none)"),
            random_generation: 9,
        },
        clock: Clock {
            base_ticks: 7_000_000_000,
            base_nanos: 6_900_000_000,
            nanos_per_tick: 0x1_0000_1234,
            wall_offset: 1_790_000_000_000_000_000,
            boot_ticks: 100_000_000,
            boot_nanos_per_tick: 0x1_0000_0000,
        },
        objects: vec![
            Object {
                number: 1,
                contents: Contents::File(bytes(b"/init")),
                len: 0x2f00,
            },
            Object {
                number: 2,
                contents: Contents::Vdso(1),
                len: 0x2000,
            },
        ],
        spaces: vec![space()],
        runs: runs(),
        terminals: vec![terminal()],
        files: [(1, 0o2), (2, 0o2001)]
            .map(|(number, flags)| File {
                number,
                name: bytes(b"/dev/console"),
                terminal: 1,
                flags,
            })
            .to_vec(),
        credentials: vec![Credentials {
            number: 1,
            users: [0, 1, 2, 3],
            groups: [4, 5, 6, 7],
            others: vec![10, 100],
            inheritable: 1,
            permitted: 2,
            effective: 3,
            bounding: 4,
            ambient: 5,
            securebits: 6,
        }],
        processes: vec![process()],
        threads: vec![thread()],
        x86_registers: Vec::new(),
        aarch64_registers: Vec::new(),
    }
}

pub fn x86() -> Record {
    Record {
        x86_registers: vec![X86Registers {
            thread: 1,
            general: core::array::from_fn(|at| at as u64 + 1),
            features: 7,
            extended: Bytes((0..832).map(|at| at as u8).collect()),
        }],
        ..machine_and_program()
    }
}

pub fn aarch64() -> Record {
    Record {
        aarch64_registers: vec![Aarch64Registers {
            thread: 1,
            general: core::array::from_fn(|at| at as u64 + 1),
            thread_pointer: 0x50_0100,
            vectors: core::array::from_fn(|at| at as u64 + 1000),
            fpsr: 0x10,
            fpcr: 0x20,
        }],
        ..machine_and_program()
    }
}

pub fn both() -> [Record; 2] {
    [x86(), aarch64()]
}
