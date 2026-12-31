//! Rings of `io_uring` and of packet sockets for the samples, and what the
//! checks say of others.

use alloc::{string::ToString, vec, vec::Vec};

use super::sample;
use crate::{need::Costs, parts::*, Record};

/// The memory of the first ring, which its program has mapped no more.
const SHARED: u32 = 19;
const REQUESTS: u32 = 20;
/// Shared memory of a program that has all its pages.
const OF_PROGRAM: u32 = 4;
/// The memory of the packet socket's, after those of the queues.
const FRAMES: u32 = 23;

/// Gives `record` a ring in pages of its own with results that found it full,
/// and one in the memory of a program that nobody may submit to yet.
pub fn add(record: &mut Record) {
    let object = |number, pages: u64| Object {
        number,
        contents: Contents::Ring,
        len: pages << 12,
    };
    record
        .objects
        .extend([object(SHARED, 3), object(REQUESTS, 1)]);
    let pages = |number, runs: &[(u64, u64, u32)]| Runs {
        owner: Owner::Object(number),
        runs: Vec::from_iter(runs.iter().map(|&(page, frame, count)| Run {
            page,
            frame,
            count,
            marks: RunMarks::default(),
        })),
    };
    record.runs.extend([
        pages(SHARED, &[(0, 0x180, 2), (2, 0x183, 1)]),
        pages(REQUESTS, &[(0, 0x182, 1)]),
    ]);
    let memory = |object, first_page, pages| RingMemory {
        object,
        first_page,
        pages,
    };
    let kept = |user_data, result| KeptResult {
        user_data,
        result,
        flags: 1,
    };
    record.io_rings = vec![
        IoRing {
            number: 1,
            flags: 0x3008,
            entries: 64,
            results: 512,
            shared: memory(SHARED, 0, 3),
            requests: memory(REQUESTS, 0, 1),
            next_request: 0xffff_fff0,
            next_result: 0xffff_ffe0,
            is_enabled: true,
            issuer: 2,
            had_silent: true,
            user: 1000,
            is_privileged: true,
            kept: vec![kept(0x77, 4096), kept(0x78, -5), kept(0x77, 0)],
        },
        IoRing {
            number: 2,
            flags: 0x40 | 1 << 14,
            entries: 8,
            results: 16,
            shared: memory(OF_PROGRAM, 1, 1),
            requests: memory(OF_PROGRAM, 0, 1),
            next_request: 0,
            next_result: 0,
            is_enabled: false,
            issuer: 0,
            had_silent: false,
            user: 0,
            is_privileged: false,
            kept: vec![],
        },
    ];
    let next = record.files.len() as u32 + 1;
    let file = |number, ring| File {
        number,
        flags: 0o2,
        notice: None,
        to: To::IoRing(ring),
    };
    record.files.extend([file(next, 2), file(next + 1, 1)]);
}

/// Gives the packet socket of `record`, which is of version 3, a ring that its
/// program has mapped no more, with a block that has two frames.
pub fn add_frames(record: &mut Record) {
    record.objects.push(Object {
        number: FRAMES,
        contents: Contents::Ring,
        len: 2 << 12,
    });
    record.runs.push(Runs {
        owner: Owner::Object(FRAMES),
        runs: vec![Run {
            page: 0,
            frame: 0x184,
            count: 2,
            marks: RunMarks::default(),
        }],
    });
    record.packet_rings = vec![PacketRing {
        socket: 1,
        reserve: 32,
        times: 16,
        freezes: 3,
        ring: Some(FrameRing {
            memory: RingMemory {
                object: FRAMES,
                first_page: 0,
                pages: 2,
            },
            block_size: 4096,
            blocks: 2,
            frame_size: 2048,
            frames: 4,
            timeout: 60,
            private: 5,
            features: 1,
            next: 1,
            sequence: 1 << 32,
            is_frozen: false,
            open: Some(OpenBlock {
                used: 312,
                frames: 2,
                last: 184,
                times: [1 << 60, (1 << 60) + 5],
            }),
        }),
    }];
}

/// Takes them out again, but for their files.
pub fn remove(record: &mut Record) {
    record.io_rings.clear();
    record.packet_rings.clear();
}

type Change = fn(&mut Record);

fn look(cases: &[(&str, Change)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        let mut record = sample::x86();
        change(&mut record);
        let found = match sample::check(&record) {
            Ok(()) => "fits".to_string(),
            Err(error) => error.to_string(),
        };
        assert_eq!(found, *wanted, "case {at}");
    }
}

#[test]
fn a_ring_has_its_memory() {
    fn own(record: &mut Record) -> &mut IoRing {
        &mut record.io_rings[0]
    }
    fn pages(record: &mut Record) -> &mut Vec<Run> {
        let mut runs = record.runs.iter_mut();
        let own = runs.find(|runs| runs.owner == Owner::Object(OF_PROGRAM));
        &mut own.unwrap().runs
    }
    let there = "ring of io_uring: a page that is not there";
    let size = "ring of io_uring: a size that is no power of two";
    let writable = "ring of io_uring: memory that nobody may write to";
    look(&[
        ("ring of io_uring: numbers out of order", |record| {
            record.io_rings.swap(0, 1)
        }),
        (size, |record| own(record).entries = 0),
        (size, |record| own(record).results = 513),
        ("ring of io_uring: no such object", |record| {
            own(record).shared.object = 99
        }),
        // The vDSO, a file, and memory that takes no stores.
        (writable, |record| own(record).shared.object = 2),
        (writable, |record| own(record).requests.object = 1),
        (writable, |record| {
            let mut objects = record.objects.iter_mut();
            let memory = objects.find(|own| own.number == OF_PROGRAM).unwrap();
            memory.contents = Contents::Memory(false);
        }),
        (there, |record| own(record).shared.pages = 0),
        (there, |record| own(record).shared.pages = 4),
        (there, |record| own(record).shared.first_page = 1),
        (there, |record| own(record).shared.first_page = u64::MAX),
        (there, |record| pages(record)[0].count = 1),
        (there, |record| {
            let first = &mut pages(record)[0];
            (first.page, first.frame, first.count) = (1, first.frame + 1, 1);
        }),
        (there, |record| {
            // The third page alone is there.
            own(record).requests.object = 3
        }),
        ("fits", |record| {
            own(record).requests = RingMemory {
                object: 3,
                first_page: 2,
                pages: 1,
            }
        }),
        ("fits", |record| {
            let runs = pages(record);
            let whole = runs[0].clone();
            let half = |page| Run {
                page,
                frame: whole.frame + page,
                count: 1,
                ..whole.clone()
            };
            *runs = vec![half(0), half(1)];
            record.io_rings[1].shared = RingMemory {
                object: OF_PROGRAM,
                first_page: 0,
                pages: 2,
            };
        }),
    ]);
}

#[test]
fn who_submits_is_there() {
    look(&[
        ("ring of io_uring: no such thread", |record| {
            record.io_rings[0].issuer = 77
        }),
        (
            "ring of io_uring: a thread that submits before anybody may",
            |record| record.io_rings[1].issuer = 2,
        ),
        ("fits", |record| record.io_rings[0].issuer = 0),
    ]);
}

#[test]
fn a_ring_has_one_file() {
    fn of_first(record: &mut Record) -> &mut File {
        let mut files = record.files.iter_mut();
        files.find(|file| file.to == To::IoRing(1)).unwrap()
    }
    let wanted = "file: not one file for each ring";
    look(&[
        (wanted, |record| {
            record.files.retain(|file| file.to != To::IoRing(1))
        }),
        (wanted, |record| of_first(record).to = To::IoRing(2)),
        (wanted, |record| of_first(record).to = To::IoRing(3)),
        (wanted, remove),
    ]);
}

#[test]
fn a_ring_of_frames_has_its_socket_and_its_memory() {
    fn own(record: &mut Record) -> &mut PacketRing {
        &mut record.packet_rings[0]
    }
    fn memory(record: &mut Record) -> &mut RingMemory {
        &mut own(record).ring.as_mut().unwrap().memory
    }
    let of = "ring of a packet socket";
    let order = &format!("{of}: numbers out of order");
    let there = &format!("{of}: a page that is not there");
    look(&[
        (&format!("{of}: no such socket"), |record| {
            own(record).socket = 2
        }),
        (order, |record| own(record).socket = 0),
        (order, |record| {
            let twice = own(record).clone();
            record.packet_rings.push(twice)
        }),
        (&format!("{of}: no such object"), |record| {
            memory(record).object = 99
        }),
        (
            &format!("{of}: memory that nobody may write to"),
            |record| memory(record).object = 1,
        ),
        (there, |record| memory(record).pages = 0),
        (there, |record| memory(record).pages = 3),
        ("fits", |record| own(record).ring = None),
        ("fits", |record| record.packet_rings.clear()),
    ]);
    let record = sample::x86();
    assert_eq!(record.packet_ring_of(1), record.packet_rings.first());
    assert_eq!(record.packet_ring_of(2), None);
}

/// The memory of a ring that is closed stays for as long as it is mapped.
#[test]
fn memory_may_outlive_its_ring() {
    look(&[("fits", |record| {
        record.io_rings.remove(0);
        record.files.retain(|file| file.to != To::IoRing(1));
    })]);
}

#[test]
fn a_section_has_room_for_so_many_results() {
    let mut record = sample::x86();
    let one = record.io_rings[0].kept[0].clone();
    record.io_rings[0].kept = vec![one.clone(); IoRing::MOST];
    assert!(record.length().is_ok());
    record.io_rings[0].kept.push(one);
    assert!(record.length().is_err());
}

#[test]
fn rings_cost_memory() {
    let record = sample::x86();
    let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&Costs::of(change));
    assert_eq!(count(|costs| costs.io_ring = 1), 2);
    assert_eq!(count(|costs| costs.ring_page = 1), 3 + 1 + 1 + 1 + 2);
    assert_eq!(count(|costs| costs.kept_result = 1), 3);
}
