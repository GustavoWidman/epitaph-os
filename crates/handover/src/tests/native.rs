//! Queues of Epitaph's own calls for the samples, and what the checks say of
//! others.

use alloc::{string::ToString, vec, vec::Vec};

use super::sample;
use crate::{
    need::Costs,
    parts::*,
    section::{Section, MOST_BYTES},
    wire::{Field, Output},
    Record,
};

const POOL: u32 = 21;
/// The one of a queue that lends nothing.
const WITHOUT_PAGES: u32 = 22;
/// Two pages.
const BLOCK: u32 = 0x2000;

fn handle(uses: u32, serves: Serves) -> Handle {
    let serves = Some(serves);
    Handle { uses, serves }
}

fn event(kind: u32, handle: u32) -> QueueEvent {
    QueueEvent {
        kind,
        handle,
        at: 0,
        len: 0,
        value: 0,
    }
}

/// Gives `record`, which has the connections of [`super::tcp::add`] and the
/// sockets of [`super::udp::add`], a queue that serves one of each, a listener,
/// a signalfd and a file that is closed, and another one with nothing.
pub fn add(record: &mut Record) {
    let pool = |number| Object {
        number,
        contents: Contents::Pool(Pool {
            revision: 1,
            block: BLOCK,
        }),
        len: 0x2_0000,
    };
    record.objects.extend([pool(POOL), pool(WITHOUT_PAGES)]);
    let run = |page, frame, count| Run {
        page,
        frame,
        count,
        marks: RunMarks::default(),
    };
    record.runs.push(Runs {
        owner: Owner::Object(POOL),
        runs: vec![run(0, 0x17a, 2), run(6, 0x17c, 4)],
    });
    let lent = |block, count| LentBlock { block, count };
    let queue = |number, pool, lent| NativeQueue {
        number,
        pool,
        base: 0x7f00_0000_0000,
        is_woken: number == 1,
        lent,
    };
    record.native_queues = vec![
        queue(1, POOL, vec![lent(0, 3), lent(3, 1), lent(4, 2)]),
        queue(2, WITHOUT_PAGES, vec![]),
    ];
    let next = record.files.len() as u32 + 1;
    let of_connection = |file: &&File| file.to == To::TcpSocket(3);
    let of_connection = record.files.iter().find(of_connection).unwrap().number;
    let file = |number, queue| File {
        number,
        flags: 0o2,
        notice: None,
        to: To::NativeQueue(queue),
    };
    record.files.extend([file(next, 1), file(next + 1, 2)]);
    let served = ServedConnection {
        socket: 3,
        file: of_connection,
        held: 600,
        is_behind: true,
        has_ended: false,
        has_failed: false,
        error: 104,
    };
    let of_datagrams = |file: &&File| file.to == To::UdpSocket(1);
    let datagrams = ServedDatagrams {
        file: record.files.iter().find(of_datagrams).unwrap().number,
        held: 1064,
        is_behind: false,
        drops: Some(5),
        lost: 2,
    };
    let watched = |file, signals_of| Serves::Watched(WatchedFile { file, signals_of });
    let free = |uses| Handle { uses, serves: None };
    record.handles = vec![
        Handles {
            queue: 1,
            first: 0,
            handles: vec![
                handle(1, Serves::Listener(8)),
                handle(4095, Serves::Connection(served)),
                handle(7, Serves::Datagrams(datagrams)),
            ],
        },
        Handles {
            queue: 1,
            first: 3,
            handles: vec![
                handle(1, watched(6, 1)),
                handle(1, watched(0, 0)),
                free(0),
                free(9),
            ],
        },
    ];
    record.queue_events = vec![
        QueueEvents {
            queue: 1,
            events: vec![
                QueueEvent {
                    at: 0x100,
                    len: 500,
                    ..event(QueueEvent::DATA, 4095 << 20 | 1)
                },
                QueueEvent {
                    at: 0x2000 - 48,
                    len: 48,
                    value: 1 << 20 | 7,
                    ..event(QueueEvent::ACCEPTED, 1 << 20)
                },
                QueueEvent {
                    at: 0x800,
                    len: 1000,
                    value: 2,
                    ..event(QueueEvent::RUN, 7 << 20 | 2)
                },
            ],
        },
        QueueEvents {
            queue: 1,
            events: vec![
                QueueEvent {
                    at: 0x8000,
                    len: 100,
                    ..event(QueueEvent::DATA, 4095 << 20 | 1)
                },
                event(QueueEvent::LAST, 0),
            ],
        },
    ];
}

/// Takes them out again, but for their files.
pub fn remove(record: &mut Record) {
    record.native_queues.clear();
    record.handles.clear();
    record.queue_events.clear();
    record.runs.retain(|runs| runs.owner != Owner::Object(POOL));
}

/// What the checks say of a record after `change`.
fn after(change: impl FnOnce(&mut Record)) -> alloc::string::String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

type Change = fn(&mut Record);

/// The file of the last queue.
fn last_file(record: &mut Record) -> &mut File {
    let mut files = record.files.iter_mut();
    files
        .rfind(|file| matches!(file.to, To::NativeQueue(_)))
        .unwrap()
}

fn look(cases: &[(&str, Change)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "case {at}");
    }
}

fn pool(record: &mut Record) -> (&mut u64, &mut Pool) {
    let object = record.objects.iter_mut().find(|own| own.number == POOL);
    let object = object.unwrap();
    let Contents::Pool(pool) = &mut object.contents else {
        unreachable!()
    };
    (&mut object.len, pool)
}

fn pages(record: &mut Record) -> &mut Vec<Run> {
    let mut runs = record.runs.iter_mut();
    let own = runs.find(|runs| runs.owner == Owner::Object(POOL));
    &mut own.unwrap().runs
}

fn serves(record: &mut Record, at: usize) -> &mut Serves {
    let mut handles = record.handles.iter_mut().flat_map(|some| &mut some.handles);
    handles.nth(at).unwrap().serves.as_mut().unwrap()
}

fn connection_at(record: &mut Record, at: usize) -> &mut ServedConnection {
    match serves(record, at) {
        Serves::Connection(served) => served,
        _ => unreachable!(),
    }
}

fn datagrams_of(record: &mut Record) -> &mut ServedDatagrams {
    match serves(record, 2) {
        Serves::Datagrams(served) => served,
        _ => unreachable!(),
    }
}

#[test]
fn a_pool_has_whole_blocks() {
    let size = "object: blocks of another size";
    look(&[
        (size, |record| pool(record).1.block = 0x3000),
        (size, |record| pool(record).1.block = 0x800),
        (size, |record| pool(record).1.block = 0),
        (size, |record| {
            pages(record).clear();
            *pool(record).0 = 0
        }),
        (size, |record| *pool(record).0 += 0x1000),
        ("queue of connections: no such memory", |record| {
            record.native_queues[0].pool = 3
        }),
        ("queue of connections: no such memory", |record| {
            record.native_queues[0].pool = 99
        }),
        ("queue of connections: memory of two", |record| {
            record.native_queues[0].pool = WITHOUT_PAGES;
            record.native_queues[0].lent.clear();
            record.queue_events.clear();
            record.runs.retain(|runs| runs.owner != Owner::Object(POOL));
        }),
        ("queue of connections: memory at no address", |record| {
            record.native_queues[0].base += 1
        }),
        ("queue of connections: memory at no address", |record| {
            record.native_queues[0].base = !0xfff
        }),
    ]);
}

/// The kernel writes to a block in one piece, and lends no other.
#[test]
fn what_is_lent_is_there() {
    let other = "queue of connections: other pages than those that are lent";
    let order = "queue of connections: blocks out of order";
    look(&[
        (
            "queue of connections: a block without its pages",
            |record| pages(record)[1].count = 2,
        ),
        (other, |record| {
            record.native_queues[0].lent.remove(1);
        }),
        (other, |record| record.native_queues[0].lent[1].block = 2),
        ("queue of connections: a block in pieces", |record| {
            pages(record)[1].count = 3
        }),
        ("queue of connections: a block in pieces", |record| {
            let runs = pages(record);
            runs[0].count = 1;
            let second = Run {
                page: 1,
                frame: 0x17b,
                ..runs[0].clone()
            };
            runs.insert(1, second);
        }),
        (order, |record| record.native_queues[0].lent.swap(0, 1)),
        (order, |record| record.native_queues[0].lent[0].count = 0),
    ]);
}

/// The mapping of one that is closed stays, with nothing in it.
#[test]
fn memory_may_outlive_its_queue() {
    fn close(record: &mut Record) {
        record.native_queues.remove(0);
        record.handles.clear();
        record.queue_events.clear();
        record.files.retain(|file| file.to != To::NativeQueue(1));
    }
    look(&[
        ("object: lent pages of no queue", close),
        ("fits", |record| {
            close(record);
            record.runs.retain(|runs| runs.owner != Owner::Object(POOL));
        }),
    ]);
}

#[test]
fn a_queue_has_one_file() {
    let wanted = "file: not one file for each queue";
    look(&[
        (wanted, |record| {
            let number = last_file(record).number;
            record.files.retain(|file| file.number != number);
        }),
        (wanted, |record| last_file(record).to = To::NativeQueue(1)),
        (wanted, |record| last_file(record).to = To::NativeQueue(3)),
    ]);
}

#[test]
fn handles_are_one_after_the_other() {
    let wanted = "handles of a queue: handles out of order";
    let uses = "handles of a queue: a place that was used another number of times";
    look(&[
        ("handles of a queue: no such queue", |record| {
            record.handles[1].queue = 3
        }),
        (wanted, |record| record.handles[1].first = 4),
        (wanted, |record| record.handles[0].first = 1),
        (wanted, |record| record.handles.swap(0, 1)),
        (wanted, |record| record.handles[1].queue = 2),
        (wanted, |record| {
            record.handles.push(Handles {
                queue: 2,
                first: 0,
                handles: vec![],
            })
        }),
        (uses, |record| record.handles[0].handles[0].uses = 0),
        (uses, |record| record.handles[0].handles[2].uses = 4096),
    ]);
}

#[test]
fn a_handle_names_what_is_there() {
    look(&[
        ("handles of a queue: no such file", |record| {
            *serves(record, 0) = Serves::Listener(99)
        }),
        (
            "handles of a queue: a listener that is no socket",
            |record| *serves(record, 0) = Serves::Listener(6),
        ),
        ("handles of a queue: no such socket", |record| {
            connection_at(record, 1).socket = 99
        }),
        (
            "handles of a queue: a socket without a connection or a file",
            |record| {
                (
                    connection_at(record, 1).socket,
                    connection_at(record, 1).file,
                ) = (2, 0)
            },
        ),
        ("handles of a queue: a file of another socket", |record| {
            connection_at(record, 1).file = 8
        }),
        (
            "handles of a queue: a connection with two handles",
            |record| {
                let same = connection_at(record, 1).clone();
                *serves(record, 4) = Serves::Connection(same);
            },
        ),
        ("handles of a queue: no such file", |record| {
            *serves(record, 4) = Serves::Watched(WatchedFile {
                file: 99,
                signals_of: 0,
            })
        }),
        (
            "handles of a queue: datagrams of something else than a UDP socket",
            |record| datagrams_of(record).file = 8,
        ),
        (
            "handles of a queue: a socket of datagrams with two handles",
            |record| {
                let same = datagrams_of(record).clone();
                *serves(record, 4) = Serves::Datagrams(same);
            },
        ),
        ("handles of a queue: a queue in a circle", |record| {
            let file = last_file(record).number;
            *serves(record, 4) = Serves::Watched(WatchedFile {
                file,
                signals_of: 0,
            })
        }),
        (
            "handles of a queue: signals of a file that has none",
            |record| {
                *serves(record, 4) = Serves::Watched(WatchedFile {
                    file: 8,
                    signals_of: 1,
                })
            },
        ),
        ("handles of a queue: no such process", |record| {
            *serves(record, 3) = Serves::Watched(WatchedFile {
                file: 6,
                signals_of: 77,
            })
        }),
    ]);
}

/// A connection has a file or a queue, or both.
#[test]
fn a_queue_may_be_all_that_has_a_connection() {
    fn close(record: &mut Record) {
        record.files.retain(|file| file.to != To::TcpSocket(3));
        connection_at(record, 1).file = 0;
    }
    let wanted = "file: not one file for each socket";
    look(&[
        ("fits", close),
        (wanted, |record| connection_at(record, 1).file = 0),
        (wanted, |record| {
            close(record);
            record.queue_events.clear();
            record.handles[0].handles[1].serves = None;
        }),
        (wanted, |record| {
            close(record);
            record.tcp_connections[0].stage = TcpStage::Orphan;
        }),
    ]);
}

#[test]
fn events_lend_what_is_lent() {
    fn of(record: &mut Record, section: usize, at: usize) -> &mut QueueEvent {
        &mut record.queue_events[section].events[at]
    }
    let order = "events of a queue: events out of order";
    let across = "events of a queue: bytes across the end of a block";
    let not_lent = "events of a queue: bytes that are not lent";
    let of_none = "events of a queue: bytes of no connection";
    look(&[
        (order, |record| record.queue_events[0].queue = 2),
        (order, |record| record.queue_events[0].events.clear()),
        ("events of a queue: no such queue", |record| {
            record.queue_events[1].queue = 9
        }),
        ("events of a queue: no such event", |record| {
            of(record, 1, 1).kind = 0
        }),
        ("events of a queue: no such event", |record| {
            of(record, 1, 1).kind = QueueEvent::LAST + 1
        }),
        (across, |record| of(record, 0, 0).len = 0),
        (across, |record| of(record, 0, 1).at += 1),
        (not_lent, |record| of(record, 1, 0).at = 0x4000),
        (not_lent, |record| of(record, 1, 0).at = !0xfff),
        // The program has given back more than it had.
        (not_lent, |record| record.native_queues[0].lent[0].count = 1),
        (of_none, |record| of(record, 0, 0).handle = 1 << 20),
        // An old handle of the same place.
        (of_none, |record| of(record, 0, 0).handle = 1 << 20 | 1),
        (of_none, |record| of(record, 0, 0).handle = 1 << 20 | 99),
        ("events of a queue: more bytes than are held", |record| {
            connection_at(record, 1).held = 599
        }),
        // The label counts too.
        ("events of a queue: more bytes than are held", |record| {
            datagrams_of(record).held = 1063
        }),
        (across, |record| of(record, 0, 2).at = 0x2000 - 1063),
        ("events of a queue: bytes that no datagram has", |record| {
            of(record, 0, 2).kind = QueueEvent::DATA
        }),
        ("events of a queue: datagrams of a connection", |record| {
            of(record, 1, 0).kind = QueueEvent::RUN
        }),
        ("fits", |record| {
            // An empty datagram has a label.
            of(record, 0, 2).len = 0
        }),
        ("fits", |record| {
            // Whoever took it in may close the listener.
            of(record, 0, 1).handle = 9 << 20 | 6
        }),
    ]);
}

/// What a kernel that serves no datagrams can read has the version of it.
#[test]
fn only_datagrams_need_the_last_version() {
    let mut record = sample::x86();
    let versions = |record: &Record| -> [Vec<u16>; 2] {
        let handles = record.handles.iter().map(Section::version);
        let events = record.queue_events.iter().map(Section::version);
        [handles.collect(), events.collect()]
    };
    assert_eq!(versions(&record), [[2, 1], [2, 2]]);
    record.handles[0].handles.pop();
    record.queue_events[0].events.pop();
    record.queue_events[1].events[1].kind = 9;
    assert_eq!(versions(&record), [[1, 1], [1, 1]]);
}

fn len_of(section: &impl Field) -> usize {
    let mut body = Output::default();
    section.put(&mut body).unwrap();
    body.len()
}

/// Whatever each of them is, a section takes that many.
#[test]
fn a_section_has_room_for_the_most() {
    let mut record = sample::x86();
    let [handles, _] = &mut record.handles[..] else {
        unreachable!()
    };
    let datagrams = handles.handles[2].clone();
    handles.handles = vec![handles.handles[1].clone(); Handles::MOST];
    let len = len_of(handles);
    assert!(len <= MOST_BYTES && len + len / Handles::MOST > MOST_BYTES);
    handles.handles.fill(datagrams);
    assert!(len_of(handles) <= len);

    let events = &mut record.queue_events[0];
    events.events = vec![events.events[2].clone(); QueueEvents::MOST];
    let len = len_of(events);
    assert!(len <= MOST_BYTES && len + len / QueueEvents::MOST > MOST_BYTES);
}

#[test]
fn what_a_queue_has_counts() {
    let record = sample::x86();
    let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&Costs::of(change));
    assert_eq!(count(|costs| costs.native_queue = 1), 2);
    // Up to the last that is lent.
    assert_eq!(count(|costs| costs.block = 1), 5);
    assert_eq!(count(|costs| costs.place = 1), 7);
    assert_eq!(count(|costs| costs.served = 1), 5);
    assert_eq!(count(|costs| costs.queue_event = 1), 5);
}
