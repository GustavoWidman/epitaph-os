//! How much a batch takes in small pieces before it looks whether there is more.
//! The kernel keeps 128 KiB at hand after such a look, and nobody else gets
//! those.

#[path = "all/common/mod.rs"]
mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    ptr::NonNull,
};

use common::{
    equals, expression, extension, hook, ipset, ipset_addr, payload, verdict, Batch, World, ACCEPT,
    ASKER, JUMP, ON_LOOK,
};
use filter::{
    context::family::{INET, IPV4},
    ipset::Reply,
    ruleset::{self, Limits},
    set::flag,
    wire::Put,
};

/// What stays at hand after a look.
const PROMISED: isize = 128 << 10;
const PAGE: usize = 4096;

/// Counts what a thread takes from one look to the next, in the sizes that the
/// heap of the kernel has.
struct Counting;

#[derive(Clone, Copy, Default)]
struct Counts {
    /// Since the last look.
    now: isize,
    /// The most that it ever was.
    most: isize,
}

thread_local! {
    static COUNTS: Cell<Counts> = const { Cell::new(Counts { now: 0, most: 0 }) };
    /// Where the lists are that come from the source of `asked`. The kernel's
    /// looks for each that is longer than a page.
    static ASKED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

fn count(bytes: isize) {
    let Counts { now, most } = COUNTS.get();
    // What was there before the look makes no room for more.
    let now = (now + bytes).max(0);
    COUNTS.set(Counts {
        now,
        most: most.max(now),
    });
}

fn size(layout: Layout) -> isize {
    let size = match layout.size() {
        size @ ..=128 => size.next_multiple_of(16),
        size @ ..=3072 => size.next_multiple_of(size.next_power_of_two() / 8),
        size => size.next_power_of_two().max(4096),
    };
    size as isize
}

// SAFETY: all of it is the system's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(size(layout));
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let is_asked = ASKED.try_with(|asked| {
            let mut asked = asked.try_borrow_mut().ok()?;
            let at = asked.iter().position(|&one| one == block as usize)?;
            Some(asked.swap_remove(at))
        });
        if !matches!(is_asked, Ok(Some(_))) {
            count(-size(layout));
        }
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn source(layout: Layout) -> Option<NonNull<u8>> {
    if layout.size() <= PAGE {
        // SAFETY: the layout has a size.
        return NonNull::new(unsafe { std::alloc::alloc(layout) });
    }
    // SAFETY: the layout has a size.
    let block = NonNull::new(unsafe { System.alloc(layout) })?;
    let before = COUNTS.get();
    ASKED.with_borrow_mut(|asked| asked.push(block.as_ptr() as usize));
    COUNTS.set(before);
    Some(block)
}

fn look() {
    let Counts { most, .. } = COUNTS.get();
    COUNTS.set(Counts { now: 0, most });
}

/// Checks that `work` looks often enough.
fn measure<T>(what: &str, work: impl FnOnce() -> T) -> T {
    // SAFETY: the memory is the system's, as all here.
    unsafe { asked::set_source(source) };
    ON_LOOK.set(Some(look));
    COUNTS.set(Counts::default());
    let done = work();
    let Counts { most, .. } = COUNTS.get();
    ON_LOOK.set(None);
    println!("{what}: {} KiB at most", most >> 10);
    assert!(most <= PROMISED, "{what}: {most} bytes without a look");
    done
}

fn world() -> World {
    let mut world = World::new();
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    world
}

/// Runs a batch whose every message works.
fn run(what: &str, world: &mut World, batch: &[u8]) {
    let World {
        ruleset,
        machine,
        limits,
        ..
    } = world;
    let outcome = measure(what, || {
        ruleset::run_batch(ruleset, batch, &ASKER, machine, *limits, true)
    });
    let error = outcome.acks.iter().find_map(|ack| ack.error);
    assert_eq!(error, None, "{what}");
    *ruleset = outcome.ruleset.expect("a ruleset");
    outcome.leaving.leave();
}

/// With an answer to each message.
const ACK: u16 = 4;
const CREATE: u16 = 0x400;
const DELETE_TABLE: u16 = 2;
const NEW_CHAIN: u16 = 3;
const DELETE_RULES: u16 = 8;
const NEW_SET: u16 = 9;
const NEW_ELEMENTS: u16 = 12;
const DELETE_ELEMENTS: u16 = 14;

#[test]
fn a_batch_looks_before_it_takes_much_for_chains() {
    const COUNT: usize = 6000;
    let mut world = world();
    let mut batch = Batch::new(INET);
    batch.table();
    for number in 0..COUNT {
        batch.chain(&format!("chain{number}"));
    }
    batch.base("first", "filter", (hook::FORWARD, 0), ACCEPT);
    for number in 0..COUNT {
        let chain = format!("chain{number}");
        batch.rule("first", &[verdict(JUMP, Some(&chain))]);
        batch.rule(&chain, &[payload(1, 12, 4), equals(&[10, 0, 0, 1])]);
    }
    run("new chains", &mut world, &batch.end());

    let mut batch = Batch::new(INET);
    batch.rule("first", &[verdict(ACCEPT, None)]);
    run("a rule beside many chains", &mut world, &batch.end());

    // Each is copied, as packets have the one before.
    let mut batch = Batch::new(INET);
    for number in 0..COUNT {
        batch.message(NEW_CHAIN, CREATE | ACK, |out| {
            out.string(1, b"t");
            out.string(3, format!("chain{number}").as_bytes());
        });
    }
    run("chains that are there", &mut world, &batch.end());

    let mut batch = Batch::new(INET);
    for number in 0..COUNT {
        let name = format!("base{number}");
        batch.base(&name, "filter", (hook::INPUT, number as i32), ACCEPT);
    }
    run("base chains", &mut world, &batch.end());

    let mut batch = Batch::new(INET);
    batch.message(DELETE_RULES, ACK, |out| out.string(1, b"t"));
    run("no rules any more", &mut world, &batch.end());
    let mut batch = Batch::new(INET);
    batch.message(DELETE_TABLE, ACK, |out| out.string(1, b"t"));
    run("no table any more", &mut world, &batch.end());
}

#[test]
fn a_batch_looks_before_it_takes_much_for_tables() {
    const COUNT: usize = 6000;
    let mut world = world();
    let names: Vec<String> = (0..COUNT).map(|number| format!("table{number}")).collect();
    for (what, kind) in [("new tables", 0), ("deleted tables", DELETE_TABLE)] {
        let mut batch = Batch::new(INET);
        for name in &names {
            batch.message(kind, CREATE | ACK, |out| out.string(1, name.as_bytes()));
        }
        run(what, &mut world, &batch.end());
        let mut batch = Batch::new(INET);
        batch.table();
        run("one table", &mut world, &batch.end());
    }
}

fn elements(kind: u16, flags: u32, fields: usize, numbers: std::ops::Range<u32>) -> Vec<u8> {
    let mut batch = Batch::new(INET);
    let numbers: Vec<u32> = numbers.collect();
    for some in numbers.chunks(500) {
        batch.message(kind, CREATE | ACK, |out| {
            out.string(1, b"t");
            out.string(2, b"s");
            out.nested(3, |out| {
                for number in some {
                    let key = (number * 4).to_be_bytes().repeat(fields);
                    let last = (number * 4 + 1).to_be_bytes().repeat(fields);
                    out.nested(1, |out| {
                        out.nested(1, |out| out.bytes(1, &key));
                        if fields > 1 {
                            out.nested(10, |out| out.bytes(1, &last));
                        } else if flags & flag::INTERVAL != 0 && number % 2 == 1 {
                            out.be32(3, 1);
                        }
                    });
                }
            });
        });
    }
    batch.end()
}

fn measure_set(what: &str, flags: u32, fields: usize) {
    const COUNT: u32 = 20_000;
    let mut world = world();
    let mut batch = Batch::new(INET);
    batch.table();
    batch.message(NEW_SET, CREATE, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
        out.be32(3, flags);
        out.be32(5, 4 * fields as u32);
        out.be32(10, 1);
        out.nested(9, |out| {
            if fields > 1 {
                out.nested(2, |out| {
                    for _ in 0..fields {
                        out.nested(1, |out| out.be32(1, 4));
                    }
                });
            }
        });
        if flags & flag::EVAL != 0 {
            out.bytes(17, &expression("counter", |_| {}));
        }
    });
    world.load(&batch.end());
    world.limits = Limits {
        memory: 1 << 30,
        ..common::LIMITS
    };
    let batch = elements(NEW_ELEMENTS, flags, fields, 0..COUNT);
    run(&format!("new {what}"), &mut world, &batch);
    let batch = elements(NEW_ELEMENTS, flags, fields, COUNT..COUNT + 2);
    run(&format!("two more {what}"), &mut world, &batch);
    let batch = elements(DELETE_ELEMENTS, flags, fields, 0..COUNT / 2);
    run(&format!("fewer {what}"), &mut world, &batch);
    let mut batch = Batch::new(INET);
    batch.message(DELETE_ELEMENTS, 0, |out| {
        out.string(1, b"t");
        out.string(2, b"s");
    });
    run(&format!("no {what}"), &mut world, &batch.end());
}

#[test]
fn a_batch_looks_before_it_takes_much_for_elements() {
    measure_set("addresses", 0, 1);
    measure_set("addresses with timeouts", flag::TIMEOUT, 1);
    measure_set("addresses that count", flag::EVAL, 1);
    measure_set("ranges", flag::INTERVAL, 1);
    measure_set("boxes", flag::INTERVAL | flag::CONCAT, 2);
}

#[test]
fn a_list_of_sets_looks_before_it_takes_much() {
    const COUNT: usize = 5000;
    let world = world();
    for number in 0..COUNT {
        let name = format!("set{number}");
        let reply = world.ipset(&ipset(2, 7, name.as_bytes(), |out| {
            out.string(3, b"hash:ip");
            out.u8(4, 0);
            out.u8(5, 2);
            out.nested(0x8007, |_| {});
        }));
        assert!(matches!(reply, Reply::Done));
    }
    const FLUSH: u8 = 4;
    const LIST: u8 = 7;
    let all = |command| ipset(command, 7, b"", |_| {});
    let reply = measure("all sets flushed", || world.ipset(&all(FLUSH)));
    assert!(matches!(reply, Reply::Done));
    let reply = measure("all sets listed", || world.ipset(&all(LIST)));
    assert!(matches!(reply, Reply::Dump(_)));
}

#[test]
fn a_record_that_is_checked_looks_before_it_takes_much() {
    let mut world = world();
    let mut batch = Batch::new(IPV4);
    batch.table();
    batch.base("first", "filter", (hook::FORWARD, 0), ACCEPT);
    for number in 0..3000 {
        let chain = format!("chain{number}");
        batch.chain(&chain);
        batch.rule("first", &[verdict(JUMP, Some(&chain))]);
    }
    let mut info = [0; 228];
    info[8] = 2;
    info[212..].fill(0xff);
    for number in 0..10 {
        info[10..12].copy_from_slice(&[b'r', b'0' + number]);
        batch.rule("first", &[extension("match", "recent", 1, &info)]);
    }
    world.load(&batch.end());
    let done = |reply| assert!(matches!(reply, Reply::Done));
    done(world.ipset(&ipset(2, 7, b"s", |out| {
        out.string(3, b"hash:ip");
        out.u8(4, 0);
        out.u8(5, 2);
        // Counters and comments.
        out.nested(0x8007, |out| out.be32(0x4008, 8 | 16));
    })));
    for number in 1..=5000 {
        done(world.ipset(&ipset(9, 7, b"s", |out| {
            out.nested(0x8007, |out| {
                ipset_addr(out, 1, number);
                out.string(26, &[b'c'; 200]);
            });
        })));
    }
    let pieces = world.record().expect("a record");
    let host = common::Machine::new();
    let check = || filter::record::check(&pieces, &host, world.limits);
    measure("a record", check).expect("the same filter");
}
