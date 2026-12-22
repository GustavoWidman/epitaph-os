//! What the kernel keeps for the processes of a group is memory of the group:
//! `memory.stat` tells it, it comes back when they end, and `memory.max` stops
//! whoever has the kernel take ever more of it.

use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::thread;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, must};
use cases::raw::{call, Sys, EAGAIN};
use cases::supervise::{close, end_with_parent, pause, until};
use cases::{fail, sys};

const M: u64 = 1 << 20;
const LIMIT: u64 = 32 * M;
/// How far a group may be past its limit for a moment.
const PAST: u64 = 8 * M;
/// What may be left of a group that has nothing: what a CPU has charged ahead,
/// and what Linux gives back later.
const SLACK: u64 = 3 * M;
const FILES: u64 = 1 << 20;

/// Makes one more object that the kernel keeps.
type Step = Box<dyn FnMut()>;

struct Kind {
    name: &'static str,
    /// The line of `memory.stat` that has it.
    key: &'static str,
    make: fn() -> Step,
    /// How many of them take [`WANTED`] at least.
    enough: u32,
}

/// What the objects of each kind take in all while they are counted.
const WANTED: u64 = 6 * M;

const KINDS: [Kind; 7] = [
    Kind {
        name: "page tables",
        key: "pagetables ",
        make: page_tables,
        enough: 1600,
    },
    Kind {
        name: "stacks of threads",
        key: "kernel_stack ",
        make: threads,
        enough: 400,
    },
    Kind {
        name: "full pipes",
        key: "kernel ",
        make: pipes,
        enough: 100,
    },
    Kind {
        name: "tables of descriptors",
        key: "kernel ",
        make: descriptor_tables,
        enough: 1,
    },
    Kind {
        name: "rings",
        key: "kernel ",
        make: rings,
        enough: 3,
    },
    Kind {
        name: "sockets",
        key: "slab ",
        make: sockets,
        enough: 8000,
    },
    Kind {
        name: "interests of epoll",
        key: "slab ",
        make: interests,
        enough: 60,
    },
];

fn main() {
    let limits = [FILES; 2];
    must(
        call(Sys::prlimit64, [0, 7, limits.as_ptr() as u64, 0]),
        "RLIMIT_NOFILE",
    );
    for kind in &KINDS {
        counts(kind);
        ends_at_the_limit(kind);
    }
}

/// A child in `group` that has the kernel take memory of `kind`, `count` times
/// before it writes to `done`, and stays.
fn holder(group: &Group, kind: &Kind, count: u32, done: i32) -> sys::Pid {
    spawn_in(group, || {
        end_with_parent();
        become_user(1000, 1000, &[]);
        let mut step = (kind.make)();
        (0..count).for_each(|_| step());
        // Its own children have `done` too, so its end would tell nothing.
        let _ = sys::write_all(done, &[1]);
        pause()
    })
}

fn counts(kind: &Kind) {
    let group = Group::new("counted", "+memory");
    let (ready, done) = sys::pipe_pair();
    let child = holder(&group, kind, kind.enough, done);
    close(done);
    let Kind { name, key, .. } = kind;
    // SAFETY: nothing else has the descriptor.
    if let Err(err) = unsafe { File::from_raw_fd(ready) }.read_exact(&mut [0]) {
        fail(format!("who makes {name} ended early: {err}"));
    }
    // Linux may be seconds late to tell the last of it.
    until(&format!("{name} in memory.stat"), || {
        group.number("memory.stat", key) >= WANTED
    });
    let (part, all) = (
        group.number("memory.stat", key),
        group.number("memory.stat", "kernel "),
    );
    if all < part || group.number("memory.current", "") < WANTED {
        fail(format!("{name}: {part} of {all} bytes of the kernel"));
    }
    // SAFETY: the child is there until it is waited for.
    unsafe { sys::kill(child, sys::SIGKILL) };
    sys::wait(child);
    until(&format!("{name} come back"), || {
        group.number("memory.current", "") < SLACK && group.number("memory.stat", key) < SLACK
    });
}

fn ends_at_the_limit(kind: &Kind) {
    let group = Group::new("limited", "+memory");
    group.set("memory.max", LIMIT);
    // Who holds the memory may be a child, which another would follow.
    group.set("memory.oom.group", 1);
    let (ready, done) = sys::pipe_pair();
    let child = holder(&group, kind, u32::MAX, done);
    close(done);
    close(ready);
    let what = format!("the end of who has {} without end", kind.name);
    expect(
        sys::term_signal(sys::wait(child)),
        Some(sys::SIGKILL),
        &what,
    );
    let peak = group.number("memory.peak", "");
    if !(LIMIT - PAST..LIMIT + PAST).contains(&peak) {
        fail(format!("{}: {peak} bytes at most", kind.name));
    }
}

/// A table for each page, as none is close to another.
fn page_tables() -> Step {
    const TABLE: u64 = 2 << 20;
    const TABLES: u64 = 512;
    let (mut place, mut left) = (0u64, 0);
    Box::new(move || {
        if left == 0 {
            // Readable, private, anonymous and without a reserve.
            let args = [0, (TABLES + 1) * TABLE, 1, 0x4022, u64::MAX, 0];
            place = must(call(Sys::mmap, args), "a mapping").next_multiple_of(TABLE);
            left = TABLES;
        }
        // SAFETY: the page is in the mapping.
        unsafe { (place as *const u8).read_volatile() };
        (place, left) = (place + TABLE, left - 1);
    })
}

fn threads() -> Step {
    Box::new(|| {
        let thread = thread::Builder::new().stack_size(4 << 10).spawn(|| loop {
            thread::park();
        });
        if let Err(err) = thread {
            fail(format!("a thread: {err}"));
        }
    })
}

fn pipes() -> Step {
    const NONBLOCK: u64 = 0o4000;
    static PIECE: [u8; 64 << 10] = [1; 64 << 10];
    Box::new(|| {
        let mut ends = [0i32; 2];
        must(
            call(Sys::pipe2, [ends.as_mut_ptr() as u64, NONBLOCK]),
            "a pipe",
        );
        let args = [ends[1] as u64, PIECE.as_ptr() as u64, PIECE.len() as u64];
        while let Some(written) = match call(Sys::write, args) {
            Err(EAGAIN) => None,
            written => Some(written),
        } {
            must(written, "a write to a pipe");
        }
    })
}

/// Children whose tables have room for the highest descriptor.
fn descriptor_tables() -> Step {
    Box::new(|| {
        let (ready, done) = sys::pipe_pair();
        sys::spawn(|| {
            end_with_parent();
            must(call(Sys::dup3, [1, FILES - 1, 0]), "a high descriptor");
            close(done);
            pause()
        });
        close(done);
        let _ = sys::read_to_end(ready);
        close(ready);
    })
}

fn rings() -> Step {
    const ENTRIES: u64 = 32768;
    Box::new(|| {
        let mut params = [0u32; 30];
        let args = [ENTRIES, params.as_mut_ptr() as u64];
        must(call(Sys::io_uring_setup, args), "a ring");
    })
}

fn sockets() -> Step {
    const UNIX_STREAM: [u64; 3] = [1, 1, 0];
    Box::new(|| {
        let mut ends = [0i32; 2];
        let [family, kind, protocol] = UNIX_STREAM;
        let args = [family, kind, protocol, ends.as_mut_ptr() as u64];
        must(call(Sys::socketpair, args), "a pair of sockets");
    })
}

/// Instances that each watch the same files.
fn interests() -> Step {
    const WATCHED: usize = 1000;
    const ADD: u64 = 1;
    let mut files = Vec::new();
    Box::new(move || {
        while files.len() < WATCHED {
            files.push(must(call(Sys::eventfd2, [0, 0]), "a file to watch"));
        }
        let instance = must(call(Sys::epoll_create1, [0]), "an epoll instance");
        // Readable. The two layouts of the structure begin alike.
        let event = [1u32, 0, 0, 0];
        for &file in &files {
            let args = [instance, ADD, file, event.as_ptr() as u64];
            must(call(Sys::epoll_ctl, args), "an interest");
        }
    })
}
