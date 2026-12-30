//! Rings that nobody waits for: what is in them is as it was under the next
//! kernel.

use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};

use cases::ev::epoll_events;
use cases::identity::{expect, must};
use cases::raw::{EBADFD, EEXIST};
use cases::uring::{
    enter, enter_with, map, register, set_up, setup, sq, Params, Ring, Sqe, OFF_SQ_RING,
};
use disk::next::with_proc;
use disk::objects::{epoll, watch};

use super::{in_thread, shared};

const EPOLLIN: u32 = 1;
/// The results that find a place, and those that there are.
const PLACES: u64 = 16;
const RESULTS: u64 = 40;
/// Entries that are not submitted.
const ENTRIES: u64 = 3;

pub struct Kept {
    name: &'static str,
    ring: Ring,
    epoll: fs::File,
    /// The user data of the next entry.
    next: u64,
    /// What the kernel says about the ring.
    said: String,
}

pub fn all() -> Vec<Kept> {
    let deferring = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
    let long = setup::SQE128 | setup::CQE32;
    vec![
        Kept::new("a ring", Ring::new(8)),
        Kept::new("one of long entries", Ring::with(8, long)),
        Kept::new("one without an array", Ring::with(8, setup::NO_SQARRAY)),
        Kept::new("one that defers", Ring::with(8, deferring)),
        Kept::new(
            "one that cooperates",
            Ring::with(8, setup::COOP_TASKRUN | setup::TASKRUN_FLAG),
        ),
        Kept::new("one in private memory", in_memory(private())),
        Kept::new("one in shared memory", in_memory(shared(3))),
    ]
}

fn private() -> u64 {
    let memory = vec![0u8; 4 * 4096].leak();
    (memory.as_ptr() as u64).next_multiple_of(4096)
}

/// A ring in the second and third page there.
fn in_memory(memory: u64) -> Ring {
    let (indexes, entries) = (memory + 4096, memory + 2 * 4096);
    let mut params = Params::flags(setup::NO_MMAP);
    params.cq_off.user_addr = indexes;
    params.sq_off.user_addr = entries;
    let fd = must(set_up(8, &mut params), "a ring in given memory");
    Ring::at(fd, params, indexes, entries)
}

impl Kept {
    fn new(name: &'static str, ring: Ring) -> Self {
        let epoll = epoll();
        watch(&epoll, &ring, EPOLLIN, 1);
        Self {
            name,
            ring,
            epoll,
            next: 1 << 40,
            said: String::new(),
        }
    }

    fn entry(&mut self) -> Sqe {
        self.next += 1;
        Sqe::nop(self.next)
    }

    fn told(&self) -> String {
        let fd = self.ring.as_raw_fd();
        let read = |path: String| must(fs::read_to_string(&path), &path);
        with_proc(|| {
            let maps = read("/proc/self/maps".to_string());
            let maps = maps.lines().filter(|line| line.contains("[io_uring]"));
            let maps = maps.collect::<Vec<_>>().join("\n");
            read(format!("/proc/self/fdinfo/{fd}")) + &maps
        })
    }

    pub fn prepare(&mut self) {
        for _ in 0..RESULTS / 8 {
            let entries: Vec<_> = (0..8).map(|_| self.entry()).collect();
            self.ring.start(&entries);
        }
        for _ in 0..ENTRIES {
            let entry = self.entry();
            self.ring.push(entry);
        }
        self.said = self.told();
        self.expect_full();
    }

    fn expect_full(&self) {
        let ring = &self.ring;
        let is_overflown = ring.flags() & sq::CQ_OVERFLOW != 0;
        let found = (ring.ready(), is_overflown, ring.unsubmitted());
        expect(found, (PLACES as u32, true, ENTRIES as u32), self.name);
        let told = epoll_events(self.epoll.as_raw_fd(), 0);
        expect(told, vec![(EPOLLIN, 1)], self.name);
    }

    pub fn look(&mut self) {
        expect(self.told(), self.said.clone(), self.name);
        self.expect_full();
        if self.ring.params.flags & setup::DEFER_TASKRUN != 0 {
            let fd = self.ring.as_raw_fd();
            let entered = in_thread(|| enter_with(fd, 0, 0, enter::GETEVENTS, [0, 0]));
            expect(entered, Err(EEXIST), "a thread that may not submit");
        }
        let first = self.next - ENTRIES - RESULTS + 1;
        let mut wanted = first..;
        let mut collect = |count: u64| {
            for cqe in self.ring.collect(count as usize) {
                let found = (Some(cqe.user_data), cqe.res);
                expect(found, (wanted.next(), 0), self.name);
            }
            expect(self.ring.peek(), None, self.name);
        };
        collect(RESULTS);
        expect(self.ring.submit(), Ok(ENTRIES as u32), self.name);
        collect(ENTRIES);
        let told = epoll_events(self.epoll.as_raw_fd(), 0);
        expect(told, vec![], self.name);
    }
}

/// Rings that nobody may submit to, and the memory of one that is closed.
pub struct Bare {
    disabled: Ring,
    /// Its thread has ended.
    deserted: Ring,
    closed: u64,
}

impl Bare {
    pub fn new() -> Self {
        let mut params = Params::default();
        let fd: OwnedFd = must(set_up(4, &mut params), "a ring");
        let closed = must(map(fd.as_raw_fd(), OFF_SQ_RING, 4096), "map a ring");
        Self {
            disabled: Ring::with(4, setup::R_DISABLED | setup::SINGLE_ISSUER),
            deserted: in_thread(|| Ring::with(4, setup::SINGLE_ISSUER)),
            closed: closed + u64::from(params.sq_off.ring_entries),
        }
    }

    pub fn look(&self) {
        let disabled = self.disabled.enter(1, 0, 0);
        expect(disabled, Err(EBADFD), "one that is disabled");
        let deserted = self.deserted.enter(1, 0, 0);
        expect(deserted, Err(EEXIST), "one that is deserted");
        // SAFETY: the memory is still mapped, and nobody writes to it.
        let entries = unsafe { (self.closed as *const u32).read_volatile() };
        expect(entries, 4, "the entries of a closed ring");
    }

    pub fn end(self) {
        let fd = self.disabled.as_raw_fd();
        let enabled = self.disabled.register(register::ENABLE_RINGS, 0, 0);
        expect(enabled, Ok(0), "to enable a ring");
        expect(self.disabled.run(Sqe::nop(1)), 0, "one that is enabled");
        let entered = in_thread(|| enter_with(fd, 1, 0, 0, [0, 0]));
        expect(entered, Err(EEXIST), "a ring of another thread");
    }
}
