//! `io_uring`'s rings: the sizes and flags `io_uring_setup` takes, where the
//! parts of a ring lie, what `io_uring_enter` submits and waits for, and
//! completions beyond what the ring holds.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

use cases::ev;
use cases::identity::{expect, isolated, must};
use cases::ipc::until;
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{call, Sys, EBADF, EBUSY, EEXIST, EFAULT, EINVAL, ENXIO, EOPNOTSUPP, EPERM};
use cases::sys;
use cases::uring::{
    enter, map, register, set_up, setup, sq, sqe, Arg, Op, Params, Ring, Sqe, Time,
};

const ETIME: i32 = 62;
const EBADFD: i32 = 77;
const OFF_CQ_RING: u64 = 0x800_0000;

fn refused(entries: u32, params: Params) -> Option<i32> {
    set_up(entries, &mut { params }).err()
}

fn sizes() {
    for (asked, sq, cq) in [(1, 1, 2), (5, 8, 16), (4096, 4096, 8192)] {
        let ring = Ring::new(asked);
        let got = (ring.params.sq_entries, ring.params.cq_entries);
        expect(got, (sq, cq), "entries");
        let masks = [ring.params.sq_off.ring_mask, ring.params.cq_off.ring_mask];
        let masks = masks.map(|at| ring.word(at).load(std::sync::atomic::Ordering::Relaxed));
        expect(masks, [sq - 1, cq - 1], "masks");
    }
    let sized = |cq_entries, flags| Params {
        cq_entries,
        ..Params::flags(flags | setup::CQSIZE)
    };
    let ring = must(Ring::create(4, sized(50, 0)), "a size for completions");
    expect(ring.params.cq_entries, 64, "completion entries");
    let clamp = Params::flags(setup::CLAMP);
    let ring = must(Ring::create(1 << 20, clamp), "clamped");
    expect(ring.params.sq_entries, 32768, "clamped entries");
    let ring = must(Ring::create(4, sized(1 << 20, setup::CLAMP)), "clamped");
    expect(ring.params.cq_entries, 65536, "clamped completion entries");

    let plain = Params::default();
    expect(refused(0, plain), Some(EINVAL), "no entries");
    expect(refused(32769, plain), Some(EINVAL), "too many entries");
    expect(refused(8, sized(0, 0)), Some(EINVAL), "no completions");
    expect(refused(8, sized(4, 0)), Some(EINVAL), "too few completions");
    let many = refused(8, sized(65537, 0));
    expect(many, Some(EINVAL), "too many completions");
    let used = Params {
        resv: [0, 1, 0],
        ..plain
    };
    expect(refused(8, used), Some(EINVAL), "a reserved field");
    let nowhere = call(Sys::io_uring_setup, [8, 8]);
    expect(nowhere, Err(EFAULT), "parameters nowhere");
}

fn flags() {
    use setup::*;
    for flags in [
        1 << 25,
        SQ_AFF,
        TASKRUN_FLAG,
        DEFER_TASKRUN,
        SQPOLL | COOP_TASKRUN,
        SQPOLL | SINGLE_ISSUER | DEFER_TASKRUN,
        REGISTERED_FD_ONLY,
    ] {
        let what = format!("flags {flags:#x}");
        expect(refused(8, Params::flags(flags)), Some(EINVAL), &what);
    }
    for flags in [
        SUBMIT_ALL,
        COOP_TASKRUN | TASKRUN_FLAG,
        SQE128,
        CQE32,
        SQE128 | CQE32 | NO_SQARRAY,
        SINGLE_ISSUER,
        SINGLE_ISSUER | DEFER_TASKRUN | TASKRUN_FLAG,
    ] {
        let ring = Ring::with(8, flags);
        expect(ring.params.flags, flags, "the flags of a ring");
        for round in 0..20 {
            ring.start(&[Sqe::nop(round), Sqe::nop(round + 100)]);
            let got = ring.results(2);
            expect(got, vec![(round, 0), (round + 100, 0)], "results");
        }
    }
    // What every ring does today, whoever asks.
    let features = Ring::new(1).params.features;
    expect(features & 0x3fff, 0x3fff, "features");
}

fn attached() {
    let ring = Ring::new(4);
    let attach = |fd: i32| Params {
        wq_fd: fd as u32,
        ..Params::flags(setup::ATTACH_WQ)
    };
    let other = must(Ring::create(4, attach(ring.as_raw_fd())), "attach");
    expect(other.run(Sqe::nop(1)), 0, "a nop");
    expect(refused(4, attach(-1)), Some(ENXIO), "attached to nothing");
    expect(refused(4, attach(0)), Some(EINVAL), "attached to a file");
}

fn mappings() {
    let ring = Ring::new(8);
    let fd = ring.as_raw_fd();
    let same = must(map(fd, OFF_CQ_RING, PAGE), "map the completion queue");
    expect(map(fd, 0x2000_0000, PAGE), Err(EINVAL), "another offset");

    // The mapping outlives the descriptor.
    let other = Region::map(1, PROT_RW, MAP_SHARED, fd);
    let other = must(other, "map the submission queue");
    drop(ring);
    let mask = [same, other.at as u64].map(|at| {
        // SAFETY: the mask of the ring is a word in the mapping.
        unsafe { ((at + 256) as *const u32).read_volatile() }
    });
    expect(mask[0], mask[1], "both offsets give the same memory");
}

/// A ring in memory of the program.
fn given_memory() {
    let memory = Region::anonymous(4, MAP_PRIVATE);
    let at = |page: usize| memory.at as u64 + (page * PAGE) as u64;
    let mut params = Params::flags(setup::NO_MMAP | setup::NO_SQARRAY);
    params.cq_off.user_addr = at(0);
    params.sq_off.user_addr = at(2);
    let fd = must(set_up(16, &mut params), "a ring in given memory");
    expect(map(fd.as_raw_fd(), 0, PAGE), Err(EINVAL), "map it");
    let ring = Ring::at(fd, params, at(0), at(2));
    for round in 0..100 {
        expect(ring.run(Sqe::nop(round)), 0, "a nop");
    }
    let bytes = || {
        // SAFETY: the memory is mapped, and the ring has nothing to do.
        unsafe { std::slice::from_raw_parts(memory.at, 4 * PAGE) }.to_vec()
    };
    let before = bytes();
    let child = sys::spawn(|| {
        expect(bytes() == before, true, "the ring in a child");
        // SAFETY: only the ring is there, which the child does not use.
        unsafe { memory.at.write_bytes(0xAA, 4 * PAGE) };
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(bytes() == before, true, "the ring after stores of a child");
    expect(ring.run(Sqe::nop(100)), 0, "a nop after a fork");
    params.cq_off.user_addr = at(0) + 8;
    expect(refused(16, params), Some(EINVAL), "not at a page");
    params.cq_off.user_addr = 1 << 40;
    expect(refused(16, params), Some(EFAULT), "nothing there");
}

/// The kernel writes results to a ring in a file's pages though the program
/// unmaps them, so nobody can seal the file against writes meanwhile.
fn given_file() {
    const MFD_ALLOW_SEALING: u64 = 2;
    const F_ADD_SEALS: u64 = 1033;
    const F_SEAL_WRITE: u64 = 8;
    let name = c"ring".as_ptr() as u64;
    let fd = call(Sys::memfd_create, [name, MFD_ALLOW_SEALING]);
    let fd = must(fd, "memfd_create");
    // SAFETY: the descriptor is new and nobody else has it.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    must(file.set_len(4 * PAGE as u64), "ftruncate");
    let memory = must(Region::map(4, PROT_RW, MAP_SHARED, fd as i32), "mmap");
    let mut params = Params::flags(setup::NO_MMAP | setup::NO_SQARRAY);
    params.cq_off.user_addr = memory.at as u64;
    params.sq_off.user_addr = memory.page(2) as u64;
    let ring = must(set_up(16, &mut params), "a ring in a file");
    drop(memory);
    let seal = || call(Sys::fcntl, [fd, F_ADD_SEALS, F_SEAL_WRITE]);
    expect(seal(), Err(EBUSY), "to seal the file of a ring");
    drop(ring);
    // The kernel may let go of the ring a little later.
    until("sealing the file", || seal() == Ok(0));
}

fn submission() {
    let ring = Ring::new(4);
    expect(ring.enter(0, 0, 0), Ok(0), "nothing at all");
    expect(ring.enter(4, 0, 0), Ok(0), "nothing to submit");
    ring.push_all(&[1, 2, 3].map(Sqe::nop));
    expect(ring.enter(2, 0, 0), Ok(2), "two of three");
    expect(ring.unsubmitted(), 1, "one is left");
    expect(ring.enter(10, 0, 0), Ok(1), "more than there is");
    let order: Vec<u64> = ring.collect(3).iter().map(|cqe| cqe.user_data).collect();
    expect(order, vec![1, 2, 3], "nops complete in order");

    expect(ring.enter(0, 0, 1 << 20), Err(EINVAL), "an unknown flag");
    let fd = ring.as_raw_fd();
    let no_ring = cases::uring::enter_with(0, 1, 0, 0, [0, 0]);
    expect(no_ring, Err(EOPNOTSUPP), "enter a file");
    let closed = cases::uring::enter_with(999, 1, 0, 0, [0, 0]);
    expect(closed, Err(EBADF), "enter a closed descriptor");
    let registered = cases::uring::enter_with(fd, 0, 0, enter::REGISTERED_RING, [0, 0]);
    expect(registered, Err(EBADF), "no ring is registered");

    // An index out of range is dropped and counted.
    ring.push(Sqe::nop(4));
    let array = ring.params.sq_off.array;
    let tail = 3;
    ring.word(array + tail * 4)
        .store(77, std::sync::atomic::Ordering::Release);
    expect(ring.submit(), Ok(0), "an index out of range");
    expect(ring.dropped(), 1, "entries dropped");
    expect(ring.unsubmitted(), 0, "it is gone");
}

/// Submission stops at an entry that cannot be read as one, unless the ring
/// submits all of them.
fn mistakes() {
    let wrong = Sqe {
        opcode: 250,
        ..Sqe::nop(2)
    };
    let batch = [Sqe::nop(1), wrong, Sqe::nop(3)];
    let ring = Ring::new(8);
    ring.push_all(&batch);
    expect(ring.submit(), Ok(2), "up to the mistake");
    expect(ring.results(2), vec![(1, 0), (2, -EINVAL)], "its result");
    expect(ring.submit(), Ok(1), "the rest");
    expect(ring.results(1), vec![(3, 0)], "its result");
    let ring = Ring::with(8, setup::SUBMIT_ALL);
    ring.push_all(&batch);
    expect(ring.submit(), Ok(3), "all of them");
    let all = vec![(1, 0), (2, -EINVAL), (3, 0)];
    expect(ring.results(3), all, "their results");

    let ring = Ring::new(8);
    let wrong = |sqe: Sqe, error: i32, what: &str| expect(ring.run(sqe), -error, what);
    let nop = Sqe::nop(1);
    wrong(nop.with(1 << 7), EINVAL, "an unknown flag");
    wrong(nop.with(sqe::BUFFER_SELECT), EOPNOTSUPP, "a buffer");
    wrong(nop.op_flags(1 << 30), EINVAL, "flags of a nop");
    let personal = Sqe {
        personality: 9,
        ..nop
    };
    wrong(personal, EINVAL, "an unknown personality");
    wrong(Sqe::new(Op::READ, 1), EBADF, "no file");
    wrong(Sqe::new(Op::READ, 1).slot(0), EBADF, "no registered file");
}

/// A queue that claims to hold more entries than it has room for.
fn false_tail() {
    let ring = Ring::new(8);
    let tail = ring.word(ring.params.sq_off.tail);
    let head = ring.word(ring.params.sq_off.head);
    tail.store(0x8000_0000, std::sync::atomic::Ordering::Release);
    for round in 1..=2 {
        expect(ring.enter(u32::MAX, 0, 0), Ok(8), "all there is room for");
        let seen = head.load(std::sync::atomic::Ordering::Acquire);
        expect(seen, 8 * round, "what was taken");
        expect(ring.results(8), vec![(0, 0); 8], "entries never written");
    }
}

fn waiting() {
    let ring = Ring::new(8);
    ring.push_all(&[Sqe::nop(1), Sqe::nop(2)]);
    expect(ring.enter(2, 2, enter::GETEVENTS), Ok(2), "submit and wait");
    expect(ring.ready(), 2, "completions");
    ring.collect(2);

    let short = Time::millis(30);
    let arg = Arg {
        ts: short.address(),
        ..Arg::default()
    };
    let start = Instant::now();
    let late = ring.enter_arg(0, 1, enter::GETEVENTS, arg);
    expect(late, Err(ETIME), "nothing in time");
    expect(start.elapsed() >= Duration::from_millis(30), true, "waited");
    // What was submitted counts for more than the wait.
    ring.push(Sqe::nop(1));
    let some = ring.enter_arg(1, 2, enter::GETEVENTS, arg);
    expect(some, Ok(1), "submitted, and fewer than wanted");
    ring.collect(1);

    let now = {
        let mut now = Time::default();
        let args = [1, &raw mut now as u64];
        must(call(Sys::clock_gettime, args), "clock_gettime");
        now
    };
    let then = Time {
        sec: now.sec + (now.nsec + 30_000_000) / 1_000_000_000,
        nsec: (now.nsec + 30_000_000) % 1_000_000_000,
    };
    let arg = Arg {
        ts: then.address(),
        ..Arg::default()
    };
    let start = Instant::now();
    let flags = enter::GETEVENTS | enter::ABS_TIMER;
    expect(ring.enter_arg(0, 1, flags, arg), Err(ETIME), "a moment");
    let waited = start.elapsed();
    let around = waited > Duration::from_millis(5) && waited < Duration::from_secs(5);
    expect(around, true, "waited until it");

    let size = |size| cases::uring::enter_with(ring.as_raw_fd(), 0, 1, 9, [0, size]);
    expect(size(8), Err(EINVAL), "the size of the argument");
    let past = Time { sec: 0, nsec: -1 };
    let arg = Arg {
        ts: past.address(),
        ..Arg::default()
    };
    let got = ring.enter_arg(0, 1, enter::GETEVENTS, arg);
    expect(got, Err(ETIME), "a time that has passed");
}

/// A signal ends a wait, unless the mask of the call holds it back.
fn signals() {
    extern "C" fn caught(_: i32) {}
    let ring = Ring::new(4);
    cases::sys::set_handler(cases::sys::SIGUSR1, caught as *const () as usize, 0);
    let me = std::process::id();
    let task = must(call(Sys::gettid, []), "gettid");
    let nudge = move |after: u64| {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(after));
            must(call(Sys::tgkill, [me.into(), task, 10]), "tgkill");
        })
    };
    let sender = nudge(30);
    let got = ring.enter(0, 1, enter::GETEVENTS);
    expect(got, Err(cases::raw::EINTR), "a signal");
    must(sender.join().map_err(|_| "panic"), "join");

    let sender = nudge(10);
    let mask = 1u64 << 9;
    let time = Time::millis(60);
    let arg = Arg {
        sigmask: &raw const mask as u64,
        sigmask_sz: 8,
        ts: time.address(),
        ..Arg::default()
    };
    let got = ring.enter_arg(0, 1, enter::GETEVENTS, arg);
    expect(got, Err(ETIME), "a signal the mask blocks");
    must(sender.join().map_err(|_| "panic"), "join");
}

/// No completion is lost where the ring has no place for it.
fn overflow() {
    let ring = Ring::new(4);
    for round in 0..5u64 {
        ring.start(&[0, 1, 2, 3].map(|i| Sqe::nop(round * 4 + i)));
    }
    expect(ring.ready(), 8, "as many as there is place for");
    expect(ring.flags() & sq::CQ_OVERFLOW, sq::CQ_OVERFLOW, "more wait");
    expect(ring.overflow(), 0, "none is lost");
    let mut seen = Vec::new();
    while seen.len() < 20 {
        match ring.peek() {
            Some(cqe) => seen.push(cqe.user_data),
            None => drop(must(ring.enter(0, 1, enter::GETEVENTS), "fetch the rest")),
        }
    }
    expect(seen, (0..20).collect::<Vec<_>>(), "all of them in order");
    must(ring.enter(0, 0, enter::GETEVENTS), "enter");
    expect(ring.flags() & sq::CQ_OVERFLOW, 0, "none waits");
}

fn single_issuer() {
    for flags in [0, setup::DEFER_TASKRUN] {
        let ring = Ring::with(4, setup::SINGLE_ISSUER | flags);
        ring.push(Sqe::nop(1));
        let others = std::thread::scope(|scope| {
            let other = scope.spawn(|| ring.submit());
            other.join().unwrap_or(Ok(0))
        });
        expect(others, Err(EEXIST), "another thread submits");
        expect(ring.submit(), Ok(1), "its own thread");
        expect(ring.wait().user_data, 1, "a nop");
    }
    // A ring that starts disabled belongs to who enables it.
    let ring = Ring::with(4, setup::SINGLE_ISSUER | setup::R_DISABLED);
    ring.push(Sqe::nop(1));
    expect(ring.submit(), Err(EBADFD), "a disabled ring");
    let enabled = std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            let enabled = ring.register(register::ENABLE_RINGS, 0, 0);
            (enabled, ring.submit())
        });
        other.join().unwrap_or((Ok(9), Ok(9)))
    });
    expect(enabled, (Ok(0), Ok(1)), "enabled elsewhere");
    let again = ring.register(register::ENABLE_RINGS, 0, 0);
    expect(again, Err(EEXIST), "it is no longer who made it");
    ring.push(Sqe::nop(2));
    expect(ring.submit(), Err(EEXIST), "nor may that submit");
    let again = Ring::new(1).register(register::ENABLE_RINGS, 0, 0);
    expect(again, Err(EBADFD), "enable a ring that is");
}

/// A ring can be polled: to write while the submission queue has room, to
/// read while there are completions.
fn polled() {
    let ring = Ring::new(4);
    // SAFETY: a new descriptor, closed with the program.
    let epoll = unsafe { ev::epoll_create1(0) };
    ev::epoll_add(epoll, ring.as_raw_fd(), ev::EPOLLIN, 5);
    expect(ev::epoll_events(epoll, 0), vec![], "an idle ring");
    ring.start(&[Sqe::nop(1)]);
    expect(ev::epoll_events(epoll, 0), vec![(ev::EPOLLIN, 5)], "ready");
    ring.collect(1);
    expect(ev::epoll_events(epoll, 0), vec![], "empty again");
}

fn disabled() {
    let path = "/proc/sys/kernel/io_uring_disabled";
    let read = |path| must(std::fs::read_to_string(path), "read a sysctl");
    expect(read(path).trim(), "0", "whom rings are kept from");
    let group = "/proc/sys/kernel/io_uring_group";
    expect(read(group).trim(), "-1", "whose group may have them");
    let able = || Ring::create(1, Params::default()).err();
    let user = |groups: &'static [u32]| {
        move || {
            cases::identity::become_user(1000, 100, groups);
        }
    };
    let set = |path, value| must(std::fs::write(path, value), "write a sysctl");
    let in_child = |groups: &'static [u32], want: Option<i32>, what: &'static str| {
        isolated(|| {
            user(groups)();
            expect(able(), want, what);
        });
    };
    set(path, "1");
    expect(able(), None, "root with 1");
    in_child(&[], Some(EPERM), "a user with 1");
    set(group, "77");
    in_child(&[77], None, "the group with 1");
    set(path, "2");
    expect(able(), Some(EPERM), "root with 2");
    in_child(&[77], Some(EPERM), "the group with 2");
    set(path, "0");
    set(group, "-1");
    in_child(&[], None, "a user with 0");
    expect(std::fs::write(path, "3").is_err(), true, "a value above 2");
}

fn main() {
    sizes();
    flags();
    attached();
    mappings();
    given_memory();
    given_file();
    submission();
    mistakes();
    false_tail();
    waiting();
    signals();
    overflow();
    single_issuer();
    polled();
    if !cases::shared_host() {
        disabled();
    }
}
