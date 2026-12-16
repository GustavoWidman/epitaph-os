//! Random entries with random flags on rings that several threads share,
//! while others close, cancel, unregister, unmap, fork, run a program and
//! are killed. Every round is a process of its own in a directory of its
//! own. All of them must end, and the machine must have its files, inodes,
//! blocks and memory back when they have.
//!
//! The seed is in the output. `STRESS_SEED` and `STRESS_SECONDS`, read when
//! the program is built, repeat a run or make it longer.

use std::fs;
use std::os::fd::AsRawFd;
use std::process::exit;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;
use cases::raw::{at, call, text, Sys, CWD};
use cases::sys;
use cases::uring::{
    enter, map, register, set_up, setup, sqe, Arg, BufferRing, Op, Params, Resources, Ring, Sqe,
    Time, Update, Vector, OFF_SQES, OFF_SQ_RING,
};

const THREADS: u64 = 4;
const RINGS: usize = 4;
/// Memory of the program that the entries point to.
const ARENA: u64 = 0x10_0000_0000;
const ARENA_LEN: u64 = 1 << 20;
/// Where in it the structures, which are written anew all the time, end.
const DATA: u64 = 1 << 15;
/// Descriptors from here to [`LAST`] are closed and made at any moment.
const FIRST: u64 = 3;
const LAST: u64 = 40;
/// Where an epoll and a listening socket are at first.
const EPOLL: i32 = 3;
const LISTENER: i32 = 4;
const USER: u64 = 1000;
const OPS: u64 = Op::PIPE as u64 + 1;
/// `MAP_PRIVATE | MAP_ANONYMOUS`
const PRIVATE: u64 = 0x22;
const MAP_FIXED: u64 = 0x10;
const READ_WRITE: u64 = 3;
const SIGKILL: i32 = 9;
const WNOHANG: i32 = 1;
const O_DIRECT: u64 = if cfg!(target_arch = "x86_64") {
    0x4000
} else {
    0x10000
};
const NAMES: [&str; 6] = ["a", "b", "c", "dir", "dir/d", "fifo"];

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Random {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..8 {
            random.next();
        }
        random
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }

    /// True once in `n` times.
    fn once(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn of<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    fn fd(&mut self) -> u64 {
        FIRST + self.below(LAST - FIRST)
    }

    fn data(&mut self) -> u64 {
        let align = self.of(&[1, 8, 512, 4096]);
        ARENA + DATA + self.below(ARENA_LEN - DATA) / align * align
    }

    fn len(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1..=3 => self.below(64),
            4 | 5 => self.of(&[512, 4096, 8192, 65536]),
            6 => self.below(1 << 17),
            _ => self.of(&[1 << 20, 1 << 31, u64::from(u32::MAX), 1 << 12]),
        }
    }

    fn offset(&mut self) -> u64 {
        match self.below(6) {
            0 | 1 => u64::MAX,
            2 => 0,
            3 => self.below(1 << 18),
            _ => self.below(64) * 4096,
        }
    }
}

/// Places of structures in the arena.
mod place {
    use super::ARENA;
    pub const VECTORS: u64 = ARENA;
    pub const MESSAGES: u64 = ARENA + 0x1000;
    pub const TIMES: u64 = ARENA + 0x2000;
    pub const NAMES: u64 = ARENA + 0x3000;
    pub const ADDRESSES: u64 = ARENA + 0x4000;
    pub const WORDS: u64 = ARENA + 0x5000;
    pub const CONTROL: u64 = ARENA + 0x6000;
    pub const OUT: u64 = ARENA + 0x7000;
    pub const HOW: u64 = ARENA + 0x7800;
    pub const ATTRIBUTE: u64 = ARENA + 0x7900;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Message {
    name: u64,
    name_len: u64,
    vectors: u64,
    count: u64,
    control: u64,
    control_len: u64,
    flags: u64,
}

/// What a thread needs of a ring to use it, which others may have closed
/// and unmapped.
#[derive(Clone, Copy, Default)]
struct Queue {
    fd: u64,
    rings: u64,
    sqes: u64,
    lens: [u64; 2],
    params: Params,
}

static QUEUES: Mutex<[Option<Queue>; RINGS]> = Mutex::new([None; RINGS]);

/// What names a request: its operation, and one of a few numbers.
fn label(op: u64, r: &mut Random) -> u64 {
    op | r.below(4) << 8
}

/// Makes a call that may fail.
fn ask<const N: usize>(sys: Sys, args: [u64; N]) {
    // Every error is one that the program asked for.
    let _ = call(sys, args);
}

/// Copies through the kernel, which answers for memory that is gone with an
/// error instead of a signal.
fn copy(sys: Sys, address: u64, local: *const u8, len: usize) -> bool {
    let here = [local as u64, len as u64];
    let there = [address, len as u64];
    let pid = u64::from(std::process::id());
    let args = [pid, here.as_ptr() as u64, 1, there.as_ptr() as u64, 1, 0];
    call(sys, args) == Ok(len as u64)
}

fn poke<T: Copy>(address: u64, value: &T) -> bool {
    let local = std::ptr::from_ref(value).cast();
    copy(Sys::process_vm_writev, address, local, size_of::<T>())
}

fn peek(address: u64) -> Option<u32> {
    let value = 0u32;
    copy(Sys::process_vm_readv, address, (&raw const value).cast(), 4)
        // SAFETY: the kernel wrote to it, unseen by the compiler.
        .then(|| unsafe { std::ptr::read_volatile(&raw const value) })
}

/// Writes some of the structures anew.
fn describe(r: &mut Random) {
    for _ in 0..4 {
        let slot = r.below(16);
        match r.below(7) {
            0..=2 => {
                let vector = Vector {
                    base: r.data(),
                    len: r.len(),
                };
                poke(place::VECTORS + slot * 16, &vector);
            }
            3 => {
                let message = Message {
                    name: r.of(&[0, 0, place::ADDRESSES]),
                    name_len: r.of(&[0, 16, 110]),
                    vectors: place::VECTORS + r.below(16) * 16,
                    count: r.below(5),
                    control: r.of(&[0, 0, place::CONTROL]),
                    control_len: r.of(&[0, 24, 64]),
                    flags: 0,
                };
                poke(place::MESSAGES + slot * 64, &message);
            }
            4 => {
                let time = Time {
                    sec: r.of(&[0, 0, 0, 1, 1000]),
                    nsec: r.of(&[0, 1, 1000, 100_000, 3_000_000]),
                };
                poke(place::TIMES + slot * 16, &time);
            }
            5 => {
                // A right to pass: `SCM_RIGHTS` with one descriptor, of a file,
                // since a socket that waits in its own queue stays for ever.
                poke(place::CONTROL, &[20u64, 1 | 1 << 32, 0]);
                // `sockaddr_in` of the loopback, or an unnamed Unix one.
                let port = 0x4000 + r.below(8);
                let inet = 2 | port << 16 | 0x0100_007f << 32;
                poke(place::ADDRESSES, &[r.of(&[inet, inet, 1]), 0]);
            }
            _ => {
                poke(place::WORDS + slot * 4, &(r.below(2) as u32));
                // `struct futex_waitv`
                let word = place::WORDS + r.below(16) * 4;
                poke(
                    place::WORDS + 0x100 + slot * 24,
                    &[r.below(2), word, 2 | 128],
                );
            }
        }
    }
}

fn name(r: &mut Random) -> u64 {
    place::NAMES + r.below(NAMES.len() as u64) * 8
}

/// An entry that makes some sense, or little.
fn entry(r: &mut Random) -> Sqe {
    let op = r.below(OPS + 1) as u8;
    let mut s = Sqe {
        opcode: op,
        fd: r.fd() as i32,
        user_data: label(op.into(), r),
        addr: r.data(),
        len: r.len() as u32,
        off: r.offset(),
        ..Sqe::default()
    };
    let is = |ops: &[Op]| ops.iter().any(|&one| one as u8 == op);
    let time = place::TIMES + r.below(16) * 16;
    // Most of those that wait.
    let waits = [
        Op::POLL_ADD,
        Op::TIMEOUT,
        Op::READ,
        Op::RECV,
        Op::ACCEPT,
        Op::FUTEX_WAIT,
        Op::READ_MULTISHOT,
        Op::EPOLL_WAIT,
        Op::WAITID,
    ];
    let other = r.of(&waits) as u64;
    let other = label(other, r);
    if is(&[Op::READV, Op::WRITEV, Op::READV_FIXED, Op::WRITEV_FIXED]) {
        s = s.at(place::VECTORS + r.below(8) * 16, r.below(9) as u32);
    } else if is(&[Op::SENDMSG, Op::RECVMSG, Op::SENDMSG_ZC]) {
        s = s.at(place::MESSAGES + r.below(16) * 64, 1).off(0);
    } else if is(&[Op::TIMEOUT, Op::LINK_TIMEOUT]) {
        s = s.at(time, 1).off(r.below(4));
        s.op_flags = r.of(&[0, 0, 1, 4, 8, 16, 32, 64]);
        s.fd = 0;
    } else if is(&[Op::TIMEOUT_REMOVE]) {
        s = Sqe { fd: 0, ..s }.at(other, 0).off(time);
        s.op_flags = r.of(&[0, 2, 16]);
    } else if is(&[Op::POLL_ADD]) {
        s = s.at(0, r.of(&[0, 1, 1])).off(0);
        s.op_flags = r.of(&[1, 4, 5, 0x2001, 1 << 31 | 1]);
    } else if is(&[Op::POLL_REMOVE]) {
        s = Sqe { fd: 0, ..s }.at(other, r.below(8) as u32);
        s.op_flags = r.of(&[0, 1, 5]);
    } else if is(&[Op::ASYNC_CANCEL]) {
        s = s.at(other, 0).off(0);
        s.op_flags = r.of(&[0, 1, 2, 3, 4, 5, 10]);
    } else if is(&[Op::OPENAT, Op::STATX]) {
        s = Sqe { fd: -100, ..s }.at(name(r), r.of(&[0o600, 0o700, 0xfff]));
        s.op_flags = r.of(&[0, 2, 0o102, 0o1102, 2 | O_DIRECT as u32]);
        s.off = 0;
        s.file_index = r.of(&[0, 0, 1, 2, 7, u32::MAX]);
        if op == Op::STATX as u8 {
            s = s.off(place::OUT).op_flags(0).file_index(0);
        }
    } else if is(&[Op::OPENAT2]) {
        // `struct open_how`: the flags, the mode and how to resolve.
        poke(place::HOW, &[r.of(&[0, 2, 0o102]), 0, 0]);
        s = Sqe { fd: -100, ..s }.at(name(r), 24).off(place::HOW);
        s.file_index = r.of(&[0, 0, 1, u32::MAX]);
    } else if is(&[Op::UNLINKAT, Op::MKDIRAT]) {
        s = Sqe { fd: -100, ..s }.at(name(r), 0).off(0);
        if op == Op::MKDIRAT as u8 {
            s.len = 0o700;
        } else {
            s.op_flags = r.of(&[0, 0, 0x200]);
        }
    } else if is(&[Op::FSETXATTR, Op::SETXATTR, Op::FGETXATTR, Op::GETXATTR]) {
        s = s.at(place::ATTRIBUTE, r.of(&[0, 8, 100])).off(r.data());
        s.addr3 = name(r);
        if is(&[Op::FSETXATTR, Op::FGETXATTR]) {
            s.addr3 = 0;
        } else {
            s.fd = 0;
        }
    } else if is(&[Op::RENAMEAT, Op::LINKAT, Op::SYMLINKAT]) {
        s = Sqe { fd: -100, ..s }
            .at(name(r), (-100i32) as u32)
            .off(name(r));
    } else if is(&[Op::FALLOCATE]) {
        s = s
            .at(4096 * r.below(64), r.of(&[0, 1, 3, 16]))
            .off(4096 * r.below(64));
    } else if is(&[Op::FTRUNCATE, Op::SYNC_FILE_RANGE, Op::FADVISE]) {
        s.op_flags = r.below(8) as u32;
        s.off = r.below(1 << 18);
        if op == Op::FTRUNCATE as u8 {
            s = s.at(0, 0);
            s.op_flags = 0;
        }
    } else if is(&[Op::SPLICE, Op::TEE]) {
        s.addr = r.offset();
        s.file_index = r.fd() as u32;
        s.op_flags = r.below(8) as u32 | r.of(&[0, 0, 1 << 31]);
    } else if is(&[Op::ACCEPT]) {
        s.fd = LISTENER;
        s = s.at(0, 0).off(0).ioprio(r.of(&[0, 1, 2, 4]));
        s.file_index = r.of(&[0, 0, 1, u32::MAX]);
    } else if is(&[Op::CONNECT, Op::BIND]) {
        s = s.at(place::ADDRESSES, 0).off(16);
    } else if is(&[Op::LISTEN, Op::SHUTDOWN]) {
        s = s.at(0, r.below(3) as u32).off(0);
    } else if is(&[Op::SOCKET]) {
        s = Sqe {
            fd: r.of(&[1, 2, 2, 10]),
            ..s
        }
        .at(0, 0)
        .off(r.of(&[1, 2]));
        s.file_index = r.of(&[0, 0, 1, u32::MAX]);
    } else if is(&[Op::PIPE]) {
        s = Sqe { fd: 0, ..s }.at(place::OUT, 0).off(0);
        s.file_index = r.of(&[0, 1, u32::MAX]);
    } else if is(&[Op::EPOLL_CTL]) {
        s.fd = EPOLL;
        s = s.at(place::TIMES, 1 + r.below(3) as u32).off(r.fd());
    } else if is(&[Op::EPOLL_WAIT]) {
        s.fd = EPOLL;
        s = s.at(r.data(), r.below(16) as u32).off(0);
    } else if is(&[Op::CLOSE]) {
        s = s.at(0, 0).off(0);
        s.file_index = r.of(&[0, 0, 1, 3, 9]);
        s.fd *= i32::from(s.file_index == 0);
    } else if is(&[Op::FILES_UPDATE]) {
        s = s.at(place::WORDS, r.below(5) as u32).off(r.below(12));
    } else if is(&[Op::PROVIDE_BUFFERS, Op::REMOVE_BUFFERS]) {
        s = Sqe {
            fd: r.below(20) as i32,
            ..s
        }
        .off(r.below(20));
        s.len = r.of(&[0, 16, 512, 4096]);
        s.buf_index = r.below(3) as u16;
    } else if is(&[Op::MSG_RING]) {
        s.addr = r.below(2);
        s.addr3 = r.below(8);
        s.file_index = r.below(9) as u32;
        s.op_flags = r.below(3) as u32;
    } else if is(&[Op::FUTEX_WAIT, Op::FUTEX_WAKE]) {
        s = Sqe { fd: 2 | 128, ..s }
            .at(place::WORDS + r.below(16) * 4, 0)
            .off(r.below(2));
        s.addr3 = u32::MAX.into();
    } else if is(&[Op::FUTEX_WAITV]) {
        s = Sqe { fd: 0, ..s }
            .at(place::WORDS + 0x100, r.below(9) as u32)
            .off(0);
    } else if is(&[Op::WAITID]) {
        s = Sqe { fd: 0, ..s }.at(0, 0).off(0);
        s.file_index = 4 | r.of(&[0, 1, 1 << 24]);
    } else if is(&[Op::MADVISE]) {
        s.op_flags = r.of(&[0, 3, 4, 8, 9, 14, 21, 22]);
        s.off = 0;
    } else if is(&[Op::READ_MULTISHOT]) {
        s = s.at(0, 0);
        s.buf_index = r.below(3) as u16;
        s.flags |= sqe::BUFFER_SELECT;
    } else if is(&[Op::RECV, Op::SEND, Op::SEND_ZC]) {
        s.op_flags = r.of(&[0, 0, 0x40, 0x100, 2, 0x4000]);
        s.ioprio = r.of(&[0, 0, 1, 2, 4, 8, 16, 3]);
        s.off = 0;
    } else if is(&[Op::FIXED_FD_INSTALL]) {
        s = Sqe {
            fd: r.below(8) as i32,
            ..s
        }
        .at(0, 0)
        .off(0);
    } else if is(&[Op::READ_FIXED, Op::WRITE_FIXED]) {
        s.addr = ARENA + DATA + r.below(64) * 4096;
        s.len = r.below(4) as u32 * 4096;
        s.buf_index = r.below(5) as u16;
    } else if is(&[Op::FSYNC]) {
        s = s.at(0, 0).off(0);
        s.op_flags = r.of(&[0, 1]);
    }
    for (flag, n) in [
        (sqe::IO_LINK, 8),
        (sqe::IO_HARDLINK, 12),
        (sqe::IO_DRAIN, 25),
        (sqe::ASYNC, 6),
        (sqe::CQE_SKIP_SUCCESS, 9),
        (sqe::FIXED_FILE, 5),
    ] {
        if r.once(n) {
            s.flags |= flag;
            if flag == sqe::FIXED_FILE {
                s.fd = r.below(12) as i32;
            }
        }
    }
    if is(&[Op::READ, Op::READV, Op::RECV, Op::RECVMSG]) && r.once(3) {
        s.flags |= sqe::BUFFER_SELECT;
        s.buf_index = r.below(3) as u16;
    }
    if r.once(60) {
        s.personality = 1 + r.below(2) as u16;
    }
    if r.once(25) {
        let junk = r.of(&[1, 2, 0x80, 0xffff, 1 << 31, u64::MAX, 1 << 63]);
        match r.below(9) {
            0 => s.ioprio = junk as u16,
            1 => s.off = junk,
            2 => s.len = junk as u32,
            3 => s.op_flags = junk as u32,
            4 => s.file_index = junk as u32,
            5 => s.buf_index = junk as u16,
            6 => s.addr = junk,
            7 => s.fd = junk as i32,
            _ => s.addr3 = junk,
        }
    }
    s
}

fn set(slot: usize, queue: Option<Queue>) -> Option<Queue> {
    let mut queues = QUEUES.lock().unwrap_or_else(|held| held.into_inner());
    std::mem::replace(&mut queues[slot], queue)
}

fn queue(r: &mut Random) -> Option<Queue> {
    let queues = QUEUES.lock().unwrap_or_else(|held| held.into_inner());
    queues[r.below(RINGS as u64) as usize]
}

fn forget(old: Queue, r: &mut Random) {
    let unmap = |at, len| ask(Sys::munmap, [at, len]);
    if r.once(2) {
        unmap(old.rings, old.lens[0]);
        unmap(old.sqes, old.lens[1]);
        ask(Sys::close, [old.fd]);
    } else {
        ask(Sys::close, [old.fd]);
        unmap(old.rings, old.lens[0]);
        unmap(old.sqes, old.lens[1]);
    }
}

/// Puts a new ring in the place of one of the others.
fn make_ring(r: &mut Random) {
    let mut params = Params {
        sq_thread_idle: 1 + r.below(5) as u32,
        ..Params::default()
    };
    for (flag, n) in [
        (setup::IOPOLL, 12),
        (setup::SQPOLL, 5),
        (setup::CLAMP, 4),
        (setup::SUBMIT_ALL, 3),
        (setup::SQE128, 8),
        (setup::CQE32, 8),
        (setup::NO_SQARRAY, 5),
        (setup::SINGLE_ISSUER | setup::DEFER_TASKRUN, 6),
        (setup::COOP_TASKRUN | setup::TASKRUN_FLAG, 6),
    ] {
        if r.once(n) {
            params.flags |= flag;
        }
    }
    if params.flags & setup::SQPOLL != 0 {
        params.flags &= !(setup::DEFER_TASKRUN | setup::COOP_TASKRUN | setup::TASKRUN_FLAG);
    }
    if r.once(4) {
        params.flags |= setup::CQSIZE;
        params.cq_entries = r.of(&[64, 64, 256]);
    }
    if r.once(4) {
        if let Some(other) = queue(r) {
            params.flags |= setup::ATTACH_WQ;
            params.wq_fd = other.fd as u32;
        }
    }
    let Ok(fd) = set_up(r.of(&[4, 32, 64]), &mut params) else {
        return;
    };
    let lens = Ring::sizes(&params);
    let maps = (
        map(fd.as_raw_fd(), OFF_SQ_RING, lens[0]),
        map(fd.as_raw_fd(), OFF_SQES, lens[1]),
    );
    let (Ok(rings), Ok(sqes)) = maps else {
        return;
    };
    let new = Queue {
        fd: fd.as_raw_fd() as u64,
        rings,
        sqes,
        lens: lens.map(|len| len as u64),
        params,
    };
    // Threads close it as a number like any other.
    std::mem::forget(fd);
    for _ in 0..6 {
        registers(&new, r);
    }
    if let Some(old) = set(r.below(RINGS as u64) as usize, Some(new)) {
        forget(old, r);
    }
}

/// Submits a few entries, and now and then lies about the queues.
fn submit(q: &Queue, r: &mut Random) {
    let p = &q.params;
    let word = |offset: u32| q.rings + u64::from(offset);
    let count = r.of(&[1, 1, 2, 5, 16]);
    let tail = peek(word(p.sq_off.tail)).unwrap_or(0);
    for at in 0..count {
        let slot = tail.wrapping_add(at) & (p.sq_entries - 1);
        poke(
            q.sqes + ((u64::from(slot) * 64) << p.sqe_shift()),
            &entry(r),
        );
        if p.flags & setup::NO_SQARRAY == 0 {
            let index = if r.once(200) { r.next() as u32 } else { slot };
            poke(word(p.sq_off.array) + u64::from(slot) * 4, &index);
        }
    }
    poke(word(p.sq_off.tail), &tail.wrapping_add(count));
    if r.once(100) {
        let field = r.of(&[
            p.sq_off.head,
            p.sq_off.tail,
            p.cq_off.head,
            p.cq_off.tail,
            p.sq_off.flags,
        ]);
        poke(word(field), &(r.next() as u32));
    }
    wait(q, count, r);
    // Makes room in the completion queue.
    if !r.once(4) {
        if let Some(tail) = peek(word(p.cq_off.tail)) {
            poke(word(p.cq_off.head), &tail);
        }
    }
}

fn wait(q: &Queue, count: u32, r: &mut Random) {
    let time = Time::of(Duration::from_micros(r.of(&[0, 50, 500])));
    let arg = Arg {
        ts: time.address(),
        ..Arg::default()
    };
    let flags = enter::GETEVENTS | enter::EXT_ARG | r.of(&[0, 0, enter::SQ_WAKEUP]);
    let args = [
        q.fd,
        count.into(),
        r.below(3),
        flags.into(),
        &raw const arg as u64,
        size_of::<Arg>() as u64,
    ];
    ask(Sys::io_uring_enter, args);
}

fn registers(q: &Queue, r: &mut Random) {
    let go = |op: u32, arg: u64, n: u64| ask(Sys::io_uring_register, [q.fd, op.into(), arg, n]);
    let fds: [i32; 8] = std::array::from_fn(|_| if r.once(4) { -1 } else { r.fd() as i32 });
    let vectors: [Vector; 4] = std::array::from_fn(|at| Vector {
        base: ARENA + DATA + at as u64 * 0x8000,
        len: 0x8000,
    });
    match r.below(18) {
        0 | 1 => go(register::FILES, fds.as_ptr() as u64, 1 + r.below(8)),
        2 => go(register::UNREGISTER_FILES, 0, 0),
        3 | 4 => go(register::BUFFERS, vectors.as_ptr() as u64, 1 + r.below(4)),
        5 => go(register::UNREGISTER_BUFFERS, 0, 0),
        6 => go(register::EVENTFD, (&raw const fds).cast::<i32>() as u64, 1),
        7 => go(register::UNREGISTER_EVENTFD, 0, 0),
        8 => go(register::PERSONALITY, 0, 0),
        9 => go(register::UNREGISTER_PERSONALITY, 0, 1 + r.below(2)),
        10 | 11 => {
            let ring = BufferRing {
                ring_addr: if r.once(3) {
                    0
                } else {
                    ARENA + DATA + 0x4000 * r.below(4)
                },
                ring_entries: r.of(&[4, 16, 64]),
                bgid: r.below(3) as u16,
                flags: r.of(&[0, 1, 2, 3]),
                ..BufferRing::default()
            };
            go(register::PBUF_RING, &raw const ring as u64, 1);
            // Its tail and a buffer.
            let first = [r.data(), 64 | 1 << 32 | r.below(64) << 48];
            poke(ring.ring_addr, &first);
        }
        12 => {
            let ring = BufferRing {
                bgid: r.below(3) as u16,
                ..BufferRing::default()
            };
            go(register::UNREGISTER_PBUF_RING, &raw const ring as u64, 1);
        }
        13 => {
            // `struct io_uring_sync_cancel_reg` with a time to wait.
            let cancel = [
                r.below(64),
                r.fd() | r.of(&[0, 1, 4, 5]) << 32,
                0,
                500_000,
                0,
                0,
                0,
                0,
            ];
            go(register::SYNC_CANCEL, cancel.as_ptr() as u64, 1);
        }
        14 => {
            let update = Update {
                offset: r.below(8) as u32,
                data: fds.as_ptr() as u64,
                nr: 1 + r.below(4) as u32,
                ..Update::default()
            };
            go(register::FILES_UPDATE2, &raw const update as u64, 32);
        }
        15 => {
            let all = Resources {
                nr: 4,
                data: vectors.as_ptr() as u64,
                tags: ARENA + DATA,
                ..Resources::default()
            };
            go(register::BUFFERS2, &raw const all as u64, 32);
        }
        16 => {
            let update = Update {
                offset: r.below(4) as u32,
                data: vectors.as_ptr() as u64,
                nr: 1,
                ..Update::default()
            };
            go(register::BUFFERS_UPDATE, &raw const update as u64, 32);
        }
        _ => {
            if let Some(from) = queue(r) {
                let clone = [from.fd, 0, 0, 0, 0];
                go(register::CLONE_BUFFERS, clone.as_ptr() as u64, 1);
            }
        }
    }
}

/// A TCP socket that listens on the loopback.
fn listen(r: &mut Random) {
    let Ok(fd) = call(Sys::socket, [2, 1, 0]) else {
        return;
    };
    let (bind, listen) = if cfg!(target_arch = "x86_64") {
        (49, 50)
    } else {
        (200, 201)
    };
    let address = [2 | (0x4000 + r.below(8)) << 16 | 0x0100_007f << 32, 0];
    number(bind, [fd, address.as_ptr() as u64, 16, 0]);
    number(listen, [fd, 8, 0, 0]);
}

/// Makes descriptors of another kind.
fn open(r: &mut Random) {
    let pair = [0i32; 2];
    let out = pair.as_ptr() as u64;
    let (pipe2, socketpair, eventfd2, epoll_create1) = if cfg!(target_arch = "x86_64") {
        (293, 53, 290, 291)
    } else {
        (59, 199, 19, 20)
    };
    let file = |flags: u64, r: &mut Random| {
        let name = r.below(3) as usize;
        let path = text(NAMES[name]);
        ask(Sys::openat, [CWD, at(&path), flags, 0o600]);
        if r.once(3) {
            // Its inode lives on as an orphan.
            ask(Sys::unlinkat, [CWD, at(&path), 0]);
        }
    };
    match r.below(11) {
        10 => listen(r),
        0 | 1 => number(pipe2, [out, r.of(&[0, 0x800]), 0, 0]),
        2 | 3 => number(socketpair, [1, r.of(&[1, 2, 5]), 0, out]),
        4 => number(eventfd2, [0, r.of(&[0, 1]), 0, 0]),
        5 => number(epoll_create1, [0; 4]),
        6 | 7 => file(0o102, r),
        8 => file(0o102 | O_DIRECT, r),
        _ => {
            let path = text("memory");
            if let Ok(fd) = call(Sys::memfd_create, [at(&path), 0]) {
                ask(Sys::fallocate, [fd, 0, 0, 1 << 16]);
            }
        }
    }
}

extern "C" {
    fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
}

fn number(number: i32, [a, b, c, d]: [u64; 4]) {
    // SAFETY: the callers pass arguments the call takes.
    unsafe { syscall(number.into(), a, b, c, d) };
}

/// The old interface, on the same descriptors and memory.
fn aio(r: &mut Random) {
    let context = 0u64;
    if call(Sys::io_setup, [1 + r.below(32), &raw const context as u64]).is_err() {
        return;
    }
    // SAFETY: the kernel wrote to it, unseen by the compiler.
    let context = unsafe { std::ptr::read_volatile(&raw const context) };
    // `struct iocb`
    let blocks: [[u64; 8]; 4] = std::array::from_fn(|at| {
        let op = r.of(&[0u64, 1, 2, 3, 5, 7, 8]);
        let (buf, len) = match op {
            5 => (r.of(&[1, 4, 5]), 0),
            7 | 8 => (place::VECTORS, r.below(5)),
            _ => (r.data() & !511, r.len() & 0xffff & !511),
        };
        let offset = r.below(64) * 4096;
        [at as u64, 0, op | r.fd() << 32, buf, len, offset, 0, 0]
    });
    let list: [u64; 4] = std::array::from_fn(|at| blocks[at].as_ptr() as u64);
    for _ in 0..1 + r.below(4) {
        ask(Sys::io_submit, [context, 4, list.as_ptr() as u64]);
    }
    match r.below(4) {
        0 => ask(Sys::munmap, [context, 4096]),
        1 => {}
        _ => ask(Sys::io_destroy, [context]),
    }
}

fn arena(r: &mut Random) {
    let start = ARENA + DATA + r.below(48) * 4096;
    let len = (1 + r.below(16)) * 4096;
    match r.below(4) {
        0 => {
            ask(Sys::munmap, [start, len]);
            if !r.once(4) {
                remap(start, len, r.of(&[PRIVATE, 0x21]));
            }
        }
        1 => ask(Sys::madvise, [start, len, r.of(&[3, 4, 21])]),
        2 => {
            // A page cache page takes the place of one of the program's.
            let args = [start, len, READ_WRITE, MAP_FIXED | r.of(&[1, 2]), r.fd(), 0];
            ask(Sys::mmap, args);
        }
        _ => remap(start, len, PRIVATE),
    }
}

fn remap(start: u64, len: u64, flags: u64) {
    let args = [start, len, READ_WRITE, flags | MAP_FIXED, u64::MAX, 0];
    ask(Sys::mmap, args);
}

fn act(r: &mut Random) {
    let Some(q) = queue(r) else {
        return make_ring(r);
    };
    match r.below(100) {
        0..=59 => {
            describe(r);
            submit(&q, r);
        }
        60..=64 => wait(&q, 0, r),
        65..=74 => registers(&q, r),
        75..=80 => open(r),
        81..=84 => ask(Sys::close, [r.fd()]),
        85 => make_ring(r),
        86 | 87 => aio(r),
        88..=90 => arena(r),
        91..=94 => {
            let fd = r.fd();
            ask(Sys::write, [fd, ARENA + DATA, r.below(4096)]);
        }
        95 => {
            let _ = call(
                Sys::fallocate,
                [r.fd(), 3, 4096 * r.below(16), 4096 * r.below(16)],
            );
        }
        96 => child(r, &q),
        97 if r.once(8) => {
            // SAFETY: the binary is a copy of this one.
            let (path, arg) = (text("/self"), text("end"));
            let args = [at(&path), at(&arg), 0];
            let none = [0u64];
            let _ = call(
                Sys::execve,
                [at(&path), args.as_ptr() as u64, none.as_ptr() as u64],
            );
        }
        98 if r.once(20) => exit(0),
        _ => std::thread::sleep(Duration::from_micros(r.below(300))),
    }
}

/// A child that uses the rings of its parent and ends.
fn child(r: &mut Random, q: &Queue) {
    const SIGCHLD: u64 = 17;
    if call(Sys::clone, [SIGCHLD, 0, 0, 0, 0]) == Ok(0) {
        for _ in 0..r.below(4) {
            wait(q, 4, r);
        }
        let group = if cfg!(target_arch = "x86_64") {
            231
        } else {
            94
        };
        number(group, [0; 4]);
    }
}

fn round(seed: u64, dir: &str) -> ! {
    let mut r = Random::new(seed);
    let path = text(dir);
    must(call(Sys::chroot, [at(&path)]), "chroot");
    must(call(Sys::chdir, [at(&text("/"))]), "chdir");
    for fd in 0..LAST {
        ask(Sys::close, [fd]);
    }
    let null = text("null");
    for _ in 0..3 {
        ask(Sys::openat, [CWD, at(&null), 0o102, 0o666]);
    }
    if r.once(2) {
        must(call(Sys::setgroups, [0, 0]), "setgroups");
        must(call(Sys::setresgid, [USER; 3]), "setresgid");
        must(call(Sys::setresuid, [USER; 3]), "setresuid");
    }
    remap(ARENA, ARENA_LEN, PRIVATE);
    for (at, name) in NAMES.iter().enumerate() {
        let mut bytes = [0u8; 8];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        poke(place::NAMES + at as u64 * 8, &bytes);
    }
    for _ in 0..40 {
        describe(&mut r);
    }
    poke(place::ATTRIBUTE, b"user.one\0");
    let epoll_create1 = if cfg!(target_arch = "x86_64") {
        291
    } else {
        20
    };
    number(epoll_create1, [0; 4]);
    listen(&mut r);
    for _ in 0..20 {
        open(&mut r);
    }
    for _ in 0..RINGS {
        make_ring(&mut r);
    }
    let end = Instant::now() + Duration::from_millis(20 + r.below(300));
    let threads: Vec<_> = (1..=THREADS)
        .map(|at| {
            let mut r = Random::new(seed ^ at << 48);
            std::thread::spawn(move || {
                while Instant::now() < end {
                    act(&mut r);
                }
            })
        })
        .collect();
    if r.once(3) {
        // The first thread ends alone, and leaves its requests.
        ask(Sys::exit, [0]);
    }
    for thread in threads {
        let _ = thread.join();
    }
    exit(0)
}

#[derive(Debug)]
struct Use {
    files: i64,
    aio: i64,
    inodes: i64,
    blocks: i64,
    kib: i64,
}

impl Use {
    /// Whether it is so much more than there was `before` that something is
    /// lost.
    fn exceeds(&self, before: &Use) -> bool {
        // What ext4 still has to write to its place, and slabs in pieces.
        const MOST_KIB: i64 = 64 * 1024;
        self.files > before.files + 8
            || self.aio > before.aio
            || self.inodes > before.inodes
            || self.blocks > before.blocks + 64
            || self.kib > before.kib + MOST_KIB
    }
}

/// The first number in `path`, or none if the kernel has no such file.
fn first_number(path: &str) -> i64 {
    let Ok(text) = fs::read_to_string(path) else {
        return 0;
    };
    let word = text.split_whitespace().next();
    word.and_then(|word| word.parse().ok())
        .unwrap_or_else(|| fail(format!("{path}: {text}")))
}

/// What the machine holds once its caches are empty.
fn in_use() -> Use {
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
    // `struct statfs`: the free blocks are its fourth word, the free inodes
    // its seventh.
    let root = text("/");
    let stats = [0u64; 16];
    sync();
    must(
        call(Sys::statfs, [at(&root), stats.as_ptr() as u64]),
        "statfs",
    );
    let stat = |at: usize| {
        // SAFETY: the kernel wrote to it, unseen by the compiler.
        unsafe { std::ptr::read_volatile(&raw const stats[at]) as i64 }
    };
    let memory = must(fs::read_to_string("/proc/meminfo"), "meminfo");
    let free: Option<i64> = memory.lines().find_map(|line| {
        line.strip_prefix("MemFree:")?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    });
    Use {
        files: first_number("/proc/sys/fs/file-nr"),
        aio: first_number("/proc/sys/fs/aio-nr"),
        inodes: -stat(6),
        blocks: -stat(3),
        kib: -free.unwrap_or_else(|| fail("no MemFree")),
    }
}

fn sync() {
    extern "C" {
        fn sync();
    }
    // SAFETY: the call takes nothing.
    unsafe { sync() }
}

/// Says which processes are left, and what they do.
fn left() {
    let _ = fs::write("/proc/sysrq-trigger", "t");
    for entry in must(fs::read_dir("/proc"), "/proc").flatten() {
        let path = entry.path();
        let read = |name: &str| fs::read_to_string(path.join(name)).unwrap_or_default();
        let name = entry.file_name();
        if name
            .to_string_lossy()
            .parse::<u32>()
            .is_ok_and(|pid| pid > 2)
        {
            println!("{} {} {}", read("stat"), read("wchan"), read("syscall"));
            for task in fs::read_dir(path.join("task"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let read =
                    |name: &str| fs::read_to_string(task.path().join(name)).unwrap_or_default();
                println!("  {} {} {}", read("stat"), read("wchan"), read("syscall"));
            }
        }
    }
}

/// Runs the round `seed` and kills it at some moment, unless it ends first.
fn run(seed: u64) {
    let dir = format!("/stress-{}", seed & 0xffff_ffff);
    must(fs::create_dir(&dir), "create the directory");
    let open = std::os::unix::fs::PermissionsExt::from_mode(0o777);
    must(fs::set_permissions(&dir, open), "chmod");
    must(
        fs::copy("/proc/self/exe", format!("{dir}/self")),
        "copy the program",
    );
    // SAFETY: the process has one thread.
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        round(seed, &dir);
    }
    let mut r = Random::new(!seed);
    let kill_at =
        Instant::now() + Duration::from_micros(if r.once(2) { r.below(200_000) } else { 400_000 });
    let mut killed: Option<Instant> = None;
    // Takes the children it leaves as well.
    loop {
        let mut status = 0;
        let ended = unsafe { sys::waitpid(-1, &mut status, WNOHANG) };
        if ended == -1 {
            break;
        }
        if ended == 0 {
            std::thread::sleep(Duration::from_micros(200));
        }
        match killed {
            None if Instant::now() > kill_at => {
                // SAFETY: the child is not waited for before it has ended.
                unsafe { sys::kill(pid, SIGKILL) };
                killed = Some(Instant::now());
            }
            Some(at) if at.elapsed() > Duration::from_secs(8) => {
                left();
                fail(format!("seed {seed}: a process does not end"));
            }
            _ => {}
        }
    }
    must(fs::remove_dir_all(&dir), "remove the directory");
}

fn main() {
    if std::env::args().next().as_deref() == Some("end") {
        // The rings were closed when the program ran.
        return;
    }
    let first = option_env!("STRESS_SEED").and_then(|text| text.parse().ok());
    let first: u64 = first.unwrap_or_else(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        now.map_or(1, |now| now.as_millis() as u64 % 1_000_000_000)
    });
    let seconds = option_env!("STRESS_SECONDS").and_then(|text| text.parse().ok());
    let end = Instant::now() + Duration::from_secs(seconds.unwrap_or(1));
    const SUBREAPER: u64 = 36;
    must(call(Sys::prctl, [SUBREAPER, 1, 0, 0, 0]), "prctl");
    println!("seed {first}");
    let mut seed = first;
    let mut before = None;
    let mut said = Instant::now();
    while Instant::now() < end {
        run(seed);
        seed += 1;
        if seed == first + 2 {
            // What the first rounds make once for all of them is there.
            std::thread::sleep(Duration::from_millis(50));
            before = Some(in_use());
        }
        if said.elapsed() > Duration::from_secs(5) {
            said = Instant::now();
            println!("{} rounds, {:?}", seed - first, in_use());
        }
    }
    let Some(before) = before else {
        return;
    };
    // What the last round left goes a moment after it.
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let after = in_use();
        if !after.exceeds(&before) {
            return;
        }
        if Instant::now() > end {
            fail(format!("{before:?} before, {after:?} after"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
