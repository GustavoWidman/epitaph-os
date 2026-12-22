//! `io_uring` as a program without `liburing` uses it.

use std::fmt::Debug;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::fail;
use super::identity::must;
use super::raw::{call, Sys, EINTR};

macro_rules! operations {
    ($($name:ident)*) => {
        /// `enum io_uring_op`, in order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        pub enum Op { $($name),* }
    };
}

operations! {
    NOP READV WRITEV FSYNC READ_FIXED WRITE_FIXED POLL_ADD POLL_REMOVE SYNC_FILE_RANGE SENDMSG
    RECVMSG TIMEOUT TIMEOUT_REMOVE ACCEPT ASYNC_CANCEL LINK_TIMEOUT CONNECT FALLOCATE OPENAT CLOSE
    FILES_UPDATE STATX READ WRITE FADVISE MADVISE SEND RECV OPENAT2 EPOLL_CTL SPLICE
    PROVIDE_BUFFERS REMOVE_BUFFERS TEE SHUTDOWN RENAMEAT UNLINKAT MKDIRAT SYMLINKAT LINKAT MSG_RING
    FSETXATTR SETXATTR FGETXATTR GETXATTR SOCKET URING_CMD SEND_ZC SENDMSG_ZC READ_MULTISHOT WAITID
    FUTEX_WAIT FUTEX_WAKE FUTEX_WAITV FIXED_FD_INSTALL FTRUNCATE BIND LISTEN RECV_ZC EPOLL_WAIT
    READV_FIXED WRITEV_FIXED PIPE
}

/// `IORING_SETUP_*`
pub mod setup {
    pub const IOPOLL: u32 = 1 << 0;
    pub const SQPOLL: u32 = 1 << 1;
    pub const SQ_AFF: u32 = 1 << 2;
    pub const CQSIZE: u32 = 1 << 3;
    pub const CLAMP: u32 = 1 << 4;
    pub const ATTACH_WQ: u32 = 1 << 5;
    pub const R_DISABLED: u32 = 1 << 6;
    pub const SUBMIT_ALL: u32 = 1 << 7;
    pub const COOP_TASKRUN: u32 = 1 << 8;
    pub const TASKRUN_FLAG: u32 = 1 << 9;
    pub const SQE128: u32 = 1 << 10;
    pub const CQE32: u32 = 1 << 11;
    pub const SINGLE_ISSUER: u32 = 1 << 12;
    pub const DEFER_TASKRUN: u32 = 1 << 13;
    pub const NO_MMAP: u32 = 1 << 14;
    pub const REGISTERED_FD_ONLY: u32 = 1 << 15;
    pub const NO_SQARRAY: u32 = 1 << 16;
}

/// `IOSQE_*`
pub mod sqe {
    pub const FIXED_FILE: u8 = 1 << 0;
    pub const IO_DRAIN: u8 = 1 << 1;
    pub const IO_LINK: u8 = 1 << 2;
    pub const IO_HARDLINK: u8 = 1 << 3;
    pub const ASYNC: u8 = 1 << 4;
    pub const BUFFER_SELECT: u8 = 1 << 5;
    pub const CQE_SKIP_SUCCESS: u8 = 1 << 6;
}

/// `IORING_CQE_F_*`
pub mod cqe {
    pub const BUFFER: u32 = 1 << 0;
    pub const MORE: u32 = 1 << 1;
    pub const SOCK_NONEMPTY: u32 = 1 << 2;
    pub const NOTIF: u32 = 1 << 3;
    pub const BUF_MORE: u32 = 1 << 4;
}

/// `IORING_ENTER_*`
pub mod enter {
    pub const GETEVENTS: u32 = 1 << 0;
    pub const SQ_WAKEUP: u32 = 1 << 1;
    pub const SQ_WAIT: u32 = 1 << 2;
    pub const EXT_ARG: u32 = 1 << 3;
    pub const REGISTERED_RING: u32 = 1 << 4;
    pub const ABS_TIMER: u32 = 1 << 5;
}

/// `IORING_SQ_*`, flags the kernel sets in the submission ring.
pub mod sq {
    pub const NEED_WAKEUP: u32 = 1 << 0;
    pub const CQ_OVERFLOW: u32 = 1 << 1;
    pub const TASKRUN: u32 = 1 << 2;
}

/// `IORING_REGISTER_*` and `IORING_UNREGISTER_*`
pub mod register {
    pub const BUFFERS: u32 = 0;
    pub const UNREGISTER_BUFFERS: u32 = 1;
    pub const FILES: u32 = 2;
    pub const UNREGISTER_FILES: u32 = 3;
    pub const EVENTFD: u32 = 4;
    pub const UNREGISTER_EVENTFD: u32 = 5;
    pub const FILES_UPDATE: u32 = 6;
    pub const EVENTFD_ASYNC: u32 = 7;
    pub const PROBE: u32 = 8;
    pub const PERSONALITY: u32 = 9;
    pub const UNREGISTER_PERSONALITY: u32 = 10;
    pub const RESTRICTIONS: u32 = 11;
    pub const ENABLE_RINGS: u32 = 12;
    pub const FILES2: u32 = 13;
    pub const FILES_UPDATE2: u32 = 14;
    pub const BUFFERS2: u32 = 15;
    pub const BUFFERS_UPDATE: u32 = 16;
    pub const IOWQ_AFF: u32 = 17;
    pub const UNREGISTER_IOWQ_AFF: u32 = 18;
    pub const IOWQ_MAX_WORKERS: u32 = 19;
    pub const RING_FDS: u32 = 20;
    pub const UNREGISTER_RING_FDS: u32 = 21;
    pub const PBUF_RING: u32 = 22;
    pub const UNREGISTER_PBUF_RING: u32 = 23;
    pub const SYNC_CANCEL: u32 = 24;
    pub const FILE_ALLOC_RANGE: u32 = 25;
    pub const PBUF_STATUS: u32 = 26;
    pub const CLOCK: u32 = 29;
    pub const CLONE_BUFFERS: u32 = 30;
    pub const SEND_MSG_RING: u32 = 31;
    pub const USE_REGISTERED_RING: u32 = 1 << 31;
}

/// `IORING_FILE_INDEX_ALLOC`, for a slot the kernel picks.
pub const ALLOC: u32 = u32::MAX;

pub const OFF_SQ_RING: u64 = 0;
pub const OFF_SQES: u64 = 0x1000_0000;
/// `PROT_READ | PROT_WRITE`
const READ_WRITE: u64 = 3;
/// `MAP_SHARED | MAP_POPULATE`
const SHARED: u64 = 0x8001;

/// `struct io_uring_sqe`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Sqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub file_index: u32,
    pub addr3: u64,
    pub pad: u64,
}

impl Sqe {
    pub fn new(op: Op, data: u64) -> Sqe {
        Sqe {
            opcode: op as u8,
            fd: -1,
            user_data: data,
            ..Sqe::default()
        }
    }

    pub fn nop(data: u64) -> Sqe {
        Sqe::new(Op::NOP, data)
    }

    pub fn on(self, file: &impl AsRawFd) -> Sqe {
        self.fd(file.as_raw_fd())
    }

    pub fn fd(self, fd: RawFd) -> Sqe {
        Sqe { fd, ..self }
    }

    /// On the registered file `slot`.
    pub fn slot(self, slot: u32) -> Sqe {
        self.fd(slot as i32).with(sqe::FIXED_FILE)
    }

    /// With these `IOSQE_*` flags besides those it has.
    pub fn with(self, flags: u8) -> Sqe {
        Sqe {
            flags: self.flags | flags,
            ..self
        }
    }

    pub fn at(self, addr: u64, len: u32) -> Sqe {
        Sqe { addr, len, ..self }
    }

    /// Reads into `buffer`, which must live until the request is over.
    pub fn into(self, buffer: &mut [u8]) -> Sqe {
        self.at(buffer.as_mut_ptr() as u64, buffer.len() as u32)
    }

    /// Writes `data`, which must live until the request is over.
    pub fn from(self, data: &[u8]) -> Sqe {
        self.at(data.as_ptr() as u64, data.len() as u32)
    }

    /// At `off`, or with `off` as the second address.
    pub fn off(self, off: u64) -> Sqe {
        Sqe { off, ..self }
    }

    pub fn op_flags(self, op_flags: u32) -> Sqe {
        Sqe { op_flags, ..self }
    }

    pub fn ioprio(self, ioprio: u16) -> Sqe {
        Sqe { ioprio, ..self }
    }

    pub fn file_index(self, file_index: u32) -> Sqe {
        Sqe { file_index, ..self }
    }

    /// With a buffer out of the provided group `group`.
    pub fn select(self, group: u16) -> Sqe {
        Sqe {
            buf_index: group,
            ..self
        }
        .with(sqe::BUFFER_SELECT)
    }
}

/// `struct io_uring_cqe`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

impl Cqe {
    /// The provided buffer it took, if it took one.
    pub fn buffer(&self) -> Option<u16> {
        (self.flags & cqe::BUFFER != 0).then_some((self.flags >> 16) as u16)
    }

    pub fn has_more(&self) -> bool {
        self.flags & cqe::MORE != 0
    }
}

/// `struct io_sqring_offsets`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SqOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `struct io_cqring_offsets`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CqOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `struct io_uring_params`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Params {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: SqOffsets,
    pub cq_off: CqOffsets,
}

const _: () = assert!(size_of::<Sqe>() == 64 && size_of::<Params>() == 120);

/// `struct io_uring_getevents_arg`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Arg {
    pub sigmask: u64,
    pub sigmask_sz: u32,
    pub min_wait_usec: u32,
    pub ts: u64,
}

/// `struct io_uring_rsrc_register`, or `struct io_uring_rsrc_update2` from
/// its first field on.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Resources {
    pub nr: u32,
    pub flags: u32,
    pub resv: u64,
    pub data: u64,
    pub tags: u64,
}

/// `struct io_uring_rsrc_update2`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Update {
    pub offset: u32,
    pub resv: u32,
    pub data: u64,
    pub tags: u64,
    pub nr: u32,
    pub resv2: u32,
}

/// `struct io_uring_buf_reg`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BufferRing {
    pub ring_addr: u64,
    pub ring_entries: u32,
    pub bgid: u16,
    pub flags: u16,
    pub min_left: u32,
    pub resv: [u32; 5],
}

/// `struct iovec`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Vector {
    pub base: u64,
    pub len: u64,
}

impl Vector {
    pub fn of(bytes: &[u8]) -> Vector {
        Vector {
            base: bytes.as_ptr() as u64,
            len: bytes.len() as u64,
        }
    }
}

/// `struct __kernel_timespec`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Time {
    pub sec: i64,
    pub nsec: i64,
}

impl Time {
    pub fn of(duration: Duration) -> Time {
        Time {
            sec: duration.as_secs() as i64,
            nsec: duration.subsec_nanos().into(),
        }
    }

    pub fn millis(millis: u64) -> Time {
        Time::of(Duration::from_millis(millis))
    }

    pub fn address(&self) -> u64 {
        &raw const *self as u64
    }
}

/// Maps `len` bytes of `fd` at `offset`.
pub fn map(fd: RawFd, offset: u64, len: usize) -> Result<u64, i32> {
    let args = [0, len as u64, READ_WRITE, SHARED, fd as u64, offset];
    call(Sys::mmap, args)
}

/// A ring, its two queues mapped.
pub struct Ring {
    pub fd: OwnedFd,
    pub params: Params,
    /// Where the rings and the entries are.
    rings: u64,
    sqes: u64,
    /// The bytes mapped at each, none of them if the program gave them.
    mapped: [usize; 2],
    /// The tail of what was pushed, of which the kernel may know less.
    tail: AtomicU32,
}

impl Ring {
    pub fn new(entries: u32) -> Ring {
        Ring::with(entries, 0)
    }

    pub fn with(entries: u32, flags: u32) -> Ring {
        let params = Params {
            flags,
            ..Params::default()
        };
        must(Ring::create(entries, params), "io_uring_setup")
    }

    pub fn create(entries: u32, mut params: Params) -> Result<Ring, i32> {
        let fd = set_up(entries, &mut params)?;
        let [rings, entries] = Ring::sizes(&params);
        let raw = fd.as_raw_fd();
        Ok(Ring {
            rings: must(map(raw, OFF_SQ_RING, rings), "map the rings"),
            sqes: must(map(raw, OFF_SQES, entries), "map the entries"),
            mapped: [rings, entries],
            fd,
            params,
            tail: AtomicU32::new(0),
        })
    }

    /// The bytes of the rings and of the entries.
    pub fn sizes(params: &Params) -> [usize; 2] {
        let array = params.sq_off.array + params.sq_entries * 4;
        let cqes = params.cq_off.cqes + ((params.cq_entries * 16) << params.cqe_shift());
        let sqes = (params.sq_entries as usize * 64) << params.sqe_shift();
        [array.max(cqes) as usize, sqes]
    }

    /// The ring `fd`, whose rings and entries are at these addresses.
    pub fn at(fd: OwnedFd, params: Params, rings: u64, sqes: u64) -> Ring {
        Ring {
            fd,
            params,
            rings,
            sqes,
            mapped: [0; 2],
            tail: AtomicU32::new(0),
        }
    }

    /// The word `offset` bytes into the rings.
    pub fn word(&self, offset: u32) -> &AtomicU32 {
        // SAFETY: the kernel gave the offset of an aligned word in the
        // mapping, which lives as long as the ring.
        unsafe { &*((self.rings + u64::from(offset)) as *const AtomicU32) }
    }

    /// `IORING_SQ_*` flags.
    pub fn flags(&self) -> u32 {
        self.word(self.params.sq_off.flags).load(Ordering::SeqCst)
    }

    /// Completions that got no place, of which the ring keeps count.
    pub fn overflow(&self) -> u32 {
        self.word(self.params.cq_off.overflow)
            .load(Ordering::SeqCst)
    }

    pub fn dropped(&self) -> u32 {
        self.word(self.params.sq_off.dropped).load(Ordering::SeqCst)
    }

    /// How many entries the kernel has not taken.
    pub fn unsubmitted(&self) -> u32 {
        let head = self.word(self.params.sq_off.head).load(Ordering::SeqCst);
        self.tail.load(Ordering::Relaxed).wrapping_sub(head)
    }

    /// Puts an entry in the queue, which must have room for it.
    pub fn push(&self, sqe: Sqe) {
        let offsets = self.params.sq_off;
        if self.unsubmitted() >= self.params.sq_entries {
            fail("the submission queue is full");
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let index = tail & (self.params.sq_entries - 1);
        let place = self.sqes + ((u64::from(index) * 64) << self.params.sqe_shift());
        // SAFETY: the index is masked, and the kernel is done with the entry.
        unsafe { (place as *mut Sqe).write(sqe) };
        if self.params.flags & setup::NO_SQARRAY == 0 {
            let slot = offsets.array + index * 4;
            self.word(slot).store(index, Ordering::Relaxed);
        }
        let tail = tail.wrapping_add(1);
        self.tail.store(tail, Ordering::Relaxed);
        self.word(offsets.tail).store(tail, Ordering::Release);
    }

    /// Goes on after what another process that shares the ring pushed.
    pub fn catch_up(&self) {
        let tail = self.word(self.params.sq_off.tail).load(Ordering::Acquire);
        self.tail.store(tail, Ordering::Relaxed);
    }

    pub fn push_all(&self, sqes: &[Sqe]) {
        for &sqe in sqes {
            self.push(sqe);
        }
    }

    /// `io_uring_enter` with nothing beside the flags.
    pub fn enter(&self, submit: u32, least: u32, flags: u32) -> Result<u32, i32> {
        enter_with(self.fd.as_raw_fd(), submit, least, flags, [0, 0])
    }

    /// `io_uring_enter` with an argument, of which `ts` and the mask must
    /// live.
    pub fn enter_arg(&self, submit: u32, least: u32, flags: u32, arg: Arg) -> Result<u32, i32> {
        let flags = flags | enter::EXT_ARG;
        let arg = [&raw const arg as u64, size_of::<Arg>() as u64];
        enter_with(self.fd.as_raw_fd(), submit, least, flags, arg)
    }

    /// Submits whatever was pushed.
    pub fn submit(&self) -> Result<u32, i32> {
        self.enter(self.unsubmitted(), 0, 0)
    }

    /// Submits what was pushed, which the kernel must take whole.
    pub fn start(&self, sqes: &[Sqe]) {
        self.push_all(sqes);
        let count = self.unsubmitted();
        let taken = must(self.submit(), "submit");
        if taken != count {
            fail(format!("{taken} of {count} entries were submitted"));
        }
    }

    /// The next completion, if there is one, without a call.
    pub fn peek(&self) -> Option<Cqe> {
        self.take().map(|(cqe, _)| cqe)
    }

    /// The same with what a ring of 32 byte completions has besides.
    pub fn take(&self) -> Option<(Cqe, [u64; 2])> {
        let offsets = self.params.cq_off;
        let head = self.word(offsets.head).load(Ordering::Relaxed);
        if head == self.word(offsets.tail).load(Ordering::Acquire) {
            return None;
        }
        let shift = self.params.cqe_shift();
        let index = u64::from(head & (self.params.cq_entries - 1));
        let place = self.rings + u64::from(offsets.cqes) + ((index * 16) << shift);
        // SAFETY: the entry is in the ring, and the kernel is done with it.
        let cqe = unsafe { (place as *const Cqe).read() };
        let more = match shift {
            0 => [0; 2],
            // SAFETY: an entry is 32 bytes.
            _ => unsafe { ((place + 16) as *const [u64; 2]).read() },
        };
        let next = head.wrapping_add(1);
        self.word(offsets.head).store(next, Ordering::Release);
        Some((cqe, more))
    }

    /// Completions that are in the ring.
    pub fn ready(&self) -> u32 {
        let offsets = self.params.cq_off;
        let tail = self.word(offsets.tail).load(Ordering::Acquire);
        tail.wrapping_sub(self.word(offsets.head).load(Ordering::Relaxed))
    }

    /// The next completion, waiting for it, but not forever.
    pub fn wait(&self) -> Cqe {
        let patience = Time::of(Duration::from_secs(10));
        let arg = Arg {
            ts: patience.address(),
            ..Arg::default()
        };
        loop {
            if let Some(cqe) = self.peek() {
                return cqe;
            }
            match self.enter_arg(0, 1, enter::GETEVENTS, arg) {
                Ok(_) | Err(EINTR) => {}
                Err(error) => fail(format!("wait for a completion: errno {error}")),
            }
        }
    }

    /// The next `count` completions in the order they came.
    pub fn collect(&self, count: usize) -> Vec<Cqe> {
        (0..count).map(|_| self.wait()).collect()
    }

    /// The results of the next `count` completions, by their data.
    pub fn results(&self, count: usize) -> Vec<(u64, i32)> {
        let mut results: Vec<_> = self.collect(count).iter().map(brief).collect();
        results.sort();
        results
    }

    /// The result of one request alone.
    pub fn run(&self, sqe: Sqe) -> i32 {
        self.complete(sqe).res
    }

    pub fn complete(&self, sqe: Sqe) -> Cqe {
        self.start(&[sqe]);
        self.wait()
    }

    /// Fails if a completion is there, having let what is due get done.
    pub fn expect_none(&self, what: &str) {
        must(self.enter(0, 0, enter::GETEVENTS), "let work get done");
        if let Some(cqe) = self.peek() {
            fail(format!("{what}: {cqe:?}"));
        }
    }

    pub fn register(&self, op: u32, arg: u64, count: u32) -> Result<u64, i32> {
        register_on(self.fd.as_raw_fd(), op, arg, count)
    }

    /// Registers each of `items`, or whatever else a call takes a count of.
    pub fn register_all<T: Debug>(&self, op: u32, items: &[T]) -> Result<u64, i32> {
        self.register(op, items.as_ptr() as u64, items.len() as u32)
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        for (at, len) in [self.rings, self.sqes].into_iter().zip(self.mapped) {
            if len != 0 {
                let _ = call(Sys::munmap, [at, len as u64]);
            }
        }
    }
}

impl AsRawFd for Ring {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Params {
    pub fn flags(flags: u32) -> Params {
        Params {
            flags,
            ..Params::default()
        }
    }

    pub fn sqe_shift(&self) -> u32 {
        u32::from(self.flags & setup::SQE128 != 0)
    }

    pub fn cqe_shift(&self) -> u32 {
        u32::from(self.flags & setup::CQE32 != 0)
    }
}

/// What a completion is about and its result.
pub fn brief(cqe: &Cqe) -> (u64, i32) {
    (cqe.user_data, cqe.res)
}

/// `io_uring_setup` alone.
pub fn set_up(entries: u32, params: &mut Params) -> Result<OwnedFd, i32> {
    let fd = call(
        Sys::io_uring_setup,
        [entries.into(), &raw mut *params as u64],
    )?;
    // SAFETY: the call returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn enter_with(
    fd: RawFd,
    submit: u32,
    least: u32,
    flags: u32,
    [arg, size]: [u64; 2],
) -> Result<u32, i32> {
    let counts = [fd as u64, submit.into(), least.into(), flags.into()];
    let [fd, submit, least, flags] = counts;
    let args = [fd, submit, least, flags, arg, size];
    call(Sys::io_uring_enter, args).map(|taken| taken as u32)
}

pub fn register_on(fd: RawFd, op: u32, arg: u64, count: u32) -> Result<u64, i32> {
    let args = [fd as u64, op.into(), arg, count.into()];
    call(Sys::io_uring_register, args)
}
