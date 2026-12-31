//! Ids, credentials, limits, and the life of a process.

use alloc::{sync::Arc, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

use ::cred::Capability;
use abi::{
    futex::RobustListHead, AtFlags, CloneArgs as UserCloneArgs, CloneFlags, Errno, Personality,
    Pod, Rlimit, Rusage, Siginfo, Signal, Timeval, AT_FDCWD,
};

use super::{
    advice, cred, pidfd, read_path, seccomp, signal::find_thread, with_caller, Result, ARG_MAX,
};
use crate::{
    arch::{CurrentArch, TrapFrame, User},
    block::Shutdown,
    cgroup::memory,
    device,
    exec::Strings,
    kexec,
    mm::{self, user::MMAP_MIN, VirtAddr, PAGE_SIZE, USER_END},
    perf, power,
    process::{
        self, alarm::Setting, coredump::Dumpable, cputime::CpuTimer, current, persona, signal,
        trace::access::Exception, with_thread, CloneArgs, Event, Events, ExitStatus, Named, Pid,
        Process, Selector, Usage, WaitOptions, Waited, RLIMIT_COUNT, RLIMIT_NOFILE,
    },
    sched,
    terminal::job,
    time::user_hz_ticks,
    uaccess,
};

pub(super) const ARCH_SET_GS: u32 = 0x1001;
pub(super) const ARCH_SET_FS: u32 = 0x1002;
pub(super) const ARCH_GET_FS: u32 = 0x1003;
pub(super) const ARCH_GET_GS: u32 = 0x1004;
/// What tells which registers there are, and which of those a program may use
/// itself or in a virtual machine.
const ARCH_GET_XCOMP_SUPP: u32 = 0x1021;
const ARCH_GET_XCOMP_PERM: u32 = 0x1022;
const ARCH_GET_XCOMP_GUEST_PERM: u32 = 0x1024;
/// What asks for large ones, of which AMX has the only ones.
const ARCH_REQ_XCOMP_PERM: u32 = 0x1023;
const ARCH_REQ_XCOMP_GUEST_PERM: u32 = 0x1025;
/// `XFEATURE_MAX`: no registers have this number or a larger one.
const MOST_FEATURES: u64 = 20;
const ROBUST_LIST_HEAD_SIZE: u64 = size_of::<RobustListHead>() as u64;
/// The most that the arguments and the environment of `execve` may take,
/// whatever the limit of the stack.
const MOST_STRINGS: u64 = 6 << 20;

/// Asks what is set.
const ASK: u32 = u32::MAX;

/// `personality`: returns what was set. The domain of 32-bit programs is
/// `EINVAL` on aarch64, as on a processor that runs none.
pub fn personality(abi: Personality, persona: u32) -> Result {
    if abi == Personality::LinuxAarch64 && persona::is_linux32(persona) {
        return Err(Errno::EINVAL);
    }
    let current = current();
    let set = &current.thread().persona;
    Ok(match persona {
        ASK => set.load(Ordering::Relaxed),
        _ => set.swap(persona, Ordering::Relaxed),
    }
    .into())
}

pub fn getpid() -> Result {
    Ok(current().process().identity().own() as u64)
}

pub fn getppid() -> Result {
    Ok(with_thread(|thread| thread.process().own_ppid()) as u64)
}

pub fn gettid() -> Result {
    Ok(current().thread().shown_tid() as u64)
}

pub fn set_tid_address(address: u64) -> Result {
    let current = current();
    current.thread().set_clear_child_tid(address);
    Ok(current.thread().shown_tid() as u64)
}

pub fn set_robust_list(head: u64, len: u64) -> Result {
    if len != ROBUST_LIST_HEAD_SIZE {
        return Err(Errno::EINVAL);
    }
    current().thread().set_robust_list(head);
    Ok(0)
}

/// Registers the `struct rseq` of `size` bytes at `address` for the calling
/// thread, or ends that.
pub fn rseq(address: u64, size: u32, flags: u32, signature: u32) -> Result {
    let current = current();
    let registration = &current.thread().rseq;
    match flags {
        0 => registration.register(address, size, signature)?,
        abi::rseq::UNREGISTER => registration.unregister(address, size, signature)?,
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// Where thread `tid`, the caller for 0, has its robust list, which the
/// caller may know if it may look into the process.
pub fn get_robust_list(tid: Pid, head: u64, len: u64) -> Result {
    let task = match tid {
        0 => current().task().clone(),
        tid => find_thread(None, tid)?.1,
    };
    let thread = task.user().ok_or(Errno::ESRCH)?;
    let allowed = thread.process().check_inspect();
    allowed.map_err(|_| Errno::EPERM)?;
    uaccess::write(len, &ROBUST_LIST_HEAD_SIZE)?;
    uaccess::write(head, &thread.robust_list())?;
    Ok(0)
}

/// The `x86_64` calls about registers. An `aarch64` program sets its TLS
/// pointer, `TPIDR_EL0`, itself.
pub fn arch_prctl(code: u32, address: u64) -> Result {
    match code {
        ARCH_SET_FS if !CurrentArch::takes_tls(address) => Err(Errno::EPERM),
        ARCH_SET_FS => {
            CurrentArch::set_tls(address);
            Ok(0)
        }
        ARCH_GET_FS => {
            uaccess::write(address, &CurrentArch::tls())?;
            Ok(0)
        }
        ARCH_SET_GS => CurrentArch::set_gs_base(address).map(|()| 0),
        ARCH_GET_GS => {
            uaccess::write(address, &CurrentArch::gs_base()?)?;
            Ok(0)
        }
        ARCH_GET_XCOMP_SUPP | ARCH_GET_XCOMP_PERM | ARCH_GET_XCOMP_GUEST_PERM => {
            uaccess::write(address, &CurrentArch::register_features())?;
            Ok(0)
        }
        ARCH_REQ_XCOMP_PERM | ARCH_REQ_XCOMP_GUEST_PERM if address < MOST_FEATURES => {
            Err(Errno::EOPNOTSUPP)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn exit(code: i32) -> Result {
    process::exit_thread(ExitStatus::Exited(code as u8))
}

pub fn exit_group(code: i32) -> Result {
    process::exit_group(ExitStatus::Exited(code as u8))
}

/// `clone(flags, stack, parent_tid, child_tid, tls)`, the low byte of
/// `flags` being the exit signal. It has no flags past bit 31.
pub fn clone(
    frame: &mut TrapFrame,
    flags: u64,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
) -> Result {
    let args = CloneArgs {
        flags: flags & u64::from(u32::MAX) & !CloneFlags::CSIGNAL.0,
        exit_signal: flags & CloneFlags::CSIGNAL.0,
        stack,
        parent_tid,
        child_tid,
        tls,
        pidfd: parent_tid,
        ..CloneArgs::default()
    };
    Ok(process::clone(frame, args)? as u64)
}

/// The size of `struct clone_args` before it had `set_tid`.
const CLONE_ARGS_SIZE_VER0: u64 = 64;
/// The most numbers `clone3` takes for a child, one for each pid namespace.
const MAX_PID_NS_LEVEL: u64 = 32;
/// The largest `struct clone_args` read; later fields must be zero.
const CLONE_ARGS_SIZE_MAX: u64 = 4096;

pub fn clone3(frame: &mut TrapFrame, address: u64, size: u64) -> Result {
    match size {
        ..CLONE_ARGS_SIZE_VER0 => return Err(Errno::EINVAL),
        CLONE_ARGS_SIZE_VER0..=CLONE_ARGS_SIZE_MAX => {}
        _ => return Err(Errno::E2BIG),
    }
    const KNOWN: usize = size_of::<UserCloneArgs>();
    let args: UserCloneArgs = uaccess::read_sized(address, size as usize)?;
    let has = |flag: CloneFlags| args.flags & flag.0 != 0;
    // One of the bits of the old exit signal asks for a time namespace.
    let signal = CloneFlags::CSIGNAL.0 & !CloneFlags::CLONE_NEWTIME.0;
    if args.flags & signal != 0 || has(CloneFlags::CLONE_DETACHED) || args.exit_signal > 64 {
        return Err(Errno::EINVAL);
    }
    if (has(CloneFlags::CLONE_THREAD) || has(CloneFlags::CLONE_PARENT)) && args.exit_signal != 0 {
        return Err(Errno::EINVAL);
    }
    if has(CloneFlags::CLONE_INTO_CGROUP)
        && (size < KNOWN as u64 || i32::try_from(args.cgroup).is_err())
    {
        return Err(Errno::EINVAL);
    }
    let tids = match (args.set_tid, args.set_tid_size) {
        (0, 0) => Vec::new(),
        (address, count @ 1..=MAX_PID_NS_LEVEL) if address != 0 => (0..count)
            .map(|index| uaccess::read::<Pid>(address + index * size_of::<Pid>() as u64))
            .collect::<Result<_>>()?,
        _ => return Err(Errno::EINVAL),
    };
    if (args.stack == 0) != (args.stack_size == 0) {
        return Err(Errno::EINVAL);
    }
    let stack = args.stack.checked_add(args.stack_size);
    let clone_args = CloneArgs {
        flags: args.flags,
        exit_signal: args.exit_signal,
        stack: stack.ok_or(Errno::EINVAL)?,
        parent_tid: args.parent_tid,
        child_tid: args.child_tid,
        tls: args.tls,
        pidfd: args.pidfd,
        tids,
        cgroup: args.cgroup as i32,
    };
    Ok(process::clone(frame, clone_args)? as u64)
}

const WNOHANG: u32 = 1;
const WUNTRACED: u32 = 2;
const WEXITED: u32 = 4;
const WCONTINUED: u32 = 8;
const WNOWAIT: u32 = 0x0100_0000;
const WNOTHREAD: u32 = 0x2000_0000;
const WALL: u32 = 0x4000_0000;
const WCLONE: u32 = 0x8000_0000;
const P_ALL: u32 = 0;
const P_PID: u32 = 1;
const P_PGID: u32 = 2;
const P_PIDFD: u32 = 3;

/// The `wait4` status word of `event`.
fn wait_status(event: Event) -> u32 {
    match event {
        Event::Exited(status) => status.wait_status(),
        Event::Stopped(signal) => (signal.0 << 8) | 0x7f,
        Event::Trapped(code) => (code << 8) | 0x7f,
        Event::Continued => 0xffff,
    }
}

pub fn wait4(pid: Pid, status: u64, options: u32, rusage: u64) -> Result {
    if options & !(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE) != 0 {
        return Err(Errno::EINVAL);
    }
    let selector = match pid {
        i32::MIN => return Err(Errno::ESRCH),
        -1 => Selector::Any,
        0 => Selector::Group(current().process().group().pgid),
        pid if pid < 0 => Selector::Group(process::named(-pid).ok_or(Errno::ECHILD)?),
        pid => Selector::Pid(process::named(pid).ok_or(Errno::ECHILD)?),
    };
    let options = WaitOptions {
        exited: true,
        stopped: options & WUNTRACED != 0,
        continued: options & WCONTINUED != 0,
        nohang: options & WNOHANG != 0,
        nowait: false,
        own: options & WNOTHREAD != 0,
        all: options & WALL != 0,
        clones: options & WCLONE != 0,
    };
    let Some(waited) = process::wait(selector, options)? else {
        return Ok(0);
    };
    if status != 0 {
        uaccess::write(status, &wait_status(waited.event))?;
    }
    if rusage != 0 {
        uaccess::write(rusage, &rusage_of(waited.usage))?;
    }
    Ok(waited.pid as u64)
}

/// The arguments of `waitid`, checked.
pub(crate) struct Waitid {
    selector: Selector,
    options: WaitOptions,
    /// A pidfd that is not to wait fails with `EAGAIN` instead.
    is_nonblocking: bool,
}

impl Waitid {
    pub fn new(id_type: u32, id: Pid, options: u32) -> Result<Waitid> {
        let known =
            WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT | WNOTHREAD | WALL | WCLONE;
        if options & !known != 0 || options & (WEXITED | WUNTRACED | WCONTINUED) == 0 {
            return Err(Errno::EINVAL);
        }
        let mut is_nonblocking = false;
        let selector = match id_type {
            P_ALL => Selector::Any,
            P_PID if id > 0 => Selector::Pid(process::named(id).ok_or(Errno::ECHILD)?),
            P_PGID if id == 0 => Selector::Group(current().process().group().pgid),
            P_PGID if id > 0 => Selector::Group(process::named(id).ok_or(Errno::ECHILD)?),
            P_PIDFD if id >= 0 => {
                let (process, nonblocking) = pidfd::waited(id)?;
                is_nonblocking = nonblocking && options & WNOHANG == 0;
                Selector::Process(process)
            }
            _ => return Err(Errno::EINVAL),
        };
        Ok(Waitid {
            selector,
            options: WaitOptions {
                exited: options & WEXITED != 0,
                stopped: options & WUNTRACED != 0,
                continued: options & WCONTINUED != 0,
                nohang: options & WNOHANG != 0 || is_nonblocking,
                nowait: options & WNOWAIT != 0,
                own: options & WNOTHREAD != 0,
                all: options & WALL != 0,
                clones: options & WCLONE != 0,
            },
            is_nonblocking,
        })
    }

    /// Waits, and writes what it found to `info` unless that is null.
    pub fn wait(&self, info: u64) -> Result<Option<Waited>> {
        let waited = process::wait(self.selector.clone(), self.options)?;
        self.answer(waited, info)
    }

    /// [`Waitid::wait`] without waiting. Reports whether it is over.
    pub fn look(&self, info: u64) -> Result<bool> {
        let options = WaitOptions {
            nohang: true,
            ..self.options
        };
        match process::wait(self.selector.clone(), options)? {
            None if !self.options.nohang => Ok(false),
            waited => self.answer(waited, info).map(|_| true),
        }
    }

    fn answer(&self, waited: Option<Waited>, info: u64) -> Result<Option<Waited>> {
        if waited.is_none() && self.is_nonblocking {
            return Err(Errno::EAGAIN);
        }
        if info != 0 {
            uaccess::write(info, &waited.as_ref().map_or(Siginfo::zeroed(), child_info))?;
        }
        Ok(waited)
    }
}

fn child_info(waited: &Waited) -> Siginfo {
    let (code, status) = match waited.event {
        Event::Exited(ExitStatus::Exited(code)) => (signal::CLD_EXITED, i32::from(code)),
        Event::Exited(ExitStatus::Killed { signal, core }) => (
            if core {
                signal::CLD_DUMPED
            } else {
                signal::CLD_KILLED
            },
            signal.0 as i32,
        ),
        Event::Stopped(signal) => (signal::CLD_STOPPED, signal.0 as i32),
        Event::Trapped(code) => (signal::CLD_TRAPPED, code as i32),
        Event::Continued => (signal::CLD_CONTINUED, Signal::SIGCONT.0 as i32),
    };
    let uid = process::user_ns().shown_uid(waited.uid);
    signal::info_child(Signal::SIGCHLD, code, waited.pid, uid, status)
}

pub fn waitid(id_type: u32, id: Pid, info: u64, options: u32, rusage: u64) -> Result {
    let waited = Waitid::new(id_type, id, options)?.wait(info)?;
    if let Some(waited) = waited.filter(|_| rusage != 0) {
        uaccess::write(rusage, &rusage_of(waited.usage))?;
    }
    Ok(0)
}

const RUSAGE_SELF: i32 = 0;
const RUSAGE_CHILDREN: i32 = -1;
const RUSAGE_THREAD: i32 = 1;

fn timeval(time: Duration) -> Timeval {
    Timeval {
        tv_sec: time.as_secs() as i64,
        tv_usec: time.subsec_micros().into(),
    }
}

/// `struct rusage` of `usage`. What Epitaph does not count reads as zero.
fn rusage_of(usage: Usage) -> Rusage {
    let Events {
        faults, switches, ..
    } = usage.events;
    Rusage {
        ru_utime: timeval(Duration::from_nanos(usage.time.user)),
        ru_stime: timeval(Duration::from_nanos(usage.time.system)),
        ru_maxrss: (usage.most_resident * (PAGE_SIZE as u64 / 1024)) as i64,
        ru_minflt: faults.minor as i64,
        ru_majflt: faults.major as i64,
        ru_nvcsw: switches.voluntary as i64,
        ru_nivcsw: switches.involuntary as i64,
        ..Rusage::zeroed()
    }
}

pub fn getrusage(who: i32, buf: u64) -> Result {
    let current = current();
    let usage = match who {
        RUSAGE_SELF => current.process().usage(),
        RUSAGE_CHILDREN => current.process().children_usage(),
        RUSAGE_THREAD => current.thread().usage(current.task()),
        _ => return Err(Errno::EINVAL),
    };
    uaccess::write(buf, &rusage_of(usage))?;
    Ok(0)
}

/// `times`: the CPU time of the process and of its children in a
/// `struct tms`, and the clock ticks since boot.
pub fn times(buf: u64) -> Result {
    if buf != 0 {
        let current = current();
        let (own, children) = (
            current.process().cpu_time(),
            current.process().children_usage().time,
        );
        let times = [own.user, own.system, children.user, children.system];
        uaccess::write(buf, &times.map(user_hz_ticks))?;
    }
    Ok(user_hz_ticks(crate::time::now().as_nanos()))
}

/// The timers of `setitimer`.
enum Itimer {
    Real,
    Cpu(CpuTimer),
}

impl Itimer {
    fn from_number(which: i32) -> Result<Itimer> {
        match which {
            0 => Ok(Itimer::Real),
            1 => Ok(Itimer::Cpu(CpuTimer::Virtual)),
            2 => Ok(Itimer::Cpu(CpuTimer::Prof)),
            _ => Err(Errno::EINVAL),
        }
    }
}

/// `struct itimerval`: the interval, then the value.
type Itimerval = [Timeval; 2];

fn duration(time: Timeval) -> core::result::Result<Duration, Errno> {
    if time.tv_sec < 0 || !(0..1_000_000).contains(&time.tv_usec) {
        return Err(Errno::EINVAL);
    }
    Ok(Duration::new(
        time.tv_sec as u64,
        time.tv_usec as u32 * 1000,
    ))
}

fn itimerval(setting: Setting) -> Itimerval {
    [setting.interval, setting.value].map(timeval)
}

pub fn getitimer(which: i32, value: u64) -> Result {
    let current = current();
    let setting = match Itimer::from_number(which)? {
        Itimer::Real => current.process().alarm(),
        Itimer::Cpu(timer) => current.process().cpu_timer(timer),
    };
    write_itimerval(value, setting)
}

fn write_itimerval(address: u64, setting: Setting) -> Result {
    for (index, time) in itimerval(setting).iter().enumerate() {
        uaccess::write(
            address.wrapping_add((index * size_of::<Timeval>()) as u64),
            time,
        )?;
    }
    Ok(0)
}

pub fn setitimer(which: i32, new: u64, old: u64) -> Result {
    let timer = Itimer::from_number(which)?;
    let read = |index: u64| match new {
        0 => Ok(Duration::ZERO),
        new => duration(uaccess::read(
            new.wrapping_add(index * size_of::<Timeval>() as u64),
        )?),
    };
    let new = Setting {
        interval: read(0)?,
        value: read(1)?,
    };
    let current = current();
    let was = match timer {
        Itimer::Real => current.process().set_alarm(new),
        Itimer::Cpu(timer) => current.process().set_cpu_timer(timer, new),
    };
    match old {
        0 => Ok(0),
        old => write_itimerval(old, was),
    }
}

/// `alarm`: the seconds that were left of the alarm before, rounded, but
/// never to none.
pub fn alarm(seconds: u32) -> Result {
    let was = current().process().set_alarm(Setting {
        value: Duration::from_secs(seconds.into()),
        interval: Duration::ZERO,
    });
    if was.value == Duration::ZERO {
        return Ok(0);
    }
    Ok((was.value + Duration::from_millis(500)).as_secs().max(1))
}

const REBOOT_MAGIC1: u32 = 0xfee1_dead;
const REBOOT_MAGIC2: [u32; 4] = [672_274_793, 85_072_278, 369_367_448, 537_993_216];
const REBOOT_CMD_RESTART: u32 = 0x0123_4567;
const REBOOT_CMD_HALT: u32 = 0xcdef_0123;
const REBOOT_CMD_CAD_ON: u32 = 0x89ab_cdef;
const REBOOT_CMD_CAD_OFF: u32 = 0x0000_0000;
const REBOOT_CMD_POWER_OFF: u32 = 0x4321_fedc;
const REBOOT_CMD_RESTART2: u32 = 0xa1b2_c3d4;
const REBOOT_CMD_KEXEC: u32 = 0x4558_4543;

/// `reboot`, with `CAP_SYS_BOOT`: power off, halt or reset the machine, or
/// start the kernel that `kexec_file_load` loaded, with the disks' own caches
/// emptied first. In a pid namespace it ends that with a signal that tells how.
/// Ctrl-Alt-Delete can either restart the machine or signal init.
pub fn reboot(magic1: u32, magic2: u32, cmd: u32) -> Result {
    let process = current().process().clone();
    let ns = process.pid_ns();
    process::cred().require_in(ns.owner(), Capability::SysBoot)?;
    if magic1 != REBOOT_MAGIC1 || !REBOOT_MAGIC2.contains(&magic2) {
        return Err(Errno::EINVAL);
    }
    if let Some(reaper) = ns.reaper() {
        let signal = match cmd {
            REBOOT_CMD_RESTART | REBOOT_CMD_RESTART2 => Signal::SIGHUP,
            REBOOT_CMD_POWER_OFF | REBOOT_CMD_HALT => Signal::SIGINT,
            _ => return Err(Errno::EINVAL),
        };
        ns.set_reboot_signal(signal);
        signal::send_process(&reaper, signal::info(Signal::SIGKILL, signal::SI_KERNEL))?;
        return Ok(0);
    }
    match cmd {
        REBOOT_CMD_CAD_ON | REBOOT_CMD_CAD_OFF => {
            crate::terminal::vt::keyboard::set_reboot(cmd == REBOOT_CMD_CAD_ON);
            Ok(0)
        }
        REBOOT_CMD_POWER_OFF | REBOOT_CMD_HALT => {
            mm::stack::tell_of_interrupts();
            // What does not stop must not keep the machine on.
            let _ = device::shut_down(Shutdown::PowerOff);
            power::power_off()
        }
        REBOOT_CMD_RESTART | REBOOT_CMD_RESTART2 => {
            let _ = device::shut_down(Shutdown::Restart);
            power::reset()
        }
        REBOOT_CMD_KEXEC => Err(kexec::start()),
        _ => Err(Errno::EINVAL),
    }
}

/// `sync`: makes what every filesystem on a disk holds durable, and has the
/// servers of others get what changed, without a wait for any of them. The rest
/// holds everything in memory already.
pub fn sync() -> Result {
    crate::fs::caches::sync_all();
    Ok(0)
}

/// How many bytes the strings that `execve` takes may have, with the pointers
/// to them: a quarter of the stack, but no more than `MOST_STRINGS`.
fn room_for_strings() -> usize {
    (process::stack_limit(false) / 4)
        .min(MOST_STRINGS)
        .max(ARG_MAX as u64) as usize
}

/// Reads a null-terminated array of string pointers, as long as they fit in
/// `room`. Before each piece of them it waits for the machine to have memory.
fn read_strings(array: u64, room: &mut usize) -> Result<Strings> {
    let mut strings = Strings::default();
    if array == 0 {
        return Ok(strings);
    }
    loop {
        let pointer: u64 = uaccess::read(array + 8 * strings.len() as u64)?;
        if pointer == 0 {
            return Ok(strings);
        }
        let string = uaccess::read_c_string(pointer, ARG_MAX).map_err(|err| match err {
            Errno::ENAMETOOLONG => Errno::E2BIG,
            err => err,
        })?;
        let takes = string.len() + 1 + size_of::<u64>();
        *room = room.checked_sub(takes).ok_or(Errno::E2BIG)?;
        if strings.is_full(string.len()) {
            memory::wait_for_room(Strings::PIECE)?;
        }
        strings.push(&string)?;
    }
}

pub fn execve(frame: &mut TrapFrame, path: u64, argv: u64, envp: u64) -> Result {
    execveat(frame, AT_FDCWD, path, argv, envp, 0)
}

pub fn execveat(
    frame: &mut TrapFrame,
    dirfd: i32,
    path: u64,
    argv: u64,
    envp: u64,
    flags: u32,
) -> Result {
    let path = read_path(path)?;
    let flags = AtFlags(flags);
    let known = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH | AtFlags::AT_EXECVE_CHECK;
    if flags & !known != AtFlags::empty() {
        return Err(Errno::EINVAL);
    }
    let named = Named {
        dirfd,
        path: &path,
        flags,
    };
    let mut room = room_for_strings();
    let mut argv = read_strings(argv, &mut room)?;
    // A program starting at argv[1] must never walk into the environment.
    if argv.is_empty() {
        room = room.checked_sub(1 + size_of::<u64>()).ok_or(Errno::E2BIG)?;
        argv.push(b"")?;
    }
    let envp = read_strings(envp, &mut room)?;
    match flags.contains(AtFlags::AT_EXECVE_CHECK) {
        true => with_caller(|caller| named.check(caller))?,
        false => process::execve(named, argv, envp, frame)?,
    }
    Ok(0)
}

/// The process that the caller knows as `pid` or that has a thread it knows as
/// that, for the calls where 0 means the caller.
pub(super) fn process_or_self(pid: Pid) -> Result<Arc<Process>> {
    match pid {
        0 => Ok(current().process().clone()),
        pid if pid < 0 => Err(Errno::ESRCH),
        pid => process::named(pid)
            .and_then(process::find_any)
            .ok_or(Errno::ESRCH),
    }
}

/// `setpgid`, with Linux's rules: the caller moves itself or a child in
/// its session that leads no session, into a new group or one of its
/// session.
pub fn setpgid(pid: Pid, pgid: Pid) -> Result {
    let caller = current().process().clone();
    if pgid < 0 || (pgid == 0 && pid < 0) {
        return Err(Errno::EINVAL);
    }
    let target = process_or_self(pid)?;
    // A thread cannot go without its process.
    if pid != 0 && process::named(pid) != Some(target.pid()) {
        return Err(Errno::EINVAL);
    }
    if !Arc::ptr_eq(&target, &caller) && !caller.is_parent_of(&target) {
        return Err(Errno::ESRCH);
    }
    let pgid = match pgid {
        0 => Some(target.pid()),
        pgid => process::named(pgid),
    };
    process::group::enter(&caller, &target, pgid)?;
    Ok(0)
}

pub fn getpgid(pid: Pid) -> Result {
    Ok(process::shown(process_or_self(pid)?.group().pgid) as u64)
}

pub fn getsid(pid: Pid) -> Result {
    Ok(process::shown(process_or_self(pid)?.group().sid) as u64)
}

pub fn setsid() -> Result {
    let process = current().process().clone();
    job::start_session(&process)?;
    Ok(process.identity().own() as u64)
}

pub fn prlimit64(pid: Pid, resource: u32, new: u64, old: u64) -> Result {
    let resource = resource as usize;
    if resource >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    let new = match new {
        0 => None,
        address => {
            let limit: Rlimit = uaccess::read(address)?;
            if limit.rlim_cur > limit.rlim_max {
                return Err(Errno::EINVAL);
            }
            if resource == RLIMIT_NOFILE
                && limit.rlim_max > u64::from(vfs::NR_OPEN.load(Ordering::Relaxed))
            {
                return Err(Errno::EPERM);
            }
            Some(limit)
        }
    };
    let process = process_or_self(pid)?;
    let own = Arc::ptr_eq(&process, current().process());
    if !own && !process::cred().may_limit(&process.cred()) {
        return Err(Errno::EPERM);
    }
    let previous = match new {
        Some(limit) => process.set_rlimit(resource, limit)?,
        None => process.rlimit(resource),
    };
    if old != 0 {
        uaccess::write(old, &previous)?;
    }
    Ok(0)
}

const PR_SET_PDEATHSIG: u32 = 1;
const PR_GET_PDEATHSIG: u32 = 2;
const PR_GET_DUMPABLE: u32 = 3;
const PR_SET_DUMPABLE: u32 = 4;
const PR_GET_KEEPCAPS: u32 = 7;
const PR_SET_KEEPCAPS: u32 = 8;
const PR_SET_NAME: u32 = 15;
const PR_GET_NAME: u32 = 16;
const PR_GET_SECCOMP: u32 = 21;
const PR_SET_SECCOMP: u32 = 22;
const PR_CAPBSET_READ: u32 = 23;
const PR_CAPBSET_DROP: u32 = 24;
const PR_GET_SECUREBITS: u32 = 27;
const PR_SET_SECUREBITS: u32 = 28;
const PR_SET_TIMERSLACK: u32 = 29;
const PR_GET_TIMERSLACK: u32 = 30;
const PR_TASK_PERF_EVENTS_DISABLE: u32 = 31;
const PR_TASK_PERF_EVENTS_ENABLE: u32 = 32;
const PR_SET_MM: u32 = 35;
const PR_SET_CHILD_SUBREAPER: u32 = 36;
const PR_GET_CHILD_SUBREAPER: u32 = 37;
const PR_SET_NO_NEW_PRIVS: u32 = 38;
const PR_GET_NO_NEW_PRIVS: u32 = 39;
const PR_CAP_AMBIENT: u32 = 47;
const PR_GET_SPECULATION_CTRL: u32 = 52;
const PR_SET_SPECULATION_CTRL: u32 = 53;
const PR_SPEC_STORE_BYPASS: u64 = 0;
const PR_SPEC_INDIRECT_BRANCH: u64 = 1;
const PR_SET_MDWE: u32 = 65;
const PR_GET_MDWE: u32 = 66;
const PR_SET_VMA: u32 = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: u64 = 0;
const PR_SET_PTRACER: u32 = 0x5961_6d61;
const PR_SET_PTRACER_ANY: u64 = u64::MAX;
const PR_SET_MM_ARG_START: u64 = 8;
const PR_SET_MM_ARG_END: u64 = 9;
const PR_SET_MM_ENV_START: u64 = 10;
const PR_SET_MM_ENV_END: u64 = 11;
/// The highest signal number.
const SIGRTMAX: u64 = 64;

/// The process controls Linux programs use. Every other option fails with
/// `EINVAL`, as an option Linux does not know does.
pub fn prctl(frame: &mut TrapFrame, option: u32, [arg2, arg3, arg4, arg5]: [u64; 4]) -> Result {
    let thread = current();
    let process = thread.process();
    let controls = &process.controls;
    match option {
        PR_SET_PDEATHSIG => {
            if arg2 > SIGRTMAX {
                return Err(Errno::EINVAL);
            }
            process.set_death_signal(arg2 as u32);
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            let signal = controls.death_signal.load(Ordering::Relaxed);
            uaccess::write(arg2, &(signal as i32))?;
            Ok(0)
        }
        PR_GET_DUMPABLE => Ok(thread.thread().mm().core.dumpable() as u64),
        PR_SET_DUMPABLE => {
            thread.thread().mm().core.set_dumpable(match arg2 {
                0 => Dumpable::No,
                1 => Dumpable::ToUser,
                _ => return Err(Errno::EINVAL),
            });
            Ok(0)
        }
        PR_SET_NAME => {
            let mut name = [0u8; process::COMM_LEN];
            read_name(arg2, &mut name)?;
            thread.thread().set_comm(&name);
            perf::named(thread.task(), false);
            Ok(0)
        }
        PR_GET_NAME => {
            let mut name = [0u8; process::COMM_LEN];
            let comm = thread.thread().comm();
            name[..comm.len()].copy_from_slice(&comm);
            uaccess::copy_to_user(arg2, &name)?;
            Ok(0)
        }
        PR_SET_TIMERSLACK => {
            if !thread.task().scheduling().policy.is_realtime() {
                thread.thread().timer_slack.set(arg2);
            }
            Ok(0)
        }
        PR_GET_TIMERSLACK => Ok(thread.thread().timer_slack.get()),
        PR_TASK_PERF_EVENTS_DISABLE | PR_TASK_PERF_EVENTS_ENABLE => {
            let is_on = option == PR_TASK_PERF_EVENTS_ENABLE;
            perf::set_opened_on(thread.thread(), is_on);
            Ok(0)
        }
        PR_SET_MM => set_mm(arg2, arg3),
        PR_SET_CHILD_SUBREAPER => {
            controls.subreaper.store(arg2 != 0, Ordering::Relaxed);
            Ok(0)
        }
        PR_GET_CHILD_SUBREAPER => {
            let subreaper = controls.subreaper.load(Ordering::Relaxed);
            uaccess::write(arg2, &i32::from(subreaper))?;
            Ok(0)
        }
        PR_SET_NO_NEW_PRIVS => {
            if [arg2, arg3, arg4, arg5] != [1, 0, 0, 0] {
                return Err(Errno::EINVAL);
            }
            thread.thread().set_no_new_privs();
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS if [arg2, arg3, arg4, arg5] == [0; 4] => {
            Ok(thread.thread().no_new_privs().into())
        }
        PR_GET_SECCOMP => Ok(thread.thread().seccomp_mode() as u64),
        PR_SET_SECCOMP => seccomp::set_mode(arg2, arg3),
        PR_GET_KEEPCAPS => cred::keepcaps(),
        PR_SET_KEEPCAPS => cred::set_keepcaps(arg2),
        PR_CAPBSET_READ => cred::bounding_has(arg2),
        PR_CAPBSET_DROP => cred::bounding_drop(arg2),
        PR_GET_SECUREBITS => cred::securebits(),
        PR_SET_SECUREBITS => cred::set_securebits(arg2),
        PR_CAP_AMBIENT if [arg4, arg5] == [0, 0] => cred::ambient(arg2, arg3),
        PR_GET_SPECULATION_CTRL if [arg3, arg4, arg5] == [0; 3] => match arg2 {
            PR_SPEC_STORE_BYPASS => Ok(thread.thread().store_bypass.shown()),
            PR_SPEC_INDIRECT_BRANCH => thread.thread().branches.shown(),
            _ => Err(Errno::ENODEV),
        },
        PR_SET_SPECULATION_CTRL if [arg4, arg5] == [0; 2] => match arg2 {
            PR_SPEC_STORE_BYPASS => thread.thread().store_bypass.set(arg3, frame).map(|()| 0),
            PR_SPEC_INDIRECT_BRANCH => thread.thread().choose_branches(arg3).map(|()| 0),
            _ => Err(Errno::ENODEV),
        },
        PR_SET_MDWE if [arg3, arg4, arg5] == [0; 3] => {
            let bits = u32::try_from(arg2).map_err(|_| Errno::EINVAL)?;
            thread.thread().mm().exec_gain.refuse(bits).map(|()| 0)
        }
        PR_GET_MDWE if [arg2, arg3, arg4, arg5] == [0; 4] => {
            Ok(thread.thread().mm().exec_gain.bits().into())
        }
        PR_SET_VMA if arg2 == PR_SET_VMA_ANON_NAME => advice::name(arg3, arg4, arg5),
        PR_SET_PTRACER => {
            let exception = match arg2 {
                0 => None,
                PR_SET_PTRACER_ANY => Some(Exception::Anyone),
                pid => {
                    let pid = process::named(pid as Pid).ok_or(Errno::EINVAL)?;
                    let named = process::find_any(pid).ok_or(Errno::EINVAL)?;
                    Some(Exception::Process(Arc::downgrade(&named)))
                }
            };
            *controls.exception.lock() = exception;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Reads up to `name.len() - 1` bytes of the string at `address`, stopping
/// at its NUL or at the first unreadable byte after the first.
fn read_name(address: u64, name: &mut [u8]) -> Result<()> {
    let room = name.len() - 1;
    for (index, slot) in name[..room].iter_mut().enumerate() {
        let mut byte = 0u8;
        match uaccess::copy_from_user(address + index as u64, core::slice::from_mut(&mut byte)) {
            Ok(()) => *slot = byte,
            Err(err) if index == 0 => return Err(err),
            Err(_) => break,
        }
        if byte == 0 {
            break;
        }
    }
    Ok(())
}

/// `PR_SET_MM` for where the argument and environment strings lie, which
/// `/proc/<pid>/cmdline` and `environ` read. Neither may end before it
/// starts.
fn set_mm(which: u64, address: u64) -> Result {
    process::require(Capability::SysResource)?;
    if !(MMAP_MIN..USER_END).contains(&address) {
        return Err(Errno::EINVAL);
    }
    current().thread().mm().with(|space| {
        let is_past_all = space.mapping_from(VirtAddr::new(address)).is_none();
        let image = space.image_mut();
        let (mut args, mut env) = (image.args.clone(), image.env.clone());
        match which {
            PR_SET_MM_ARG_START => args.start = address,
            PR_SET_MM_ARG_END => args.end = address,
            PR_SET_MM_ENV_START => env.start = address,
            PR_SET_MM_ENV_END => env.end = address,
            _ => return Err(Errno::EINVAL),
        }
        if args.start > args.end || env.start > env.end {
            return Err(Errno::EINVAL);
        }
        if is_past_all {
            return Err(Errno::EFAULT);
        }
        (image.args, image.env) = (args, env);
        Ok(0)
    })
}

pub fn sched_yield() -> Result {
    sched::yield_now();
    Ok(0)
}
