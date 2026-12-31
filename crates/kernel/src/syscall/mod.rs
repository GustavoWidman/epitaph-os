//! System call dispatch. The process personality decodes the raw call
//! into a canonical `Sysno` and arguments; each call has one handler, on
//! canonical types, in the module for its area.

pub(crate) mod advice;
pub(crate) mod aio;
pub(crate) mod attr;
mod barrier;
pub(crate) mod bpf;
mod control;
mod cred;
pub(crate) mod direct;
pub(crate) mod event;
mod fanotify;
mod filter;
pub(crate) mod fs;
mod futex;
mod handle;
pub(crate) mod inet;
mod ipc;
mod kcmp;
pub(crate) mod keys;
mod landlock;
mod link;
mod mm;
pub(crate) mod mount;
mod mount_ids;
mod mqueue;
mod namespace;
pub(crate) mod net;
pub(crate) mod numa;
mod perf;
mod pidfd;
pub(crate) mod poll;
pub(crate) mod process;
mod ptrace;
mod quota;
mod remote;
pub(crate) mod rw;
mod sched;
mod seccomp;
mod signal;
pub(crate) mod splice;
mod syslog;
mod system;
pub(crate) mod time;
mod timers;
pub(crate) mod translation;
#[cfg(target_arch = "x86_64")]
pub(crate) mod vsyscall;

use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{syscall_return, Errno, OpenFlags, Personality, Syscall, Sysno, AT_FDCWD};
use vfs::Caller;

use self::{attr::XattrTarget, remote::Direction};

use crate::{
    arch::{TrapFrame, UserFrame},
    cgroup::memory::{self, Holds},
    exec::HOST_PERSONALITY,
    log,
    process::{
        count_read, count_write, current, signal::Left, trace, with_cred, with_files, with_fs,
        with_thread, Interrupted, Like, Restart, Rested, Thread,
    },
    profile::{self, Work},
    uaccess, uring,
};

pub(crate) type Result<T = u64> = core::result::Result<T, Errno>;

/// Between two steps of a call that goes over more than a few pages, with
/// nothing held: settles what the thread owes of memory and gives the CPU to
/// others once its turn is over, as nothing else takes it from a thread in the
/// kernel. `EINTR` for a thread that is on its way out, and `ENOMEM` as
/// [`memory::settle`].
pub(crate) fn between_steps() -> Result<()> {
    memory::settle(Holds::Nothing)?;
    crate::sched::reschedule_if_needed();
    match crate::process::signal::is_killed(current().thread()) {
        true => Err(Errno::EINTR),
        false => Ok(()),
    }
}

/// The longest string `execve` takes, `MAX_ARG_STRLEN`.
const ARG_MAX: usize = 32 * 4096;

/// Runs the system call `frame` holds and sets its return value. A call a
/// signal interrupted returns how it restarts, which signal delivery acts
/// on.
pub(crate) fn dispatch(frame: &mut TrapFrame) -> Option<Restart> {
    let work = with_thread(|thread| thread.call_work());
    if work != 0 {
        if work & trace::TRANSLATED != 0 {
            return translation::dispatch(frame, work);
        }
        if !enter_slowly(frame) {
            // A signal may have come while a supervisor was asked.
            return current().thread().take_restart();
        }
    }
    let number = frame.syscall_number();
    let result = if number & abi::native::CALL != 0 && is_native() {
        crate::native::call(number, frame.syscall_args())
    } else {
        HOST_PERSONALITY
            .decode_syscall(number, frame.syscall_args())
            .and_then(|call| measured(call, |call| handle(HOST_PERSONALITY, frame, call)))
    };
    interruption(frame, result)
}

/// Whether the kernel may make the call in `frame` again itself, after nothing
/// but a rest of all programs interrupted it. These change the registers that
/// they came with, or what the thread runs.
pub(crate) fn may_make_again(frame: &TrapFrame) -> bool {
    let number = frame.syscall_number();
    if number & abi::native::CALL != 0 {
        return false;
    }
    let call = HOST_PERSONALITY.decode_syscall(number, frame.syscall_args());
    call.is_ok_and(|call| {
        !matches!(
            call.sysno,
            Sysno::execve
                | Sysno::execveat
                | Sysno::clone
                | Sysno::clone3
                | Sysno::rt_sigreturn
                | Sysno::restart_syscall
        )
    })
}

/// Whether the call in `frame` has done nothing yet when it looks up a path or
/// a descriptor, however often, and may be made again from there: see
/// [`may_make_again`]. One of these may have done a part of its work, as `bind`
/// has that looks up the socket it made.
pub(crate) fn begins_at_gate(frame: &TrapFrame) -> bool {
    let call = HOST_PERSONALITY.decode_syscall(frame.syscall_number(), frame.syscall_args());
    may_make_again(frame)
        && call.is_ok_and(|call| {
            !matches!(
                call.sysno,
                Sysno::bind | Sysno::io_uring_enter | Sysno::io_submit | Sysno::sendmmsg
            )
        })
}

/// Whether the call in `frame` changes nothing but what it says to its caller,
/// so that it may end at any wait for a server and be made again.
pub(crate) fn only_reads(frame: &TrapFrame) -> bool {
    let number = frame.syscall_number();
    if number & abi::native::CALL != 0 {
        return false;
    }
    let call = HOST_PERSONALITY.decode_syscall(number, frame.syscall_args());
    let changes = [
        OpenFlags::O_ACCMODE,
        OpenFlags::O_CREAT,
        OpenFlags::O_TRUNC,
        OpenFlags::__O_TMPFILE,
    ];
    let opens = |flags: u64| changes.iter().all(|bits| flags as u32 & bits.0 == 0);
    call.is_ok_and(|call| match call.sysno {
        Sysno::open => opens(call.args[1]),
        Sysno::openat => opens(call.args[2]),
        // These say how much of theirs has moved, and go on behind that.
        Sysno::read
        | Sysno::pread64
        | Sysno::readv
        | Sysno::preadv
        | Sysno::preadv2
        | Sysno::sendfile => true,
        Sysno::stat
        | Sysno::lstat
        | Sysno::fstat
        | Sysno::newfstatat
        | Sysno::statx
        | Sysno::statfs
        | Sysno::fstatfs
        | Sysno::access
        | Sysno::faccessat
        | Sysno::faccessat2
        | Sysno::readlink
        | Sysno::readlinkat
        | Sysno::getdents
        | Sysno::getdents64
        | Sysno::getxattr
        | Sysno::lgetxattr
        | Sysno::fgetxattr
        | Sysno::listxattr
        | Sysno::llistxattr
        | Sysno::flistxattr
        | Sysno::chdir
        | Sysno::fchdir => true,
        _ => false,
    })
}

/// The `result` of the call in `frame`, whose wait `gave_way` to a rest or not.
/// If it did, the call has no answer, and what it made of that is no error of
/// its own. But one that sends what it reads may fail at that too.
fn without_way(frame: &TrapFrame, result: Result, gave_way: bool) -> Result {
    if !gave_way || result.is_ok() {
        return result;
    }
    let call = HOST_PERSONALITY.decode_syscall(frame.syscall_number(), frame.syscall_args());
    match call.is_ok_and(|call| call.sysno == Sysno::sendfile) {
        true => result,
        false => Err(Errno::EINTR),
    }
}

/// Makes the call in `frame` again, which nothing but a rest of all programs
/// interrupted. The program does not see that, and neither does a filter or a
/// tracer, which let the call through before.
#[cold]
#[inline(never)]
pub(crate) fn make_again(frame: &mut TrapFrame, rested: Rested) -> Option<Restart> {
    let Rested { like, left } = rested;
    let call = HOST_PERSONALITY.decode_syscall(frame.syscall_number(), frame.syscall_args());
    let waits_on_word = call.is_ok_and(|call| match call.sysno {
        Sysno::futex => futex::is_wait(call.args[1] as u32),
        Sysno::futex_wait => true,
        _ => false,
    });
    let result = if let Like::Resume(call) = like {
        time::go_on(call)
    } else {
        let set_left = |left| with_thread(|thread| thread.set_left(left));
        if like == Like::Never || left != Left::default() {
            let done = call.map_or(0, |call| bytes_of(call, &left));
            set_left(Some(Left { done, ..left }));
        }
        let result = call
            .and_then(|call| without(call, &left).ok_or(Errno::EINTR))
            .and_then(|call| measured(call, |call| handle(HOST_PERSONALITY, frame, call)));
        set_left(None);
        result
    };
    // Who changed the word meanwhile found nobody to wake.
    let result = match result {
        Err(Errno::EAGAIN) if waits_on_word => Ok(0),
        result => result,
    };
    let interrupted = with_thread(Thread::take_interrupted);
    let gave_way = interrupted.is_some_and(|it| it.gave_way);
    let result = without_way(frame, result, gave_way);
    settle(frame, result, interrupted.map(|it| it.restart), left)
}

/// How many bytes the `call` has moved of what it goes on with.
fn bytes_of(call: Syscall, left: &Left) -> u64 {
    match call.sysno {
        // They count messages.
        Sysno::sendmmsg | Sysno::recvmmsg => left.part.into(),
        // These count events, and what they took to do.
        Sysno::io_getevents | Sysno::io_pgetevents | Sysno::io_uring_enter => 0,
        _ => left.done,
    }
}

/// The `call` without what it has `left` behind. `None` if it is none that says
/// how much it moved, or if nothing is left of it.
fn without(mut call: Syscall, left: &Left) -> Option<Syscall> {
    // The message that has moved in part is still to be there.
    let done = left.done - u64::from(left.part > 0);
    if done == 0 {
        return Some(call);
    }
    let args = &mut call.args;
    // Which argument says how much, and which where the first is, with the
    // size of each.
    let (count, places): (usize, &[(usize, u64)]) = match call.sysno {
        Sysno::read | Sysno::write | Sysno::recvfrom | Sysno::sendto => (2, &[(1, 1)]),
        Sysno::pread64 | Sysno::pwrite64 => (2, &[(1, 1), (3, 1)]),
        Sysno::getrandom => (1, &[(0, 1)]),
        Sysno::sendfile => (3, &[]),
        Sysno::splice => (4, &[]),
        Sysno::sendmmsg | Sysno::recvmmsg => {
            args[2] = net::messages(args[2] as u32).into();
            (2, &[(1, size_of::<abi::Mmsghdr>() as u64)])
        }
        Sysno::io_getevents | Sysno::io_pgetevents => {
            args[1] = args[1].saturating_sub(done);
            (2, &[(3, size_of::<abi::aio::IoEvent>() as u64)])
        }
        // It has nothing to submit any more, and still waits.
        Sysno::io_uring_enter => {
            args[1] = args[1].saturating_sub(done);
            return Some(call);
        }
        // These and the next skip it as they read their vectors. A file moves
        // its own position, which -1 stands for.
        Sysno::preadv | Sysno::pwritev | Sysno::preadv2 | Sysno::pwritev2 => {
            if args[3] as i64 >= 0 {
                args[3] = args[3].wrapping_add(done);
            }
            return Some(call);
        }
        Sysno::readv | Sysno::writev | Sysno::vmsplice | Sysno::sendmsg | Sysno::recvmsg => {
            return Some(call)
        }
        _ => return None,
    };
    args[count] = args[count].checked_sub(done).filter(|&left| left > 0)?;
    for &(place, size) in places {
        args[place] = args[place].wrapping_add(done * size);
    }
    Some(call)
}

/// Has the program see the `result` of a call that says how it starts over, if
/// it does. One that had moved a part, of which `before` says how much, returns
/// the sum, unless it goes on after another rest.
#[cold]
fn settle(
    frame: &mut TrapFrame,
    result: Result,
    restart: Option<Restart>,
    before: Left,
) -> Option<Restart> {
    let (moved, result) = match result {
        // A message that had moved in part counts among both.
        Ok(moved) => {
            let done = before.done - u64::from(before.part > 0) + moved;
            (Some(done), Ok(done))
        }
        Err(_) if before.done > 0 => (None, Ok(before.done)),
        failed => (None, failed),
    };
    frame.set_return(syscall_return(result));
    match restart? {
        Restart::Rested(mut rested) if result.is_ok() => {
            let call =
                HOST_PERSONALITY.decode_syscall(frame.syscall_number(), frame.syscall_args());
            let left = &mut rested.left;
            *left = match moved {
                Some(done) => Left { done, ..*left },
                None => Left {
                    until: left.until,
                    began: left.began,
                    ..before
                },
            };
            // It waits on for as many results, though it has nothing to say of
            // the first ones.
            let waits = |call: Syscall| call.sysno == Sysno::io_uring_enter;
            let is_left = |call| (left.done > 0 || waits(call)) && without(call, left).is_some();
            let goes_on = call.is_ok_and(is_left);
            goes_on.then_some(Restart::Rested(rested))
        }
        restart => (result == Err(Errno::EINTR)).then_some(restart),
    }
}

#[inline]
fn measured(call: Syscall, handle: impl FnOnce(Syscall) -> Result) -> Result {
    profile::measure(Work::call(call.sysno), || handle(call))
}

/// Has the program see the `result` of its call, and returns how the call
/// starts over if a signal interrupted it.
#[inline]
pub(crate) fn interruption(frame: &mut TrapFrame, result: Result) -> Option<Restart> {
    frame.set_return(syscall_return(result));
    let interrupted = with_thread(Thread::take_interrupted)?;
    after_interruption(frame, result, interrupted)
}

/// Apart from [`interruption`], as every call has the stack of that below it.
#[cold]
#[inline(never)]
fn after_interruption(
    frame: &mut TrapFrame,
    result: Result,
    interrupted: Interrupted,
) -> Option<Restart> {
    let Interrupted { restart, gave_way } = interrupted;
    let result = without_way(frame, result, gave_way);
    settle(frame, result, Some(restart), Left::default())
}

/// Whether the calling process may make calls of Epitaph's own.
fn is_native() -> bool {
    with_thread(|thread| thread.process().is_native())
}

/// Shows the call in `frame` to the thread's tracer and its filters. Reports
/// whether there is a call to make after that. When not, `frame` is ready to
/// go back to the thread, if there is still one to go back to.
#[cold]
fn enter_slowly(frame: &mut TrapFrame) -> bool {
    frame.begin_call();
    trace::enter_call(frame) && seccomp::check(HOST_PERSONALITY, frame) && has_number(frame)
}

/// Whether a tracer left the thread a call to make.
fn has_number(frame: &TrapFrame) -> bool {
    frame.syscall_number() as i32 >= 0
}

fn handle(personality: Personality, frame: &mut TrapFrame, call: Syscall) -> Result {
    let [a0, a1, a2, a3, a4, a5] = call.args;
    let fd = |raw: u64| raw as i32;
    let path_xattr = |path: u64, follow: bool| XattrTarget::Path { path, follow };
    let at_xattr = || XattrTarget::At {
        dirfd: fd(a0),
        path: a1,
        flags: a2 as u32,
    };
    match call.sysno {
        Sysno::read => count_read(rw::read(fd(a0), a1, a2)),
        Sysno::write => count_write(rw::write(fd(a0), a1, a2)),
        Sysno::readv => count_read(rw::readv(fd(a0), a1, a2)),
        Sysno::writev => count_write(rw::writev(fd(a0), a1, a2)),
        Sysno::pread64 => count_read(rw::pread64(fd(a0), a1, a2, a3 as i64)),
        Sysno::pwrite64 => count_write(rw::pwrite64(fd(a0), a1, a2, a3 as i64)),
        // The high half of the offset, the argument after it, is for 32-bit
        // programs.
        Sysno::preadv => count_read(rw::preadv(fd(a0), a1, a2, a3 as i64)),
        Sysno::pwritev => count_write(rw::pwritev(fd(a0), a1, a2, a3 as i64)),
        Sysno::preadv2 => count_read(rw::preadv2(fd(a0), a1, a2, a3 as i64, a5 as u32)),
        Sysno::pwritev2 => count_write(rw::pwritev2(fd(a0), a1, a2, a3 as i64, a5 as u32)),
        Sysno::openat => fs::openat(personality, fd(a0), a1, a2 as u32, a3 as u32),
        Sysno::name_to_handle_at => {
            handle::name_to_handle_at(fd(a0), a1, a2, a3, abi::AtFlags(a4 as u32))
        }
        Sysno::open_by_handle_at => handle::open_by_handle_at(personality, fd(a0), a1, a2 as u32),
        Sysno::openat2 => fs::openat2(personality, fd(a0), a1, a2, a3),
        Sysno::close => fs::close(fd(a0)),
        Sysno::lseek => fs::lseek(fd(a0), a1 as i64, a2 as u32),
        Sysno::newfstatat => fs::newfstatat(personality, fd(a0), a1, a2, a3 as u32),
        Sysno::fstat => fs::fstat(personality, fd(a0), a1),
        Sysno::file_getattr | Sysno::file_setattr => attr::file_attr(
            fd(a0),
            a1,
            a2,
            a3,
            a4 as u32,
            call.sysno == Sysno::file_setattr,
        ),
        Sysno::statx => fs::statx(fd(a0), a1, a2 as u32, a3 as u32, a4),
        Sysno::getdents64 => fs::getdents64(fd(a0), a1, a2 as u32, false),
        Sysno::getdents => fs::getdents64(fd(a0), a1, a2 as u32, true),
        Sysno::readlinkat => fs::readlinkat(fd(a0), a1, a2, a3 as i64),
        Sysno::getcwd => fs::getcwd(a0, a1),
        Sysno::chdir => fs::chdir(a0),
        Sysno::chroot => fs::chroot(a0),
        Sysno::fchroot => fs::fchroot(a0 as i32, a1 as u32),
        Sysno::fchdir => fs::fchdir(fd(a0)),
        Sysno::faccessat => fs::faccessat(fd(a0), a1, a2 as u32, 0),
        Sysno::faccessat2 => fs::faccessat(fd(a0), a1, a2 as u32, a3 as u32),
        Sysno::fcntl => fs::fcntl(personality, fd(a0), a1 as u32, a2),
        Sysno::flock => fs::flock(fd(a0), a1 as u32),
        Sysno::dup => fs::dup(fd(a0)),
        Sysno::dup2 => fs::dup2(fd(a0), fd(a1)),
        Sysno::dup3 => fs::dup3(personality, fd(a0), fd(a1), a2 as u32),
        Sysno::ioctl => fs::ioctl(fd(a0), a1 as u32, a2),
        Sysno::mkdirat => fs::mkdirat(fd(a0), a1, a2 as u32),
        Sysno::unlinkat => fs::unlinkat(fd(a0), a1, a2 as u32),
        Sysno::umask => fs::umask(a0 as u32),
        Sysno::renameat => attr::renameat2(fd(a0), a1, fd(a2), a3, 0),
        Sysno::renameat2 => attr::renameat2(fd(a0), a1, fd(a2), a3, a4 as u32),
        Sysno::linkat => attr::linkat(fd(a0), a1, fd(a2), a3, a4 as u32),
        Sysno::symlinkat => attr::symlinkat(a0, fd(a1), a2),
        Sysno::mknodat => attr::mknodat(fd(a0), a1, a2 as u32, a3),
        Sysno::fchmodat => attr::fchmodat(fd(a0), a1, a2 as u32, 0),
        Sysno::fchmodat2 => attr::fchmodat(fd(a0), a1, a2 as u32, a3 as u32),
        Sysno::fchmod => attr::fchmod(fd(a0), a1 as u32),
        Sysno::fchownat => attr::fchownat(fd(a0), a1, a2 as u32, a3 as u32, a4 as u32),
        Sysno::fchown => attr::fchown(fd(a0), a1 as u32, a2 as u32),
        Sysno::utimensat => attr::utimensat(fd(a0), a1, a2, a3 as u32),
        Sysno::utime => attr::utime(a0, a1),
        Sysno::utimes => attr::futimesat(AT_FDCWD, a0, a1),
        Sysno::futimesat => attr::futimesat(fd(a0), a1, a2),
        Sysno::truncate => attr::truncate(a0, a1 as i64),
        Sysno::ftruncate => attr::ftruncate(fd(a0), a1 as i64),
        Sysno::fsync => attr::fsync(fd(a0), false),
        Sysno::fdatasync => attr::fsync(fd(a0), true),
        Sysno::syncfs => attr::syncfs(fd(a0)),
        Sysno::quotactl => quota::quotactl(a0 as u32, a1, a2 as u32, a3),
        Sysno::quotactl_fd => quota::quotactl_fd(fd(a0), a1 as u32, a2 as u32, a3),
        Sysno::sync_file_range => attr::sync_file_range(fd(a0), a1 as i64, a2 as i64, a3 as u32),
        Sysno::fallocate => attr::fallocate(fd(a0), a1 as u32, a2 as i64, a3 as i64),
        Sysno::umount2 => mount::umount2(a0, a1 as u32),
        Sysno::swapon => mount::swapon(a0, a1 as u32),
        Sysno::swapoff => mount::swapoff(a0),
        Sysno::statfs => attr::statfs(a0, a1),
        Sysno::fstatfs => attr::fstatfs(fd(a0), a1),
        Sysno::readahead => attr::readahead(fd(a0), a1 as i64, a2),
        Sysno::cachestat => attr::cachestat(fd(a0), a1, a2, a3 as u32),
        Sysno::fadvise64 => attr::fadvise64(fd(a0), a1 as i64, a2 as i64, a3 as u32),
        Sysno::mount => mount::mount(a0, a1, a2, a3, a4),
        Sysno::pivot_root => mount::pivot_root(a0, a1),
        Sysno::open_tree => mount::open_tree_attr(a0 as i32, a1, a2 as u32, 0, 0),
        Sysno::open_tree_attr => mount::open_tree_attr(a0 as i32, a1, a2 as u32, a3, a4),
        Sysno::move_mount => mount::move_mount(a0 as i32, a1, a2 as i32, a3, a4 as u32),
        Sysno::fsopen => mount::fsopen(a0, a1 as u32),
        Sysno::fsconfig => mount::fsconfig(a0 as i32, a1 as u32, a2, a3, a4 as i32),
        Sysno::fsmount => mount::fsmount(a0 as i32, a1 as u32, a2),
        Sysno::fspick => mount::fspick(a0 as i32, a1, a2 as u32),
        Sysno::mount_setattr => mount::mount_setattr(a0 as i32, a1, a2 as u32, a3, a4),
        Sysno::statmount => mount_ids::statmount(a0, a1, a2, a3 as u32),
        Sysno::listmount => mount_ids::listmount(a0, a1, a2, a3 as u32),
        Sysno::add_key => keys::add_key(a0, a1, a2, a3, a4 as i32),
        Sysno::request_key => keys::request_key(a0, a1, a2, a3 as i32),
        Sysno::keyctl => keys::keyctl(a0 as i32, [a1, a2, a3, a4]),
        Sysno::listns => namespace::listns(a0, a1, a2, a3 as u32),
        Sysno::unshare => namespace::unshare(a0),
        Sysno::setns => namespace::setns(a0 as i32, a1),
        Sysno::brk => mm::brk(a0),
        Sysno::mmap => mm::mmap(a0, a1, a2 as u32, a3 as u32, fd(a4), a5),
        Sysno::munmap => mm::munmap(a0, a1),
        Sysno::mprotect => mm::mprotect(a0, a1, a2 as u32),
        Sysno::madvise => advice::madvise(a0, a1, a2 as u32),
        Sysno::process_madvise => remote::process_madvise(fd(a0), a1, a2, a3 as u32, a4 as u32),
        Sysno::process_vm_readv => {
            remote::process_vm(a0 as i32, (a1, a2), (a3, a4), a5, Direction::Read)
        }
        Sysno::process_vm_writev => {
            remote::process_vm(a0 as i32, (a1, a2), (a3, a4), a5, Direction::Write)
        }
        Sysno::pkey_mprotect => mm::pkey_mprotect(a0, a1, a2 as u32, a3 as i32),
        Sysno::pkey_alloc => mm::pkey_alloc(a0, a1),
        Sysno::pkey_free => Err(Errno::EINVAL),
        Sysno::mseal => mm::mseal(a0, a1, a2),
        Sysno::membarrier => barrier::membarrier(a0 as u32, a1 as u32, a2 as i32),
        Sysno::get_mempolicy => numa::get_mempolicy(a0, a1, a2, a3, a4 as u32),
        Sysno::set_mempolicy => numa::set_mempolicy(a0 as u32, a1, a2),
        Sysno::mbind => numa::mbind(a0, a1, a2 as u32, a3, a4, a5 as u32),
        Sysno::set_mempolicy_home_node => numa::set_home_node(a0, a1, a2, a3),
        Sysno::migrate_pages => numa::migrate_pages(a0 as i32, a1, a2, a3),
        Sysno::move_pages => numa::move_pages(a0 as i32, a1, a2, a3, a4, a5 as u32),
        Sysno::mincore => advice::mincore(a0, a1, a2),
        Sysno::mlock => advice::mlock(a0, a1, 0),
        Sysno::mlock2 => advice::mlock(a0, a1, a2 as u32),
        Sysno::munlock => advice::munlock(a0, a1),
        Sysno::mlockall => advice::mlockall(a0 as u32),
        Sysno::munlockall => advice::munlockall(),
        Sysno::mremap => mm::mremap(a0, a1, a2, a3 as u32, a4),
        Sysno::remap_file_pages => mm::remap_file_pages(a0, a1, a2, a3),
        Sysno::msync => mm::msync(a0, a1, a2 as u32),
        Sysno::personality => process::personality(personality, a0 as u32),
        Sysno::kcmp => kcmp::kcmp(a0 as i32, a1 as i32, a2 as u32, a3, a4),
        Sysno::syslog => syslog::syslog(a0 as i32, a1, a2 as i32),
        Sysno::uname => system::uname(personality, a0),
        Sysno::sethostname => system::set_name(|uts| &uts.host, a0, a1 as i32),
        Sysno::setdomainname => system::set_name(|uts| &uts.domain, a0, a1 as i32),
        Sysno::sysinfo => system::sysinfo(a0),
        Sysno::getrandom => system::getrandom(a0, a1, a2 as u32),
        Sysno::getpid => process::getpid(),
        Sysno::getppid => process::getppid(),
        Sysno::gettid => process::gettid(),
        Sysno::getuid => cred::getuid(),
        Sysno::geteuid => cred::geteuid(),
        Sysno::getgid => cred::getgid(),
        Sysno::getegid => cred::getegid(),
        Sysno::getgroups => cred::getgroups(a0 as i32, a1),
        Sysno::set_tid_address => process::set_tid_address(a0),
        Sysno::set_robust_list => process::set_robust_list(a0, a1),
        Sysno::get_robust_list => process::get_robust_list(a0 as i32, a1, a2),
        Sysno::rseq => process::rseq(a0, a1 as u32, a2 as u32, a3 as u32),
        Sysno::arch_prctl => process::arch_prctl(a0 as u32, a1),
        Sysno::exit => process::exit(a0 as i32),
        Sysno::exit_group => process::exit_group(a0 as i32),
        Sysno::clone => process::clone(frame, a0, a1, a2, a3, a4),
        Sysno::clone3 => process::clone3(frame, a0, a1),
        Sysno::execve => process::execve(frame, a0, a1, a2),
        Sysno::execveat => process::execveat(frame, fd(a0), a1, a2, a3, a4 as u32),
        Sysno::wait4 => process::wait4(a0 as i32, a1, a2 as u32, a3),
        Sysno::waitid => process::waitid(a0 as u32, a1 as i32, a2, a3 as u32, a4),
        Sysno::getrusage => process::getrusage(a0 as i32, a1),
        Sysno::times => process::times(a0),
        Sysno::getitimer => process::getitimer(a0 as i32, a1),
        Sysno::setitimer => process::setitimer(a0 as i32, a1, a2),
        Sysno::alarm => process::alarm(a0 as u32),
        Sysno::reboot => process::reboot(a0 as u32, a1 as u32, a2 as u32),
        Sysno::kexec_file_load => crate::kexec::file_load(fd(a0), fd(a1), a2, a3, a4),
        Sysno::sync => process::sync(),
        Sysno::setpgid => process::setpgid(a0 as i32, a1 as i32),
        Sysno::getpgid => process::getpgid(a0 as i32),
        Sysno::getsid => process::getsid(a0 as i32),
        Sysno::vhangup => crate::terminal::job::vhangup().map(|()| 0),
        Sysno::setsid => process::setsid(),
        Sysno::prlimit64 => process::prlimit64(a0 as i32, a1 as u32, a2, a3),
        Sysno::getrlimit => process::prlimit64(0, a0 as u32, 0, a1),
        Sysno::setrlimit => process::prlimit64(0, a0 as u32, a1, 0),
        Sysno::sched_yield => process::sched_yield(),
        Sysno::rt_sigaction => signal::rt_sigaction(a0 as u32, a1, a2, a3),
        Sysno::rt_sigprocmask => signal::rt_sigprocmask(a0 as u32, a1, a2, a3),
        Sysno::rt_sigpending => signal::rt_sigpending(a0, a1),
        Sysno::rt_sigsuspend => signal::rt_sigsuspend(a0, a1),
        Sysno::rt_sigtimedwait => signal::rt_sigtimedwait(a0, a1, a2, a3),
        Sysno::rt_sigreturn => signal::rt_sigreturn(frame),
        Sysno::pause => signal::pause(),
        Sysno::sigaltstack => signal::sigaltstack(personality, frame.sp(), a0, a1),
        Sysno::kill => signal::kill(a0 as i32, a1 as u32),
        Sysno::tkill => signal::tkill(a0 as i32, a1 as u32),
        Sysno::tgkill => signal::tgkill(a0 as i32, a1 as i32, a2 as u32),
        Sysno::rt_sigqueueinfo => signal::rt_sigqueueinfo(a0 as i32, a1 as u32, a2),
        Sysno::rt_tgsigqueueinfo => signal::rt_tgsigqueueinfo(a0 as i32, a1 as i32, a2 as u32, a3),
        Sysno::pidfd_open => pidfd::pidfd_open(a0 as i32, a1 as u32),
        Sysno::pidfd_send_signal => pidfd::pidfd_send_signal(fd(a0), a1 as u32, a2, a3 as u32),
        Sysno::pidfd_getfd => pidfd::pidfd_getfd(fd(a0), fd(a1), a2 as u32),
        Sysno::pipe2 => fs::pipe2(personality, a0, a1 as u32),
        Sysno::memfd_create => fs::memfd_create(a0, a1 as u32),
        Sysno::splice => splice::splice(fd(a0), a1, fd(a2), a3, a4, a5 as u32),
        Sysno::vmsplice => splice::vmsplice(fd(a0), a1, a2, a3 as u32),
        Sysno::tee => splice::tee(fd(a0), fd(a1), a2, a3 as u32),
        Sysno::sendfile => splice::sendfile(fd(a0), fd(a1), a2, a3),
        Sysno::copy_file_range => splice::copy_file_range(fd(a0), a1, fd(a2), a3, a4, a5 as u32),
        Sysno::futex => futex::futex(a0, a1 as u32, a2 as u32, a3, a4, a5 as u32),
        Sysno::futex_wait => futex::futex_wait(a0, a1, a2, a3 as u32, a4, a5 as i32),
        Sysno::futex_wake => futex::futex_wake(a0, a1, a2 as i32, a3 as u32),
        Sysno::futex_requeue => futex::futex_requeue(a0, a1 as u32, a2 as i32, a3 as i32),
        Sysno::futex_waitv => futex::futex_waitv(a0, a1 as u32, a2 as u32, a3, a4 as i32),
        Sysno::clock_gettime => time::clock_gettime(a0 as i32, a1),
        Sysno::clock_getres => time::clock_getres(a0 as i32, a1),
        Sysno::gettimeofday => time::gettimeofday(a0, a1),
        Sysno::nanosleep => time::nanosleep(a0, a1),
        Sysno::clock_nanosleep => time::clock_nanosleep(a0 as i32, a1 as u32, a2, a3),
        Sysno::restart_syscall => time::restart_syscall(),
        Sysno::clock_settime => time::clock_settime(a0 as i32, a1),
        Sysno::settimeofday => time::settimeofday(a0, a1),
        Sysno::adjtimex => time::adjtimex(a0),
        Sysno::clock_adjtime => time::clock_adjtime(a0 as i32, a1),
        Sysno::timer_create => timers::timer_create(a0 as i32, a1, a2),
        Sysno::timer_settime => timers::timer_settime(a0 as i32, a1 as u32, a2, a3),
        Sysno::timer_gettime => timers::timer_gettime(a0 as i32, a1),
        Sysno::timer_getoverrun => timers::timer_getoverrun(a0 as i32),
        Sysno::timer_delete => timers::timer_delete(a0 as i32),
        Sysno::shmget => ipc::shmget(a0 as i32, a1, a2 as u32),
        Sysno::shmat => ipc::shmat(a0 as i32, a1, a2 as u32),
        Sysno::shmdt => ipc::shmdt(a0),
        Sysno::shmctl => ipc::shmctl(a0 as i32, a1 as i32, a2),
        Sysno::semget => ipc::semget(a0 as i32, a1 as i32, a2 as u32),
        Sysno::semop => ipc::semop(a0 as i32, a1, a2 as u32),
        Sysno::semtimedop => ipc::semtimedop(a0 as i32, a1, a2 as u32, a3),
        Sysno::semctl => ipc::semctl(personality, a0 as i32, a1 as i32, a2 as i32, a3),
        Sysno::msgget => ipc::msgget(a0 as i32, a1 as u32),
        Sysno::msgsnd => ipc::msgsnd(a0 as i32, a1, a2, a3 as u32),
        Sysno::msgrcv => ipc::msgrcv(a0 as i32, a1, a2, a3 as i64, a4 as u32),
        Sysno::msgctl => ipc::msgctl(a0 as i32, a1 as i32, a2),
        Sysno::mq_open => mqueue::mq_open(a0, a1 as u32, a2 as u32, a3),
        Sysno::mq_unlink => mqueue::mq_unlink(a0),
        Sysno::mq_timedsend => mqueue::mq_timedsend(fd(a0), a1, a2, a3 as u32, a4),
        Sysno::mq_timedreceive => mqueue::mq_timedreceive(fd(a0), a1, a2, a3, a4),
        Sysno::mq_notify => mqueue::mq_notify(fd(a0), a1),
        Sysno::mq_getsetattr => mqueue::mq_getsetattr(fd(a0), a1, a2),
        Sysno::poll => poll::poll(a0, a1, a2 as i32),
        Sysno::ppoll => poll::ppoll(a0, a1, a2, a3, a4),
        Sysno::epoll_create1 => event::epoll_create1(a0 as u32),
        Sysno::epoll_ctl => event::epoll_ctl(personality, fd(a0), a1 as u32, fd(a2), a3),
        Sysno::epoll_wait => event::epoll_wait(personality, fd(a0), a1, a2 as i32, a3 as i32),
        Sysno::epoll_pwait => {
            event::epoll_pwait(personality, fd(a0), a1, a2 as i32, a3 as i32, a4, a5)
        }
        Sysno::epoll_pwait2 => event::epoll_pwait2(personality, fd(a0), a1, a2 as i32, a3, a4, a5),
        Sysno::io_uring_setup => uring::io_uring_setup(a0 as u32, a1),
        Sysno::io_uring_enter => {
            uring::io_uring_enter(fd(a0), a1 as u32, a2 as u32, a3 as u32, a4, a5)
        }
        Sysno::io_uring_register => uring::io_uring_register(fd(a0), a1 as u32, a2, a3 as u32),
        Sysno::io_setup => aio::io_setup(a0 as u32, a1),
        Sysno::io_destroy => aio::io_destroy(a0),
        Sysno::io_submit => aio::io_submit(a0, a1 as i64, a2),
        Sysno::io_cancel => aio::io_cancel(a0, a1),
        Sysno::io_getevents => aio::io_getevents(a0, a1 as i64, a2 as i64, a3, a4),
        Sysno::io_pgetevents => aio::io_pgetevents(a0, a1 as i64, a2 as i64, a3, a4, a5),
        Sysno::eventfd2 => event::eventfd2(a0 as u32, a1 as u32),
        Sysno::timerfd_create => event::timerfd_create(a0 as i32, a1 as u32),
        Sysno::timerfd_settime => event::timerfd_settime(fd(a0), a1 as u32, a2, a3),
        Sysno::timerfd_gettime => event::timerfd_gettime(fd(a0), a1),
        Sysno::inotify_init1 => event::inotify_init1(a0 as u32),
        Sysno::inotify_add_watch => event::inotify_add_watch(fd(a0), a1, a2 as u32),
        Sysno::inotify_rm_watch => event::inotify_rm_watch(fd(a0), a1 as i32),
        Sysno::fanotify_init => fanotify::fanotify_init(personality, a0 as u32, a1 as u32),
        Sysno::fanotify_mark => fanotify::fanotify_mark(fd(a0), a1 as u32, a2, fd(a3), a4),
        Sysno::signalfd4 => event::signalfd4(fd(a0), a1, a2, a3 as u32),
        Sysno::socket => net::socket(a0 as u32, a1 as u32, a2 as u32),
        Sysno::socketpair => net::socketpair(a0 as u32, a1 as u32, a2 as u32, a3),
        Sysno::bind => net::bind(fd(a0), a1, a2 as u32),
        Sysno::listen => net::listen(fd(a0), a1 as i32),
        Sysno::connect => net::connect(fd(a0), a1, a2 as u32),
        Sysno::accept => net::accept4(fd(a0), a1, a2, 0),
        Sysno::accept4 => net::accept4(fd(a0), a1, a2, a3 as u32),
        Sysno::getsockname => net::getsockname(fd(a0), a1, a2),
        Sysno::getpeername => net::getpeername(fd(a0), a1, a2),
        Sysno::shutdown => net::shutdown(fd(a0), a1 as u32),
        Sysno::getsockopt => net::getsockopt(fd(a0), a1 as u32, a2 as u32, a3, a4),
        Sysno::setsockopt => net::setsockopt(fd(a0), a1 as u32, a2 as u32, a3, a4 as u32),
        Sysno::sendto => net::sendto(fd(a0), a1, a2, a3 as u32, a4, a5 as u32),
        Sysno::recvfrom => net::recvfrom(fd(a0), a1, a2, a3 as u32, a4, a5),
        Sysno::sendmsg => net::sendmsg(fd(a0), a1, a2 as u32),
        Sysno::recvmsg => net::recvmsg(fd(a0), a1, a2 as u32),
        Sysno::sendmmsg => net::sendmmsg(fd(a0), a1, a2 as u32, a3 as u32),
        Sysno::recvmmsg => net::recvmmsg(fd(a0), a1, a2 as u32, a3 as u32, a4),
        Sysno::select => poll::select(a0 as i32, [a1, a2, a3], a4),
        Sysno::pselect6 => poll::pselect6(a0 as i32, [a1, a2, a3], a4, a5),
        Sysno::getresuid => cred::getresuid(a0, a1, a2),
        Sysno::getresgid => cred::getresgid(a0, a1, a2),
        Sysno::setuid => cred::setuid(a0 as u32),
        Sysno::setgid => cred::setgid(a0 as u32),
        Sysno::setreuid => cred::setreuid(a0 as u32, a1 as u32),
        Sysno::setregid => cred::setregid(a0 as u32, a1 as u32),
        Sysno::setresuid => cred::setresuid([a0 as u32, a1 as u32, a2 as u32]),
        Sysno::setresgid => cred::setresgid([a0 as u32, a1 as u32, a2 as u32]),
        Sysno::setfsuid => cred::setfsuid(a0 as u32),
        Sysno::setfsgid => cred::setfsgid(a0 as u32),
        Sysno::setgroups => cred::setgroups(a0 as i32, a1),
        Sysno::capget => cred::capget(a0, a1),
        Sysno::capset => cred::capset(a0, a1),
        Sysno::ptrace => ptrace::ptrace(a0, a1 as i32, a2, a3),
        Sysno::prctl => process::prctl(frame, a0 as u32, [a1, a2, a3, a4]),
        Sysno::bpf => bpf::bpf(a0 as u32, a1, a2 as u32),
        Sysno::perf_event_open => perf::perf_event_open(a0, a1 as i32, a2 as i32, a3 as i32, a4),
        Sysno::seccomp => seccomp::seccomp(a0 as u32, a1, a2),
        Sysno::lsm_list_modules => system::lsm_list_modules(a0, a1, a2 as u32),
        Sysno::landlock_create_ruleset => landlock::create_ruleset(a0, a1, a2 as u32),
        Sysno::landlock_add_rule => landlock::add_rule(a0 as i32, a1 as u32, a2, a3 as u32),
        Sysno::landlock_restrict_self => landlock::restrict_self(a0 as i32, a1 as u32),
        Sysno::sched_getaffinity => sched::sched_getaffinity(a0 as i32, a1, a2),
        Sysno::sched_setaffinity => sched::sched_setaffinity(a0 as i32, a1, a2),
        Sysno::sched_getscheduler => sched::sched_getscheduler(a0 as i32),
        Sysno::sched_setscheduler => sched::sched_setscheduler(a0 as i32, a1 as u32, a2),
        Sysno::sched_getparam => sched::sched_getparam(a0 as i32, a1),
        Sysno::sched_setparam => sched::sched_setparam(a0 as i32, a1),
        Sysno::sched_getattr => sched::sched_getattr(a0 as i32, a1, a2 as u32, a3 as u32),
        Sysno::sched_setattr => sched::sched_setattr(a0 as i32, a1, a2 as u32),
        Sysno::sched_rr_get_interval => sched::sched_rr_get_interval(a0 as i32, a1),
        Sysno::ioprio_get => sched::ioprio_get(a0 as u32, a1 as i32),
        Sysno::ioprio_set => sched::ioprio_set(a0 as u32, a1 as i32, a2 as u32),
        Sysno::sched_get_priority_max => sched::sched_get_priority_max(a0 as u32),
        Sysno::sched_get_priority_min => sched::sched_get_priority_min(a0 as u32),
        Sysno::getpriority => sched::getpriority(a0 as u32, a1 as i32),
        Sysno::setpriority => sched::setpriority(a0 as u32, a1 as i32, a2 as i32),
        Sysno::getcpu => sched::getcpu(a0, a1),
        Sysno::time => time::time(a0),
        Sysno::close_range => fs::close_range(a0 as u32, a1 as u32, a2 as u32),
        Sysno::getxattr => attr::getxattr(path_xattr(a0, true), a1, a2, a3),
        Sysno::lgetxattr => attr::getxattr(path_xattr(a0, false), a1, a2, a3),
        Sysno::fgetxattr => attr::getxattr(XattrTarget::Fd(fd(a0)), a1, a2, a3),
        Sysno::listxattr => attr::listxattr(path_xattr(a0, true), a1, a2),
        Sysno::llistxattr => attr::listxattr(path_xattr(a0, false), a1, a2),
        Sysno::flistxattr => attr::listxattr(XattrTarget::Fd(fd(a0)), a1, a2),
        Sysno::setxattr => attr::setxattr(path_xattr(a0, true), a1, a2, a3, a4 as u32),
        Sysno::lsetxattr => attr::setxattr(path_xattr(a0, false), a1, a2, a3, a4 as u32),
        Sysno::fsetxattr => attr::setxattr(XattrTarget::Fd(fd(a0)), a1, a2, a3, a4 as u32),
        Sysno::removexattr => attr::removexattr(path_xattr(a0, true), a1),
        Sysno::lremovexattr => attr::removexattr(path_xattr(a0, false), a1),
        Sysno::fremovexattr => attr::removexattr(XattrTarget::Fd(fd(a0)), a1),
        Sysno::getxattrat => attr::getxattrat(at_xattr(), a3, a4, a5),
        Sysno::setxattrat => attr::setxattrat(at_xattr(), a3, a4, a5),
        Sysno::listxattrat => attr::listxattr(at_xattr(), a3, a4),
        Sysno::removexattrat => attr::removexattr(at_xattr(), a3),
        sysno => unimplemented(sysno),
    }
}

/// Fails with `ENOSYS` and names the call in the log the first time.
fn unimplemented(sysno: Sysno) -> Result {
    static REPORTED: [AtomicU64; Sysno::COUNT.div_ceil(64)] =
        [const { AtomicU64::new(0) }; Sysno::COUNT.div_ceil(64)];
    let (word, bit) = (sysno as usize / 64, 1u64 << (sysno as usize % 64));
    if REPORTED[word].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        let thread = current();
        let comm = thread.thread().comm();
        log!(
            Debug,
            "Epitaph syscall unimplemented {} of {}",
            sysno.name(),
            alloc::string::String::from_utf8_lossy(&comm)
        );
    }
    Err(Errno::ENOSYS)
}

/// Runs `f` with the calling thread's filesystem context, descriptor table
/// and credentials.
pub(crate) fn with_caller<R>(f: impl FnOnce(&Caller) -> R) -> R {
    with_fs(|fs| with_files(|files| with_cred(|cred| f(&Caller { fs, files, cred }))))
}

/// [`with_caller`] for `f` that does all with a file which it finds by its name,
/// see [`vfs::past_stale`].
pub(crate) fn by_name<R>(f: impl Fn(&Caller) -> Result<R>) -> Result<R> {
    vfs::past_stale(|| with_caller(&f))
}

/// A path that a call names. A short one, as most are, takes no allocation.
pub(crate) struct UserPath {
    short: [u8; 192],
    /// How much of `short` it is, unless it is in `long`.
    len: usize,
    long: Vec<u8>,
}

impl Deref for UserPath {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self.long.is_empty() {
            true => &self.short[..self.len],
            false => &self.long,
        }
    }
}

impl From<UserPath> for Vec<u8> {
    fn from(path: UserPath) -> Vec<u8> {
        match path.long.is_empty() {
            true => path.to_vec(),
            false => path.long,
        }
    }
}

pub(crate) fn read_path(address: u64) -> Result<UserPath> {
    let mut path = UserPath {
        short: [0; 192],
        len: 0,
        long: Vec::new(),
    };
    match uaccess::read_short_string(address, &mut path.short)? {
        Some(len) => path.len = len,
        None => path.long = uaccess::read_c_string(address, vfs::PATH_MAX)?,
    }
    Ok(path)
}
