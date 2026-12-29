//! `ptrace`: the requests of a tracer, on what `process::trace` keeps of the
//! threads it holds. No request touches the caller's memory while it holds
//! a thread's lock.

use alloc::{sync::Arc, vec::Vec};

use ::cred::Capability;
use abi::{
    ptrace::{
        NoteType, PeekSiginfoArgs, SeccompMetadata, SyscallInfo, TraceEvent, TraceOptions,
        TraceRequest, PTRACE_PEEKSIGINFO_SHARED,
    },
    seccomp::FilterFlags,
    Errno, Iovec, Pod, Siginfo, Signal,
};
use ptrace::{Call, CallInfo, CallSide, Outcome, Stop};

use super::Result;
use crate::{
    arch::{CurrentArch, Debug, TraceRequest as ArchRequest, User, UserFrame},
    process::{
        self, current,
        seccomp::Mode as Limits,
        signal,
        trace::{self, memory, Held, Mode},
        Pid, Thread,
    },
    sched::Task,
    uaccess,
};

/// Every option there is.
const OPTIONS: TraceOptions = TraceOptions(0xff | 1 << 20 | 1 << 21);
const SIGSET_SIZE: u64 = 8;

pub fn ptrace(request: u64, pid: Pid, address: u64, data: u64) -> Result {
    let request = TraceRequest(request);
    if request == TraceRequest::PTRACE_TRACEME {
        trace::trace_me()?;
        return Ok(0);
    }
    if let TraceRequest::PTRACE_ATTACH | TraceRequest::PTRACE_SEIZE = request {
        attach(pid, request, address, data)?;
        return Ok(0);
    }
    let task = trace::tracee(pid)?;
    match request {
        TraceRequest::PTRACE_KILL => {
            let _ = signal::send_thread(&task, signal::info(Signal::SIGKILL, signal::SI_USER));
        }
        TraceRequest::PTRACE_INTERRUPT => trace::interrupt(&task)?,
        _ => {
            // Every other request is for a thread that stands.
            trace::with_held(&task, |_| Ok(()))?;
            return held(&task, request, address, data);
        }
    }
    Ok(0)
}

fn attach(pid: Pid, request: TraceRequest, address: u64, data: u64) -> Result<()> {
    let pid = process::named(pid).ok_or(Errno::ESRCH)?;
    let Some(task) = process::find_thread(pid) else {
        // One that has ended is there until its parent collects it.
        return match process::find(pid) {
            Some(_) => Err(Errno::EPERM),
            None => Err(Errno::ESRCH),
        };
    };
    if request == TraceRequest::PTRACE_ATTACH {
        return trace::attach(&task, None);
    }
    if address != 0 || data & !u64::from(OPTIONS.0) != 0 {
        return Err(Errno::EIO);
    }
    trace::attach(&task, Some(checked_options(data)?))
}

fn checked_options(data: u64) -> Result<TraceOptions> {
    if data & !u64::from(OPTIONS.0) != 0 {
        return Err(Errno::EINVAL);
    }
    let options = TraceOptions(data as u32);
    if options.contains(TraceOptions::PTRACE_O_SUSPEND_SECCOMP) {
        let current = current();
        let thread = current.thread();
        if !process::capable(Capability::SysAdmin)
            || thread.seccomp_mode() != Limits::Disabled
            || thread.trace().suspends_seccomp()
        {
            return Err(Errno::EPERM);
        }
    }
    Ok(options)
}

fn thread_of(task: &Arc<Task>) -> &Thread {
    task.user().expect("a tracee is a user task")
}

/// A request for a tracee that stands.
fn held(task: &Arc<Task>, request: TraceRequest, address: u64, data: u64) -> Result {
    let runs = |calls, emulates, steps| {
        let mode = Mode {
            calls,
            emulates,
            steps,
        };
        trace::resume(task, mode, data)
    };
    match request {
        TraceRequest::PTRACE_CONT => runs(false, false, false)?,
        TraceRequest::PTRACE_SYSCALL => runs(true, false, false)?,
        TraceRequest::PTRACE_SINGLESTEP => runs(false, false, true)?,
        TraceRequest::PTRACE_SYSEMU => runs(false, true, false)?,
        TraceRequest::PTRACE_SYSEMU_SINGLESTEP => runs(false, true, true)?,
        TraceRequest::PTRACE_DETACH => trace::detach(task, data)?,
        TraceRequest::PTRACE_LISTEN => trace::listen(task)?,
        TraceRequest::PTRACE_PEEKTEXT | TraceRequest::PTRACE_PEEKDATA => {
            let mut word = [0; 8];
            let mm = thread_of(task).live_mm().ok_or(Errno::EIO)?;
            if memory::peek(&mm, address, &mut word, false) != word.len() {
                return Err(Errno::EIO);
            }
            uaccess::copy_to_user(data, &word)?;
        }
        TraceRequest::PTRACE_POKETEXT | TraceRequest::PTRACE_POKEDATA => {
            let mm = thread_of(task).live_mm().ok_or(Errno::EIO)?;
            if memory::poke(&mm, address, &data.to_ne_bytes(), false) != 8 {
                return Err(Errno::EIO);
            }
        }
        TraceRequest::PTRACE_PEEKUSR => {
            let word = trace::with_held(task, |mut held| {
                let (registers, breakpoints) = held.parts();
                CurrentArch::peek_user(registers, breakpoints, address)
            })?;
            uaccess::write(data, &word)?;
        }
        TraceRequest::PTRACE_POKEUSR => trace::with_held(task, |mut held| {
            let (registers, breakpoints) = held.parts();
            CurrentArch::poke_user(registers, breakpoints, address, data)
        })?,
        TraceRequest::PTRACE_GETREGSET => {
            let note = NoteType(u32::try_from(address).map_err(|_| Errno::EINVAL)?);
            let vector = register_vector(note, data)?;
            uaccess::copy_to_user(vector.iov_base, &get_set(task, note, vector.iov_len)?)?;
            uaccess::write(data, &vector)?;
        }
        TraceRequest::PTRACE_SETREGSET => {
            let note = NoteType(u32::try_from(address).map_err(|_| Errno::EINVAL)?);
            let vector = register_vector(note, data)?;
            set_set(task, note, vector)?;
            uaccess::write(data, &vector)?;
        }
        TraceRequest::PTRACE_SETOPTIONS => {
            let options = checked_options(data)?;
            trace::with_held(task, |held| {
                *held.options = options;
                Ok(())
            })?;
        }
        TraceRequest::PTRACE_GETEVENTMSG => {
            let message = trace::with_held(task, |held| Ok(held.standing.message))?;
            uaccess::write(data, &message)?;
        }
        TraceRequest::PTRACE_GETSIGINFO => {
            let info = trace::with_held(task, |held| held.standing.info.ok_or(Errno::EINVAL))?;
            uaccess::write(data, &info)?;
        }
        TraceRequest::PTRACE_SETSIGINFO => {
            let info: Siginfo = uaccess::read(data)?;
            trace::with_held(task, |held| {
                *held.standing.info.as_mut().ok_or(Errno::EINVAL)? = info;
                Ok(())
            })?;
        }
        TraceRequest::PTRACE_PEEKSIGINFO => return peek_siginfo(task, address, data),
        TraceRequest::PTRACE_GETSIGMASK => {
            if address != SIGSET_SIZE {
                return Err(Errno::EINVAL);
            }
            uaccess::write(data, &signal::mask_to_return_to(thread_of(task)))?;
        }
        TraceRequest::PTRACE_SETSIGMASK => {
            if address != SIGSET_SIZE {
                return Err(Errno::EINVAL);
            }
            let mask: u64 = uaccess::read(data)?;
            trace::with_held(task, |_| {
                signal::set_mask_of(thread_of(task), mask);
                Ok(())
            })?;
        }
        TraceRequest::PTRACE_GET_SYSCALL_INFO => return syscall_info(task, address, data),
        TraceRequest::PTRACE_SET_SYSCALL_INFO => set_syscall_info(task, address, data)?,
        TraceRequest::PTRACE_SECCOMP_GET_FILTER => return filter(task, address, data),
        TraceRequest::PTRACE_SECCOMP_GET_METADATA => return filter_metadata(task, address, data),
        TraceRequest::PTRACE_GET_RSEQ_CONFIGURATION => {
            let thread = task.user().ok_or(Errno::ESRCH)?;
            let configuration = thread.rseq.configuration();
            let whole = configuration.as_bytes();
            let len = (address as usize).min(whole.len());
            uaccess::copy_to_user(data, &whole[..len])?;
            // Which says how much there is to have.
            return Ok(whole.len() as u64);
        }
        other => return arch_request(task, other, address, data),
    }
    Ok(0)
}

fn arch_request(task: &Arc<Task>, request: TraceRequest, address: u64, data: u64) -> Result {
    let size = |note| CurrentArch::register_set(note).map_or(0, |shape| shape.size as u64);
    match CurrentArch::request(request.0).ok_or(Errno::EIO)? {
        ArchRequest::GetSet(note) => {
            uaccess::copy_to_user(data, &get_set(task, note, size(note))?)?;
        }
        ArchRequest::SetSet(note) => {
            let whole = Iovec {
                iov_base: data,
                iov_len: size(note),
            };
            set_set(task, note, whole)?;
        }
        ArchRequest::ArchPrctl => match data as u32 {
            super::process::ARCH_SET_FS if !CurrentArch::takes_tls(address) => {
                return Err(Errno::EPERM)
            }
            super::process::ARCH_SET_FS => trace::with_held(task, |held| {
                CurrentArch::set_context_tls(&mut held.registers.context, address);
                Ok(())
            })?,
            super::process::ARCH_GET_FS => {
                let tls = trace::with_held(task, |held| {
                    Ok(CurrentArch::context_tls(&held.registers.context))
                })?;
                uaccess::write(address, &tls)?;
            }
            super::process::ARCH_SET_GS => trace::with_held(task, |held| {
                CurrentArch::set_context_gs_base(&mut held.registers.context, address)
            })?,
            super::process::ARCH_GET_GS => {
                let base = trace::with_held(task, |held| {
                    CurrentArch::context_gs_base(&held.registers.context)
                })?;
                uaccess::write(address, &base)?;
            }
            _ => return Err(Errno::EINVAL),
        },
        ArchRequest::SetOptions => {
            return held(task, TraceRequest::PTRACE_SETOPTIONS, address, data);
        }
    }
    Ok(0)
}

/// The `struct iovec` at `address` for register set `note`, no longer than
/// the set.
fn register_vector(note: NoteType, address: u64) -> Result<Iovec> {
    let mut vector: Iovec = uaccess::read(address)?;
    let shape = CurrentArch::register_set(note).ok_or(Errno::EINVAL)?;
    if !vector.iov_len.is_multiple_of(shape.unit as u64) {
        return Err(Errno::EINVAL);
    }
    vector.iov_len = vector.iov_len.min(shape.size as u64);
    Ok(vector)
}

fn get_set(task: &Arc<Task>, note: NoteType, len: u64) -> Result<Vec<u8>> {
    let mut bytes = trace::with_held(task, |mut held| {
        let (registers, breakpoints) = held.parts();
        Ok(CurrentArch::read_set(note, registers, breakpoints))
    })?;
    bytes.truncate(len as usize);
    Ok(bytes)
}

fn set_set(task: &Arc<Task>, note: NoteType, vector: Iovec) -> Result<()> {
    let bytes = uaccess::read_vec(vector.iov_base, vector.iov_len as usize)?;
    trace::with_held(task, |mut held| {
        let (registers, breakpoints) = held.parts();
        CurrentArch::write_set(note, registers, breakpoints, &bytes)
    })
}

/// `PTRACE_PEEKSIGINFO`: the signals the thread or its process has yet to
/// take, which stay where they are. Returns how many there were.
fn peek_siginfo(task: &Arc<Task>, address: u64, data: u64) -> Result {
    let args: PeekSiginfoArgs = uaccess::read(address)?;
    if args.flags & !PTRACE_PEEKSIGINFO_SHARED != 0 || args.nr < 0 {
        return Err(Errno::EINVAL);
    }
    let shared = args.flags & PTRACE_PEEKSIGINFO_SHARED != 0;
    let mut done = 0;
    while done < args.nr as u64 {
        let Some(index) = args.off.checked_add(done) else {
            break;
        };
        let Some(info) = signal::nth_pending(thread_of(task), shared, index as usize) else {
            break;
        };
        let to = data.wrapping_add(done * size_of::<Siginfo>() as u64);
        match uaccess::write(to, &info) {
            Ok(()) => done += 1,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// What the stop of `held` says of a system call.
fn call_info(held: &Held) -> CallInfo {
    let frame = &held.registers.frame;
    let call = || Call {
        number: frame.syscall_number() as i32,
        arguments: frame.syscall_args(),
    };
    match held.standing.stop {
        Stop::Call {
            side: CallSide::Entry,
            marked: true,
        } => CallInfo::Entry(call()),
        Stop::Call {
            side: CallSide::Exit,
            marked: true,
        } => CallInfo::Exit(Outcome::of(frame.return_value())),
        Stop::Event(TraceEvent::PTRACE_EVENT_SECCOMP) => {
            CallInfo::Seccomp(call(), held.standing.message as u32)
        }
        _ => CallInfo::None,
    }
}

/// `PTRACE_GET_SYSCALL_INFO`: copies what fits in `size` bytes, and returns
/// how much there is.
fn syscall_info(task: &Arc<Task>, size: u64, data: u64) -> Result {
    let arch = thread_of(task).personality().audit_arch();
    let (info, len) = trace::with_held(task, |held| {
        let frame = &held.registers.frame;
        Ok(call_info(&held).encode(arch, frame.pc(), frame.sp()))
    })?;
    let fits = len.min(size as usize);
    uaccess::copy_to_user(data, &info.as_bytes()[..fits])?;
    Ok(len as u64)
}

fn set_syscall_info(task: &Arc<Task>, size: u64, data: u64) -> Result<()> {
    if size < size_of::<SyscallInfo>() as u64 {
        return Err(Errno::EINVAL);
    }
    let info: SyscallInfo = uaccess::read(data)?;
    trace::with_held(task, |held| {
        let new = call_info(&held).decode(&info)?;
        let frame = &mut held.registers.frame;
        match new {
            CallInfo::Entry(call) | CallInfo::Seccomp(call, _) => {
                frame.set_syscall_number(call.number as i64 as u64);
                // Without a call, the first argument is where its result is.
                if call.number >= 0 {
                    frame.set_syscall_args(call.arguments);
                }
            }
            CallInfo::Exit(outcome) => frame.set_return(outcome.result()),
            CallInfo::None => {}
        }
        Ok(())
    })
}

/// Who may look at the filters of a tracee: one that has none of its own.
fn may_see_filters() -> Result<()> {
    let current = current();
    match process::capable(Capability::SysAdmin)
        && current.thread().seccomp_mode() == Limits::Disabled
    {
        true => Ok(()),
        false => Err(Errno::EACCES),
    }
}

/// `PTRACE_SECCOMP_GET_FILTER`: copies the instructions of filter `index`,
/// the oldest being 0, to `data` if it is an address. Returns how many there
/// are.
fn filter(task: &Arc<Task>, index: u64, data: u64) -> Result {
    may_see_filters()?;
    let filter = thread_of(task).seccomp_filter(index)?;
    let listing = filter.listing();
    if data != 0 {
        let mut bytes = Vec::new();
        for instruction in listing {
            bytes.extend_from_slice(&instruction.encode());
        }
        uaccess::copy_to_user(data, &bytes)?;
    }
    Ok(listing.len() as u64)
}

fn filter_metadata(task: &Arc<Task>, size: u64, data: u64) -> Result {
    may_see_filters()?;
    let len = (size as usize).min(size_of::<SeccompMetadata>());
    if len < size_of::<u64>() {
        return Err(Errno::EINVAL);
    }
    let filter = thread_of(task).seccomp_filter(uaccess::read(data)?)?;
    let metadata = SeccompMetadata {
        filter_off: 0,
        flags: match filter.logs() {
            true => FilterFlags::SECCOMP_FILTER_FLAG_LOG.0,
            false => 0,
        },
    };
    uaccess::copy_to_user(data, &metadata.as_bytes()[..len])?;
    Ok(len as u64)
}
